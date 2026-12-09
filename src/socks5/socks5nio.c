/**
 * socks5nio.c - máquina de estados de cada conexión SOCKSv5.
 *
 * Basado en example/socks5nio.c de la cátedra.
 *
 *   HELLO      elección del método de autenticación
 *   AUTH       usuario/contraseña (RFC 1929)
 *   REQUEST    pedido de conexión; si el destino es un nombre se resuelve
 *              en otro hilo (getaddrinfo bloquea)
 *   CONNECTING connect() no bloqueante, probando cada dirección resuelta
 *   REPLY      respuesta al request con el código REP que corresponda
 *   COPY       copia bidireccional entre el cliente y el origen
 *
 * Todo corre en el hilo del selector y ninguna operación bloquea: cada
 * función hace lo que puede con los bytes que hay y vuelve.
 */
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "accesslog.h"
#include "auth.h"
#include "buffer.h"
#include "config.h"
#include "fdlimit.h"
#include "hello.h"
#include "metrics.h"
#include "netutils.h"
#include "request.h"
#include "socks5nio.h"
#include "stm.h"
#include "userdb.h"

/** tamaño de cada uno de los dos buffers de una conexión */
#ifndef BUFFER_SIZE
#define BUFFER_SIZE (64 * 1024)
#endif

/** estados de una conexión. El orden coincide con `client_states' */
enum socks_v5state {
    /** recibe el saludo y elige el método de autenticación */
    HELLO_READ,
    /** envía el método elegido */
    HELLO_WRITE,
    /** recibe usuario y contraseña y los valida */
    AUTH_READ,
    /** envía el resultado de la autenticación */
    AUTH_WRITE,
    /** recibe el request (CONNECT a una dirección y puerto) */
    REQUEST_READ,
    /**
     * espera a que el hilo de resolución termine con getaddrinfo.
     * Intereses: ninguno; el selector avisa con handle_block
     */
    REQUEST_RESOLV,
    /**
     * espera que termine el connect() no bloqueante al origen.
     * Intereses: OP_WRITE sobre origin_fd; ninguno sobre client_fd
     */
    REQUEST_CONNECTING,
    /** envía la respuesta al request */
    REQUEST_WRITE,
    /** copia bytes en los dos sentidos */
    COPY,
    // terminales: la conexión se cierra
    DONE,
    ERROR,
};

/** todo lo que hay que recordar de una conexión entre evento y evento */
struct socks5 {
    int                     client_fd;
    /** conexión al servidor de destino; -1 mientras no exista */
    int                     origin_fd;
    struct sockaddr_storage client_addr;

    struct state_machine    stm;

    /** cada etapa usa su parser; nunca hay dos a la vez */
    union {
        struct hello_parser   hello;
        struct auth_parser    auth;
        struct request_parser request;
    } parser;

    /** método elegido en el saludo */
    uint8_t                 method;
    /** true si las credenciales fueron válidas */
    bool                    authenticated;
    /** copia del usuario: el parser de auth se pisa en la etapa siguiente */
    char                    username[AUTH_FIELD_MAX + 1];

    struct accesslog       *log;

    /**
     * direcciones candidatas del origen (de getaddrinfo, también para IPs
     * literales) y la que se está probando
     */
    struct addrinfo        *origin_resolution;
    struct addrinfo        *origin_current;
    /** resultado de getaddrinfo en el hilo de resolución (0 = éxito) */
    int                     resolv_status;
    /** errno del último intento de conexión fallido */
    int                     connect_errno;
    /** código REP enviado al cliente */
    uint8_t                 reply;

    /**
     * timeout de connect: mientras se espera un connect() la conexión está
     * en la lista `connecting' (ver connecting_*), con su vencimiento
     */
    struct timespec         connect_deadline;
    bool                    in_connecting_list;
    /** venció el timeout; lo atiende request_connect_timeout */
    bool                    connect_timed_out;
    struct socks5          *connecting_prev, *connecting_next;

    /** estado de cada punta durante COPY (ver copy_*) */
    struct copy {
        int    *fd;
        /** donde se guarda lo que se lee de este fd */
        buffer *rb;
        /** lo que se le escribe a este fd */
        buffer *wb;
        /** todavía se puede leer de este fd (no llegó EOF) */
        bool    read_open;
        /** todavía se puede escribir en este fd (no se hizo shutdown) */
        bool    write_open;
        struct copy *other;
    } client_copy, origin_copy;

    /** lo que llega del cliente (en COPY: cliente -> origen) */
    buffer                  read_buffer;
    /** lo que se le va a enviar al cliente (en COPY: origen -> cliente) */
    buffer                  write_buffer;
    uint8_t                 raw_read[BUFFER_SIZE];
    uint8_t                 raw_write[BUFFER_SIZE];

    /** cantidad de fds registrados que apuntan a esta estructura */
    unsigned                references;
};

/** obtiene el struct socks5 desde la llave de selección */
#define ATTACHMENT(key) ( (struct socks5 *)(key)->data)

////////////////////////////////////////////////////////////////////////////////
// entrada y salida con el cliente
////////////////////////////////////////////////////////////////////////////////

/** lee lo que haya. @return false si el cliente cerró o hubo un error */
static bool
receive_from(const int fd, buffer *b) {
    size_t space;
    uint8_t *ptr = buffer_write_ptr(b, &space);
    const ssize_t n = recv(fd, ptr, space, 0);

    if(n > 0) {
        buffer_write_adv(b, n);
        return true;
    }
    return n == -1
        && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
}

/**
 * envía lo que se pueda. Puede ser parcial: lo que no salió queda en el buffer.
 *
 * @return false si hubo un error
 */
static bool
send_to(const int fd, buffer *b) {
    size_t pending;
    uint8_t *ptr = buffer_read_ptr(b, &pending);
    const ssize_t n = send(fd, ptr, pending, 0);

    if(n >= 0) {
        buffer_read_adv(b, n);
        return true;
    }
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

////////////////////////////////////////////////////////////////////////////////
// registro de accesos
////////////////////////////////////////////////////////////////////////////////

/** anota en el registro de accesos el resultado de un request */
static void
log_access(struct socks5 *s, const struct request_parser *p,
           const uint8_t reply) {
    char client[SOCKADDR_TO_HUMAN_MIN];
    char ip[INET6_ADDRSTRLEN];
    const char *dest = NULL;

    // 0x01 IPv4, 0x03 nombre, 0x04 IPv6 (RFC 1928, sección 5)
    if(p->atyp == 0x03) {
        dest = p->address.fqdn;
    } else if(p->atyp == 0x01) {
        dest = inet_ntop(AF_INET, p->address.ipv4, ip, sizeof(ip));
    } else if(p->atyp == 0x04) {
        dest = inet_ntop(AF_INET6, p->address.ipv6, ip, sizeof(ip));
    }

    const struct access_record record = {
        .when      = time(NULL),
        .user      = s->username,
        .client    = sockaddr_to_human(client, sizeof(client),
                                    (const struct sockaddr *) &s->client_addr),
        .dest      = dest,
        .dest_port = p->port,
        .reply     = reply,
    };
    accesslog_write(s->log, &record);
}

////////////////////////////////////////////////////////////////////////////////
// REQUEST
////////////////////////////////////////////////////////////////////////////////

// definido más abajo; hace falta para registrar el fd del origen
static const struct fd_handler socks5_handler;

static void copy_init(const unsigned state, struct selector_key *key);

////////////////////////////////////////////////////////////////////////////////
// timeout de connect
////////////////////////////////////////////////////////////////////////////////

/*
 * Un connect() a un host que no responde (los SYN se descartan) tarda lo que
 * diga el sistema operativo en rendirse: más de un minuto. Para probar antes
 * con la siguiente dirección, las conexiones que esperan un connect() se
 * anotan en una lista con su vencimiento. main.c llama a
 * socksv5_check_timeouts después de cada vuelta del selector (que despierta
 * al menos una vez por segundo).
 *
 * Al vencer no se puede cambiar de estado desde afuera de un evento, así que
 * se marca la conexión y se pide un handle_block con selector_notify_block:
 * el selector lo entrega en su próxima vuelta, desde su hilo, como hace con
 * el resultado del DNS.
 */
static struct socks5 *connecting = NULL;

static void
connecting_remove(struct socks5 *s) {
    if(!s->in_connecting_list) {
        return;
    }
    if(s->connecting_prev != NULL) {
        s->connecting_prev->connecting_next = s->connecting_next;
    } else {
        connecting = s->connecting_next;
    }
    if(s->connecting_next != NULL) {
        s->connecting_next->connecting_prev = s->connecting_prev;
    }
    s->connecting_prev = s->connecting_next = NULL;
    s->in_connecting_list = false;
}

/** empieza a contar el timeout del connect() que se acaba de lanzar */
static void
connecting_add(struct socks5 *s) {
    connecting_remove(s);
    clock_gettime(CLOCK_MONOTONIC, &s->connect_deadline);
    s->connect_deadline.tv_sec += (time_t) config_connect_timeout();
    s->connect_timed_out = false;

    s->connecting_prev = NULL;
    s->connecting_next = connecting;
    if(connecting != NULL) {
        connecting->connecting_prev = s;
    }
    connecting = s;
    s->in_connecting_list = true;
}

void
socksv5_check_timeouts(fd_selector selector) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);

    struct socks5 *next;
    for(struct socks5 *s = connecting; s != NULL; s = next) {
        next = s->connecting_next;
        if(now.tv_sec > s->connect_deadline.tv_sec
                || (now.tv_sec == s->connect_deadline.tv_sec
                    && now.tv_nsec >= s->connect_deadline.tv_nsec)) {
            connecting_remove(s);
            s->connect_timed_out = true;
            selector_notify_block(selector, s->client_fd);
        }
    }
}

/** códigos ATYP (RFC 1928, sección 4) */
#define ATYP_IPV4   0x01
#define ATYP_DOMAIN 0x03
#define ATYP_IPV6   0x04

/**
 * traduce el error de connect() al código REP más preciso
 * (requisito: "reportar los fallos usando toda la potencia del protocolo")
 */
static uint8_t
errno_to_reply(const int e) {
    switch(e) {
        case ECONNREFUSED:
            return REQUEST_REPLY_CONNECTION_REFUSED;
        case ENETUNREACH:
        case ENETDOWN:
        case EAFNOSUPPORT:      // p. ej. IPv6 sin conectividad IPv6
        case EPROTONOSUPPORT:
            return REQUEST_REPLY_NETWORK_UNREACHABLE;
        case EHOSTUNREACH:
        case EHOSTDOWN:
        case ETIMEDOUT:
            return REQUEST_REPLY_HOST_UNREACHABLE;
        default:
            return REQUEST_REPLY_GENERAL_FAILURE;
    }
}

/**
 * prepara la respuesta al request: la serializa, la anota en el registro de
 * accesos y en las métricas, y pide escribirle al cliente.
 */
static unsigned
request_reply(struct selector_key *key, const uint8_t reply) {
    struct socks5 *s = ATTACHMENT(key);

    s->reply = reply;
    log_access(s, &s->parser.request, reply);
    metrics_reply(reply);

    // BND.ADDR/BND.PORT: la dirección local con la que nos conectamos al
    // destino (RFC 1928, sección 6). Si el pedido falló va 0.0.0.0:0
    struct sockaddr_storage bnd;
    socklen_t               bnd_len = sizeof(bnd);
    const struct sockaddr  *bnd_addr = NULL;
    if(reply == REQUEST_REPLY_SUCCEEDED && s->origin_fd != -1
            && getsockname(s->origin_fd, (struct sockaddr *) &bnd,
                           &bnd_len) == 0) {
        bnd_addr = (const struct sockaddr *) &bnd;
    }

    if(request_marshall(&s->write_buffer, reply, bnd_addr) < 0
            || selector_set_interest(key->s, s->client_fd, OP_WRITE)
                    != SELECTOR_SUCCESS) {
        return ERROR;
    }
    return REQUEST_WRITE;
}

/**
 * intenta conectarse a las direcciones candidatas, empezando por
 * `origin_current', hasta que un connect() arranque bien. Si ninguna sirve
 * responde con el error de la última.
 *
 * Puede llamarse desde un evento del cliente o del origen: sólo usa key->s.
 */
static unsigned
request_connect(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    for(; s->origin_current != NULL;
          s->origin_current = s->origin_current->ai_next) {
        const struct addrinfo *ai = s->origin_current;

        const int fd = socket(ai->ai_family, SOCK_STREAM, IPPROTO_TCP);
        if(fd == -1) {
            s->connect_errno = errno;
            continue;
        }
        if(selector_fd_set_nio(fd) == -1) {
            s->connect_errno = errno;
            close(fd);
            continue;
        }
        // no bloqueante: lo normal es EINPROGRESS. El resultado se sabe
        // cuando el socket queda listo para escritura (ver request_connecting)
        if(connect(fd, ai->ai_addr, ai->ai_addrlen) == -1
                && errno != EINPROGRESS) {
            s->connect_errno = errno;
            close(fd);
            continue;
        }

        if(selector_register(key->s, fd, &socks5_handler, OP_WRITE, s)
                != SELECTOR_SUCCESS) {
            close(fd);
            return request_reply(key, REQUEST_REPLY_GENERAL_FAILURE);
        }
        s->origin_fd = fd;
        s->references++;
        connecting_add(s);
        // mientras tanto no nos interesa nada del cliente
        if(selector_set_interest(key->s, s->client_fd, OP_NOOP)
                != SELECTOR_SUCCESS) {
            return ERROR;
        }
        return REQUEST_CONNECTING;
    }

    return request_reply(key, errno_to_reply(s->connect_errno));
}

/**
 * descarta la dirección que se estaba probando (por `error') y sigue con la
 * siguiente
 */
static unsigned
request_connect_next(struct selector_key *key, const int error) {
    struct socks5 *s = ATTACHMENT(key);

    connecting_remove(s);
    s->connect_errno = error;
    const int fd = s->origin_fd;
    s->origin_fd = -1;
    selector_unregister_fd(key->s, fd); // libera la referencia del origen
    close(fd);

    s->origin_current = s->origin_current->ai_next;
    return request_connect(key);
}

/** venció el timeout del connect() (ver socksv5_check_timeouts) */
static unsigned
request_connect_timeout(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    if(!s->connect_timed_out) {
        return REQUEST_CONNECTING; // aviso viejo: el connect ya se resolvió
    }
    s->connect_timed_out = false;
    return request_connect_next(key, ETIMEDOUT);
}

/** el connect() al origen terminó (bien o mal). `key' es la del origen */
static unsigned
request_connecting(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    int       error = 0;
    socklen_t len   = sizeof(error);
    if(getsockopt(s->origin_fd, SOL_SOCKET, SO_ERROR, &error, &len) == -1) {
        error = errno;
    }

    if(error == 0) {
        // SO_ERROR == 0 también si el aviso fue espurio y el connect sigue
        // en curso: getpeername confirma que realmente está conectado
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        if(getpeername(s->origin_fd, (struct sockaddr *) &peer, &peer_len)
                == -1) {
            return errno == ENOTCONN ? REQUEST_CONNECTING : ERROR;
        }
        connecting_remove(s);
        if(selector_set_interest(key->s, s->origin_fd, OP_NOOP)
                != SELECTOR_SUCCESS) {
            return ERROR;
        }
        return request_reply(key, REQUEST_REPLY_SUCCEEDED);
    }

    // falló esta dirección: se descarta y se prueba con la siguiente
    return request_connect_next(key, error);
}

/** argumento del hilo de resolución */
struct resolv_job {
    fd_selector    selector;
    int            client_fd;
    struct socks5 *s;
};

/**
 * corre en otro hilo: getaddrinfo puede bloquear varios segundos.
 *
 * Sólo escribe `origin_resolution' y `resolv_status', que nadie más toca
 * mientras la conexión está en REQUEST_RESOLV, y despierta al selector, que
 * llama a handle_block (request_resolv_done) desde su propio hilo.
 */
static void *
request_resolv_blocking(void *data) {
    struct resolv_job *job = data;
    struct socks5     *s   = job->s;

    pthread_detach(pthread_self());

    char port[6];
    snprintf(port, sizeof(port), "%u", (unsigned) s->parser.request.port);
    const struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,   // IPv4 e IPv6
        .ai_socktype = SOCK_STREAM,
        .ai_protocol = IPPROTO_TCP,
        .ai_flags    = AI_NUMERICSERV,
    };
    s->resolv_status = getaddrinfo(s->parser.request.address.fqdn, port,
                                   &hints, &s->origin_resolution);

    selector_notify_block(job->selector, job->client_fd);
    free(job);
    return NULL;
}

/** la resolución terminó: se empieza a conectar */
static unsigned
request_resolv_done(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    s->references--; // la que tenía el hilo de resolución
    if(s->resolv_status != 0 || s->origin_resolution == NULL) {
        return request_reply(key, REQUEST_REPLY_HOST_UNREACHABLE);
    }
    s->origin_current = s->origin_resolution;
    return request_connect(key);
}

/** lanza la resolución del nombre en otro hilo */
static unsigned
request_resolv_start(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    struct resolv_job *job = malloc(sizeof(*job));
    if(job == NULL) {
        return request_reply(key, REQUEST_REPLY_GENERAL_FAILURE);
    }
    job->selector  = key->s;
    job->client_fd = s->client_fd;
    job->s         = s;

    // el hilo usa la estructura: que no se libere aunque se cierre el fd
    s->references++;
    pthread_t tid;
    if(pthread_create(&tid, NULL, request_resolv_blocking, job) != 0) {
        s->references--;
        free(job);
        return request_reply(key, REQUEST_REPLY_GENERAL_FAILURE);
    }
    if(selector_set_interest(key->s, s->client_fd, OP_NOOP)
            != SELECTOR_SUCCESS) {
        return ERROR;
    }
    return REQUEST_RESOLV;
}

/**
 * IPv4 o IPv6 literal: se arma la lista de candidatas con getaddrinfo y
 * AI_NUMERICHOST, que no consulta DNS y por lo tanto no bloquea. Así el
 * resto del código trata igual a nombres e IPs.
 */
static unsigned
request_literal(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    const struct request_parser *p = &s->parser.request;

    char host[INET6_ADDRSTRLEN];
    const int af = p->atyp == ATYP_IPV4 ? AF_INET : AF_INET6;
    if(inet_ntop(af, &p->address, host, sizeof(host)) == NULL) {
        return request_reply(key, REQUEST_REPLY_GENERAL_FAILURE);
    }
    char port[6];
    snprintf(port, sizeof(port), "%u", (unsigned) p->port);

    const struct addrinfo hints = {
        .ai_family   = af,
        .ai_socktype = SOCK_STREAM,
        .ai_protocol = IPPROTO_TCP,
        .ai_flags    = AI_NUMERICHOST | AI_NUMERICSERV,
    };
    if(getaddrinfo(host, port, &hints, &s->origin_resolution) != 0) {
        return request_reply(key, REQUEST_REPLY_GENERAL_FAILURE);
    }
    s->origin_current = s->origin_resolution;
    return request_connect(key);
}

/** procesa los bytes disponibles; si el request está completo, lo atiende */
static unsigned
request_process(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    struct request_parser *p = &s->parser.request;
    bool errored = false;

    const enum request_state st = request_consume(&s->read_buffer, p,
                                                  &errored);
    if(!request_is_done(st, NULL)) {
        return selector_set_interest_key(key, OP_READ) == SELECTOR_SUCCESS
                ? REQUEST_READ : ERROR;
    }
    if(errored) {
        switch(st) {
            case request_error_unsupported_command:
                return request_reply(key, REQUEST_REPLY_COMMAND_NOT_SUPPORTED);
            case request_error_unsupported_address_type:
                return request_reply(key,
                                     REQUEST_REPLY_ADDRESS_TYPE_NOT_SUPPORTED);
            default:
                // versión distinta de 5: no es un cliente SOCKS5, se cierra
                return ERROR;
        }
    }

    return p->atyp == ATYP_DOMAIN ? request_resolv_start(key)
                                  : request_literal(key);
}

/** punto de partida de la etapa REQUEST, con el cliente ya autenticado */
static unsigned
request_start(struct selector_key *key) {
    struct request_parser *p = &ATTACHMENT(key)->parser.request;
    request_parser_init(p);
    p->atyp = 0; // para el log, si el request falla antes de leer ATYP
    // puede haber llegado junto con el AUTH: ya está en el buffer
    return request_process(key);
}

static unsigned
request_read(struct selector_key *key) {
    if(!receive_from(key->fd, &ATTACHMENT(key)->read_buffer)) {
        return ERROR;
    }
    return request_process(key);
}

static unsigned
request_write(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    if(!send_to(key->fd, &s->write_buffer)) {
        return ERROR;
    }
    if(buffer_can_read(&s->write_buffer)) {
        return REQUEST_WRITE; // envío parcial
    }
    // si el request falló, ya se informó el error: se cierra
    return s->reply == REQUEST_REPLY_SUCCEEDED ? COPY : DONE;
}

////////////////////////////////////////////////////////////////////////////////
// COPY
////////////////////////////////////////////////////////////////////////////////

/**
 * cada punta lee hacia su `rb' y escribe desde su `wb':
 *
 *   cliente --recv--> read_buffer  --send--> origen
 *   cliente <--send-- write_buffer <--recv-- origen
 *
 * El interés de cada fd se recalcula después de cada operación: leer sólo si
 * hay lugar donde guardar (si no, el kernel deja de aceptar datos y TCP frena
 * al emisor) y escribir sólo si hay algo pendiente.
 */
static selector_status
copy_compute_interest(fd_selector selector, struct copy *c) {
    fd_interest interest = OP_NOOP;

    if(c->read_open) {
        if(!buffer_can_write(c->rb)) {
            buffer_compact(c->rb); // recupera el lugar ya consumido
        }
        if(buffer_can_write(c->rb)) {
            interest |= OP_READ;
        }
    }
    if(c->write_open && buffer_can_read(c->wb)) {
        interest |= OP_WRITE;
    }
    return selector_set_interest(selector, *c->fd, interest);
}

static unsigned
copy_update(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    if(!s->client_copy.read_open && !s->client_copy.write_open
            && !s->origin_copy.read_open && !s->origin_copy.write_open) {
        return DONE; // los dos sentidos terminaron
    }
    if(copy_compute_interest(key->s, &s->client_copy) != SELECTOR_SUCCESS
            || copy_compute_interest(key->s, &s->origin_copy)
                    != SELECTOR_SUCCESS) {
        return ERROR;
    }
    return COPY;
}

/**
 * el sentido que va hacia `c' ya no recibe más datos y no queda nada por
 * enviarle: se le avisa con un FIN (half-close), y la otra dirección sigue.
 */
static void
copy_shutdown_write(struct copy *c) {
    if(c->write_open && !buffer_can_read(c->wb)) {
        shutdown(*c->fd, SHUT_WR);
        c->write_open = false;
    }
}

static void
copy_init(const unsigned state, struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    (void) state;

    s->client_copy = (struct copy) {
        .fd         = &s->client_fd,
        .rb         = &s->read_buffer,
        .wb         = &s->write_buffer,
        .read_open  = true,
        .write_open = true,
        .other      = &s->origin_copy,
    };
    s->origin_copy = (struct copy) {
        .fd         = &s->origin_fd,
        .rb         = &s->write_buffer,
        .wb         = &s->read_buffer,
        .read_open  = true,
        .write_open = true,
        .other      = &s->client_copy,
    };
    // el cliente pudo haber mandado datos junto con el request: ya están en
    // read_buffer y copy_compute_interest pide escribirlos al origen
    copy_compute_interest(key->s, &s->client_copy);
    copy_compute_interest(key->s, &s->origin_copy);
}

static struct copy *
copy_for(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    return key->fd == s->client_fd ? &s->client_copy : &s->origin_copy;
}

/**
 * envía lo que haya pendiente hacia la punta `c'. Puede ser parcial: lo que
 * no sale queda en el buffer y se pide OP_WRITE.
 *
 * @return false si hubo un error en la conexión
 */
static bool
copy_send(struct socks5 *s, struct copy *c) {
    size_t   pending;
    uint8_t *ptr = buffer_read_ptr(c->wb, &pending);
    if(pending == 0) {
        return true;
    }
    const ssize_t n = send(*c->fd, ptr, pending, 0);

    if(n > 0) {
        buffer_read_adv(c->wb, n);
        if(c->fd == &s->origin_fd) {
            metrics_add_upload((size_t) n);
        } else {
            metrics_add_download((size_t) n);
        }
        // si la otra punta ya cerró y se vació el buffer, mandamos el FIN
        if(!c->other->read_open) {
            copy_shutdown_write(c);
        }
        return true;
    }
    return n == -1
        && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
}

static unsigned
copy_read(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    struct copy   *c = copy_for(key);

    size_t   space;
    uint8_t *ptr = buffer_write_ptr(c->rb, &space);
    const ssize_t n = recv(key->fd, ptr, space, 0);

    if(n > 0) {
        buffer_write_adv(c->rb, n);
        // se intenta enviar ya, sin esperar otra vuelta del selector
        // (select -> read -> write en vez de select -> read -> select -> write).
        // Si el otro no acepta todo, el resto sale cuando avise OP_WRITE
        if(c->other->write_open && !copy_send(s, c->other)) {
            return ERROR;
        }
    } else if(n == 0) {
        // EOF: esta punta no manda más. Cuando se termine de pasar lo que
        // quedó en el buffer, se le cierra la escritura a la otra
        c->read_open = false;
        copy_shutdown_write(c->other);
    } else if(errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        return ERROR; // p. ej. ECONNRESET
    }
    return copy_update(key);
}

static unsigned
copy_write(struct selector_key *key) {
    if(!copy_send(ATTACHMENT(key), copy_for(key))) {
        return ERROR; // p. ej. EPIPE
    }
    return copy_update(key);
}

////////////////////////////////////////////////////////////////////////////////
// AUTH
////////////////////////////////////////////////////////////////////////////////

/** procesa los bytes disponibles; si el mensaje está completo, lo valida */
static unsigned
auth_process(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    struct auth_parser *p = &s->parser.auth;
    bool errored = false;

    const enum auth_state st = auth_consume(&s->read_buffer, p, &errored);
    if(errored) {
        return ERROR;
    }
    if(!auth_is_done(st, NULL)) {
        // falta que llegue el resto
        return selector_set_interest_key(key, OP_READ) == SELECTOR_SUCCESS
                ? AUTH_READ : ERROR;
    }

    s->authenticated = userdb_check(config_users(), p->username, p->password);
    if(s->authenticated) {
        memcpy(s->username, p->username, sizeof(s->username));
    } else {
        metrics_auth_failure();
    }

    const uint8_t status = s->authenticated ? AUTH_STATUS_SUCCESS
                                            : AUTH_STATUS_FAILURE;
    if(auth_marshall(&s->write_buffer, status) < 0
            || selector_set_interest_key(key, OP_WRITE) != SELECTOR_SUCCESS) {
        return ERROR;
    }
    return AUTH_WRITE;
}

static unsigned
auth_start(struct selector_key *key) {
    auth_parser_init(&ATTACHMENT(key)->parser.auth);
    // si el cliente hizo pipelining, los datos ya están en el buffer y el
    // selector no va a volver a avisar por ellos
    return auth_process(key);
}

static unsigned
auth_read(struct selector_key *key) {
    if(!receive_from(key->fd, &ATTACHMENT(key)->read_buffer)) {
        return ERROR;
    }
    return auth_process(key);
}

static unsigned
auth_write(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    if(!send_to(key->fd, &s->write_buffer)) {
        return ERROR;
    }
    if(buffer_can_read(&s->write_buffer)) {
        return AUTH_WRITE; // envío parcial: seguimos en la próxima
    }
    // RFC 1929: si la autenticación falla hay que cerrar la conexión
    return s->authenticated ? request_start(key) : DONE;
}

////////////////////////////////////////////////////////////////////////////////
// HELLO
////////////////////////////////////////////////////////////////////////////////

/** el parser llama a esta función por cada método que ofrece el cliente */
static void
on_hello_method(struct hello_parser *p, const uint8_t method) {
    uint8_t *selected = p->data;

    // sólo aceptamos usuario/contraseña
    if(method == SOCKS_HELLO_USERNAME_PASSWORD) {
        *selected = method;
    }
}

static void
hello_read_init(const unsigned state, struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    (void) state;

    s->method = SOCKS_HELLO_NO_ACCEPTABLE_METHODS;
    hello_parser_init(&s->parser.hello);
    s->parser.hello.data                     = &s->method;
    s->parser.hello.on_authentication_method = on_hello_method;
}

static unsigned
hello_read(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    bool errored = false;

    if(!receive_from(key->fd, &s->read_buffer)) {
        return ERROR;
    }
    const enum hello_state st = hello_consume(&s->read_buffer,
                                              &s->parser.hello, &errored);
    if(errored) {
        return ERROR;
    }
    if(!hello_is_done(st, NULL)) {
        return HELLO_READ; // falta que llegue el resto
    }
    if(hello_marshall(&s->write_buffer, s->method) < 0
            || selector_set_interest_key(key, OP_WRITE) != SELECTOR_SUCCESS) {
        return ERROR;
    }
    return HELLO_WRITE;
}

static unsigned
hello_write(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    if(!send_to(key->fd, &s->write_buffer)) {
        return ERROR;
    }
    if(buffer_can_read(&s->write_buffer)) {
        return HELLO_WRITE;
    }
    // ya se le avisó que ningún método sirve: cerramos
    return s->method == SOCKS_HELLO_NO_ACCEPTABLE_METHODS ? DONE
                                                          : auth_start(key);
}

////////////////////////////////////////////////////////////////////////////////
// conexión
////////////////////////////////////////////////////////////////////////////////

static const struct state_definition client_states[] = {
    {
        .state          = HELLO_READ,
        .on_arrival     = hello_read_init,
        .on_read_ready  = hello_read,
    }, {
        .state          = HELLO_WRITE,
        .on_write_ready = hello_write,
    }, {
        .state          = AUTH_READ,
        .on_read_ready  = auth_read,
    }, {
        .state          = AUTH_WRITE,
        .on_write_ready = auth_write,
    }, {
        .state          = REQUEST_READ,
        .on_read_ready  = request_read,
    }, {
        .state          = REQUEST_RESOLV,
        .on_block_ready = request_resolv_done,
    }, {
        .state          = REQUEST_CONNECTING,
        .on_write_ready = request_connecting,
        .on_block_ready = request_connect_timeout,
    }, {
        .state          = REQUEST_WRITE,
        .on_write_ready = request_write,
    }, {
        .state          = COPY,
        .on_arrival     = copy_init,
        .on_read_ready  = copy_read,
        .on_write_ready = copy_write,
    }, {
        .state          = DONE,
    }, {
        .state          = ERROR,
    },
};

static struct socks5 *
socks5_new(const int client_fd, struct accesslog *log) {
    struct socks5 *s = calloc(1, sizeof(*s));
    if(s == NULL) {
        return NULL;
    }
    s->client_fd  = client_fd;
    s->origin_fd  = -1;
    s->log        = log;
    s->references = 1;

    s->stm.initial   = HELLO_READ;
    s->stm.max_state = ERROR;
    s->stm.states    = client_states;
    stm_init(&s->stm);

    buffer_init(&s->read_buffer,  sizeof(s->raw_read),  s->raw_read);
    buffer_init(&s->write_buffer, sizeof(s->raw_write), s->raw_write);
    return s;
}

/** cierra la conexión: saca sus fds del selector y los cierra */
static void
socksv5_done(struct selector_key *key) {
    connecting_remove(ATTACHMENT(key));
    // se copian porque desregistrar libera la estructura
    const int fds[] = {
        ATTACHMENT(key)->client_fd,
        ATTACHMENT(key)->origin_fd,
    };

    for(unsigned i = 0; i < sizeof(fds) / sizeof(fds[0]); i++) {
        if(fds[i] != -1) {
            if(selector_unregister_fd(key->s, fds[i]) != SELECTOR_SUCCESS) {
                abort();
            }
            close(fds[i]);
        }
    }
}

static void
socksv5_read(struct selector_key *key) {
    const unsigned st = stm_handler_read(&ATTACHMENT(key)->stm, key);
    if(st == DONE || st == ERROR) {
        socksv5_done(key);
    }
}

static void
socksv5_write(struct selector_key *key) {
    const unsigned st = stm_handler_write(&ATTACHMENT(key)->stm, key);
    if(st == DONE || st == ERROR) {
        socksv5_done(key);
    }
}

/**
 * terminó la resolución de nombres (request_resolv_blocking) o venció un
 * connect (socksv5_check_timeouts)
 */
static void
socksv5_block(struct selector_key *key) {
    struct state_machine *stm = &ATTACHMENT(key)->stm;
    // un aviso puede llegar tarde, cuando la conexión ya cambió de estado:
    // en ese caso no hay nada que hacer (y stm abortaría sin on_block_ready)
    const unsigned now = stm_state(stm);
    if(now != REQUEST_RESOLV && now != REQUEST_CONNECTING) {
        return;
    }
    const unsigned st = stm_handler_block(stm, key);
    if(st == DONE || st == ERROR) {
        socksv5_done(key);
    }
}

/** la llama el selector por cada fd que se desregistra */
static void
socksv5_close(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    if(--s->references == 0) {
        connecting_remove(s);
        metrics_connection_closed();
        if(s->origin_resolution != NULL) {
            freeaddrinfo(s->origin_resolution);
        }
        free(s);
    }
}

static const struct fd_handler socks5_handler = {
    .handle_read  = socksv5_read,
    .handle_write = socksv5_write,
    .handle_block = socksv5_block,
    .handle_close = socksv5_close,
};

void
socksv5_passive_accept(struct selector_key *key) {
    struct sockaddr_storage addr;
    socklen_t               len = sizeof(addr);
    struct socks5          *s   = NULL;

    const int client = fdlimit_accept(key->fd, (struct sockaddr *) &addr, &len);
    if(client == -1) {
        return;
    }
    if(selector_fd_set_nio(client) == -1) {
        goto fail;
    }
    // el socket pasivo trae como dato el registro de accesos (ver main.c)
    s = socks5_new(client, key->data);
    if(s == NULL) {
        goto fail;
    }
    memcpy(&s->client_addr, &addr, len);

    if(selector_register(key->s, client, &socks5_handler, OP_READ, s)
            != SELECTOR_SUCCESS) {
        goto fail;
    }
    metrics_connection_opened();
    return;

fail:
    close(client);
    free(s);
}

void
socksv5_pool_destroy(void) {
    // no hay pool: cada conexión se libera al cerrarse
}
