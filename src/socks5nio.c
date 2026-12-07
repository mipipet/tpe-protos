/**
 * socks5nio.c - máquina de estados de cada conexión SOCKSv5.
 *
 * Basado en example/socks5nio.c de la cátedra.
 *
 * Hechos:     HELLO (elección del método) y AUTH (usuario/contraseña).
 * Pendientes: REQUEST, resolución de nombres, conexión al origen y copia.
 *             Ver `request_start'.
 *
 * Todo corre en el hilo del selector y ninguna operación bloquea: cada
 * función hace lo que puede con los bytes que hay y vuelve.
 */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "accesslog.h"
#include "auth.h"
#include "buffer.h"
#include "config.h"
#include "hello.h"
#include "metrics.h"
#include "netutils.h"
#include "request.h"
#include "socks5nio.h"
#include "stm.h"
#include "userdb.h"

/** tamaño de cada uno de los dos buffers de una conexión */
#define BUFFER_SIZE 4096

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

    /** lo que llega del cliente */
    buffer                  read_buffer;
    /** lo que se le va a enviar al cliente */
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
// REQUEST (pendiente)
////////////////////////////////////////////////////////////////////////////////

/**
 * punto de partida de la etapa REQUEST, con el cliente ya autenticado.
 * Por ahora cierra la conexión.
 *
 * Para continuar:
 *   - request_parser_init(&s->parser.request) y consumir lo que YA esté en
 *     s->read_buffer: el cliente pudo mandar el request junto con lo anterior.
 *     Si está incompleto, pedir OP_READ y pasar a un estado REQUEST_READ.
 *   - al responder (haya salido bien o mal) llamar a log_access() y a
 *     metrics_reply().
 *   - al registrar el fd del origen, incrementar s->references.
 */
static unsigned
request_start(struct selector_key *key) {
    (void) key;
    (void) log_access; // todavía no hay requests que anotar
    return DONE;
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

/** la llama el selector por cada fd que se desregistra */
static void
socksv5_close(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    if(--s->references == 0) {
        metrics_connection_closed();
        free(s);
    }
}

static const struct fd_handler socks5_handler = {
    .handle_read  = socksv5_read,
    .handle_write = socksv5_write,
    .handle_close = socksv5_close,
};

void
socksv5_passive_accept(struct selector_key *key) {
    struct sockaddr_storage addr;
    socklen_t               len = sizeof(addr);
    struct socks5          *s   = NULL;

    const int client = accept(key->fd, (struct sockaddr *) &addr, &len);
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
