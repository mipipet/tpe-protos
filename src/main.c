/**
 * main.c - servidor proxy SOCKSv5 concurrente.
 *
 * Interpreta los argumentos de línea de comandos, monta los sockets pasivos
 * y atiende todas las conexiones en este hilo con el selector.
 *
 * Basado en example/main.c de la cátedra.
 */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <netdb.h>
#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "accesslog.h"
#include "args.h"
#include "config.h"
#include "fdlimit.h"
#include "metrics.h"
#include "mgmt.h"
#include "netutils.h"
#include "selector.h"
#include "socks5nio.h"

/** largo de la cola de conexiones pendientes de accept() */
#define BACKLOG 512

/** sockets pasivos SOCKS: uno IPv4 y uno IPv6 cuando no se pasa -l */
#define MAX_PASSIVE 2

/** archivo del registro de accesos, en el directorio donde se ejecuta */
#define ACCESS_LOG_PATH "access.log"

/**
 * cantidad de SIGINT/SIGTERM recibidas. La primera inicia un cierre ordenado
 * (no se aceptan conexiones nuevas y se espera a que terminen las activas);
 * la segunda cierra todo enseguida.
 */
static volatile sig_atomic_t stop_requests = 0;

static void
sigterm_handler(const int signal) {
    (void) signal;
    if(stop_requests < 2) {
        stop_requests++;
    }
}

/**
 * crea un socket pasivo no bloqueante escuchando en `addr':`port'.
 * `addr' tiene que ser una IP literal (v4 o v6): no se resuelven nombres.
 *
 * @return el fd, o -1 si falla (con `*err' describiendo el paso que falló)
 */
static int
passive_socket(const char *addr, const unsigned short port,
               const char **err) {
    struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        .ai_protocol = IPPROTO_TCP,
        // sin resolución de nombres: getaddrinfo no bloquea
        .ai_flags    = AI_PASSIVE | AI_NUMERICHOST | AI_NUMERICSERV,
    };
    char service[6];
    snprintf(service, sizeof(service), "%hu", port);

    struct addrinfo *res = NULL;
    if(0 != getaddrinfo(addr, service, &hints, &res)) {
        *err  = "invalid listen address (must be an IPv4 or IPv6 literal)";
        errno = EINVAL;
        return -1;
    }

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if(fd < 0) {
        *err = "unable to create socket";
        goto fail;
    }

    // man 7 ip. no importa reportar nada si falla.
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &(int){ 1 }, sizeof(int));
    if(res->ai_family == AF_INET6) {
        // que el socket IPv6 no tome también las conexiones IPv4: para
        // eso abrimos uno aparte y el comportamiento es igual en todos lados
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &(int){ 1 }, sizeof(int));
    }

    if(bind(fd, res->ai_addr, res->ai_addrlen) < 0) {
        *err = "unable to bind socket";
        goto fail;
    }
    if(listen(fd, BACKLOG) < 0) {
        *err = "unable to listen";
        goto fail;
    }
    if(selector_fd_set_nio(fd) == -1) {
        *err = "getting server socket flags";
        goto fail;
    }

    char human[SOCKADDR_TO_HUMAN_MIN];
    fprintf(stdout, "Listening on TCP %s\n",
            sockaddr_to_human(human, sizeof(human), res->ai_addr));
    freeaddrinfo(res);
    return fd;

fail:
    if(fd >= 0) {
        const int saved = errno;
        close(fd);
        errno = saved;
    }
    freeaddrinfo(res);
    return -1;
}

/**
 * cada cliente usa dos fds (cliente y origen), y el límite por defecto
 * de algunos sistemas (256 en macOS) no alcanza para 500 clientes.
 * Lo subimos hasta lo que soporta select(2).
 */
static void
raise_fd_limit(void) {
    struct rlimit rl;
    if(getrlimit(RLIMIT_NOFILE, &rl) != 0) {
        return;
    }
    rlim_t target = FD_SETSIZE;
    if(rl.rlim_max != RLIM_INFINITY && rl.rlim_max < target) {
        target = rl.rlim_max;
    }
    if(rl.rlim_cur == RLIM_INFINITY || rl.rlim_cur >= target) {
        return;
    }
    rl.rlim_cur = target;
    if(setrlimit(RLIMIT_NOFILE, &rl) != 0) {
        perror("warning: unable to raise the open files limit");
    }
}

int
main(const int argc, char **argv) {
    struct socks5args args;
    parse_args(argc, argv, &args);

    if(config_init(&args) != 0) {
        return 1;
    }
    metrics_init(time(NULL));

    // no tenemos nada que leer de stdin
    close(0);
    // que los mensajes salgan enseguida aunque stdout no sea una terminal
    setvbuf(stdout, NULL, _IOLBF, 0);

    raise_fd_limit();
    // fd de reserva para descartar conexiones si se agotan (ver fdlimit.h)
    fdlimit_init();

    int              ret     = 0;
    const char      *err_msg = NULL;
    selector_status  ss      = SELECTOR_SUCCESS;
    fd_selector      selector = NULL;
    int              servers[MAX_PASSIVE];
    unsigned         nservers = 0;
    int              mgmt_server = -1;
    int              log_fd      = -1;
    // estático: tiene un buffer grande y vive lo mismo que el servidor
    static struct accesslog access_log;

    if(args.socks_addr != NULL) {
        const int fd = passive_socket(args.socks_addr, args.socks_port,
                                      &err_msg);
        if(fd < 0) {
            goto finally;
        }
        servers[nservers++] = fd;
    } else {
        // todas las direcciones. Si el sistema no tiene IPv6 seguimos con
        // IPv4 (y al revés), pero alguno de los dos tiene que andar.
        const char *any[] = { "0.0.0.0", "::" };
        for(unsigned i = 0; i < sizeof(any) / sizeof(any[0]); i++) {
            const char *e  = NULL;
            const int   fd = passive_socket(any[i], args.socks_port, &e);
            if(fd >= 0) {
                servers[nservers++] = fd;
            } else {
                fprintf(stderr, "warning: %s: %s: %s\n", any[i], e,
                        strerror(errno));
                err_msg = e;
            }
        }
        if(nservers == 0) {
            goto finally;
        }
        err_msg = NULL;
    }

    // registrar sigterm es útil para terminar el programa normalmente.
    // esto ayuda mucho en herramientas como valgrind.
    signal(SIGTERM, sigterm_handler);
    signal(SIGINT,  sigterm_handler);
    // escribir en un socket que el otro extremo cerró no tiene que matar
    // al servidor: preferimos el EPIPE de send()/write()
    signal(SIGPIPE, SIG_IGN);

    const struct selector_init conf = {
        .signal = SIGALRM,
        // como mucho un segundo dormido: así se revisan los timeouts de
        // connect y el pedido de cierre aunque no haya tráfico
        .select_timeout = {
            .tv_sec  = 1,
            .tv_nsec = 0,
        },
    };
    if(0 != selector_init(&conf)) {
        err_msg = "initializing selector";
        goto finally;
    }

    selector = selector_new(1024);
    if(selector == NULL) {
        err_msg = "unable to create selector";
        goto finally;
    }

    log_fd = open(ACCESS_LOG_PATH, O_WRONLY | O_CREAT | O_APPEND, 0640);
    if(log_fd < 0 || accesslog_init(&access_log, selector, log_fd) != 0) {
        err_msg = "unable to open the access log";
        goto finally;
    }

    const struct fd_handler socksv5 = {
        .handle_read  = socksv5_passive_accept,
        .handle_write = NULL,
        .handle_close = NULL, // nada que liberar
    };
    for(unsigned i = 0; i < nservers; i++) {
        ss = selector_register(selector, servers[i], &socksv5, OP_READ,
                               &access_log);
        if(ss != SELECTOR_SUCCESS) {
            err_msg = "registering fd";
            goto finally;
        }
    }

    // servicio de administración
    mgmt_server = passive_socket(args.mng_addr, args.mng_port, &err_msg);
    if(mgmt_server < 0) {
        goto finally;
    }
    const struct fd_handler mgmt = {
        .handle_read  = mgmt_passive_accept,
        .handle_write = NULL,
        .handle_close = NULL, // nada que liberar
    };
    ss = selector_register(selector, mgmt_server, &mgmt, OP_READ, NULL);
    if(ss != SELECTOR_SUCCESS) {
        err_msg = "registering fd";
        goto finally;
    }
    if(userdb_count(config_admins()) == 0) {
        fprintf(stderr, "warning: no admin users (-a): the management "
                        "service will reject every login\n");
    }

    bool draining = false;
    while(stop_requests < 2) {
        if(stop_requests == 1 && !draining) {
            // cierre ordenado: dejamos de aceptar conexiones (SOCKS y
            // administración) y esperamos a que terminen las activas
            draining = true;
            for(unsigned i = 0; i < nservers; i++) {
                selector_unregister_fd(selector, servers[i]);
                close(servers[i]);
            }
            nservers = 0;
            selector_unregister_fd(selector, mgmt_server);
            close(mgmt_server);
            mgmt_server = -1;
        }
        if(draining) {
            struct metrics m;
            metrics_snapshot(&m);
            if(m.current_connections == 0) {
                break;
            }
            static uint64_t last_reported = 0;
            if(m.current_connections != last_reported) {
                last_reported = m.current_connections;
                fprintf(stderr, "closing: waiting for %" PRIu64 " active "
                        "connection(s); send SIGINT again to force\n",
                        m.current_connections);
            }
        }

        err_msg = NULL;
        ss = selector_select(selector);
        if(ss != SELECTOR_SUCCESS) {
            err_msg = "serving";
            goto finally;
        }
        socksv5_check_timeouts(selector);
    }

finally:
    if(ss != SELECTOR_SUCCESS) {
        fprintf(stderr, "%s: %s\n", (err_msg == NULL) ? "" : err_msg,
                ss == SELECTOR_IO ? strerror(errno) : selector_error(ss));
        ret = 2;
    } else if(err_msg != NULL) {
        perror(err_msg);
        ret = 1;
    }
    if(selector != NULL) {
        selector_destroy(selector);
    }
    selector_close();

    socksv5_pool_destroy();
    fdlimit_close();

    for(unsigned i = 0; i < nservers; i++) {
        close(servers[i]);
    }
    if(mgmt_server >= 0) {
        close(mgmt_server);
    }
    if(log_fd >= 0) {
        close(log_fd);
    }
    return ret;
}
