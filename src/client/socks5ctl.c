/**
 * socks5ctl.c - cliente del protocolo de administración de socks5d.
 *
 * Se conecta al servicio de administración, se autentica, ejecuta un
 * comando, imprime la respuesta y se desconecta. Es una herramienta de
 * línea de comandos que hace una cosa por vez, así que usa sockets
 * bloqueantes.
 *
 * Ver docs/protocolo-administracion.md
 */
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <netdb.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define N(x) (sizeof(x)/sizeof((x)[0]))

/** códigos de salida */
enum {
    EXIT_OK        = 0,
    /** el servidor respondió -ERR al comando */
    EXIT_CMD_ERROR = 1,
    /** uso incorrecto, error de conexión o de protocolo */
    EXIT_FATAL     = 2,
};

/** largo máximo de una línea del protocolo, incluyendo el CRLF */
#define LINE_MAX_LEN 512

struct command {
    const char *name;
    /** cantidad de argumentos */
    int         argc;
    /** la respuesta tiene varias líneas terminadas en "." */
    bool        multiline;
    const char *usage;
    const char *description;
};

static const struct command commands[] = {
    { "stats",   0, true,  "stats",
      "métricas del servidor" },
    { "users",   0, true,  "users",
      "lista los usuarios del proxy" },
    { "adduser", 2, false, "adduser <user> <pass>",
      "agrega un usuario del proxy" },
    { "deluser", 1, false, "deluser <user>",
      "borra un usuario del proxy" },
    { "passwd",  2, false, "passwd <user> <pass>",
      "cambia la contraseña de un usuario del proxy" },
    { "config",  0, true,  "config",
      "muestra la configuración que se puede cambiar" },
    { "set",     2, false, "set <setting> <value>",
      "cambia una configuración (ej: set connect_timeout 5)" },
};

static void
usage(const char *progname, const int code) {
    fprintf(code == EXIT_OK ? stdout : stderr,
            "Usage: %s [OPTION]... COMMAND [ARG]...\n"
            "\n"
            "   -h               Imprime la ayuda y termina.\n"
            "   -L <conf addr>   Dirección del servicio de management (default: 127.0.0.1).\n"
            "   -P <conf port>   Puerto del servicio de management (default: 8080).\n"
            "   -u <name>:<pass> Usuario y contraseña de administrador (obligatorio).\n"
            "   -v               Imprime información sobre la versión y termina.\n"
            "\n"
            "Comandos:\n",
            progname);
    for(unsigned i = 0; i < N(commands); i++) {
        fprintf(code == EXIT_OK ? stdout : stderr, "   %-22s %s\n",
                commands[i].usage, commands[i].description);
    }
    exit(code);
}

static void
version(void) {
    fprintf(stderr, "socks5ctl version 0.0\n"
            "ITBA Protocolos de Comunicación 2026/2 -- Grupo X\n");
}

/** valida el puerto, igual que el servidor */
static const char *
port(const char *s) {
    char      *end = 0;
    const long sl  = strtol(s, &end, 10);
    if(end == s || '\0' != *end || sl < 1 || sl > USHRT_MAX) {
        fprintf(stderr, "port should be in the range of 1-65535: %s\n", s);
        exit(EXIT_FATAL);
    }
    return s;
}

/**
 * los argumentos viajan separados por espacios en una línea: no pueden
 * tener espacios ni bytes de control
 */
static bool
valid_word(const char *s) {
    if(*s == '\0') {
        return false;
    }
    for(; *s != '\0'; s++) {
        if(*s == ' ' || (unsigned char) *s < 0x20 || *s == 0x7F) {
            return false;
        }
    }
    return true;
}

static int
connect_to(const char *host, const char *service) {
    struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        .ai_protocol = IPPROTO_TCP,
    };
    struct addrinfo *res;
    const int        e = getaddrinfo(host, service, &hints, &res);
    if(e != 0) {
        fprintf(stderr, "%s: %s\n", host, gai_strerror(e));
        return -1;
    }

    int fd = -1;
    int saved_errno = 0;
    // si el nombre tiene varias direcciones, probamos todas
    for(struct addrinfo *ai = res; ai != NULL && fd == -1; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if(fd == -1) {
            saved_errno = errno;
            continue;
        }
        if(connect(fd, ai->ai_addr, ai->ai_addrlen) == -1) {
            saved_errno = errno;
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(res);

    if(fd == -1) {
        fprintf(stderr, "unable to connect to %s:%s: %s\n", host, service,
                strerror(saved_errno));
    }
    return fd;
}

/** envía todo `s' (send puede escribir de a partes) */
static bool
send_all(const int fd, const char *s, size_t n) {
    while(n > 0) {
        const ssize_t w = send(fd, s, n, 0);
        if(w == -1) {
            if(errno == EINTR) {
                continue;
            }
            perror("send");
            return false;
        }
        s += w;
        n -= (size_t) w;
    }
    return true;
}

/** envía una línea agregando el CRLF */
static bool
send_line(const int fd, const char *line) {
    return send_all(fd, line, strlen(line)) && send_all(fd, "\r\n", 2);
}

/**
 * lee una línea de la respuesta y le saca el CRLF.
 * @return false si el servidor cerró la conexión o hubo un error
 */
static bool
read_line(FILE *in, char *line, const size_t size) {
    if(fgets(line, (int) size, in) == NULL) {
        fprintf(stderr, "connection closed by server\n");
        return false;
    }
    size_t n = strlen(line);
    if(n == 0 || line[n - 1] != '\n') {
        fprintf(stderr, "protocol error: line too long\n");
        return false;
    }
    line[--n] = '\0';
    if(n > 0 && line[n - 1] == '\r') {
        line[--n] = '\0';
    }
    return true;
}

static bool
is_ok(const char *line) {
    return strncmp(line, "+OK", 3) == 0;
}

/** el texto de una respuesta, sin el "+OK " o "-ERR " */
static const char *
text_of(const char *line) {
    const char *sp = strchr(line, ' ');
    return sp == NULL ? "" : sp + 1;
}

struct stat_label {
    const char *name;    // lo que manda el servidor
    const char *label;   // lo que queremos mostrar
};

static const struct stat_label stat_labels[] = {

    { "uptime_seconds",                     "Tiempo activo" },
    { "historic_connections",               "Conexiones historicas" },
    { "current_connections",                "Conexiones actuales" },
    { "max_concurrent_connections",         "Max. conexiones simultaneas" },
    { "bytes_upload",                       "Bytes subidos" },
    { "bytes_download",                     "Bytes bajados" },
    { "bytes_total",                        "Bytes totales" },
    { "auth_failures",                      "Autenticaciones fallidas" },
    { "replies_succeeded",                  "Respuestas: exito" },
    { "replies_general_failure",            "Respuestas: falla general" },
    { "replies_connection_not_allowed",     "Respuestas: no permitida" },
    { "replies_network_unreachable",        "Respuestas: red inalcanz." },
    { "replies_host_unreachable",           "Respuestas: host inalcanz." },
    { "replies_connection_refused",         "Respuestas: rechazada" },
    { "replies_ttl_expired",                "Respuestas: TTL expirado" },
    { "replies_command_not_supported",      "Respuestas: cmd no soport." },
    { "replies_address_type_not_supported", "Respuestas: dir no soport." },
    { "replies_other",                      "Respuestas: otras" },
    { "users",                              "Usuarios" },
};

/** imprime segundos como "1h 2m 5s" */
static void
print_duration(unsigned long long s) {
    printf("%lluh %llum %llus\n", s / 3600, (s % 3600) / 60, s % 60);
}

/** imprime bytes como "1.5 MB" (en base 1024) */
static void
print_bytes(unsigned long long b) {
    static const char *units[] = { "B", "KB", "MB", "GB", "TB" };
    double   v = (double) b;
    unsigned u = 0;
    while(v >= 1024 && u < N(units) - 1) {
        v /= 1024;
        u++;
    }
    if(u == 0) {
        printf("%llu B\n", b);
    } else {
        printf("%.1f %s\n", v, units[u]);
    }
}

/**
 * imprime una línea de STATS ("<nombre> <valor>") en formato legible.
 * Las métricas que no conocemos se muestran tal cual vienen: el protocolo
 * permite que el servidor agregue nuevas.
 */
static void
print_stat(const char *line) {
    const char *space = strchr(line, ' ');
    if(space == NULL) {
        puts(line);
        return;
    }
    const size_t name_len = (size_t) (space - line);
    const char  *value    = space + 1;

    const struct stat_label *found = NULL;
    for(size_t i = 0; i < N(stat_labels); i++) {
        if(strlen(stat_labels[i].name) == name_len
           && strncmp(stat_labels[i].name, line, name_len) == 0) {
            found = &stat_labels[i];
            break;
        }
    }
    if(found == NULL) {
        puts(line);
        return;
    }

    printf("%-28s ", found->label);
    const unsigned long long v = strtoull(value, NULL, 10);
    if(strcmp(found->name, "uptime_seconds") == 0) {
        print_duration(v);
    } else if(strncmp(found->name, "bytes_", 6) == 0) {
        print_bytes(v);
    } else {
        puts(value);
    }
}

int
main(const int argc, char **argv) {
    const char *addr = "127.0.0.1";
    const char *svc  = "8080";
    char       *auth = NULL;

    static const struct option no_long_options[] = { { 0, 0, 0, 0 } };
    int c;
    // '+': las opciones terminan en el comando (sus argumentos podrían
    // empezar con '-'). getopt_long lo entiende en glibc y en BSD/macOS.
    while((c = getopt_long(argc, argv, "+hL:P:u:v", no_long_options,
                           NULL)) != -1) {
        switch(c) {
            case 'h':
                usage(argv[0], EXIT_OK);
                break;
            case 'L':
                addr = optarg;
                break;
            case 'P':
                svc = port(optarg);
                break;
            case 'u':
                auth = optarg;
                break;
            case 'v':
                version();
                exit(EXIT_OK);
            default:
                usage(argv[0], EXIT_FATAL);
        }
    }

    if(optind >= argc) {
        fprintf(stderr, "missing command\n");
        usage(argv[0], EXIT_FATAL);
    }
    const struct command *cmd = NULL;
    for(unsigned i = 0; i < N(commands); i++) {
        if(strcmp(argv[optind], commands[i].name) == 0) {
            cmd = commands + i;
        }
    }
    if(cmd == NULL) {
        fprintf(stderr, "unknown command: %s\n", argv[optind]);
        usage(argv[0], EXIT_FATAL);
    }
    const int nargs = argc - optind - 1;
    if(nargs != cmd->argc) {
        fprintf(stderr, "usage: %s %s\n", argv[0], cmd->usage);
        exit(EXIT_FATAL);
    }

    if(auth == NULL) {
        fprintf(stderr, "missing admin credentials (-u <name>:<pass>)\n");
        exit(EXIT_FATAL);
    }
    char *pass = strchr(auth, ':');
    if(pass == NULL) {
        fprintf(stderr, "password not found\n");
        exit(EXIT_FATAL);
    }
    *pass++ = '\0';

    // armamos las líneas antes de conectarnos, así validamos todo primero
    char auth_line[LINE_MAX_LEN];
    char cmd_line[LINE_MAX_LEN];
    if(!valid_word(auth) || !valid_word(pass)) {
        fprintf(stderr, "invalid admin credentials: empty or with spaces\n");
        exit(EXIT_FATAL);
    }
    int len = snprintf(auth_line, sizeof(auth_line), "AUTH %s %s", auth, pass);
    if(len < 0 || (size_t) len + 2 > sizeof(auth_line)) {
        fprintf(stderr, "admin credentials too long\n");
        exit(EXIT_FATAL);
    }
    len = snprintf(cmd_line, sizeof(cmd_line), "%s", cmd->name);
    for(int i = 0; i < nargs; i++) {
        const char *arg = argv[optind + 1 + i];
        if(!valid_word(arg)) {
            fprintf(stderr, "invalid argument '%s': empty or with spaces\n",
                    arg);
            exit(EXIT_FATAL);
        }
        len += snprintf(cmd_line + len, sizeof(cmd_line) - (size_t) len,
                        " %s", arg);
        if((size_t) len + 2 > sizeof(cmd_line)) {
            fprintf(stderr, "arguments too long\n");
            exit(EXIT_FATAL);
        }
    }

    // si el servidor cierra, preferimos el error de send() a morir
    signal(SIGPIPE, SIG_IGN);

    const int fd = connect_to(addr, svc);
    if(fd == -1) {
        return EXIT_FATAL;
    }
    FILE *in = fdopen(fd, "r");
    if(in == NULL) {
        perror("fdopen");
        close(fd);
        return EXIT_FATAL;
    }

    int  ret = EXIT_FATAL;
    char line[LINE_MAX_LEN + 1];

    // saludo
    if(!read_line(in, line, sizeof(line))) {
        goto finally;
    }
    if(!is_ok(line)) {
        fprintf(stderr, "server not ready: %s\n", line);
        goto finally;
    }

    // autenticación
    if(!send_line(fd, auth_line) || !read_line(in, line, sizeof(line))) {
        goto finally;
    }
    if(!is_ok(line)) {
        fprintf(stderr, "authentication failed: %s\n", text_of(line));
        goto finally;
    }

    // comando
    if(!send_line(fd, cmd_line) || !read_line(in, line, sizeof(line))) {
        goto finally;
    }
    if(!is_ok(line)) {
        fprintf(stderr, "%s: %s\n", cmd->name, text_of(line));
        ret = EXIT_CMD_ERROR;
    } else if(cmd->multiline) {
        while(true) {
            if(!read_line(in, line, sizeof(line))) {
                goto finally;
            }
            if(strcmp(line, ".") == 0) {
                break;
            }
            // las líneas que empiezan con '.' vienen con uno extra
            const char *data = line[0] == '.' ? line + 1 : line;
            if(strcmp(cmd->name, "stats") == 0) {
                print_stat(data);
            } else {
                puts(data);
            }
        }
        ret = EXIT_OK;
    } else {
        puts(text_of(line));
        ret = EXIT_OK;
    }

    // despedida: si falla no importa, ya tenemos la respuesta
    if(send_line(fd, "QUIT")) {
        read_line(in, line, sizeof(line));
    }

finally:
    fclose(in);  // cierra también fd
    return ret;
}
