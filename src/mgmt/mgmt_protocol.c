/**
 * mgmt_protocol.c - protocolo de administración y monitoreo.
 * Ver mgmt_protocol.h y docs/protocolo-administracion.md
 */
#include <ctype.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "config.h"
#include "metrics.h"
#include "mgmt_protocol.h"
#include "userdb.h"

#define N(x) (sizeof(x)/sizeof((x)[0]))

////////////////////////////////////////////////////////////////////////////
// lectura de líneas
////////////////////////////////////////////////////////////////////////////

void
mgmt_line_init(struct mgmt_line_parser *p) {
    p->len      = 0;
    p->too_long = false;
    p->invalid  = false;
    p->line[0]  = '\0';
}

enum mgmt_line_state
mgmt_line_feed(struct mgmt_line_parser *p, const uint8_t c) {
    if(c == '\n') {
        if(p->too_long) {
            return mgmt_line_too_long;
        }
        if(p->invalid) {
            return mgmt_line_invalid;
        }
        // aceptamos CRLF y también LF solo (más cómodo con nc)
        if(p->len > 0 && p->line[p->len - 1] == '\r') {
            p->len--;
        }
        p->line[p->len] = '\0';
        return mgmt_line_done;
    }

    if(c == '\0') {
        p->invalid = true;
    }
    // MGMT_LINE_MAX incluye el CRLF: quedan MGMT_LINE_MAX - 1 bytes antes
    // del '\n' (contando el '\r')
    if(p->len >= MGMT_LINE_MAX - 1) {
        p->too_long = true;
    } else {
        p->line[p->len++] = (char) c;
    }
    return mgmt_line_reading;
}

enum mgmt_line_state
mgmt_line_consume(buffer *b, struct mgmt_line_parser *p) {
    enum mgmt_line_state st = mgmt_line_reading;
    while(st == mgmt_line_reading && buffer_can_read(b)) {
        st = mgmt_line_feed(p, buffer_read(b));
    }
    return st;
}

////////////////////////////////////////////////////////////////////////////
// escritura de respuestas
////////////////////////////////////////////////////////////////////////////

/** printf al final del buffer. Si no entra, se trunca (no debería pasar) */
static void
out(buffer *b, const char *fmt, ...) {
    size_t   n;
    uint8_t *ptr = buffer_write_ptr(b, &n);
    if(n == 0) {
        return;
    }

    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf((char *) ptr, n, fmt, ap);
    va_end(ap);

    if(w < 0) {
        return;
    }
    if((size_t) w >= n) {
        w = (int) n - 1;
    }
    buffer_write_adv(b, w);
}

/**
 * una línea de una respuesta multilínea: si empieza con '.' se le agrega
 * otro (como en POP3) para no confundirla con el terminador. Los bytes de
 * control se reemplazan por '?' para no romper el formato.
 */
static void
out_data_line(buffer *b, const char *text) {
    if(text[0] == '.') {
        buffer_write(b, '.');
    }
    for(const char *c = text; *c != '\0'; c++) {
        buffer_write(b, iscntrl((unsigned char) *c) ? '?' : (uint8_t) *c);
    }
    out(b, "\r\n");
}

static void
out_end(buffer *b) {
    out(b, ".\r\n");
}

void
mgmt_greeting(buffer *out_b) {
    out(out_b, "+OK socks5d admin service ready\r\n");
}

void
mgmt_line_error(const enum mgmt_line_state st, buffer *b) {
    if(st == mgmt_line_too_long) {
        out(b, "-ERR line too long\r\n");
    } else {
        out(b, "-ERR invalid character in line\r\n");
    }
}

////////////////////////////////////////////////////////////////////////////
// comandos
////////////////////////////////////////////////////////////////////////////

/** cantidad máxima de palabras en una línea (comando + argumentos) */
#define MAX_WORDS 4

typedef void (*command_fn)(struct mgmt_session *s, char **argv, buffer *b);

struct command {
    const char *name;
    /** cantidad exacta de argumentos (sin contar el comando) */
    unsigned    argc;
    /** requiere haber pasado AUTH */
    bool        needs_auth;
    command_fn  fn;
    const char *help;
};

static void
cmd_auth(struct mgmt_session *s, char **argv, buffer *b) {
    if(s->authenticated) {
        out(b, "-ERR already authenticated\r\n");
    } else if(userdb_check(config_admins(), argv[0], argv[1])) {
        s->authenticated = true;
        out(b, "+OK welcome %s\r\n", argv[0]);
    } else {
        s->auth_failures++;
        if(s->auth_failures >= MGMT_MAX_AUTH_FAILURES) {
            s->closing = true;
            out(b, "-ERR invalid credentials, too many failures\r\n");
        } else {
            out(b, "-ERR invalid credentials\r\n");
        }
    }
}

static void
cmd_quit(struct mgmt_session *s, char **argv, buffer *b) {
    (void) argv;
    s->closing = true;
    out(b, "+OK bye\r\n");
}

static void cmd_help(struct mgmt_session *s, char **argv, buffer *b);
static bool equals_ignore_case(const char *a, const char *b);

static void
cmd_stats(struct mgmt_session *s, char **argv, buffer *b) {
    (void) s;
    (void) argv;
    static const char *reply_names[METRICS_REPLY_CODES] = {
        "replies_succeeded",
        "replies_general_failure",
        "replies_connection_not_allowed",
        "replies_network_unreachable",
        "replies_host_unreachable",
        "replies_connection_refused",
        "replies_ttl_expired",
        "replies_command_not_supported",
        "replies_address_type_not_supported",
    };

    struct metrics m;
    metrics_snapshot(&m);
    const time_t now = time(NULL);

    out(b, "+OK metrics follow\r\n");
    out(b, "uptime_seconds %" PRIu64 "\r\n",
        (uint64_t) (now > m.started_at ? now - m.started_at : 0));
    out(b, "historic_connections %" PRIu64 "\r\n", m.historic_connections);
    out(b, "current_connections %" PRIu64 "\r\n", m.current_connections);
    out(b, "max_concurrent_connections %" PRIu64 "\r\n",
        m.max_concurrent_connections);
    out(b, "bytes_upload %" PRIu64 "\r\n", m.bytes_upload);
    out(b, "bytes_download %" PRIu64 "\r\n", m.bytes_download);
    out(b, "bytes_total %" PRIu64 "\r\n", m.bytes_upload + m.bytes_download);
    out(b, "auth_failures %" PRIu64 "\r\n", m.auth_failures);
    for(unsigned i = 0; i < METRICS_REPLY_CODES; i++) {
        out(b, "%s %" PRIu64 "\r\n", reply_names[i], m.replies[i]);
    }
    out(b, "replies_other %" PRIu64 "\r\n", m.replies_other);
    out(b, "users %u\r\n", userdb_count(config_users()));
    out_end(b);
}

static void
cmd_users(struct mgmt_session *s, char **argv, buffer *b) {
    (void) s;
    (void) argv;
    const struct userdb *db = config_users();
    const unsigned       n  = userdb_count(db);

    out(b, "+OK %u users\r\n", n);
    for(unsigned i = 0; i < n; i++) {
        out_data_line(b, userdb_name_at(db, i));
    }
    out_end(b);
}

static void
cmd_adduser(struct mgmt_session *s, char **argv, buffer *b) {
    (void) s;
    switch(userdb_add(config_users(), argv[0], argv[1])) {
        case USERDB_OK:
            out(b, "+OK user added\r\n");
            break;
        case USERDB_EXISTS:
            out(b, "-ERR user already exists\r\n");
            break;
        case USERDB_FULL:
            out(b, "-ERR user database is full\r\n");
            break;
        default:
            out(b, "-ERR invalid user or password\r\n");
            break;
    }
}

static void
cmd_deluser(struct mgmt_session *s, char **argv, buffer *b) {
    (void) s;
    if(userdb_remove(config_users(), argv[0]) == USERDB_OK) {
        out(b, "+OK user deleted\r\n");
    } else {
        out(b, "-ERR no such user\r\n");
    }
}

static void
cmd_passwd(struct mgmt_session *s, char **argv, buffer *b) {
    (void) s;
    // validamos antes de borrar para no perder el usuario si la clave nueva
    // no es válida
    if(strlen(argv[1]) > USERDB_FIELD_MAX) {
        out(b, "-ERR invalid password\r\n");
        return;
    }
    struct userdb *db = config_users();
    if(userdb_remove(db, argv[0]) != USERDB_OK) {
        out(b, "-ERR no such user\r\n");
        return;
    }
    // acabamos de liberar un lugar y el nombre ya existía: no puede fallar
    userdb_add(db, argv[0], argv[1]);
    out(b, "+OK password changed\r\n");
}

/** valor entero sin signo en decimal; false si no lo es o se pasa de rango */
static bool
parse_unsigned(const char *s, unsigned *out) {
    unsigned long v = 0;
    if(*s == '\0') {
        return false;
    }
    for(; *s != '\0'; s++) {
        if(*s < '0' || *s > '9') {
            return false;
        }
        v = v * 10 + (unsigned long) (*s - '0');
        if(v > 100000) {
            return false;
        }
    }
    *out = (unsigned) v;
    return true;
}

static void
cmd_config(struct mgmt_session *s, char **argv, buffer *b) {
    (void) s;
    (void) argv;
    out(b, "+OK settings follow\r\n");
    out(b, "connect_timeout %u\r\n", config_connect_timeout());
    out_end(b);
}

static void
cmd_set(struct mgmt_session *s, char **argv, buffer *b) {
    (void) s;
    unsigned value;
    if(equals_ignore_case(argv[0], "connect_timeout")) {
        if(!parse_unsigned(argv[1], &value)
                || config_set_connect_timeout(value) != 0) {
            out(b, "-ERR invalid value, must be between %d and %d\r\n",
                CONFIG_CONNECT_TIMEOUT_MIN, CONFIG_CONNECT_TIMEOUT_MAX);
            return;
        }
        out(b, "+OK connect_timeout set to %u\r\n", value);
    } else {
        out(b, "-ERR unknown setting\r\n");
    }
}

static const struct command commands[] = {
    { "AUTH",    2, false, cmd_auth,    "AUTH <user> <pass>" },
    { "STATS",   0, true,  cmd_stats,   "STATS" },
    { "USERS",   0, true,  cmd_users,   "USERS" },
    { "ADDUSER", 2, true,  cmd_adduser, "ADDUSER <user> <pass>" },
    { "DELUSER", 1, true,  cmd_deluser, "DELUSER <user>" },
    { "PASSWD",  2, true,  cmd_passwd,  "PASSWD <user> <pass>" },
    { "CONFIG",  0, true,  cmd_config,  "CONFIG" },
    { "SET",     2, true,  cmd_set,     "SET <setting> <value>" },
    { "HELP",    0, false, cmd_help,    "HELP" },
    { "QUIT",    0, false, cmd_quit,    "QUIT" },
};

static void
cmd_help(struct mgmt_session *s, char **argv, buffer *b) {
    (void) s;
    (void) argv;
    out(b, "+OK commands follow\r\n");
    for(unsigned i = 0; i < N(commands); i++) {
        out_data_line(b, commands[i].help);
    }
    out_end(b);
}

static bool
equals_ignore_case(const char *a, const char *b) {
    for(; *a != '\0' && *b != '\0'; a++, b++) {
        if(toupper((unsigned char) *a) != toupper((unsigned char) *b)) {
            return false;
        }
    }
    return *a == *b;
}

/**
 * separa `line' en palabras (separadas por espacios o tabs), en el lugar.
 * @return cantidad de palabras, o MAX_WORDS + 1 si hay demasiadas
 */
static unsigned
split(char *line, char *words[MAX_WORDS]) {
    unsigned n = 0;
    char    *c = line;
    while(*c != '\0') {
        while(*c == ' ' || *c == '\t') {
            *c++ = '\0';
        }
        if(*c == '\0') {
            break;
        }
        if(n == MAX_WORDS) {
            return MAX_WORDS + 1;
        }
        words[n++] = c;
        while(*c != '\0' && *c != ' ' && *c != '\t') {
            c++;
        }
    }
    return n;
}

void
mgmt_execute(struct mgmt_session *s, char *line, buffer *b) {
    char          *words[MAX_WORDS];
    const unsigned n = split(line, words);

    if(n == 0) {
        out(b, "-ERR empty command\r\n");
        return;
    }

    const struct command *cmd = NULL;
    for(unsigned i = 0; i < N(commands); i++) {
        if(equals_ignore_case(words[0], commands[i].name)) {
            cmd = commands + i;
            break;
        }
    }

    if(cmd == NULL) {
        out(b, "-ERR unknown command\r\n");
    } else if(n - 1 != cmd->argc) {
        out(b, "-ERR wrong number of arguments, usage: %s\r\n", cmd->help);
    } else if(cmd->needs_auth && !s->authenticated) {
        out(b, "-ERR authentication required\r\n");
    } else {
        cmd->fn(s, words + 1, b);
    }
}

void
mgmt_session_init(struct mgmt_session *s) {
    s->authenticated = false;
    s->auth_failures = 0;
    s->closing       = false;
}
