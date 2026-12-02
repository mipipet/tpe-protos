/**
 * accesslog.c - registro de accesos.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

#include "accesslog.h"

/** destino de escritura con control de desborde */
struct sink {
    char  *buf;
    size_t size;
    size_t len;
    bool   overflow;
};

static void
put_char(struct sink *s, const char c) {
    if (s->overflow) {
        return;
    }
    // siempre queda lugar para el '\0' final
    if (s->len + 1 >= s->size) {
        s->overflow = true;
        return;
    }
    s->buf[s->len++] = c;
}

/** copia tal cual (para texto que generamos nosotros) */
static void
put_raw(struct sink *s, const char *str) {
    for (; *str != '\0'; str++) {
        put_char(s, *str);
    }
}

/** copia texto que viene del cliente, escapando lo que podría falsificar */
static void
put_escaped(struct sink *s, const char *str) {
    static const char hex[] = "0123456789abcdef";

    for (; *str != '\0'; str++) {
        const unsigned char c = (unsigned char) *str;
        if (c == '\\') {
            put_raw(s, "\\\\");
        } else if (c < 0x20 || c == 0x7f) {
            put_char(s, '\\');
            put_char(s, 'x');
            put_char(s, hex[c >> 4]);
            put_char(s, hex[c & 0x0f]);
        } else {
            put_char(s, (char) c);
        }
    }
}

static void
put_uint(struct sink *s, const unsigned v) {
    char tmp[16];
    snprintf(tmp, sizeof(tmp), "%u", v);
    put_raw(s, tmp);
}

int
accesslog_format(char *buf, const size_t size, const struct access_record *r) {
    if (buf == NULL || size == 0 || r == NULL) {
        return -1;
    }

    struct tm tm;
    char when[32];
    if (gmtime_r(&r->when, &tm) == NULL
     || strftime(when, sizeof(when), "%Y-%m-%dT%H:%M:%SZ", &tm) == 0) {
        return -1;
    }

    struct sink s = { .buf = buf, .size = size };

    put_raw    (&s, when);
    put_char   (&s, '\t');
    put_escaped(&s, r->user   != NULL ? r->user   : "-");
    put_char   (&s, '\t');
    put_escaped(&s, r->client != NULL ? r->client : "-");
    put_char   (&s, '\t');
    put_escaped(&s, r->dest   != NULL ? r->dest   : "-");
    put_char   (&s, '\t');
    put_uint   (&s, r->dest_port);
    put_char   (&s, '\t');
    put_uint   (&s, r->reply);
    put_char   (&s, '\n');

    if (s.overflow) {
        return -1;
    }
    buf[s.len] = '\0';
    return (int) s.len;
}

/** el selector avisa que se puede escribir en el fd del log */
static void
accesslog_handle_write(struct selector_key *key) {
    struct accesslog *l = key->data;

    size_t n;
    uint8_t *ptr = buffer_read_ptr(&l->wb, &n);
    if (n > 0) {
        const ssize_t w = write(l->fd, ptr, n);
        if (w > 0) {
            // puede ser parcial: lo que no se escribió queda para la próxima
            buffer_read_adv(&l->wb, w);
        } else if (w == -1 && errno != EAGAIN && errno != EINTR) {
            // error sin vuelta atrás (por ejemplo EPIPE): se pierde lo que
            // había esperando, y se sigue con lo que llegue después
            for (const uint8_t *c = ptr; c < ptr + n; c++) {
                l->lost += (*c == '\n');
            }
            buffer_reset(&l->wb);
        }
    }

    if (!buffer_can_read(&l->wb)) {
        // nada más para escribir: sin interés el selector no despierta
        selector_set_interest_key(key, OP_NOOP);
        l->want_write = false;
    }
}

static const struct fd_handler accesslog_handler = {
    .handle_write = accesslog_handle_write,
};

int
accesslog_init(struct accesslog *l, fd_selector s, const int fd) {
    if (l == NULL || s == NULL || fd < 0) {
        return -1;
    }

    // se pide el flag actual para no pisar otros (por ejemplo O_APPEND)
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags == -1 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        return -1;
    }

    l->fd         = fd;
    l->selector   = s;
    l->want_write = false;
    l->lost       = 0;
    buffer_init(&l->wb, sizeof(l->data), l->data);

    if (selector_register(s, fd, &accesslog_handler, OP_NOOP, l)
            != SELECTOR_SUCCESS) {
        return -1;
    }
    return 0;
}

int
accesslog_write(struct accesslog *l, const struct access_record *r) {
    if (l == NULL) {
        return -1;
    }

    char line[ACCESSLOG_LINE_MAX];
    const int n = accesslog_format(line, sizeof(line), r);
    if (n < 0) {
        l->lost++;
        return -1;
    }

    size_t space;
    buffer_write_ptr(&l->wb, &space);
    if (space < (size_t) n) {
        // lo ya escrito deja lugar adelante que sólo se recupera compactando
        buffer_compact(&l->wb);
        buffer_write_ptr(&l->wb, &space);
    }
    if (space < (size_t) n) {
        l->lost++;
        return -1;
    }

    if (!l->want_write) {
        if (selector_set_interest(l->selector, l->fd, OP_WRITE)
                != SELECTOR_SUCCESS) {
            l->lost++;
            return -1;
        }
        l->want_write = true;
    }

    uint8_t *dst = buffer_write_ptr(&l->wb, &space);
    memcpy(dst, line, (size_t) n);
    buffer_write_adv(&l->wb, n);
    return 0;
}

unsigned long
accesslog_lost(const struct accesslog *l) {
    return l->lost;
}
