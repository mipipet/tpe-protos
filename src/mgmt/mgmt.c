/**
 * mgmt.c - servidor del protocolo de administración. Ver mgmt.h
 */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include "buffer.h"
#include "fdlimit.h"
#include "mgmt.h"
#include "mgmt_protocol.h"

/** tamaño del buffer de lectura de cada conexión */
#define MGMT_READ_BUFFER 1024

struct mgmt_conn {
    struct mgmt_line_parser parser;
    struct mgmt_session     session;

    buffer  rb;
    buffer  wb;
    uint8_t raw_rb[MGMT_READ_BUFFER];
    uint8_t raw_wb[MGMT_RESPONSE_MAX];
};

#define ATTACHMENT(key) ((struct mgmt_conn *) (key)->data)

static void mgmt_read (struct selector_key *key);
static void mgmt_write(struct selector_key *key);
static void mgmt_close(struct selector_key *key);

static const struct fd_handler mgmt_handler = {
    .handle_read  = mgmt_read,
    .handle_write = mgmt_write,
    .handle_close = mgmt_close,
};

void
mgmt_passive_accept(struct selector_key *key) {
    struct sockaddr_storage addr;
    socklen_t               addr_len = sizeof(addr);
    struct mgmt_conn       *conn     = NULL;

    const int fd = fdlimit_accept(key->fd, (struct sockaddr *) &addr, &addr_len);
    if(fd == -1) {
        return;
    }
    if(selector_fd_set_nio(fd) == -1) {
        goto fail;
    }
    conn = malloc(sizeof(*conn));
    if(conn == NULL) {
        goto fail;
    }
    mgmt_line_init(&conn->parser);
    mgmt_session_init(&conn->session);
    buffer_init(&conn->rb, sizeof(conn->raw_rb), conn->raw_rb);
    buffer_init(&conn->wb, sizeof(conn->raw_wb), conn->raw_wb);

    // lo primero es enviar el saludo
    mgmt_greeting(&conn->wb);
    if(SELECTOR_SUCCESS != selector_register(key->s, fd, &mgmt_handler,
                                             OP_WRITE, conn)) {
        goto fail;
    }
    return;

fail:
    close(fd);
    free(conn);
}

/** cierra la conexión: el selector llama a mgmt_close */
static void
mgmt_done(struct selector_key *key) {
    selector_unregister_fd(key->s, key->fd);
}

/**
 * procesa las líneas que haya en el buffer de lectura, de a una, mientras
 * no haya una respuesta pendiente de envío. Después decide el interés.
 */
static void
mgmt_process(struct selector_key *key) {
    struct mgmt_conn *c = ATTACHMENT(key);

    while(!buffer_can_read(&c->wb) && !c->session.closing
          && buffer_can_read(&c->rb)) {
        const enum mgmt_line_state st = mgmt_line_consume(&c->rb, &c->parser);
        if(st == mgmt_line_done) {
            mgmt_execute(&c->session, c->parser.line, &c->wb);
            mgmt_line_init(&c->parser);
        } else if(st != mgmt_line_reading) {
            mgmt_line_error(st, &c->wb);
            mgmt_line_init(&c->parser);
        }
    }

    const fd_interest interest = buffer_can_read(&c->wb) ? OP_WRITE : OP_READ;
    if(SELECTOR_SUCCESS != selector_set_interest_key(key, interest)) {
        mgmt_done(key);
    }
}

static void
mgmt_read(struct selector_key *key) {
    struct mgmt_conn *c = ATTACHMENT(key);

    size_t   count;
    uint8_t *ptr = buffer_write_ptr(&c->rb, &count);
    // mgmt_process siempre deja el buffer vacío antes de pedir OP_READ
    const ssize_t n = recv(key->fd, ptr, count, 0);
    if(n > 0) {
        buffer_write_adv(&c->rb, n);
        mgmt_process(key);
    } else if(n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK
                         && errno != EINTR)) {
        // el cliente cerró, o hubo un error
        mgmt_done(key);
    }
}

static void
mgmt_write(struct selector_key *key) {
    struct mgmt_conn *c = ATTACHMENT(key);

    size_t   count;
    uint8_t *ptr = buffer_read_ptr(&c->wb, &count);
    const ssize_t n = send(key->fd, ptr, count, 0);
    if(n > 0) {
        buffer_read_adv(&c->wb, n);
    } else if(n == -1 && (errno == EAGAIN || errno == EWOULDBLOCK
                          || errno == EINTR)) {
        return;
    } else {
        mgmt_done(key);
        return;
    }

    if(buffer_can_read(&c->wb)) {
        // escritura parcial: seguimos con OP_WRITE
        return;
    }
    if(c->session.closing) {
        mgmt_done(key);
    } else {
        mgmt_process(key);
    }
}

static void
mgmt_close(struct selector_key *key) {
    close(key->fd);
    free(ATTACHMENT(key));
}
