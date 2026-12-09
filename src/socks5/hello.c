/**
 * hello.c - parser del mensaje de negociación de método de SOCKSv5.
 */
#include <stddef.h>

#include "hello.h"

/** versión de SOCKS que soportamos */
#define HELLO_SOCKS_VERSION 0x05

void
hello_parser_init(struct hello_parser *p) {
    // sólo el estado interno: `data' y `on_authentication_method' ya los
    // asignó el usuario y no hay que pisarlos.
    p->state     = hello_version;
    p->remaining = 0;
}

enum hello_state
hello_parser_feed(struct hello_parser *p, const uint8_t b) {
    switch (p->state) {
        case hello_version:
            p->state = (b == HELLO_SOCKS_VERSION)
                     ? hello_nmethods
                     : hello_error_unsupported_version;
            break;
        case hello_nmethods:
            p->remaining = b;
            // NMETHODS = 0: no hay métodos que leer, el mensaje ya terminó
            p->state = (b == 0) ? hello_done : hello_methods;
            break;
        case hello_methods:
            if (p->on_authentication_method != NULL) {
                p->on_authentication_method(p, b);
            }
            p->remaining--;
            if (p->remaining == 0) {
                p->state = hello_done;
            }
            break;
        case hello_done:
        case hello_error_unsupported_version:
            // estados finales: el parser no avanza más
            break;
    }
    return p->state;
}

enum hello_state
hello_consume(buffer *b, struct hello_parser *p, bool *errored) {
    // se evalúa `is_done' ANTES de sacar cada byte para no consumir de más
    while (!hello_is_done(p->state, NULL) && buffer_can_read(b)) {
        hello_parser_feed(p, buffer_read(b));
    }

    bool error = false;
    hello_is_done(p->state, &error);
    if (errored != NULL) {
        *errored = error;
    }
    return p->state;
}

bool
hello_is_done(const enum hello_state state, bool *errored) {
    bool done  = false;
    bool error = false;

    switch (state) {
        case hello_done:
            done = true;
            break;
        case hello_error_unsupported_version:
            done  = true;
            error = true;
            break;
        case hello_version:
        case hello_nmethods:
        case hello_methods:
            break;
    }
    if (errored != NULL) {
        *errored = error;
    }
    return done;
}

int
hello_marshall(buffer *b, const uint8_t method) {
    size_t n;
    buffer_write_ptr(b, &n);
    if (n < 2) {
        return -1;
    }
    buffer_write(b, HELLO_SOCKS_VERSION);
    buffer_write(b, method);
    return 2;
}
