/**
 * hello.c - parser del mensaje de negociación de método de SOCKSv5.
 */
#include "hello.h"

void
hello_parser_init(struct hello_parser *p) {
    // TODO: dejar el estado interno en su valor inicial.
    // OJO: socks5nio.c asigna `data' y `on_authentication_method' antes de
    // llamar acá, así que no hay que hacer memset de todo el struct.
    (void) p;
}

enum hello_state
hello_parser_feed(struct hello_parser *p, const uint8_t b) {
    // TODO: transición de estados según `p->state' y el byte recibido
    //   - VER: validar la versión
    //   - NMETHODS: guardar cuántos métodos vienen (¿y si es 0?)
    //   - METHODS: invocar el callback por cada método
    //   - estados finales: qué hacer si llegan más bytes
    (void) p;
    (void) b;
    return hello_state_todo; // valor provisorio
}

enum hello_state
hello_consume(buffer *b, struct hello_parser *p, bool *errored) {
    // TODO: alimentar el parser desde el buffer (lecturas parciales) sin
    // consumir bytes posteriores al final del mensaje
    (void) b;
    (void) p;
    (void) errored;
    return hello_state_todo; // valor provisorio
}

bool
hello_is_done(const enum hello_state state, bool *errored) {
    // TODO: determinar qué estados son finales y cuáles son de error
    (void) state;
    (void) errored;
    return false; // valor provisorio
}

int
hello_marshall(buffer *b, const uint8_t method) {
    // TODO: verificar que haya lugar y escribir VER y METHOD
    (void) b;
    (void) method;
    return -1; // valor provisorio
}
