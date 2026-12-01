/**
 * auth.c - parser de la subnegociación usuario / contraseña (RFC 1929).
 */
#include "auth.h"

void
auth_parser_init(struct auth_parser *p) {
    // TODO: estado inicial y campos vacíos
    (void) p;
}

enum auth_state
auth_parser_feed(struct auth_parser *p, const uint8_t b) {
    // TODO: transición de estados según `p->state' y el byte recibido
    //   - VER: validar la versión de la subnegociación
    //   - ULEN / PLEN: validar la longitud
    //   - UNAME / PASSWD: acumular los bytes y terminar el string
    //     (¿qué pasa si viene un '\0' en el medio?)
    //   - estados finales: qué hacer si llegan más bytes
    (void) p;
    (void) b;
    return auth_state_todo; // valor provisorio
}

enum auth_state
auth_consume(buffer *b, struct auth_parser *p, bool *errored) {
    // TODO: alimentar el parser desde el buffer (lecturas parciales) sin
    // consumir bytes posteriores al final del mensaje
    (void) b;
    (void) p;
    (void) errored;
    return auth_state_todo; // valor provisorio
}

bool
auth_is_done(const enum auth_state state, bool *errored) {
    // TODO: determinar qué estados son finales y cuáles son de error
    (void) state;
    (void) errored;
    return false; // valor provisorio
}

int
auth_marshall(buffer *b, const uint8_t status) {
    // TODO: verificar que haya lugar y escribir VER y STATUS
    (void) b;
    (void) status;
    return -1; // valor provisorio
}
