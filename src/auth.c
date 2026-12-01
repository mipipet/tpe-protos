/**
 * auth.c - parser de la subnegociación usuario / contraseña (RFC 1929).
 */
#include <stddef.h>

#include "auth.h"

void
auth_parser_init(struct auth_parser *p) {
    p->state       = auth_version;
    p->length      = 0;
    p->index       = 0;
    p->username[0] = '\0';
    p->password[0] = '\0';
}

/**
 * guarda un byte de UNAME o PASSWD en `field' y mantiene el '\0' final.
 * Retorna false si el byte no es válido ('\0').
 */
static bool
store(struct auth_parser *p, char *field, const uint8_t b) {
    if (b == '\0') {
        return false;
    }
    field[p->index++] = (char) b;
    field[p->index]   = '\0';
    return true;
}

enum auth_state
auth_parser_feed(struct auth_parser *p, const uint8_t b) {
    switch (p->state) {
        case auth_version:
            p->state = (b == AUTH_VERSION)
                     ? auth_ulen
                     : auth_error_unsupported_version;
            break;
        case auth_ulen:
            p->length = b;
            p->index  = 0;
            // ULEN = 0: usuario vacío, no hay bytes que leer
            p->state  = (b == 0) ? auth_plen : auth_uname;
            break;
        case auth_uname:
            if (!store(p, p->username, b)) {
                p->state = auth_error_invalid_character;
            } else if (p->index == p->length) {
                p->state = auth_plen;
            }
            break;
        case auth_plen:
            p->length = b;
            p->index  = 0;
            // PLEN = 0: contraseña vacía, el mensaje ya terminó
            p->state  = (b == 0) ? auth_done : auth_passwd;
            break;
        case auth_passwd:
            if (!store(p, p->password, b)) {
                p->state = auth_error_invalid_character;
            } else if (p->index == p->length) {
                p->state = auth_done;
            }
            break;
        case auth_done:
        case auth_error_unsupported_version:
        case auth_error_invalid_character:
            // estados finales: el parser no avanza más
            break;
    }
    return p->state;
}

enum auth_state
auth_consume(buffer *b, struct auth_parser *p, bool *errored) {
    // se evalúa `is_done' ANTES de sacar cada byte para no consumir de más
    while (!auth_is_done(p->state, NULL) && buffer_can_read(b)) {
        auth_parser_feed(p, buffer_read(b));
    }

    bool error = false;
    auth_is_done(p->state, &error);
    if (errored != NULL) {
        *errored = error;
    }
    return p->state;
}

bool
auth_is_done(const enum auth_state state, bool *errored) {
    bool done  = false;
    bool error = false;

    switch (state) {
        case auth_done:
            done = true;
            break;
        case auth_error_unsupported_version:
        case auth_error_invalid_character:
            done  = true;
            error = true;
            break;
        case auth_version:
        case auth_ulen:
        case auth_uname:
        case auth_plen:
        case auth_passwd:
            break;
    }
    if (errored != NULL) {
        *errored = error;
    }
    return done;
}

int
auth_marshall(buffer *b, const uint8_t status) {
    size_t n;
    buffer_write_ptr(b, &n);
    if (n < 2) {
        return -1;
    }
    buffer_write(b, AUTH_VERSION);
    buffer_write(b, status);
    return 2;
}
