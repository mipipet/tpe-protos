#ifndef AUTH_H
#define AUTH_H

#include <stdbool.h>
#include <stdint.h>

#include "buffer.h"

/**
 * auth.c - parser de la subnegociación usuario / contraseña (RFC 1929).
 *
 *   Cliente:  +-----+------+----------+------+----------+
 *             | VER | ULEN |  UNAME   | PLEN |  PASSWD  |
 *             +-----+------+----------+------+----------+
 *             |  1  |  1   | 1 to 255 |  1   | 1 to 255 |
 *             +-----+------+----------+------+----------+
 *
 *   Servidor: +-----+--------+
 *             | VER | STATUS |
 *             +-----+--------+
 *             |  1  |   1    |
 *             +-----+--------+
 */

enum auth_state {
    // TODO: definir los estados
    auth_state_todo,
};

struct auth_parser {
    // TODO: campos del parser (el struct no puede quedar vacío en C)
    char todo_;
};

/** inicializa el parser */
void
auth_parser_init(struct auth_parser *p);

/** entrega un byte al parser. retorna el nuevo estado */
enum auth_state
auth_parser_feed(struct auth_parser *p, const uint8_t b);

/**
 * consume bytes del buffer hasta terminar el mensaje o quedarse sin datos.
 *
 * @param errored  parámetro de salida (puede ser NULL): true si hubo error
 */
enum auth_state
auth_consume(buffer *b, struct auth_parser *p, bool *errored);

/**
 * indica si el parser terminó (bien o con error).
 *
 * @param errored  parámetro de salida (puede ser NULL): true si hubo error
 */
bool
auth_is_done(const enum auth_state state, bool *errored);

/**
 * serializa en `b' la respuesta con el resultado de la autenticación.
 *
 * @return cantidad de bytes escritos, o -1 si no hay lugar en el buffer
 */
int
auth_marshall(buffer *b, const uint8_t status);

#endif
