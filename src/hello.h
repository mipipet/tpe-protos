#ifndef HELLO_H
#define HELLO_H

#include <stdbool.h>
#include <stdint.h>

#include "buffer.h"

/**
 * hello.c - parser del mensaje de negociación de método de SOCKSv5
 *           (RFC 1928, sección 3).
 *
 *   Cliente:  +-----+----------+----------+
 *             | VER | NMETHODS | METHODS  |
 *             +-----+----------+----------+
 *             |  1  |    1     | 1 to 255 |
 *             +-----+----------+----------+
 *
 *   Servidor: +-----+--------+
 *             | VER | METHOD |
 *             +-----+--------+
 *             |  1  |   1    |
 *             +-----+--------+
 */

enum hello_state {
    // TODO: definir los estados
    hello_state_todo,
};

struct hello_parser {
    /** invocado por cada método de autenticación que ofrece el cliente */
    void (*on_authentication_method)(struct hello_parser *p,
                                     const uint8_t method);
    /** dato del usuario, disponible dentro del callback */
    void *data;

    // TODO: estado interno del parser
};

/**
 * Inicializa el parser. `on_authentication_method' y `data' los asigna el
 * usuario ANTES de llamar a esta función, por lo que no debe pisarlos.
 */
void
hello_parser_init(struct hello_parser *p);

/** entrega un byte al parser. retorna el nuevo estado */
enum hello_state
hello_parser_feed(struct hello_parser *p, const uint8_t b);

/**
 * consume bytes del buffer hasta terminar el mensaje o quedarse sin datos.
 *
 * @param errored  parámetro de salida (puede ser NULL): true si hubo error
 */
enum hello_state
hello_consume(buffer *b, struct hello_parser *p, bool *errored);

/**
 * indica si el parser terminó (bien o con error).
 *
 * @param errored  parámetro de salida (puede ser NULL): true si hubo error
 */
bool
hello_is_done(const enum hello_state state, bool *errored);

/**
 * serializa en `b' la respuesta con el método elegido.
 *
 * @return cantidad de bytes escritos, o -1 si no hay lugar en el buffer
 */
int
hello_marshall(buffer *b, const uint8_t method);

#endif
