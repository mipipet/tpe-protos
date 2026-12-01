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

/** versión de la subnegociación (no es la versión de SOCKS) */
#define AUTH_VERSION        0x01

#define AUTH_STATUS_SUCCESS 0x00
/** cualquier valor distinto de 0 indica fallo */
#define AUTH_STATUS_FAILURE 0x01

/** largo máximo de usuario y de contraseña (ULEN y PLEN son 1 byte) */
#define AUTH_FIELD_MAX      255

enum auth_state {
    /** esperando VER */
    auth_version,
    /** esperando ULEN */
    auth_ulen,
    /** leyendo los bytes de UNAME */
    auth_uname,
    /** esperando PLEN */
    auth_plen,
    /** leyendo los bytes de PASSWD */
    auth_passwd,
    /** mensaje completo */
    auth_done,
    /** VER distinto de 1 */
    auth_error_unsupported_version,
    /** byte '\0' dentro de UNAME o PASSWD */
    auth_error_invalid_character,
};

struct auth_parser {
    /** usuario recibido, terminado en '\0' */
    char username[AUTH_FIELD_MAX + 1];
    /** contraseña recibida, terminada en '\0' */
    char password[AUTH_FIELD_MAX + 1];

    /* ---- estado interno del parser ---- */
    enum auth_state state;
    /** largo (ULEN o PLEN) del campo que se está leyendo */
    uint8_t length;
    /** bytes del campo actual que ya se guardaron */
    uint8_t index;
};

/** inicializa el parser */
void
auth_parser_init(struct auth_parser *p);

/** entrega un byte al parser. retorna el nuevo estado */
enum auth_state
auth_parser_feed(struct auth_parser *p, const uint8_t b);

/**
 * consume bytes del buffer hasta terminar el mensaje o quedarse sin datos.
 * Una vez terminado no consume más: lo que sobre queda en el buffer.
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
