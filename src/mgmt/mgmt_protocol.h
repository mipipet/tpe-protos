#ifndef MGMT_PROTOCOL_H
#define MGMT_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "buffer.h"

/**
 * mgmt_protocol.c - protocolo de administración y monitoreo (ver
 * docs/protocolo-administracion.md).
 *
 * Sólo la lógica del protocolo, sin sockets: arma líneas a partir de bytes
 * y ejecuta comandos escribiendo la respuesta en un buffer. La parte de
 * I/O no bloqueante está en mgmt.c.
 */

/** largo máximo de una línea, incluyendo el CRLF */
#define MGMT_LINE_MAX 512

/** intentos de AUTH fallidos antes de cerrar la conexión */
#define MGMT_MAX_AUTH_FAILURES 3

/**
 * espacio que necesita la respuesta más larga (USERS con la base llena).
 * El buffer de escritura de cada sesión tiene que tener al menos esto.
 */
#define MGMT_RESPONSE_MAX (32 * 1024)

enum mgmt_line_state {
    /** faltan bytes para completar la línea */
    mgmt_line_reading,
    /** línea completa en `line' (sin el CRLF, terminada en '\0') */
    mgmt_line_done,
    /** la línea superó MGMT_LINE_MAX; se descartó hasta el '\n' */
    mgmt_line_too_long,
    /** la línea tenía un byte '\0'; se descartó hasta el '\n' */
    mgmt_line_invalid,
};

struct mgmt_line_parser {
    char   line[MGMT_LINE_MAX + 1];
    /** bytes guardados en `line' */
    size_t len;
    bool   too_long;
    bool   invalid;
};

/** deja el parser listo para la próxima línea */
void
mgmt_line_init(struct mgmt_line_parser *p);

/** entrega un byte al parser */
enum mgmt_line_state
mgmt_line_feed(struct mgmt_line_parser *p, const uint8_t c);

/**
 * consume bytes del buffer hasta terminar UNA línea o quedarse sin datos.
 * Lo que sobre queda en el buffer (pipelining de comandos).
 * Si retorna algo distinto de mgmt_line_reading, hay que llamar a
 * mgmt_line_init antes de seguir.
 */
enum mgmt_line_state
mgmt_line_consume(buffer *b, struct mgmt_line_parser *p);

struct mgmt_session {
    /** pasó un AUTH válido */
    bool     authenticated;
    /** cantidad de AUTH fallidos */
    unsigned auth_failures;
    /** hay que cerrar la conexión después de enviar lo que hay en el buffer */
    bool     closing;
};

void
mgmt_session_init(struct mgmt_session *s);

/** escribe el saludo inicial del servidor */
void
mgmt_greeting(buffer *out);

/**
 * ejecuta una línea recibida y escribe la respuesta en `out', que tiene que
 * tener al menos MGMT_RESPONSE_MAX bytes libres.
 * Puede modificar `line'.
 */
void
mgmt_execute(struct mgmt_session *s, char *line, buffer *out);

/** escribe la respuesta para una línea que no se pudo leer */
void
mgmt_line_error(const enum mgmt_line_state st, buffer *out);

#endif
