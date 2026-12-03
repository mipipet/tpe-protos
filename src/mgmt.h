#ifndef MGMT_H
#define MGMT_H

#include "selector.h"

/**
 * mgmt.c - servidor del protocolo de administración (I/O no bloqueante).
 *
 * Cada conexión se atiende en el hilo del selector:
 *
 *   - se lee lo que haya (OP_READ) y se arman líneas con mgmt_protocol
 *   - por cada línea completa se ejecuta el comando y se escribe la
 *     respuesta en el buffer de escritura
 *   - mientras quede respuesta por enviar sólo interesa OP_WRITE, así una
 *     respuesta a la vez ocupa el buffer (y un cliente que no lee no hace
 *     crecer la memoria). Al terminar de enviar se siguen procesando los
 *     comandos que hayan llegado juntos (pipelining).
 */

/** handler de lectura del socket pasivo de administración */
void
mgmt_passive_accept(struct selector_key *key);

#endif
