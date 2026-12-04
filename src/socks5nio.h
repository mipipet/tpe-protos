#ifndef SOCKS5NIO_H
#define SOCKS5NIO_H

#include "selector.h"

/**
 * socks5nio.c - maquina de estados de cada conexion SOCKSv5
 *               (HELLO -> AUTH -> REQUEST -> CONNECTING -> COPY).
 *
 * interfaz con main.c (misma que el ejemplo de la catedra):
 */

/** handler de lectura del socket pasivo: acepta una conexion nueva */
void
socksv5_passive_accept(struct selector_key *key);

/** libera los struct socks5 guardados en el pool al terminar */
void
socksv5_pool_destroy(void);

#endif
