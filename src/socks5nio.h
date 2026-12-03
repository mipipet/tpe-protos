#ifndef SOCKS5NIO_H
#define SOCKS5NIO_H

#include "selector.h"

/**
 * socks5nio.c - máquina de estados de cada conexión SOCKSv5
 *               (HELLO -> AUTH -> REQUEST -> CONNECTING -> COPY).
 *
 * Interfaz con main.c (misma que el ejemplo de la cátedra):
 */

/** handler de lectura del socket pasivo: acepta una conexión nueva */
void
socksv5_passive_accept(struct selector_key *key);

/** libera los `struct socks5' guardados en el pool al terminar */
void
socksv5_pool_destroy(void);

#endif
