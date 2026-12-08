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

/**
 * revisa los connect() que superaron el timeout (config_connect_timeout) y
 * los hace pasar a la siguiente dirección. main.c la llama después de cada
 * vuelta del selector.
 */
void
socksv5_check_timeouts(fd_selector selector);

/** libera recursos globales al terminar (hoy no hay ninguno) */
void
socksv5_pool_destroy(void);

#endif
