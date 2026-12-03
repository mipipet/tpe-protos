#ifndef CONFIG_H
#define CONFIG_H

#include "args.h"
#include "userdb.h"

/**
 * config.c - configuración del servidor que se puede cambiar en tiempo de
 * ejecución (desde el protocolo de administración).
 *
 * Es el punto de encuentro entre las conexiones SOCKS (que la leen) y el
 * servidor de administración (que la modifica). Todo corre en el hilo del
 * selector, así que no hay locks.
 */

/**
 * carga la configuración inicial a partir de la línea de comandos:
 * los usuarios del proxy (-u) y los administradores (-a).
 *
 * @return 0 si salió bien, -1 si algún usuario es inválido o está repetido
 *         (en ese caso escribe el motivo en stderr)
 */
int
config_init(const struct socks5args *args);

/** base de usuarios habilitados para usar el proxy */
struct userdb *
config_users(void);

/** usuarios habilitados para el servicio de administración */
struct userdb *
config_admins(void);

#endif
