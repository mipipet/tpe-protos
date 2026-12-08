/**
 * config.c - configuración del servidor modificable en tiempo de ejecución.
 * Ver config.h
 */
#include <stdio.h>

#include "config.h"

static struct userdb users;
static struct userdb admins;
static unsigned      connect_timeout = CONFIG_CONNECT_TIMEOUT_DEFAULT;

static int
load(struct userdb *db, const struct users *list, const char *what) {
    userdb_init(db);

    for(unsigned i = 0; i < MAX_USERS && list[i].name != NULL; i++) {
        const char *name = list[i].name;
        switch(userdb_add(db, name, list[i].pass)) {
            case USERDB_OK:
                break;
            case USERDB_EXISTS:
                fprintf(stderr, "%s repetido: %s\n", what, name);
                return -1;
            case USERDB_FULL:
                fprintf(stderr, "demasiados %ss (máximo %d)\n",
                        what, USERDB_MAX_USERS);
                return -1;
            default:
                fprintf(stderr, "%s o contraseña inválidos para '%s' "
                        "(no pueden ser vacíos ni tener más de %d bytes)\n",
                        what, name, USERDB_FIELD_MAX);
                return -1;
        }
    }
    return 0;
}

int
config_init(const struct socks5args *args) {
    if(load(&users, args->users, "usuario") != 0) {
        return -1;
    }
    return load(&admins, args->admins, "administrador");
}

struct userdb *
config_users(void) {
    return &users;
}

struct userdb *
config_admins(void) {
    return &admins;
}

unsigned
config_connect_timeout(void) {
    return connect_timeout;
}

int
config_set_connect_timeout(const unsigned seconds) {
    if(seconds < CONFIG_CONNECT_TIMEOUT_MIN
            || seconds > CONFIG_CONNECT_TIMEOUT_MAX) {
        return -1;
    }
    connect_timeout = seconds;
    return 0;
}
