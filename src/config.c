/**
 * config.c - configuración del servidor modificable en tiempo de ejecución.
 * Ver config.h
 */
#include <stdio.h>

#include "config.h"

static struct userdb users;

int
config_init(const struct socks5args *args) {
    userdb_init(&users);

    for(unsigned i = 0; i < MAX_USERS && args->users[i].name != NULL; i++) {
        const char *name = args->users[i].name;
        switch(userdb_add(&users, name, args->users[i].pass)) {
            case USERDB_OK:
                break;
            case USERDB_EXISTS:
                fprintf(stderr, "usuario repetido: %s\n", name);
                return -1;
            case USERDB_FULL:
                fprintf(stderr, "demasiados usuarios (máximo %d)\n",
                        USERDB_MAX_USERS);
                return -1;
            default:
                fprintf(stderr, "usuario o contraseña inválidos para '%s' "
                        "(no pueden ser vacíos ni tener más de %d bytes)\n",
                        name, USERDB_FIELD_MAX);
                return -1;
        }
    }
    return 0;
}

struct userdb *
config_users(void) {
    return &users;
}
