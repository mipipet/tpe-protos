#ifndef USERDB_H
#define USERDB_H

#include <stdbool.h>

/**
 * userdb.c - base de usuarios en memoria.
 *
 * Guarda los usuarios y contraseñas que pueden usar el proxy (RFC 1929).
 * Se puede modificar con el servidor andando: todo corre en el hilo del
 * selector, por lo que no necesita locks.
 *
 * No usa el heap: el que la crea decide dónde vive el `struct userdb'.
 */

/** cantidad máxima de usuarios que entran en la base */
#define USERDB_MAX_USERS 64

/** largo máximo de usuario y de contraseña (coincide con AUTH_FIELD_MAX) */
#define USERDB_FIELD_MAX 255

enum userdb_status {
    USERDB_OK,
    /** usuario o contraseña NULL, vacío o más largo que USERDB_FIELD_MAX */
    USERDB_INVALID,
    /** ya existe un usuario con ese nombre */
    USERDB_EXISTS,
    /** no hay lugar para más usuarios */
    USERDB_FULL,
    /** no existe un usuario con ese nombre */
    USERDB_NOT_FOUND,
};

struct userdb_entry {
    char name[USERDB_FIELD_MAX + 1];
    char pass[USERDB_FIELD_MAX + 1];
};

struct userdb {
    /** los usuarios ocupan las posiciones [0, count), en orden de alta */
    struct userdb_entry entries[USERDB_MAX_USERS];
    unsigned            count;
};

/** deja la base vacía */
void
userdb_init(struct userdb *db);

/**
 * agrega un usuario. Copia los strings: el llamador conserva los suyos.
 * Si ya existe no lo modifica (para cambiar la contraseña: remove + add).
 */
enum userdb_status
userdb_add(struct userdb *db, const char *name, const char *pass);

/** borra un usuario. Los demás conservan su orden */
enum userdb_status
userdb_remove(struct userdb *db, const char *name);

/** true si existe el usuario y la contraseña coincide */
bool
userdb_check(const struct userdb *db, const char *name, const char *pass);

/** cantidad de usuarios */
unsigned
userdb_count(const struct userdb *db);

/**
 * nombre del usuario número `i' (0 <= i < count), para listarlos.
 * Retorna NULL si `i' está fuera de rango. El puntero deja de ser válido
 * si se modifica la base.
 */
const char *
userdb_name_at(const struct userdb *db, const unsigned i);

#endif
