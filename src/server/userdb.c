/**
 * userdb.c - base de usuarios en memoria.
 */
#include <stddef.h>
#include <string.h>

#include "userdb.h"

/** un usuario o contraseña válido tiene entre 1 y USERDB_FIELD_MAX bytes */
static bool
valid_field(const char *s) {
    if (s == NULL) {
        return false;
    }
    const size_t n = strlen(s);
    return n >= 1 && n <= USERDB_FIELD_MAX;
}

/** posición del usuario en la base, o -1 si no está */
static int
find(const struct userdb *db, const char *name) {
    if (name == NULL) {
        return -1;
    }
    for (unsigned i = 0; i < db->count; i++) {
        if (strcmp(db->entries[i].name, name) == 0) {
            return (int) i;
        }
    }
    return -1;
}

void
userdb_init(struct userdb *db) {
    memset(db, 0, sizeof(*db));
}

enum userdb_status
userdb_add(struct userdb *db, const char *name, const char *pass) {
    if (!valid_field(name) || !valid_field(pass)) {
        return USERDB_INVALID;
    }
    if (find(db, name) != -1) {
        return USERDB_EXISTS;
    }
    if (db->count == USERDB_MAX_USERS) {
        return USERDB_FULL;
    }

    struct userdb_entry *e = &db->entries[db->count];
    // el largo ya se validó, entran con su '\0'
    memcpy(e->name, name, strlen(name) + 1);
    memcpy(e->pass, pass, strlen(pass) + 1);
    db->count++;
    return USERDB_OK;
}

enum userdb_status
userdb_remove(struct userdb *db, const char *name) {
    const int i = find(db, name);
    if (i == -1) {
        return USERDB_NOT_FOUND;
    }

    // corre los siguientes un lugar para no dejar un hueco
    const unsigned after = db->count - (unsigned) i - 1;
    memmove(&db->entries[i], &db->entries[i + 1],
            after * sizeof(db->entries[0]));
    db->count--;
    // no dejamos una contraseña vieja en el lugar que quedó libre
    memset(&db->entries[db->count], 0, sizeof(db->entries[0]));
    return USERDB_OK;
}

bool
userdb_check(const struct userdb *db, const char *name, const char *pass) {
    if (pass == NULL) {
        return false;
    }
    const int i = find(db, name);
    return i != -1 && strcmp(db->entries[i].pass, pass) == 0;
}

unsigned
userdb_count(const struct userdb *db) {
    return db->count;
}

const char *
userdb_name_at(const struct userdb *db, const unsigned i) {
    return i < db->count ? db->entries[i].name : NULL;
}
