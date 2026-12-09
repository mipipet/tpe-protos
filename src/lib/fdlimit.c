/**
 * fdlimit.c - accept() que descarta conexiones cuando no quedan fds (ver
 * fdlimit.h)
 */
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include "fdlimit.h"

static int reserve = -1;

void
fdlimit_init(void) {
    if(reserve == -1) {
        reserve = open("/dev/null", O_RDONLY);
    }
}

int
fdlimit_accept(const int fd, struct sockaddr *addr, socklen_t *len) {
    const int client = accept(fd, addr, len);
    if(client != -1 || (errno != EMFILE && errno != ENFILE) || reserve == -1) {
        return client;
    }
    // no quedan fds: usamos el de reserva para sacar la conexión de la cola
    close(reserve);
    const int rejected = accept(fd, NULL, NULL);
    if(rejected != -1) {
        close(rejected);
    }
    reserve = open("/dev/null", O_RDONLY);
    errno = EMFILE;
    return -1;
}

void
fdlimit_close(void) {
    if(reserve != -1) {
        close(reserve);
        reserve = -1;
    }
}
