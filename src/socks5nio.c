/**
 * socks5nio.c,  maquina de estados de cada conexion SOCKSv5.
 *
 *  todavia no esta implementada la maquina de
 * estados (HELLO -> AUTH -> REQUEST -> CONNECTING -> COPY). Por ahora
 * solo se acepta la conexion y se cierra enseguida, para que el servidor
 * compile y se pueda probar el resto (sockets pasivos, administración).
 *
 * Los parsers que va a usar ya estan hechos y testeados: hello.c, auth.c
 * y request.c.
 */
#include <sys/socket.h>
#include <unistd.h>

#include "socks5nio.h"

void
socksv5_passive_accept(struct selector_key *key) {
    struct sockaddr_storage addr;
    socklen_t               len = sizeof(addr);

    const int client = accept(key->fd, (struct sockaddr *) &addr, &len);
    if (client != -1) {
        // TODO: registrar el cliente en el selector y arrancar la maquina
        // de estados en HELLO_READ 
        close(client);
    }
}

void
socksv5_pool_destroy(void) {
    // nada que liberar todavia
}
