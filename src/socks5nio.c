/**
 * socks5nio.c - máquina de estados de cada conexión SOCKSv5.
 *
 * PENDIENTE (pre-entrega): todavía no está implementada la máquina de
 * estados (HELLO -> AUTH -> REQUEST -> CONNECTING -> COPY). Por ahora
 * sólo se acepta la conexión y se cierra enseguida, para que el servidor
 * compile y se pueda probar el resto (sockets pasivos, administración).
 *
 * Los parsers que va a usar ya están hechos y testeados: hello.c, auth.c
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
        // TODO: registrar el cliente en el selector y arrancar la máquina
        // de estados en HELLO_READ (ver example/socks5nio.c de la cátedra)
        close(client);
    }
}

void
socksv5_pool_destroy(void) {
    // nada que liberar todavía
}
