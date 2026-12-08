#ifndef FDLIMIT_H
#define FDLIMIT_H

#include <sys/socket.h>

/**
 * fdlimit.c - accept() que no deja al servidor girando cuando se acaban los
 * file descriptors.
 *
 * Si el proceso llegó a su límite de archivos abiertos (RLIMIT_NOFILE),
 * accept() falla con EMFILE pero en Linux la conexión sigue en la cola del
 * socket pasivo. Entonces select() lo marca listo para leer en cada vuelta:
 * el servidor queda consumiendo CPU sin avanzar y el cliente esperando una
 * respuesta que no llega.
 *
 * Para evitarlo se guarda un fd de reserva (/dev/null). Cuando accept()
 * falla por falta de fds, se cierra la reserva, se acepta la conexión, se la
 * cierra enseguida (el cliente recibe un FIN) y se vuelve a abrir la reserva.
 */

/** abre el fd de reserva. Llamar una vez al iniciar, antes de atender */
void
fdlimit_init(void);

/**
 * como accept(), pero si no hay fds libres saca la conexión de la cola y la
 * cierra.
 *
 * @return el fd aceptado, o -1 (con errno) si no se aceptó ninguna
 */
int
fdlimit_accept(int fd, struct sockaddr *addr, socklen_t *len);

/** cierra el fd de reserva */
void
fdlimit_close(void);

#endif
