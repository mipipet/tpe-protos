#ifndef ACCESSLOG_H
#define ACCESSLOG_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#include "buffer.h"
#include "selector.h"

/**
 * accesslog.c - registro de accesos: una línea por conexión, para que un
 * administrador pueda saber quién se conectó a qué sitio y cuándo.
 *
 * Formato (campos separados por tabulador, una línea por registro):
 *
 *   <fecha UTC>  <usuario>  <cliente>  <destino>  <puerto>  <REP>
 *
 *   2023-11-14T22:13:20Z  ana  192.168.1.5:50000  example.com  443  0
 *
 *   fecha    ISO 8601, en UTC
 *   usuario  el autenticado con RFC 1929; "-" si no hay
 *   cliente  dirección:puerto del cliente (ver sockaddr_to_human)
 *   destino  nombre de dominio o IP tal como lo pidió el cliente; "-" si no
 *            hay. El puerto va aparte para no confundirse con los ':' IPv6
 *   REP      código de respuesta de SOCKS5 (RFC 1928, sección 6); 0 = éxito
 *
 * El usuario y el destino los manda el cliente: pueden traer cualquier byte,
 * incluido un salto de línea para falsificar registros. Por eso los bytes de
 * control y la barra invertida se escriben como \xNN y \\.
 *
 * ESCRITURA NO BLOQUEANTE
 *
 * `accesslog_write' no escribe en el fd: encola la línea en un buffer en
 * memoria y pide al selector que avise cuando se pueda escribir (OP_WRITE).
 * Cuando el selector avisa, se vacía el buffer con write(2), aceptando
 * escrituras parciales. Cuando no queda nada, se quita el interés para que
 * el selector no despierte en vano.
 *
 * Si el buffer está lleno la línea se descarta ENTERA (nunca a medias) y se
 * cuenta en `accesslog_lost', para no frenar al proxy.
 *
 * Quien crea el log:
 *   - es dueño del fd: `accesslog_init' lo pone en O_NONBLOCK, y eso afecta
 *     a todos los que compartan la misma descripción (por ejemplo stdout
 *     heredado de una terminal). Lo más seguro es pasar un fd propio.
 *   - debe ignorar SIGPIPE (signal(SIGPIPE, SIG_IGN)): si el destino es un
 *     pipe que se cierra, write(2) lo dispararía y mataría al servidor.
 *   - debe desregistrar el fd del selector antes de cerrarlo.
 */

/** tamaño suficiente para cualquier registro con usuario y destino <= 255 */
#define ACCESSLOG_LINE_MAX 2560

/** bytes de líneas que pueden esperar a ser escritas */
#ifndef ACCESSLOG_BUFFER_SIZE
#define ACCESSLOG_BUFFER_SIZE 65536
#endif

struct access_record {
    /** momento del acceso */
    time_t      when;
    /** usuario autenticado, o NULL */
    const char *user;
    /** dirección del cliente, ya en texto */
    const char *client;
    /** destino pedido, o NULL */
    const char *dest;
    uint16_t    dest_port;
    /** código REP de la respuesta SOCKS5 */
    uint8_t     reply;
};

/** el log. No usa el heap: el que lo crea decide dónde vive */
struct accesslog {
    int           fd;
    fd_selector   selector;
    /** true si el fd está registrado con interés OP_WRITE */
    bool          want_write;
    /** líneas que no se pudieron escribir */
    unsigned long lost;
    buffer        wb;
    uint8_t       data[ACCESSLOG_BUFFER_SIZE];
};

/**
 * escribe en `buf' la línea del registro, con su '\n' y terminada en '\0'.
 *
 * @return largo de la línea (sin contar el '\0'), o -1 si no entra en
 *         `size' bytes o no se pudo formatear la fecha
 */
int
accesslog_format(char *buf, const size_t size, const struct access_record *r);

/**
 * deja el log listo: pone `fd' en no bloqueante y lo registra en `s'.
 *
 * @return 0 si salió bien, -1 si no
 */
int
accesslog_init(struct accesslog *l, fd_selector s, const int fd);

/**
 * encola el registro para que el selector lo escriba. No bloquea.
 *
 * @return 0 si quedó encolado, -1 si se descartó (se suma a `lost')
 */
int
accesslog_write(struct accesslog *l, const struct access_record *r);

/** cantidad de líneas descartadas o perdidas por errores de escritura */
unsigned long
accesslog_lost(const struct accesslog *l);

#endif
