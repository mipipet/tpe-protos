#ifndef METRICS_H
#define METRICS_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

/**
 * metrics.c - métricas volátiles del servidor (se pierden al reiniciar).
 *
 * Las incrementa el código de las conexiones SOCKS y las lee el servidor
 * de administración. Todo corre en el hilo del selector, así que no hay
 * locks: NO llamar desde el hilo que resuelve DNS.
 *
 * Quién llama a qué:
 *   - al aceptar una conexión SOCKS:           metrics_connection_opened()
 *   - al cerrarla (una sola vez por conexión): metrics_connection_closed()
 *   - después de cada send() exitoso al origen: metrics_add_upload(n)
 *   - después de cada send() exitoso al cliente: metrics_add_download(n)
 *   - si las credenciales RFC 1929 no son válidas: metrics_auth_failure()
 *   - al enviar la respuesta al request:        metrics_reply(rep)
 */

/** cantidad de códigos REP de RFC 1928 que se cuentan por separado (0..8) */
#define METRICS_REPLY_CODES 9

struct metrics {
    /** momento en que arrancó el servidor (metrics_init) */
    time_t   started_at;
    /** conexiones aceptadas desde que arrancó */
    uint64_t historic_connections;
    /** conexiones abiertas en este momento */
    uint64_t current_connections;
    /** máximo de current_connections alcanzado */
    uint64_t max_concurrent_connections;
    /** bytes que el proxy le envió al origen (de parte del cliente) */
    uint64_t bytes_upload;
    /** bytes que el proxy le envió al cliente (de parte del origen) */
    uint64_t bytes_download;
    /** autenticaciones RFC 1929 rechazadas */
    uint64_t auth_failures;
    /** respuestas a requests enviadas, por código REP */
    uint64_t replies[METRICS_REPLY_CODES];
    /** respuestas con un código REP fuera de 0..8 (no debería pasar) */
    uint64_t replies_other;
};

/** pone todo en cero y marca el momento de arranque */
void metrics_init(const time_t now);

void metrics_connection_opened(void);
void metrics_connection_closed(void);

void metrics_add_upload(const size_t n);
void metrics_add_download(const size_t n);

void metrics_auth_failure(void);
void metrics_reply(const uint8_t rep);

/** copia el estado actual de las métricas */
void metrics_snapshot(struct metrics *out);

#endif
