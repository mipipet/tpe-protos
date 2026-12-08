/**
 * metrics.c - métricas volátiles del servidor. Ver metrics.h
 */
#include <string.h>

#include "metrics.h"

static struct metrics m;

void
metrics_init(const time_t now) {
    memset(&m, 0, sizeof(m));
    m.started_at = now;
}

void
metrics_connection_opened(void) {
    m.historic_connections++;
    m.current_connections++;
    if(m.current_connections > m.max_concurrent_connections) {
        m.max_concurrent_connections = m.current_connections;
    }
}

void
metrics_connection_closed(void) {
    // si alguien cierra dos veces la misma conexión preferimos no dar la
    // vuelta a un número gigante
    if(m.current_connections > 0) {
        m.current_connections--;
    }
}

void
metrics_add_upload(const size_t n) {
    m.bytes_upload += n;
}

void
metrics_add_download(const size_t n) {
    m.bytes_download += n;
}

void
metrics_auth_failure(void) {
    m.auth_failures++;
}

void
metrics_reply(const uint8_t rep) {
    if(rep < METRICS_REPLY_CODES) {
        m.replies[rep]++;
    } else {
        m.replies_other++;
    }
}

void
metrics_snapshot(struct metrics *out) {
    *out = m;
}
