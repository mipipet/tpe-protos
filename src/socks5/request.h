#ifndef REQUEST_H
#define REQUEST_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

#include "buffer.h"

/** códigos de respuesta REP (RFC 1928, sección 6) */
#define REQUEST_REPLY_SUCCEEDED                  0x00
#define REQUEST_REPLY_GENERAL_FAILURE            0x01
#define REQUEST_REPLY_CONNECTION_NOT_ALLOWED     0x02
#define REQUEST_REPLY_NETWORK_UNREACHABLE        0x03
#define REQUEST_REPLY_HOST_UNREACHABLE           0x04
#define REQUEST_REPLY_CONNECTION_REFUSED         0x05
#define REQUEST_REPLY_TTL_EXPIRED                0x06
#define REQUEST_REPLY_COMMAND_NOT_SUPPORTED      0x07
#define REQUEST_REPLY_ADDRESS_TYPE_NOT_SUPPORTED 0x08

enum request_state {
    request_version,
    request_cmd,
    request_rsv,
    request_atyp,
    request_domain_len,
    request_address,
    request_port_1,
    request_port_2,
    request_done,
    request_error_unsupported_version,
    request_error_unsupported_command,
    request_error_unsupported_address_type,
};

struct request_parser{
    uint8_t cmd;
    uint8_t atyp;
    union {
        uint8_t ipv4[4];
        uint8_t ipv6[16];
        char    fqdn[256];
    } address;

    uint16_t port;

    enum request_state state;

    /* estado interno del parser */

    uint8_t length;

    uint8_t index;

};

void request_parser_init(struct request_parser *p);

enum request_state request_parser_feed(struct request_parser *p, const uint8_t b);

enum request_state request_consume(buffer *b, struct request_parser *p, bool *errored);

bool request_is_done(const enum request_state state, bool *errored);

/**
 * escribe la respuesta al request: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT.
 *
 * `bnd' es la dirección local del socket conectado al destino (de
 * getsockname): se envía como IPv4 o IPv6 según su familia. Si es NULL (por
 * ejemplo cuando el pedido falló) se envía 0.0.0.0:0.
 *
 * @return bytes escritos (10 para IPv4, 22 para IPv6) o -1 si no entran en
 *         el buffer (en ese caso no escribe nada)
 */
int request_marshall(buffer *b, const uint8_t status,
                     const struct sockaddr *bnd);

#endif
