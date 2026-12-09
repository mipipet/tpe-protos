/* parser del request de SOCKSv5 (RFC 1928, sección 4). */
#include <stddef.h>
#include <string.h>

#include <netinet/in.h>

#include "request.h"

/* version de SOCKS que soportamos */
#define REQUEST_SOCKS_VERSION 0x05

/* comandos */
#define REQUEST_CMD_CONNECT   0x01

/* tipos de direccion */
#define REQUEST_ATYP_IPV4     0x01
#define REQUEST_ATYP_DOMAIN   0x03
#define REQUEST_ATYP_IPV6     0x04

void
request_parser_init(struct request_parser *p) {
    // arranca esperando el primer byte del mensaje (VER)
    p->state  = request_version;
    // todavia no se sabe el largo de la direccion ni se leyo nada
    p->length = 0;
    p->index  = 0;
    p->port   = 0;
}

/*
 * guarda un byte de DST.ADDR en el campo que corresponde segun ATYP.
 * retorna true si ya se leyeron todos los bytes de la direccion.
 */
static bool
store_address_byte(struct request_parser *p, const uint8_t b) {
    switch (p->atyp) {
        case REQUEST_ATYP_IPV4:
            p->address.ipv4[p->index] = b;
            break;
        case REQUEST_ATYP_IPV6:
            p->address.ipv6[p->index] = b;
            break;
        case REQUEST_ATYP_DOMAIN:
            p->address.fqdn[p->index]     = (char) b;
            // se mantiene el '\0' final para que siempre sea un string válido
            p->address.fqdn[p->index + 1] = '\0';
            break;
    }
    p->index++;
    return p->index == p->length;
}

enum request_state
request_parser_feed(struct request_parser *p, const uint8_t b) {
    switch (p->state) {
        case request_version:
            p->state = (b == REQUEST_SOCKS_VERSION)
                     ? request_cmd
                     : request_error_unsupported_version;
            break;

        case request_cmd:
            p->cmd   = b;
            // por ahora solo soportamos CONNECT (no BIND ni UDP ASSOCIATE)
            p->state = (b == REQUEST_CMD_CONNECT)
                     ? request_rsv
                     : request_error_unsupported_command;
            break;

        case request_rsv:
            // RSV deberia ser 0x00; si no lo es, lo ignoramos
            p->state = request_atyp;
            break;

        case request_atyp:
            p->atyp  = b;
            p->index = 0;
            switch (b) {
                case REQUEST_ATYP_IPV4:
                    p->length = 4;
                    p->state  = request_address;
                    break;
                case REQUEST_ATYP_IPV6:
                    p->length = 16;
                    p->state  = request_address;
                    break;
                case REQUEST_ATYP_DOMAIN:
                    // el largo viene en el proximo byte
                    p->state  = request_domain_len;
                    break;
                default:
                    p->state  = request_error_unsupported_address_type;
                    break;
            }
            break;

        case request_domain_len:
            p->length          = b;
            p->address.fqdn[0] = '\0';
            // un dominio vacio no se puede resolver: lo tratamos como
            // direccion no soportada
            p->state = (b == 0)
                     ? request_error_unsupported_address_type
                     : request_address;
            break;

        case request_address:
            // se queda en este estado hasta completar los length bytes
            if (store_address_byte(p, b)) {
                p->state = request_port_1;
            }
            break;

        case request_port_1:
            // DST.PORT viene en orden de red: primero el byte alto
            p->port  = (uint16_t) (b << 8);
            p->state = request_port_2;
            break;

        case request_port_2:
            p->port  = (uint16_t) (p->port | b);
            p->state = request_done;
            break;

        case request_done:
        case request_error_unsupported_version:
        case request_error_unsupported_command:
        case request_error_unsupported_address_type:
            // estados finales: el parser no avanza más
            break;
    }
    return p->state;
}

enum request_state
request_consume(buffer *b, struct request_parser *p, bool *errored) {
    // se evalua is_done ANTES de sacar cada byte para no consumir de más
    while (!request_is_done(p->state, NULL) && buffer_can_read(b)) {
        request_parser_feed(p, buffer_read(b));
    }

    bool error = false;
    request_is_done(p->state, &error);
    if (errored != NULL) {
        *errored = error;
    }
    return p->state;
}

bool
request_is_done(const enum request_state state, bool *errored) {
    bool done  = false;
    bool error = false;

    switch (state) {
        case request_done:
            done = true;
            break;
        case request_error_unsupported_version:
        case request_error_unsupported_command:
        case request_error_unsupported_address_type:
            done  = true;
            error = true;
            break;
        case request_version:
        case request_cmd:
        case request_rsv:
        case request_atyp:
        case request_domain_len:
        case request_address:
        case request_port_1:
        case request_port_2:
            break;
    }
    if (errored != NULL) {
        *errored = error;
    }
    return done;
}

int
request_marshall(buffer *b, const uint8_t status,
                 const struct sockaddr *bnd) {
    uint8_t        atyp = REQUEST_ATYP_IPV4;
    const uint8_t *addr = NULL;   // NULL = 0.0.0.0
    size_t         addr_len = 4;
    uint16_t       port = 0;      // en orden de red

    if (bnd != NULL && bnd->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *) bnd;
        addr = (const uint8_t *) &in->sin_addr;
        port = in->sin_port;
    } else if (bnd != NULL && bnd->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *) bnd;
        atyp     = REQUEST_ATYP_IPV6;
        addr     = (const uint8_t *) &in6->sin6_addr;
        addr_len = 16;
        port     = in6->sin6_port;
    }

    const size_t total = 4 + addr_len + 2;
    size_t n;
    buffer_write_ptr(b, &n);
    if (n < total) {
        return -1;
    }
    buffer_write(b, REQUEST_SOCKS_VERSION);
    buffer_write(b, status);
    buffer_write(b, 0x00);
    buffer_write(b, atyp);
    for (size_t i = 0; i < addr_len; i++) {
        buffer_write(b, addr == NULL ? 0x00 : addr[i]);
    }
    const uint8_t *p = (const uint8_t *) &port;
    buffer_write(b, p[0]);
    buffer_write(b, p[1]);
    return (int) total;
}
