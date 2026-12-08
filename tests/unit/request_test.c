#include <stdlib.h>
#include <string.h>
#include <check.h>
#include <arpa/inet.h>

#include "request.c"

#define N(x) (sizeof(x)/sizeof((x)[0]))

static void
fill(buffer *b, const uint8_t *bytes, const size_t n) {
    for (size_t i = 0; i < n; i++) {
        buffer_write(b, bytes[i]);
    }
}

/** carga todo el mensaje de una y lo consume */
static enum request_state
parse_all(struct request_parser *p, const uint8_t *msg, const size_t n,
          bool *errored) {
    uint8_t raw[512];
    buffer b;
    buffer_init(&b, N(raw), raw);
    fill(&b, msg, n);
    request_parser_init(p);
    return request_consume(&b, p, errored);
}

START_TEST (test_request_ipv4) {
    struct request_parser p;
    // CONNECT 127.0.0.1:8080
    const uint8_t msg[] = { 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90 };

    bool errored = true;
    ck_assert_int_eq(request_done, parse_all(&p, msg, N(msg), &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(0x01, p.cmd);
    ck_assert_uint_eq(0x01, p.atyp);
    ck_assert_uint_eq(127, p.address.ipv4[0]);
    ck_assert_uint_eq(0,   p.address.ipv4[1]);
    ck_assert_uint_eq(0,   p.address.ipv4[2]);
    ck_assert_uint_eq(1,   p.address.ipv4[3]);
    ck_assert_uint_eq(8080, p.port);
}
END_TEST

START_TEST (test_request_ipv6) {
    struct request_parser p;
    // CONNECT [::1]:80
    const uint8_t msg[] = {
        0x05, 0x01, 0x00, 0x04,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0x00, 0x50,
    };
    const uint8_t loopback[16] = { [15] = 1 };

    bool errored = true;
    ck_assert_int_eq(request_done, parse_all(&p, msg, N(msg), &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(0x04, p.atyp);
    ck_assert(memcmp(loopback, p.address.ipv6, 16) == 0);
    ck_assert_uint_eq(80, p.port);
}
END_TEST

START_TEST (test_request_domain) {
    struct request_parser p;
    // CONNECT google.com:443
    const uint8_t msg[] = {
        0x05, 0x01, 0x00, 0x03,
        10, 'g', 'o', 'o', 'g', 'l', 'e', '.', 'c', 'o', 'm',
        0x01, 0xBB,
    };

    bool errored = true;
    ck_assert_int_eq(request_done, parse_all(&p, msg, N(msg), &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(0x03, p.atyp);
    ck_assert_str_eq("google.com", p.address.fqdn);
    ck_assert_uint_eq(443, p.port);
}
END_TEST

START_TEST (test_request_domain_max_length) {
    struct request_parser p;
    // dominio de 255 caracteres: el maximo que entra en el byte de largo
    uint8_t msg[4 + 1 + 255 + 2];
    size_t  n = 0;
    msg[n++] = 0x05; msg[n++] = 0x01; msg[n++] = 0x00; msg[n++] = 0x03;
    msg[n++] = 255;
    for (int i = 0; i < 255; i++) {
        msg[n++] = 'a';
    }
    msg[n++] = 0x00; msg[n++] = 0x50;

    bool errored = true;
    ck_assert_int_eq(request_done, parse_all(&p, msg, n, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(255, strlen(p.address.fqdn));
    ck_assert_uint_eq(80, p.port);
}
END_TEST

START_TEST (test_request_byte_by_byte) {
    // simula un recv() que trae un solo byte por vez: el parser tiene que
    // acordarse de dónde quedo entre llamada y llamada
    struct request_parser p;
    request_parser_init(&p);
    const uint8_t msg[] = { 0x05, 0x01, 0x00, 0x01, 10, 0, 0, 7, 0x00, 0x16 };

    uint8_t raw[4];
    buffer b;
    buffer_init(&b, N(raw), raw);

    bool errored = true;
    for (size_t i = 0; i < N(msg); i++) {
        // antes del ultimo byte no tiene que haber terminado
        ck_assert(!request_is_done(p.state, NULL));
        buffer_write(&b, msg[i]);
        request_consume(&b, &p, &errored);
        buffer_compact(&b);
    }
    ck_assert_int_eq(request_done, p.state);
    ck_assert(!errored);
    ck_assert_uint_eq(10, p.address.ipv4[0]);
    ck_assert_uint_eq(7,  p.address.ipv4[3]);
    ck_assert_uint_eq(22, p.port);
}
END_TEST

START_TEST (test_request_bad_version) {
    struct request_parser p;
    const uint8_t msg[] = { 0x04, 0x01, 0x00, 0x01 };

    bool errored = false;
    ck_assert_int_eq(request_error_unsupported_version,
                     parse_all(&p, msg, N(msg), &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_request_unsupported_command) {
    struct request_parser p;
    // CMD = 0x02 (BIND)
    const uint8_t msg[] = { 0x05, 0x02, 0x00, 0x01 };

    bool errored = false;
    ck_assert_int_eq(request_error_unsupported_command,
                     parse_all(&p, msg, N(msg), &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_request_unsupported_atyp) {
    struct request_parser p;
    // ATYP = 0x02 no existe
    const uint8_t msg[] = { 0x05, 0x01, 0x00, 0x02 };

    bool errored = false;
    ck_assert_int_eq(request_error_unsupported_address_type,
                     parse_all(&p, msg, N(msg), &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_request_empty_domain) {
    struct request_parser p;
    const uint8_t msg[] = { 0x05, 0x01, 0x00, 0x03, 0x00 };

    bool errored = false;
    ck_assert_int_eq(request_error_unsupported_address_type,
                     parse_all(&p, msg, N(msg), &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_request_extra_bytes_are_left) {
    // si el cliente manda datos despues del request, no hay que comerselos
    struct request_parser p;
    request_parser_init(&p);
    const uint8_t msg[] = {
        0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x50,
        'G', 'E', 'T',
    };

    uint8_t raw[32];
    buffer b;
    buffer_init(&b, N(raw), raw);
    fill(&b, msg, N(msg));

    bool errored = true;
    ck_assert_int_eq(request_done, request_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq('G', buffer_read(&b));
    ck_assert_uint_eq('E', buffer_read(&b));
    ck_assert_uint_eq('T', buffer_read(&b));
    ck_assert(!buffer_can_read(&b));
}
END_TEST

START_TEST (test_request_marshall) {
    uint8_t raw[16];
    buffer b;
    buffer_init(&b, N(raw), raw);

    ck_assert_int_eq(10, request_marshall(&b, REQUEST_REPLY_CONNECTION_REFUSED, NULL));
    const uint8_t expected[] = { 0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    for (size_t i = 0; i < N(expected); i++) {
        ck_assert_uint_eq(expected[i], buffer_read(&b));
    }

    // sin lugar suficiente: error y no escribe nada
    uint8_t small[5];
    buffer s;
    buffer_init(&s, N(small), small);
    ck_assert_int_eq(-1, request_marshall(&s, REQUEST_REPLY_SUCCEEDED, NULL));
    ck_assert(!buffer_can_read(&s));
}
END_TEST

START_TEST (test_request_marshall_bnd_ipv4) {
    uint8_t raw[32];
    buffer b;
    buffer_init(&b, N(raw), raw);

    struct sockaddr_in in = { 0 };
    in.sin_family      = AF_INET;
    in.sin_port        = htons(0x1234);
    in.sin_addr.s_addr = htonl(0x0a000102);   // 10.0.1.2
    ck_assert_int_eq(10, request_marshall(&b, REQUEST_REPLY_SUCCEEDED,
                                          (struct sockaddr *) &in));
    const uint8_t expected[] = { 0x05, 0x00, 0x00, 0x01, 10, 0, 1, 2, 0x12, 0x34 };
    for (size_t i = 0; i < N(expected); i++) {
        ck_assert_uint_eq(expected[i], buffer_read(&b));
    }
    ck_assert(!buffer_can_read(&b));
}
END_TEST

START_TEST (test_request_marshall_bnd_ipv6) {
    uint8_t raw[32];
    buffer b;
    buffer_init(&b, N(raw), raw);

    struct sockaddr_in6 in6 = { 0 };
    in6.sin6_family = AF_INET6;
    in6.sin6_port   = htons(443);
    in6.sin6_addr   = in6addr_loopback;        // ::1
    ck_assert_int_eq(22, request_marshall(&b, REQUEST_REPLY_SUCCEEDED,
                                          (struct sockaddr *) &in6));
    ck_assert_uint_eq(0x05, buffer_read(&b));
    ck_assert_uint_eq(0x00, buffer_read(&b));
    ck_assert_uint_eq(0x00, buffer_read(&b));
    ck_assert_uint_eq(0x04, buffer_read(&b));
    for (int i = 0; i < 15; i++) {
        ck_assert_uint_eq(0, buffer_read(&b));
    }
    ck_assert_uint_eq(1, buffer_read(&b));
    ck_assert_uint_eq(0x01, buffer_read(&b));   // 443 = 0x01bb
    ck_assert_uint_eq(0xbb, buffer_read(&b));
    ck_assert(!buffer_can_read(&b));

    // 21 bytes no alcanzan para la respuesta IPv6
    uint8_t small[21];
    buffer s;
    buffer_init(&s, N(small), small);
    ck_assert_int_eq(-1, request_marshall(&s, REQUEST_REPLY_SUCCEEDED,
                                          (struct sockaddr *) &in6));
    ck_assert(!buffer_can_read(&s));
}
END_TEST

static Suite *
suite(void) {
    Suite *s  = suite_create("request");
    TCase *tc = tcase_create("request");
       
    tcase_add_test(tc, test_request_marshall);
    tcase_add_test(tc, test_request_marshall_bnd_ipv4);
    tcase_add_test(tc, test_request_marshall_bnd_ipv6);
    tcase_add_test(tc, test_request_ipv4);
    tcase_add_test(tc, test_request_ipv6);
    tcase_add_test(tc, test_request_domain);
    tcase_add_test(tc, test_request_domain_max_length);
    tcase_add_test(tc, test_request_byte_by_byte);
    tcase_add_test(tc, test_request_bad_version);
    tcase_add_test(tc, test_request_unsupported_command);
    tcase_add_test(tc, test_request_unsupported_atyp);
    tcase_add_test(tc, test_request_empty_domain);
    tcase_add_test(tc, test_request_extra_bytes_are_left);
    suite_add_tcase(s, tc);

    return s;
}

int
main(void) {
    SRunner *sr = srunner_create(suite());

    srunner_run_all(sr, CK_NORMAL);
    const int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
