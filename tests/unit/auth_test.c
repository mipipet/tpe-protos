#include <stdlib.h>
#include <string.h>
#include <check.h>

// así se pueden probar las funciones internas
#include "auth.c"

#define N(x) (sizeof(x)/sizeof((x)[0]))

static void
fill(buffer *b, const uint8_t *bytes, const size_t n) {
    for (size_t i = 0; i < n; i++) {
        buffer_write(b, bytes[i]);
    }
}

START_TEST (test_auth_complete) {
    struct auth_parser p;
    auth_parser_init(&p);

    uint8_t raw[32];
    buffer b;
    buffer_init(&b, N(raw), raw);
    const uint8_t msg[] = {
        0x01,
        0x04, 'u', 's', 'e', 'r',
        0x04, 'p', 'a', 's', 's',
    };
    fill(&b, msg, N(msg));

    bool errored = true;
    ck_assert_int_eq(auth_done, auth_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_str_eq("user", p.username);
    ck_assert_str_eq("pass", p.password);
    ck_assert(!buffer_can_read(&b));
}
END_TEST

START_TEST (test_auth_byte_by_byte) {
    struct auth_parser p;
    auth_parser_init(&p);

    uint8_t raw[32];
    buffer b;
    buffer_init(&b, N(raw), raw);
    const uint8_t msg[] = {
        0x01,
        0x02, 'a', 'b',
        0x03, 'x', 'y', 'z',
    };

    bool errored = false;
    for (size_t i = 0; i < N(msg); i++) {
        // antes del último byte el mensaje no está completo
        ck_assert(!auth_is_done(p.state, NULL));
        fill(&b, msg + i, 1);
        auth_consume(&b, &p, &errored);
        ck_assert(!errored);
    }
    ck_assert_int_eq(auth_done, p.state);
    ck_assert_str_eq("ab",  p.username);
    ck_assert_str_eq("xyz", p.password);
}
END_TEST

START_TEST (test_auth_max_length) {
    uint8_t raw[600];
    buffer b;
    buffer_init(&b, N(raw), raw);

    buffer_write(&b, AUTH_VERSION);
    buffer_write(&b, AUTH_FIELD_MAX);
    for (int i = 0; i < AUTH_FIELD_MAX; i++) {
        buffer_write(&b, 'a');
    }
    buffer_write(&b, AUTH_FIELD_MAX);
    for (int i = 0; i < AUTH_FIELD_MAX; i++) {
        buffer_write(&b, 'b');
    }

    struct auth_parser p;
    auth_parser_init(&p);
    bool errored = true;
    ck_assert_int_eq(auth_done, auth_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(AUTH_FIELD_MAX, strlen(p.username));
    ck_assert_uint_eq(AUTH_FIELD_MAX, strlen(p.password));
    ck_assert_int_eq('a', p.username[AUTH_FIELD_MAX - 1]);
    ck_assert_int_eq('b', p.password[AUTH_FIELD_MAX - 1]);
}
END_TEST

START_TEST (test_auth_empty_fields) {
    struct auth_parser p;
    auth_parser_init(&p);

    uint8_t raw[16];
    buffer b;
    buffer_init(&b, N(raw), raw);
    // ULEN = 0 y PLEN = 0
    const uint8_t msg[] = { 0x01, 0x00, 0x00 };
    fill(&b, msg, N(msg));

    bool errored = true;
    ck_assert_int_eq(auth_done, auth_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_str_eq("", p.username);
    ck_assert_str_eq("", p.password);
}
END_TEST

START_TEST (test_auth_bad_version) {
    struct auth_parser p;
    auth_parser_init(&p);

    uint8_t raw[16];
    buffer b;
    buffer_init(&b, N(raw), raw);
    const uint8_t msg[] = { 0x05, 0x01, 'a', 0x01, 'b' };
    fill(&b, msg, N(msg));

    bool errored = false;
    const enum auth_state st = auth_consume(&b, &p, &errored);
    ck_assert_int_eq(auth_error_unsupported_version, st);
    ck_assert(errored);
    ck_assert(auth_is_done(st, NULL));
}
END_TEST

START_TEST (test_auth_nul_in_username) {
    struct auth_parser p;
    auth_parser_init(&p);

    uint8_t raw[16];
    buffer b;
    buffer_init(&b, N(raw), raw);
    // "ad\0m": con strcmp parecería el usuario "ad"
    const uint8_t msg[] = { 0x01, 0x04, 'a', 'd', 0x00, 'm', 0x01, 'p' };
    fill(&b, msg, N(msg));

    bool errored = false;
    ck_assert_int_eq(auth_error_invalid_character,
                     auth_consume(&b, &p, &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_auth_nul_in_password) {
    struct auth_parser p;
    auth_parser_init(&p);

    uint8_t raw[16];
    buffer b;
    buffer_init(&b, N(raw), raw);
    const uint8_t msg[] = { 0x01, 0x01, 'a', 0x02, 'p', 0x00 };
    fill(&b, msg, N(msg));

    bool errored = false;
    ck_assert_int_eq(auth_error_invalid_character,
                     auth_consume(&b, &p, &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_auth_extra_bytes_are_left) {
    struct auth_parser p;
    auth_parser_init(&p);

    uint8_t raw[16];
    buffer b;
    buffer_init(&b, N(raw), raw);
    // mensaje completo + 2 bytes del mensaje siguiente
    const uint8_t msg[] = { 0x01, 0x01, 'a', 0x01, 'b', 0xAA, 0xBB };
    fill(&b, msg, N(msg));

    bool errored = true;
    ck_assert_int_eq(auth_done, auth_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(0xAA, buffer_read(&b));
    ck_assert_uint_eq(0xBB, buffer_read(&b));
    ck_assert(!buffer_can_read(&b));

    // llamar de nuevo una vez terminado no consume nada
    fill(&b, msg + 5, 1);
    auth_consume(&b, &p, NULL);
    ck_assert(buffer_can_read(&b));
}
END_TEST

START_TEST (test_auth_marshall) {
    uint8_t raw[2];
    buffer b;
    buffer_init(&b, N(raw), raw);

    ck_assert_int_eq(2, auth_marshall(&b, AUTH_STATUS_FAILURE));
    ck_assert_uint_eq(0x01, buffer_read(&b));
    ck_assert_uint_eq(AUTH_STATUS_FAILURE, buffer_read(&b));

    // sin lugar: error y no escribe nada
    uint8_t small[1];
    buffer s;
    buffer_init(&s, N(small), small);
    ck_assert_int_eq(-1, auth_marshall(&s, AUTH_STATUS_SUCCESS));
    ck_assert(!buffer_can_read(&s));
}
END_TEST

static Suite *
suite(void) {
    Suite *s  = suite_create("auth");
    TCase *tc = tcase_create("auth");

    tcase_add_test(tc, test_auth_complete);
    tcase_add_test(tc, test_auth_byte_by_byte);
    tcase_add_test(tc, test_auth_max_length);
    tcase_add_test(tc, test_auth_empty_fields);
    tcase_add_test(tc, test_auth_bad_version);
    tcase_add_test(tc, test_auth_nul_in_username);
    tcase_add_test(tc, test_auth_nul_in_password);
    tcase_add_test(tc, test_auth_extra_bytes_are_left);
    tcase_add_test(tc, test_auth_marshall);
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
