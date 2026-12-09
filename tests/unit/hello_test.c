#include <stdlib.h>
#include <check.h>

// así se pueden probar las funciones internas
#include "hello.c"

#define N(x) (sizeof(x)/sizeof((x)[0]))

/** métodos que el callback fue viendo */
struct seen {
    uint8_t  methods[255];
    unsigned n;
};

static void
on_method(struct hello_parser *p, const uint8_t method) {
    struct seen *s = p->data;
    if (s->n < N(s->methods)) {
        s->methods[s->n++] = method;
    }
}

static void
fill(buffer *b, const uint8_t *bytes, const size_t n) {
    for (size_t i = 0; i < n; i++) {
        buffer_write(b, bytes[i]);
    }
}

START_TEST (test_hello_complete) {
    struct seen seen = {0};
    struct hello_parser p = {
        .on_authentication_method = on_method,
        .data                     = &seen,
    };
    hello_parser_init(&p);
    // init no tiene que pisar lo que asignó el usuario
    ck_assert_ptr_eq(&seen, p.data);
    ck_assert(on_method == p.on_authentication_method);

    uint8_t raw[16];
    buffer b;
    buffer_init(&b, N(raw), raw);
    const uint8_t msg[] = { 0x05, 0x02, 0x00, 0x02 };
    fill(&b, msg, N(msg));

    bool errored = true;
    ck_assert_int_eq(hello_done, hello_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(2,    seen.n);
    ck_assert_uint_eq(0x00, seen.methods[0]);
    ck_assert_uint_eq(0x02, seen.methods[1]);
    ck_assert(!buffer_can_read(&b));
}
END_TEST

START_TEST (test_hello_byte_by_byte) {
    struct seen seen = {0};
    struct hello_parser p = {
        .on_authentication_method = on_method,
        .data                     = &seen,
    };
    hello_parser_init(&p);

    uint8_t raw[16];
    buffer b;
    buffer_init(&b, N(raw), raw);
    const uint8_t msg[] = { 0x05, 0x02, 0x00, 0x02 };

    bool errored = false;
    for (size_t i = 0; i < N(msg); i++) {
        // antes del último byte el mensaje no está completo
        ck_assert(!hello_is_done(p.state, NULL));
        fill(&b, msg + i, 1);
        hello_consume(&b, &p, &errored);
        ck_assert(!errored);
    }
    ck_assert_int_eq(hello_done, p.state);
    ck_assert_uint_eq(2, seen.n);
}
END_TEST

START_TEST (test_hello_zero_methods) {
    struct seen seen = {0};
    struct hello_parser p = {
        .on_authentication_method = on_method,
        .data                     = &seen,
    };
    hello_parser_init(&p);

    uint8_t raw[16];
    buffer b;
    buffer_init(&b, N(raw), raw);
    const uint8_t msg[] = { 0x05, 0x00 };
    fill(&b, msg, N(msg));

    bool errored = true;
    ck_assert_int_eq(hello_done, hello_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(0, seen.n);
}
END_TEST

START_TEST (test_hello_bad_version) {
    struct seen seen = {0};
    struct hello_parser p = {
        .on_authentication_method = on_method,
        .data                     = &seen,
    };
    hello_parser_init(&p);

    uint8_t raw[16];
    buffer b;
    buffer_init(&b, N(raw), raw);
    const uint8_t msg[] = { 0x04, 0x01, 0x00 };
    fill(&b, msg, N(msg));

    bool errored = false;
    const enum hello_state st = hello_consume(&b, &p, &errored);
    ck_assert(errored);
    ck_assert(hello_is_done(st, NULL));
    ck_assert_uint_eq(0, seen.n);
}
END_TEST

START_TEST (test_hello_extra_bytes_are_left) {
    struct seen seen = {0};
    struct hello_parser p = {
        .on_authentication_method = on_method,
        .data                     = &seen,
    };
    hello_parser_init(&p);

    uint8_t raw[16];
    buffer b;
    buffer_init(&b, N(raw), raw);
    // HELLO completo + 2 bytes que pertenecen al mensaje siguiente
    const uint8_t msg[] = { 0x05, 0x01, 0x00, 0xAA, 0xBB };
    fill(&b, msg, N(msg));

    bool errored = true;
    ck_assert_int_eq(hello_done, hello_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(0xAA, buffer_read(&b));
    ck_assert_uint_eq(0xBB, buffer_read(&b));
    ck_assert(!buffer_can_read(&b));

    // llamar de nuevo una vez terminado no consume nada
    fill(&b, msg + 3, 1);
    hello_consume(&b, &p, NULL);
    ck_assert(buffer_can_read(&b));
}
END_TEST

START_TEST (test_hello_marshall) {
    uint8_t raw[2];
    buffer b;
    buffer_init(&b, N(raw), raw);

    ck_assert_int_eq(2, hello_marshall(&b, SOCKS_HELLO_USERNAME_PASSWORD));
    ck_assert_uint_eq(0x05, buffer_read(&b));
    ck_assert_uint_eq(0x02, buffer_read(&b));

    // sin lugar: error y no escribe nada
    uint8_t small[1];
    buffer s;
    buffer_init(&s, N(small), small);
    ck_assert_int_eq(-1, hello_marshall(&s, 0x00));
    ck_assert(!buffer_can_read(&s));
}
END_TEST

static Suite *
suite(void) {
    Suite *s  = suite_create("hello");
    TCase *tc = tcase_create("hello");

    tcase_add_test(tc, test_hello_complete);
    tcase_add_test(tc, test_hello_byte_by_byte);
    tcase_add_test(tc, test_hello_zero_methods);
    tcase_add_test(tc, test_hello_bad_version);
    tcase_add_test(tc, test_hello_extra_bytes_are_left);
    tcase_add_test(tc, test_hello_marshall);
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
