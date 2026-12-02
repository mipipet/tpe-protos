#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <check.h>

// buffer chico para que los tests puedan llenarlo con pocas líneas
#define ACCESSLOG_BUFFER_SIZE 512

// así se pueden probar las funciones internas
#include "accesslog.c"

/** 2023-11-14T22:13:20Z */
#define WHEN 1700000000

static struct access_record
sample(void) {
    struct access_record r = {
        .when      = WHEN,
        .user      = "ana",
        .client    = "192.168.1.5:50000",
        .dest      = "example.com",
        .dest_port = 443,
        .reply     = 0,
    };
    return r;
}

static unsigned
count_char(const char *s, const char c) {
    unsigned n = 0;
    for (; *s != '\0'; s++) {
        n += (*s == c);
    }
    return n;
}

////////////////////////////////////////////////////////////////////////////
// formato
////////////////////////////////////////////////////////////////////////////

START_TEST (test_accesslog_format) {
    const struct access_record r = sample();
    char buf[ACCESSLOG_LINE_MAX];
    const char expected[] =
        "2023-11-14T22:13:20Z\tana\t192.168.1.5:50000\texample.com\t443\t0\n";

    ck_assert_int_eq((int) strlen(expected),
                     accesslog_format(buf, sizeof(buf), &r));
    ck_assert_str_eq(expected, buf);
}
END_TEST

START_TEST (test_accesslog_ipv6_and_error_code) {
    struct access_record r = sample();
    r.dest      = "2001:db8::1";
    r.dest_port = 80;
    r.reply     = 5;   // connection refused

    char buf[ACCESSLOG_LINE_MAX];
    ck_assert_int_ge(accesslog_format(buf, sizeof(buf), &r), 0);
    ck_assert_str_eq(
        "2023-11-14T22:13:20Z\tana\t192.168.1.5:50000\t2001:db8::1\t80\t5\n",
        buf);
}
END_TEST

START_TEST (test_accesslog_missing_fields) {
    struct access_record r = sample();
    r.user = NULL;
    r.dest = NULL;

    char buf[ACCESSLOG_LINE_MAX];
    ck_assert_int_ge(accesslog_format(buf, sizeof(buf), &r), 0);
    ck_assert_str_eq(
        "2023-11-14T22:13:20Z\t-\t192.168.1.5:50000\t-\t443\t0\n", buf);
}
END_TEST

START_TEST (test_accesslog_escapes_forgery) {
    struct access_record r = sample();
    // un usuario que intenta cerrar la línea y escribir otra falsa
    r.user = "x\n2023-01-01T00:00:00Z\troot\t1.1.1.1:1\tbank.com\t443\t0";

    char buf[ACCESSLOG_LINE_MAX];
    ck_assert_int_ge(accesslog_format(buf, sizeof(buf), &r), 0);

    // una sola línea y seis campos (5 tabuladores + el '\n' final)
    ck_assert_uint_eq(1, count_char(buf, '\n'));
    ck_assert_uint_eq(5, count_char(buf, '\t'));
    ck_assert(strstr(buf, "x\\x0a2023-01-01T00:00:00Z\\x09root") != NULL);
}
END_TEST

START_TEST (test_accesslog_escapes_backslash_and_delete) {
    struct access_record r = sample();
    r.dest = "a\\b\x7f";

    char buf[ACCESSLOG_LINE_MAX];
    ck_assert_int_ge(accesslog_format(buf, sizeof(buf), &r), 0);
    ck_assert(strstr(buf, "\ta\\\\b\\x7f\t") != NULL);
}
END_TEST

START_TEST (test_accesslog_max_fields_fit) {
    // el peor caso: usuario y destino de 255 bytes, todos escapados
    char user[256];
    char dest[256];
    memset(user, '\n', 255);
    memset(dest, '\n', 255);
    user[255] = '\0';
    dest[255] = '\0';

    struct access_record r = sample();
    r.user = user;
    r.dest = dest;

    char buf[ACCESSLOG_LINE_MAX];
    ck_assert_int_gt(accesslog_format(buf, sizeof(buf), &r), 0);
    ck_assert_uint_eq(1, count_char(buf, '\n'));
}
END_TEST

START_TEST (test_accesslog_buffer_too_small) {
    const struct access_record r = sample();
    char buf[16];
    ck_assert_int_eq(-1, accesslog_format(buf, sizeof(buf), &r));

    char exact[ACCESSLOG_LINE_MAX];
    const int need = accesslog_format(exact, sizeof(exact), &r);
    // justo: la línea + el '\0'
    ck_assert_int_eq(need, accesslog_format(exact, (size_t) need + 1, &r));
    // un byte menos ya no entra
    ck_assert_int_eq(-1, accesslog_format(exact, (size_t) need, &r));
}
END_TEST

START_TEST (test_accesslog_format_invalid_args) {
    const struct access_record r = sample();
    char buf[ACCESSLOG_LINE_MAX];
    ck_assert_int_eq(-1, accesslog_format(NULL, sizeof(buf), &r));
    ck_assert_int_eq(-1, accesslog_format(buf, 0, &r));
    ck_assert_int_eq(-1, accesslog_format(buf, sizeof(buf), NULL));
}
END_TEST

////////////////////////////////////////////////////////////////////////////
// escritura por el selector
////////////////////////////////////////////////////////////////////////////

/**
 * prepara un selector y un pipe: fds[1] es el destino del log y fds[0] se
 * lee sin bloquear para ver qué llegó.
 */
static fd_selector
setup(int fds[2]) {
    const struct selector_init conf = {
        .signal         = SIGUSR1,
        .select_timeout = { .tv_sec = 0, .tv_nsec = 50 * 1000 * 1000 },
    };
    ck_assert_int_eq(SELECTOR_SUCCESS, selector_init(&conf));
    fd_selector s = selector_new(1024);
    ck_assert_ptr_nonnull(s);

    ck_assert_int_eq(0, pipe(fds));
    const int flags = fcntl(fds[0], F_GETFL, 0);
    ck_assert_int_eq(0, fcntl(fds[0], F_SETFL, flags | O_NONBLOCK));
    return s;
}

/** itera el selector y lee del pipe hasta juntar `want' bytes */
static size_t
drain(fd_selector s, const int rfd, char *out, const size_t cap,
      const size_t want) {
    size_t len = 0;
    for (int i = 0; i < 100 && len < want; i++) {
        ck_assert_int_eq(SELECTOR_SUCCESS, selector_select(s));
        ssize_t n;
        while ((n = read(rfd, out + len, cap - len)) > 0) {
            len += (size_t) n;
        }
    }
    return len;
}

/** escribe en `out' la línea número `i' (usuario "uNN") */
static size_t
line_for(char *out, const size_t cap, const unsigned i) {
    char name[8];
    snprintf(name, sizeof(name), "u%02u", i);
    struct access_record r = sample();
    r.user = name;
    const int n = accesslog_format(out, cap, &r);
    ck_assert_int_gt(n, 0);
    return (size_t) n;
}

START_TEST (test_accesslog_flushes_through_selector) {
    int fds[2];
    fd_selector s = setup(fds);
    struct accesslog log;
    ck_assert_int_eq(0, accesslog_init(&log, s, fds[1]));
    ck_assert(!log.want_write);

    const struct access_record r = sample();
    ck_assert_int_eq(0, accesslog_write(&log, &r));
    ck_assert(log.want_write);

    // encolar no escribe: eso lo hace el selector
    char got[ACCESSLOG_LINE_MAX];
    ck_assert_int_eq(-1, read(fds[0], got, sizeof(got)));
    ck_assert_int_eq(EAGAIN, errno);

    char expected[ACCESSLOG_LINE_MAX];
    const int want = accesslog_format(expected, sizeof(expected), &r);
    ck_assert_uint_eq((size_t) want,
                      drain(s, fds[0], got, sizeof(got), (size_t) want));
    ck_assert_int_eq(0, memcmp(expected, got, (size_t) want));

    // ya no hay nada pendiente: se quitó el interés
    ck_assert(!log.want_write);
    ck_assert_uint_eq(0, accesslog_lost(&log));

    // y vuelve a pedir interés con la próxima línea
    ck_assert_int_eq(0, accesslog_write(&log, &r));
    ck_assert(log.want_write);

    selector_destroy(s);
}
END_TEST

START_TEST (test_accesslog_full_drops_whole_lines) {
    int fds[2];
    fd_selector s = setup(fds);
    struct accesslog log;
    ck_assert_int_eq(0, accesslog_init(&log, s, fds[1]));

    char name[8];
    struct access_record r = sample();
    r.user = name;

    // sin pasar por el selector el buffer se llena: se acepta hasta ahí
    char expected[1024];
    size_t exp_len = 0;
    unsigned accepted = 0;
    for (unsigned i = 0; i < 100; i++) {
        snprintf(name, sizeof(name), "u%02u", i);
        if (accesslog_write(&log, &r) != 0) {
            break;
        }
        exp_len += line_for(expected + exp_len, sizeof(expected) - exp_len, i);
        accepted++;
    }
    ck_assert_uint_gt(accepted, 1);
    ck_assert_uint_lt(accepted, 100);
    ck_assert_uint_eq(1, accesslog_lost(&log));

    // llega exactamente lo aceptado, en orden y sin líneas cortadas
    char got[1024];
    ck_assert_uint_eq(exp_len, drain(s, fds[0], got, sizeof(got), exp_len));
    ck_assert_int_eq(0, memcmp(expected, got, exp_len));
    ck_assert(!log.want_write);

    selector_destroy(s);
}
END_TEST

START_TEST (test_accesslog_reuses_space_after_partial_write) {
    int fds[2];
    fd_selector s = setup(fds);
    struct accesslog log;
    ck_assert_int_eq(0, accesslog_init(&log, s, fds[1]));

    char name[8];
    struct access_record r = sample();
    r.user = name;

    unsigned accepted = 0;
    for (unsigned i = 0; i < 100; i++) {
        snprintf(name, sizeof(name), "u%02u", i);
        if (accesslog_write(&log, &r) != 0) {
            break;
        }
        accepted++;
    }
    ck_assert_uint_eq(1, accesslog_lost(&log));

    // simulamos que se alcanzó a escribir la primera línea: queda lugar
    // adelante, pero sólo se puede usar compactando
    char tmp[ACCESSLOG_LINE_MAX];
    buffer_read_adv(&log.wb, (size_t) line_for(tmp, sizeof(tmp), 0));

    snprintf(name, sizeof(name), "u%02u", accepted);
    ck_assert_int_eq(0, accesslog_write(&log, &r));

    // llegan, en orden, de la segunda a la última
    char expected[1024];
    size_t exp_len = 0;
    for (unsigned i = 1; i <= accepted; i++) {
        exp_len += line_for(expected + exp_len, sizeof(expected) - exp_len, i);
    }
    char got[1024];
    ck_assert_uint_eq(exp_len, drain(s, fds[0], got, sizeof(got), exp_len));
    ck_assert_int_eq(0, memcmp(expected, got, exp_len));

    selector_destroy(s);
}
END_TEST

START_TEST (test_accesslog_write_error_is_not_fatal) {
    // sin esto, escribir en un pipe cerrado mata al proceso con SIGPIPE
    signal(SIGPIPE, SIG_IGN);

    int fds[2];
    fd_selector s = setup(fds);
    struct accesslog log;
    ck_assert_int_eq(0, accesslog_init(&log, s, fds[1]));

    close(fds[0]);   // nadie va a leer
    const struct access_record r = sample();
    ck_assert_int_eq(0, accesslog_write(&log, &r));
    ck_assert_int_eq(SELECTOR_SUCCESS, selector_select(s));

    // se perdió la línea, pero el log sigue andando
    ck_assert_uint_eq(1, accesslog_lost(&log));
    ck_assert(!log.want_write);
    ck_assert(!buffer_can_read(&log.wb));
    ck_assert_int_eq(0, accesslog_write(&log, &r));

    selector_destroy(s);
}
END_TEST

START_TEST (test_accesslog_init_and_write_invalid_args) {
    int fds[2];
    fd_selector s = setup(fds);
    struct accesslog log;

    ck_assert_int_eq(-1, accesslog_init(NULL, s,    fds[1]));
    ck_assert_int_eq(-1, accesslog_init(&log, NULL, fds[1]));
    ck_assert_int_eq(-1, accesslog_init(&log, s,    -1));

    const struct access_record r = sample();
    ck_assert_int_eq(-1, accesslog_write(NULL, &r));

    // un registro que no se puede formatear cuenta como línea perdida
    ck_assert_int_eq(0, accesslog_init(&log, s, fds[1]));
    ck_assert_int_eq(-1, accesslog_write(&log, NULL));
    ck_assert_uint_eq(1, accesslog_lost(&log));

    selector_destroy(s);
}
END_TEST

START_TEST (test_accesslog_init_sets_nonblocking_and_keeps_flags) {
    int fds[2];
    fd_selector s = setup(fds);

    const int before = fcntl(fds[1], F_GETFL, 0);
    ck_assert_int_eq(0, before & O_NONBLOCK);

    struct accesslog log;
    ck_assert_int_eq(0, accesslog_init(&log, s, fds[1]));

    const int after = fcntl(fds[1], F_GETFL, 0);
    ck_assert_int_ne(0, after & O_NONBLOCK);
    // lo que ya tenía sigue igual
    ck_assert_int_eq(before, after & ~O_NONBLOCK);

    selector_destroy(s);
}
END_TEST

static Suite *
suite(void) {
    Suite *s  = suite_create("accesslog");
    TCase *tc = tcase_create("accesslog");

    tcase_add_test(tc, test_accesslog_format);
    tcase_add_test(tc, test_accesslog_ipv6_and_error_code);
    tcase_add_test(tc, test_accesslog_missing_fields);
    tcase_add_test(tc, test_accesslog_escapes_forgery);
    tcase_add_test(tc, test_accesslog_escapes_backslash_and_delete);
    tcase_add_test(tc, test_accesslog_max_fields_fit);
    tcase_add_test(tc, test_accesslog_buffer_too_small);
    tcase_add_test(tc, test_accesslog_format_invalid_args);
    tcase_add_test(tc, test_accesslog_flushes_through_selector);
    tcase_add_test(tc, test_accesslog_full_drops_whole_lines);
    tcase_add_test(tc, test_accesslog_reuses_space_after_partial_write);
    tcase_add_test(tc, test_accesslog_write_error_is_not_fatal);
    tcase_add_test(tc, test_accesslog_init_and_write_invalid_args);
    tcase_add_test(tc, test_accesslog_init_sets_nonblocking_and_keeps_flags);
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
