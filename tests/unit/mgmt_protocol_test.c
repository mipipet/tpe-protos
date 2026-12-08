#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <check.h>

// así se pueden probar las funciones internas
#include "mgmt_protocol.c"

static uint8_t raw[MGMT_RESPONSE_MAX];
static buffer  out_b;
static char    response[MGMT_RESPONSE_MAX + 1];

static struct mgmt_session session;

/** config con un admin (root:toor) y un usuario (ana:1234) */
static void
setup(void) {
    struct socks5args args;
    memset(&args, 0, sizeof(args));
    args.users[0]  = (struct users) { .name = "ana",  .pass = "1234" };
    args.admins[0] = (struct users) { .name = "root", .pass = "toor" };
    ck_assert_int_eq(0, config_init(&args));
    metrics_init(time(NULL));
    mgmt_session_init(&session);
    buffer_init(&out_b, sizeof(raw), raw);
}

/** ejecuta `cmd' y devuelve la respuesta como string */
static const char *
run(const char *cmd) {
    char line[MGMT_LINE_MAX + 1];
    strncpy(line, cmd, sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';

    buffer_reset(&out_b);
    mgmt_execute(&session, line, &out_b);

    size_t   n;
    uint8_t *ptr = buffer_read_ptr(&out_b, &n);
    memcpy(response, ptr, n);
    response[n] = '\0';
    return response;
}

static void
login(void) {
    ck_assert_str_eq("+OK welcome root\r\n", run("AUTH root toor"));
}

/* ---------------------------------------------------------------------- */
/* lectura de líneas                                                       */

static enum mgmt_line_state
feed_str(struct mgmt_line_parser *p, const char *s, size_t n) {
    enum mgmt_line_state st = mgmt_line_reading;
    for(size_t i = 0; i < n; i++) {
        st = mgmt_line_feed(p, (uint8_t) s[i]);
    }
    return st;
}

START_TEST (test_line_crlf_and_lf) {
    struct mgmt_line_parser p;
    mgmt_line_init(&p);
    ck_assert_int_eq(mgmt_line_done, feed_str(&p, "STATS\r\n", 7));
    ck_assert_str_eq("STATS", p.line);

    mgmt_line_init(&p);
    ck_assert_int_eq(mgmt_line_done, feed_str(&p, "USERS\n", 6));
    ck_assert_str_eq("USERS", p.line);
}
END_TEST

START_TEST (test_line_byte_by_byte_from_buffer) {
    struct mgmt_line_parser p;
    mgmt_line_init(&p);
    uint8_t data[64];
    buffer  b;
    buffer_init(&b, sizeof(data), data);

    // la línea llega partida en varios recv()
    buffer_write(&b, 'Q');
    buffer_write(&b, 'U');
    ck_assert_int_eq(mgmt_line_reading, mgmt_line_consume(&b, &p));
    buffer_write(&b, 'I');
    buffer_write(&b, 'T');
    buffer_write(&b, '\r');
    ck_assert_int_eq(mgmt_line_reading, mgmt_line_consume(&b, &p));
    buffer_write(&b, '\n');
    ck_assert_int_eq(mgmt_line_done, mgmt_line_consume(&b, &p));
    ck_assert_str_eq("QUIT", p.line);
}
END_TEST

START_TEST (test_line_pipelining) {
    struct mgmt_line_parser p;
    mgmt_line_init(&p);
    uint8_t data[64];
    buffer  b;
    buffer_init(&b, sizeof(data), data);
    const char *two = "HELP\r\nQUIT\r\n";
    for(const char *c = two; *c; c++) {
        buffer_write(&b, (uint8_t) *c);
    }

    ck_assert_int_eq(mgmt_line_done, mgmt_line_consume(&b, &p));
    ck_assert_str_eq("HELP", p.line);
    ck_assert(buffer_can_read(&b));   // la segunda línea sigue ahí

    mgmt_line_init(&p);
    ck_assert_int_eq(mgmt_line_done, mgmt_line_consume(&b, &p));
    ck_assert_str_eq("QUIT", p.line);
}
END_TEST

START_TEST (test_line_too_long) {
    struct mgmt_line_parser p;
    mgmt_line_init(&p);

    // MGMT_LINE_MAX - 2 bytes + CRLF entra justo
    char ok[MGMT_LINE_MAX];
    memset(ok, 'a', sizeof(ok));
    feed_str(&p, ok, MGMT_LINE_MAX - 2);
    ck_assert_int_eq(mgmt_line_done, feed_str(&p, "\r\n", 2));
    ck_assert_uint_eq(MGMT_LINE_MAX - 2, strlen(p.line));

    // un byte más no
    mgmt_line_init(&p);
    feed_str(&p, ok, MGMT_LINE_MAX - 1);
    ck_assert_int_eq(mgmt_line_too_long, feed_str(&p, "\r\n", 2));

    // después de reiniciar, la línea siguiente se lee bien
    mgmt_line_init(&p);
    ck_assert_int_eq(mgmt_line_done, feed_str(&p, "QUIT\r\n", 6));
    ck_assert_str_eq("QUIT", p.line);
}
END_TEST

START_TEST (test_line_nul_is_invalid) {
    struct mgmt_line_parser p;
    mgmt_line_init(&p);
    ck_assert_int_eq(mgmt_line_invalid, feed_str(&p, "AUTH a\0b c\r\n", 12));
}
END_TEST

/* ---------------------------------------------------------------------- */
/* comandos                                                                */

START_TEST (test_greeting) {
    buffer_reset(&out_b);
    mgmt_greeting(&out_b);
    ck_assert_uint_eq('+', raw[0]);
}
END_TEST

START_TEST (test_requires_auth) {
    ck_assert_str_eq("-ERR authentication required\r\n", run("STATS"));
    ck_assert_str_eq("-ERR authentication required\r\n", run("USERS"));
    ck_assert_str_eq("-ERR authentication required\r\n",
                     run("ADDUSER x y"));
    ck_assert(!session.authenticated);
}
END_TEST

START_TEST (test_auth_ok_and_twice) {
    login();
    ck_assert(session.authenticated);
    ck_assert_str_eq("-ERR already authenticated\r\n", run("AUTH root toor"));
}
END_TEST

START_TEST (test_auth_proxy_user_is_not_admin) {
    ck_assert_str_eq("-ERR invalid credentials\r\n", run("AUTH ana 1234"));
    ck_assert(!session.authenticated);
}
END_TEST

START_TEST (test_auth_too_many_failures) {
    ck_assert_str_eq("-ERR invalid credentials\r\n", run("AUTH root x"));
    ck_assert_str_eq("-ERR invalid credentials\r\n", run("AUTH root y"));
    ck_assert(!session.closing);
    ck_assert_str_eq("-ERR invalid credentials, too many failures\r\n",
                     run("AUTH root z"));
    ck_assert(session.closing);
}
END_TEST

START_TEST (test_case_insensitive_and_spaces) {
    ck_assert_str_eq("+OK welcome root\r\n", run("  auth \t root   toor  "));
}
END_TEST

START_TEST (test_errors) {
    ck_assert_str_eq("-ERR empty command\r\n", run(""));
    ck_assert_str_eq("-ERR empty command\r\n", run("   "));
    ck_assert_str_eq("-ERR unknown command\r\n", run("FOO"));
    ck_assert_str_eq("-ERR wrong number of arguments, usage: "
                     "AUTH <user> <pass>\r\n", run("AUTH root"));
    ck_assert_str_eq("-ERR wrong number of arguments, usage: "
                     "AUTH <user> <pass>\r\n", run("AUTH a b c d e f"));
}
END_TEST

START_TEST (test_quit) {
    ck_assert_str_eq("+OK bye\r\n", run("QUIT"));
    ck_assert(session.closing);
}
END_TEST

START_TEST (test_users_add_del_passwd) {
    login();
    ck_assert_str_eq("+OK 1 users\r\nana\r\n.\r\n", run("USERS"));

    ck_assert_str_eq("+OK user added\r\n", run("ADDUSER beto abcd"));
    ck_assert_str_eq("-ERR user already exists\r\n", run("ADDUSER beto x"));
    ck_assert_str_eq("+OK 2 users\r\nana\r\nbeto\r\n.\r\n", run("USERS"));
    ck_assert(userdb_check(config_users(), "beto", "abcd"));

    ck_assert_str_eq("+OK password changed\r\n", run("PASSWD beto nueva"));
    ck_assert(!userdb_check(config_users(), "beto", "abcd"));
    ck_assert(userdb_check(config_users(), "beto", "nueva"));
    ck_assert_str_eq("-ERR no such user\r\n", run("PASSWD zoe x"));

    ck_assert_str_eq("+OK user deleted\r\n", run("DELUSER ana"));
    ck_assert_str_eq("-ERR no such user\r\n", run("DELUSER ana"));
    ck_assert_str_eq("+OK 1 users\r\nbeto\r\n.\r\n", run("USERS"));
}
END_TEST

START_TEST (test_passwd_invalid_keeps_user) {
    login();
    char cmd[MGMT_LINE_MAX];
    char pass[300];
    memset(pass, 'p', sizeof(pass) - 1);
    pass[sizeof(pass) - 1] = '\0';
    snprintf(cmd, sizeof(cmd), "PASSWD ana %s", pass);

    ck_assert_str_eq("-ERR invalid password\r\n", run(cmd));
    ck_assert(userdb_check(config_users(), "ana", "1234"));
}
END_TEST

START_TEST (test_users_dot_stuffing) {
    login();
    run("ADDUSER .hidden x");
    ck_assert_str_eq("+OK 2 users\r\nana\r\n..hidden\r\n.\r\n", run("USERS"));
}
END_TEST

START_TEST (test_users_full_database_fits) {
    login();
    char name[USERDB_FIELD_MAX + 1];
    memset(name, 'u', sizeof(name) - 1);
    name[sizeof(name) - 1] = '\0';

    // llenamos la base con nombres de largo máximo
    userdb_init(config_users());
    for(unsigned i = 0; i < USERDB_MAX_USERS; i++) {
        snprintf(name, 4, "%03u", i);
        name[3] = 'u';
        ck_assert_int_eq(USERDB_OK, userdb_add(config_users(), name, "x"));
    }
    run("USERS");
    // termina con el terminador: no se truncó
    const size_t n = strlen(response);
    ck_assert_str_eq("\r\n.\r\n", response + n - 5);
}
END_TEST

START_TEST (test_stats) {
    login();
    metrics_connection_opened();
    metrics_connection_opened();
    metrics_connection_closed();
    metrics_add_upload(100);
    metrics_add_download(50);
    metrics_reply(0x05);

    const char *r = run("STATS");
    ck_assert(strncmp(r, "+OK", 3) == 0);
    ck_assert_ptr_nonnull(strstr(r, "\r\nhistoric_connections 2\r\n"));
    ck_assert_ptr_nonnull(strstr(r, "\r\ncurrent_connections 1\r\n"));
    ck_assert_ptr_nonnull(strstr(r, "\r\nmax_concurrent_connections 2\r\n"));
    ck_assert_ptr_nonnull(strstr(r, "\r\nbytes_upload 100\r\n"));
    ck_assert_ptr_nonnull(strstr(r, "\r\nbytes_download 50\r\n"));
    ck_assert_ptr_nonnull(strstr(r, "\r\nbytes_total 150\r\n"));
    ck_assert_ptr_nonnull(strstr(r, "\r\nreplies_connection_refused 1\r\n"));
    ck_assert_ptr_nonnull(strstr(r, "\r\nusers 1\r\n"));
    const size_t n = strlen(r);
    ck_assert_str_eq("\r\n.\r\n", r + n - 5);
}
END_TEST

START_TEST (test_config_and_set) {
    login();
    config_set_connect_timeout(CONFIG_CONNECT_TIMEOUT_DEFAULT);
    ck_assert_str_eq("+OK settings follow\r\nconnect_timeout 10\r\n.\r\n",
                     run("CONFIG"));
    ck_assert_str_eq("+OK connect_timeout set to 3\r\n",
                     run("SET connect_timeout 3"));
    ck_assert_uint_eq(3, config_connect_timeout());
    ck_assert_str_eq("+OK connect_timeout set to 5\r\n",
                     run("set CONNECT_TIMEOUT 5"));

    ck_assert(strncmp(run("SET connect_timeout 0"), "-ERR invalid value", 18) == 0);
    ck_assert(strncmp(run("SET connect_timeout 301"), "-ERR invalid value", 18) == 0);
    ck_assert(strncmp(run("SET connect_timeout -1"), "-ERR invalid value", 18) == 0);
    ck_assert(strncmp(run("SET connect_timeout 9x"), "-ERR invalid value", 18) == 0);
    ck_assert_uint_eq(5, config_connect_timeout());   // no cambió
    ck_assert_str_eq("-ERR unknown setting\r\n", run("SET foo 1"));
}
END_TEST

START_TEST (test_config_requires_auth) {
    ck_assert_str_eq("-ERR authentication required\r\n", run("CONFIG"));
    ck_assert_str_eq("-ERR authentication required\r\n",
                     run("SET connect_timeout 3"));
}
END_TEST

START_TEST (test_help_without_auth) {
    const char *r = run("HELP");
    ck_assert(strncmp(r, "+OK", 3) == 0);
    ck_assert_ptr_nonnull(strstr(r, "\r\nADDUSER <user> <pass>\r\n"));
}
END_TEST

static Suite *
suite(void) {
    Suite *s = suite_create("mgmt_protocol");

    TCase *lines = tcase_create("lines");
    tcase_add_test(lines, test_line_crlf_and_lf);
    tcase_add_test(lines, test_line_byte_by_byte_from_buffer);
    tcase_add_test(lines, test_line_pipelining);
    tcase_add_test(lines, test_line_too_long);
    tcase_add_test(lines, test_line_nul_is_invalid);
    suite_add_tcase(s, lines);

    TCase *cmds = tcase_create("commands");
    tcase_add_checked_fixture(cmds, setup, NULL);
    tcase_add_test(cmds, test_greeting);
    tcase_add_test(cmds, test_requires_auth);
    tcase_add_test(cmds, test_auth_ok_and_twice);
    tcase_add_test(cmds, test_auth_proxy_user_is_not_admin);
    tcase_add_test(cmds, test_auth_too_many_failures);
    tcase_add_test(cmds, test_case_insensitive_and_spaces);
    tcase_add_test(cmds, test_errors);
    tcase_add_test(cmds, test_quit);
    tcase_add_test(cmds, test_users_add_del_passwd);
    tcase_add_test(cmds, test_passwd_invalid_keeps_user);
    tcase_add_test(cmds, test_users_dot_stuffing);
    tcase_add_test(cmds, test_users_full_database_fits);
    tcase_add_test(cmds, test_stats);
    tcase_add_test(cmds, test_help_without_auth);
    tcase_add_test(cmds, test_config_and_set);
    tcase_add_test(cmds, test_config_requires_auth);
    suite_add_tcase(s, cmds);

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
