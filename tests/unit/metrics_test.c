#include <stdio.h>
#include <stdlib.h>
#include <check.h>

// así se pueden probar las funciones internas
#include "metrics.c"

START_TEST (test_metrics_init) {
    metrics_init(1234);

    struct metrics s;
    metrics_snapshot(&s);
    ck_assert_int_eq(1234, s.started_at);
    ck_assert_uint_eq(0, s.historic_connections);
    ck_assert_uint_eq(0, s.current_connections);
    ck_assert_uint_eq(0, s.max_concurrent_connections);
    ck_assert_uint_eq(0, s.bytes_upload);
    ck_assert_uint_eq(0, s.bytes_download);
    ck_assert_uint_eq(0, s.auth_failures);
    for(unsigned i = 0; i < METRICS_REPLY_CODES; i++) {
        ck_assert_uint_eq(0, s.replies[i]);
    }
}
END_TEST

START_TEST (test_metrics_connections) {
    metrics_init(0);
    metrics_connection_opened();
    metrics_connection_opened();
    metrics_connection_opened();
    metrics_connection_closed();
    metrics_connection_closed();
    metrics_connection_opened();

    struct metrics s;
    metrics_snapshot(&s);
    ck_assert_uint_eq(4, s.historic_connections);
    ck_assert_uint_eq(2, s.current_connections);
    ck_assert_uint_eq(3, s.max_concurrent_connections);
}
END_TEST

START_TEST (test_metrics_close_never_underflows) {
    metrics_init(0);
    metrics_connection_closed();

    struct metrics s;
    metrics_snapshot(&s);
    ck_assert_uint_eq(0, s.current_connections);
}
END_TEST

START_TEST (test_metrics_bytes) {
    metrics_init(0);
    metrics_add_upload(10);
    metrics_add_upload(5);
    metrics_add_download(4096);
    metrics_add_upload(0);

    struct metrics s;
    metrics_snapshot(&s);
    ck_assert_uint_eq(15,   s.bytes_upload);
    ck_assert_uint_eq(4096, s.bytes_download);
}
END_TEST

START_TEST (test_metrics_bytes_over_4gb) {
    metrics_init(0);
    for(int i = 0; i < 5; i++) {
        metrics_add_download(1UL << 30);  // 1 GiB
    }

    struct metrics s;
    metrics_snapshot(&s);
    ck_assert(s.bytes_download == 5ULL << 30);
}
END_TEST

START_TEST (test_metrics_replies) {
    metrics_init(0);
    metrics_reply(0x00);
    metrics_reply(0x00);
    metrics_reply(0x05);
    metrics_reply(0x08);
    metrics_reply(0x09);
    metrics_reply(0xFF);
    metrics_auth_failure();

    struct metrics s;
    metrics_snapshot(&s);
    ck_assert_uint_eq(2, s.replies[0x00]);
    ck_assert_uint_eq(1, s.replies[0x05]);
    ck_assert_uint_eq(1, s.replies[0x08]);
    ck_assert_uint_eq(2, s.replies_other);
    ck_assert_uint_eq(1, s.auth_failures);
}
END_TEST

START_TEST (test_metrics_snapshot_is_a_copy) {
    metrics_init(0);
    metrics_connection_opened();

    struct metrics s;
    metrics_snapshot(&s);
    metrics_connection_opened();
    ck_assert_uint_eq(1, s.historic_connections);
}
END_TEST

static Suite *
suite(void) {
    Suite *s  = suite_create("metrics");
    TCase *tc = tcase_create("metrics");

    tcase_add_test(tc, test_metrics_init);
    tcase_add_test(tc, test_metrics_connections);
    tcase_add_test(tc, test_metrics_close_never_underflows);
    tcase_add_test(tc, test_metrics_bytes);
    tcase_add_test(tc, test_metrics_bytes_over_4gb);
    tcase_add_test(tc, test_metrics_replies);
    tcase_add_test(tc, test_metrics_snapshot_is_a_copy);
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
