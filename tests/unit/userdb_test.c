#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <check.h>

// así se pueden probar las funciones internas
#include "userdb.c"

START_TEST (test_userdb_add_and_check) {
    struct userdb db;
    userdb_init(&db);
    ck_assert_uint_eq(0, userdb_count(&db));

    ck_assert_int_eq(USERDB_OK, userdb_add(&db, "ana", "1234"));
    ck_assert_int_eq(USERDB_OK, userdb_add(&db, "beto", "abcd"));
    ck_assert_uint_eq(2, userdb_count(&db));

    ck_assert(userdb_check(&db, "ana",  "1234"));
    ck_assert(userdb_check(&db, "beto", "abcd"));
}
END_TEST

START_TEST (test_userdb_check_rejects) {
    struct userdb db;
    userdb_init(&db);
    userdb_add(&db, "ana", "1234");

    ck_assert(!userdb_check(&db, "ana",  "1235"));   // clave incorrecta
    ck_assert(!userdb_check(&db, "ana",  "123"));    // prefijo de la clave
    ck_assert(!userdb_check(&db, "an",   "1234"));   // prefijo del usuario
    ck_assert(!userdb_check(&db, "zoe",  "1234"));   // usuario inexistente
    ck_assert(!userdb_check(&db, "",     ""));       // vacíos
    ck_assert(!userdb_check(&db, NULL,   "1234"));
    ck_assert(!userdb_check(&db, "ana",  NULL));
}
END_TEST

START_TEST (test_userdb_add_duplicate) {
    struct userdb db;
    userdb_init(&db);
    ck_assert_int_eq(USERDB_OK,     userdb_add(&db, "ana", "1234"));
    ck_assert_int_eq(USERDB_EXISTS, userdb_add(&db, "ana", "otra"));

    // el duplicado no pisó la contraseña ni sumó un usuario
    ck_assert_uint_eq(1, userdb_count(&db));
    ck_assert(userdb_check(&db, "ana", "1234"));
    ck_assert(!userdb_check(&db, "ana", "otra"));
}
END_TEST

START_TEST (test_userdb_add_invalid) {
    struct userdb db;
    userdb_init(&db);

    char big[USERDB_FIELD_MAX + 2];
    memset(big, 'a', sizeof(big));
    big[sizeof(big) - 1] = '\0';                      // 256 caracteres

    ck_assert_int_eq(USERDB_INVALID, userdb_add(&db, "",   "x"));
    ck_assert_int_eq(USERDB_INVALID, userdb_add(&db, "x",  ""));
    ck_assert_int_eq(USERDB_INVALID, userdb_add(&db, NULL, "x"));
    ck_assert_int_eq(USERDB_INVALID, userdb_add(&db, "x",  NULL));
    ck_assert_int_eq(USERDB_INVALID, userdb_add(&db, big,  "x"));
    ck_assert_int_eq(USERDB_INVALID, userdb_add(&db, "x",  big));
    ck_assert_uint_eq(0, userdb_count(&db));
}
END_TEST

START_TEST (test_userdb_max_length) {
    struct userdb db;
    userdb_init(&db);

    char name[USERDB_FIELD_MAX + 1];
    char pass[USERDB_FIELD_MAX + 1];
    memset(name, 'n', USERDB_FIELD_MAX);
    memset(pass, 'p', USERDB_FIELD_MAX);
    name[USERDB_FIELD_MAX] = '\0';
    pass[USERDB_FIELD_MAX] = '\0';

    ck_assert_int_eq(USERDB_OK, userdb_add(&db, name, pass));
    ck_assert(userdb_check(&db, name, pass));
}
END_TEST

START_TEST (test_userdb_full) {
    struct userdb db;
    userdb_init(&db);

    char name[16];
    for (int i = 0; i < USERDB_MAX_USERS; i++) {
        snprintf(name, sizeof(name), "u%d", i);
        ck_assert_int_eq(USERDB_OK, userdb_add(&db, name, "x"));
    }
    ck_assert_int_eq(USERDB_FULL, userdb_add(&db, "uno_mas", "x"));
    ck_assert_uint_eq(USERDB_MAX_USERS, userdb_count(&db));

    // al borrar uno vuelve a haber lugar
    ck_assert_int_eq(USERDB_OK, userdb_remove(&db, "u3"));
    ck_assert_int_eq(USERDB_OK, userdb_add(&db, "uno_mas", "x"));
}
END_TEST

START_TEST (test_userdb_remove) {
    struct userdb db;
    userdb_init(&db);
    userdb_add(&db, "ana",  "1");
    userdb_add(&db, "beto", "2");
    userdb_add(&db, "caro", "3");

    ck_assert_int_eq(USERDB_OK, userdb_remove(&db, "beto"));
    ck_assert_uint_eq(2, userdb_count(&db));
    ck_assert(!userdb_check(&db, "beto", "2"));
    // los demás siguen, con su contraseña y su orden
    ck_assert(userdb_check(&db, "ana",  "1"));
    ck_assert(userdb_check(&db, "caro", "3"));
    ck_assert_str_eq("ana",  userdb_name_at(&db, 0));
    ck_assert_str_eq("caro", userdb_name_at(&db, 1));

    ck_assert_int_eq(USERDB_NOT_FOUND, userdb_remove(&db, "beto"));
    ck_assert_int_eq(USERDB_NOT_FOUND, userdb_remove(&db, NULL));

    // se puede dar de alta de nuevo, con otra contraseña
    ck_assert_int_eq(USERDB_OK, userdb_add(&db, "beto", "nueva"));
    ck_assert(userdb_check(&db, "beto", "nueva"));
}
END_TEST

START_TEST (test_userdb_remove_last_and_first) {
    struct userdb db;
    userdb_init(&db);
    userdb_add(&db, "ana",  "1");
    userdb_add(&db, "beto", "2");

    ck_assert_int_eq(USERDB_OK, userdb_remove(&db, "ana"));
    ck_assert_str_eq("beto", userdb_name_at(&db, 0));
    ck_assert_int_eq(USERDB_OK, userdb_remove(&db, "beto"));
    ck_assert_uint_eq(0, userdb_count(&db));
    ck_assert_ptr_null(userdb_name_at(&db, 0));
}
END_TEST

START_TEST (test_userdb_name_at) {
    struct userdb db;
    userdb_init(&db);
    ck_assert_ptr_null(userdb_name_at(&db, 0));

    userdb_add(&db, "ana",  "1");
    userdb_add(&db, "beto", "2");
    ck_assert_str_eq("ana",  userdb_name_at(&db, 0));
    ck_assert_str_eq("beto", userdb_name_at(&db, 1));
    ck_assert_ptr_null(userdb_name_at(&db, 2));
}
END_TEST

START_TEST (test_userdb_copies_strings) {
    struct userdb db;
    userdb_init(&db);

    char name[] = "ana";
    char pass[] = "1234";
    userdb_add(&db, name, pass);
    // si el llamador cambia sus strings, la base no se entera
    name[0] = 'X';
    pass[0] = 'X';
    ck_assert(userdb_check(&db, "ana", "1234"));
}
END_TEST

static Suite *
suite(void) {
    Suite *s  = suite_create("userdb");
    TCase *tc = tcase_create("userdb");

    tcase_add_test(tc, test_userdb_add_and_check);
    tcase_add_test(tc, test_userdb_check_rejects);
    tcase_add_test(tc, test_userdb_add_duplicate);
    tcase_add_test(tc, test_userdb_add_invalid);
    tcase_add_test(tc, test_userdb_max_length);
    tcase_add_test(tc, test_userdb_full);
    tcase_add_test(tc, test_userdb_remove);
    tcase_add_test(tc, test_userdb_remove_last_and_first);
    tcase_add_test(tc, test_userdb_name_at);
    tcase_add_test(tc, test_userdb_copies_strings);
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
