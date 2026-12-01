#include <stdlib.h>
#include <check.h>

// así se pueden probar las funciones internas
#include "hello.c"

// sólo verifica que el esqueleto compila, linkea y corre
START_TEST (test_hello_skeleton) {
    struct hello_parser parser = {0};
    hello_parser_init(&parser);

    // TODO: reemplazar por tests reales:
    //   - mensaje completo de una sola vez
    //   - mensaje entregado de a un byte
    //   - varios métodos ofrecidos
    //   - versión inválida
    //   - NMETHODS = 0
    //   - bytes extra después del mensaje
    //   - hello_marshall con y sin lugar en el buffer
}
END_TEST

static Suite *
suite(void) {
    Suite *s  = suite_create("hello");
    TCase *tc = tcase_create("hello");

    tcase_add_test(tc, test_hello_skeleton);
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
