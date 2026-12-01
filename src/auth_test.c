#include <stdlib.h>
#include <check.h>

// así se pueden probar las funciones internas
#include "auth.c"

// sólo verifica que el esqueleto compila, linkea y corre
START_TEST (test_auth_skeleton) {
    struct auth_parser parser = {0};
    auth_parser_init(&parser);

    // TODO: reemplazar por tests reales:
    //   - mensaje completo de una sola vez
    //   - mensaje entregado de a un byte
    //   - usuario y contraseña de 255 bytes
    //   - versión inválida
    //   - ULEN = 0 y PLEN = 0
    //   - bytes extra después del mensaje
    //   - auth_marshall con y sin lugar en el buffer
}
END_TEST

static Suite *
suite(void) {
    Suite *s  = suite_create("auth");
    TCase *tc = tcase_create("auth");

    tcase_add_test(tc, test_auth_skeleton);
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
