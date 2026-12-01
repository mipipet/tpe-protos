/**
 * main.c - punto de entrada del servidor proxy SOCKSv5.
 *
 * Por ahora sólo interpreta los argumentos, para que el proyecto linkee.
 */
#include <stdio.h>
#include <stdlib.h>

#include "args.h"

int
main(int argc, char **argv) {
    struct socks5args args;
    parse_args(argc, argv, &args);

    // TODO: crear el socket pasivo, inicializar el selector y atender
    // conexiones (ver example/main.c de la cátedra).
    fprintf(stderr, "socks5d: servidor todavía no implementado\n");
    return EXIT_FAILURE;
}
