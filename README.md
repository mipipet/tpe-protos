# tpe-protos — Proxy SOCKSv5

Trabajo Práctico Especial de Protocolos de Comunicación (ITBA, 2026/2):
servidor proxy SOCKSv5 ([RFC 1928](https://www.rfc-editor.org/rfc/rfc1928))
con autenticación usuario/contraseña
([RFC 1929](https://www.rfc-editor.org/rfc/rfc1929)), escrito en C11 con
sockets no bloqueantes multiplexados.

## Qué hace

- Atiende a todos los clientes en un solo hilo, con sockets no bloqueantes y
  `pselect`: hasta 508 conexiones simultáneas (ver
  [pruebas de stress](docs/pruebas-de-stress.md)).
- Autenticación usuario/contraseña (RFC 1929), obligatoria.
- `CONNECT` a direcciones IPv4, IPv6 o nombres. Los nombres se resuelven en
  un hilo aparte para no bloquear. Si un nombre resuelve a varias
  direcciones, prueba con la siguiente cuando una falla o no responde en
  `connect_timeout` segundos (10 por defecto).
- Informa cada error con el código REP de SOCKS que corresponde.
- Escucha en IPv4 e IPv6.
- Registro de accesos (`access.log`): una línea por conexión con fecha,
  usuario, cliente, destino, puerto y código REP.
- Métricas y gestión de usuarios en tiempo de ejecución con un protocolo
  propio y su cliente (`socks5ctl`).

## Materiales

| Qué                   | Dónde                         |
| --------------------- | ----------------------------- |
| Código fuente         | `src/` (ver [estructura](#estructura-del-código)) |
| Cliente de administración | `src/client/socks5ctl.c`  |
| Tests unitarios       | `tests/unit/*_test.c`         |
| Prueba de integración | `tests/smoke.sh`              |
| Archivo de build      | `Makefile`                    |
| Protocolo de administración | [`docs/protocolo-administracion.md`](docs/protocolo-administracion.md) |
| Pruebas de stress (método y resultados) | [`docs/pruebas-de-stress.md`](docs/pruebas-de-stress.md) |
| Script de las pruebas de stress | `tests/stress.py` |
| Informe               | [`docs/informe.pdf`](docs/informe.pdf) |

## Estructura del código

```
src/
├── lib/       infraestructura (en su mayoría de la cátedra)
│              selector.c   multiplexor sobre pselect, avisos desde otros hilos
│              stm.c        máquina de estados genérica
│              buffer.c     buffer con punteros de lectura y escritura
│              parser.c, parser_utils.c, netutils.c
│              fdlimit.c    accept() que descarta conexiones si no quedan fds
├── socks5/    el protocolo SOCKSv5
│              socks5nio.c  máquina de estados de cada conexión: saludo,
│                           autenticación, request, DNS, connect y copia
│              hello.c, auth.c, request.c   parsers de cada mensaje
├── mgmt/      el servicio de administración
│              mgmt.c           conexiones al servicio (no bloqueante)
│              mgmt_protocol.c  comandos del protocolo, sin sockets
├── server/    el servidor y su estado compartido
│              main.c       argumentos, sockets pasivos, señales, loop
│              args.c       opciones de línea de comandos
│              config.c     usuarios, administradores y configuración
│              userdb.c     base de usuarios y contraseñas
│              metrics.c    métricas
│              accesslog.c  registro de accesos
└── client/    socks5ctl.c, el cliente de administración

tests/
├── unit/      un test por módulo (librería check), `make test`
├── smoke.sh   prueba de integración (ver "Tests")
└── stress.py  pruebas de stress (ver docs/pruebas-de-stress.md)
```

Los módulos incluyen los headers de los otros por nombre (`#include
"buffer.h"`): el Makefile agrega `-I` para cada carpeta de `src/`.
`compile_flags.txt` tiene las mismas rutas para el editor (clangd).

## Código de la cátedra

Usamos código publicado por la cátedra durante la cursada (autor: Juan F.
Codagnone), como permite el enunciado. Lo que se copió tal cual o con
cambios mínimos:

| Archivos | Origen | Cambios nuestros |
| -------- | ------ | ---------------- |
| `src/lib/buffer.{c,h}` | parche 0003 | ninguno |
| `src/lib/netutils.{c,h}` | parche 0004 | ninguno |
| `src/lib/parser.{c,h}` | parche 0005 | `parser.c`: un cast `(int) ANY` para un warning de `-Wsign-compare` |
| `src/lib/parser_utils.{c,h}` | parche 0006 | `parser_utils.c`: `default` en un `switch` (warning de `ret` sin inicializar) |
| `src/lib/selector.{c,h}` | parche 0007 | `selector.c`: `(void) signal` (warning de parámetro sin usar) |
| `src/lib/stm.{c,h}` | parche 0008 | `stm.h`: declaraba una variable global `key` en vez del tipo; con GCC >= 10 no linkeaba |
| `tests/unit/tests.h` | parche 0001 | ninguno |
| `tests/unit/{buffer,netutils,parser,parser_utils,selector,stm}_test.c`, `tests/unit/foo.dot` | parches 0003 a 0008 | ninguno |

Usados como base y reescritos en gran parte:

| Archivos | Origen |
| -------- | ------ |
| `src/server/main.c` | `example/main.c` |
| `src/socks5/socks5nio.c` | `example/socks5nio.c` |
| `src/server/args.{c,h}` | `args.zip` (agregamos `-a` y sacamos `-N`) |

El resto del código es nuestro. Para los tests unitarios se usa la librería
[check](https://libcheck.github.io/check/) (LGPL 2.1), la misma que usan los
tests de la cátedra; no forma parte del servidor ni del cliente.

## Compilación

Requisitos: un compilador C11 (`cc`/`gcc`/`clang`) y `make`.
Para los tests además hace falta la librería [check](https://libcheck.github.io/check/)
y `pkg-config` (`apt install check pkg-config` / `brew install check pkg-config`).

```sh
make          # compila el servidor y el cliente
make server   # sólo el servidor
make client   # sólo el cliente de administración
make test     # compila y corre los tests unitarios
make clean    # borra todo lo generado
```

## Artefactos generados

Todo queda dentro de `build/`:

| Archivo               | Qué es                                    |
| --------------------- | ----------------------------------------- |
| `build/socks5d`       | el servidor proxy                         |
| `build/socks5ctl`     | el cliente de administración              |
| `build/libsocks5.a`   | biblioteca con todo menos `main` (la usan los tests) |
| `build/test/*_test`   | los tests unitarios                       |

## Ejecución

```sh
./build/socks5d [OPTION]...
```

| Opción             | Descripción                                                     | Default            |
| ------------------ | --------------------------------------------------------------- | ------------------ |
| `-h`               | Imprime la ayuda y termina.                                      |                    |
| `-a <user>:<pass>` | Administrador del servicio de management. Se puede repetir (hasta 10). |          |
| `-l <SOCKS addr>`  | Dirección (IPv4 o IPv6 literal) donde escucha el proxy SOCKS.    | todas (IPv4 e IPv6)|
| `-p <SOCKS port>`  | Puerto de las conexiones SOCKS.                                  | `1080`             |
| `-L <conf addr>`   | Dirección del servicio de administración.                        | `127.0.0.1`        |
| `-P <conf port>`   | Puerto del servicio de administración.                           | `8080`             |
| `-u <user>:<pass>` | Usuario habilitado para usar el proxy. Se puede repetir (hasta 10). |                 |
| `-v`               | Imprime la versión y termina.                                   |                    |

Con `SIGINT` (Ctrl-C) o `SIGTERM` el servidor deja de aceptar conexiones
nuevas y espera a que terminen las activas; una segunda señal lo cierra
enseguida.

### Ejemplo

```sh
./build/socks5d -p 1080 -u ana:1234

# en otra terminal
curl --socks5-hostname ana:1234@localhost:1080 http://example.com/
curl --socks5          ana:1234@localhost:1080 http://93.184.215.14/
```

Con `--socks5-hostname` el proxy recibe el nombre y lo resuelve; con
`--socks5` lo resuelve `curl` y le pasa una IP.

## Administración y monitoreo

El servidor atiende el protocolo de administración en `-L`:`-P`
(por defecto `127.0.0.1:8080`). Hace falta al menos un administrador (`-a`).
El protocolo está documentado en
[`docs/protocolo-administracion.md`](docs/protocolo-administracion.md).

```sh
./build/socks5d -u ana:1234 -a root:toor

./build/socks5ctl -u root:toor stats              # métricas
./build/socks5ctl -u root:toor users              # lista usuarios
./build/socks5ctl -u root:toor adduser beto abcd  # agrega un usuario
./build/socks5ctl -u root:toor passwd beto nueva  # cambia la contraseña
./build/socks5ctl -u root:toor deluser beto       # borra un usuario
./build/socks5ctl -u root:toor config             # configuración actual
./build/socks5ctl -u root:toor set connect_timeout 5  # timeout de connect (s)
```

| Opción de `socks5ctl` | Descripción                         | Default     |
| --------------------- | ----------------------------------- | ----------- |
| `-L <conf addr>`      | dirección del servicio              | `127.0.0.1` |
| `-P <conf port>`      | puerto del servicio                 | `8080`      |
| `-u <name>:<pass>`    | credenciales de administrador       | obligatoria |
| `-h` / `-v`           | ayuda / versión                     |             |

`-L` acepta una IP o un nombre; si el nombre resuelve a varias direcciones,
prueba con todas.

| Código de salida | Significado |
| ---------------- | ----------- |
| `0`              | éxito |
| `1`              | el servidor rechazó el comando (`-ERR`); el motivo va a stderr |
| `2`              | error de uso, de conexión, de autenticación o de protocolo |

También se puede usar a mano: `nc 127.0.0.1 8080` y escribir `AUTH root toor`, `STATS`, `QUIT`.

## Tests

```sh
make test                          # tests unitarios (tests/unit/)
make && tests/smoke.sh             # integración: curl por el proxy y socks5ctl
make clean && make SANITIZE=1 test # con AddressSanitizer y UBSan
```

`tests/smoke.sh` levanta el servidor y prueba IPv4, IPv6, nombres,
credenciales, REP 05, administración, 500+ conexiones y el cierre con
`SIGINT`. Necesita `curl` y `python3`.

GitHub Actions (`.github/workflows/ci.yml`) corre todo esto en cada push y
pull request, en Linux con gcc y clang, y otra vez con los sanitizers.

## Pruebas de stress

```sh
ulimit -n 65536
./build/socks5d -u ana:1234 &
python3 tests/stress.py --pid $! conns --max 600            # conexiones simultáneas
python3 tests/stress.py --pid $! throughput --clients 1,10,100,500 --mb 20
```

Método, resultados y análisis en
[`docs/pruebas-de-stress.md`](docs/pruebas-de-stress.md).
