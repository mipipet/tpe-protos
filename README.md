# tpe-protos — Proxy SOCKSv5

Trabajo Práctico Especial de Protocolos de Comunicación (ITBA, 2026/2):
servidor proxy SOCKSv5 ([RFC 1928](https://www.rfc-editor.org/rfc/rfc1928))
con autenticación usuario/contraseña
([RFC 1929](https://www.rfc-editor.org/rfc/rfc1929)), escrito en C11 con
sockets no bloqueantes multiplexados.

## Estado (pre-entrega)

| Parte | Estado |
| ----- | ------ |
| Parsers de saludo, autenticación y request (`hello.c`, `auth.c`, `request.c`) | hechos, con tests |
| Base de usuarios, registro de accesos, métricas, configuración | hechos, con tests |
| Servidor (`main.c`), protocolo y cliente de administración | hechos |
| Máquina de estados de cada conexión SOCKS (`socks5nio.c`) | **pendiente**: por ahora acepta la conexión y la cierra |
| Resolución de nombres (FQDN) sin bloquear | pendiente |

Por eso los ejemplos con `curl` de más abajo todavía no funcionan.

## Materiales

| Qué                   | Dónde                         |
| --------------------- | ----------------------------- |
| Código fuente         | `src/`                        |
| Cliente de administración | `src/client/socks5ctl.c`  |
| Tests unitarios       | `src/*_test.c`                |
| Archivo de build      | `Makefile`                    |
| Protocolo de administración | [`docs/protocolo-administracion.md`](docs/protocolo-administracion.md) |
| Informe               | *(pendiente)*                 |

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
| `-N`               | Deshabilita los disectores de credenciales.                     |                    |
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
