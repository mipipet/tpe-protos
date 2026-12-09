# Pruebas de stress

Responden las dos preguntas del enunciado: cuántas conexiones simultáneas
soporta el servidor y cómo se degrada el throughput.

## Cómo se midió

Script: [`tests/stress.py`](../tests/stress.py) (Python 3, sólo biblioteca
estándar). Levanta su propio servidor de origen en `127.0.0.1` y se conecta a
él a través del proxy:

```sh
ulimit -n 65536
./build/socks5d -u ana:1234 &
python3 tests/stress.py --pid $! conns --max 600
python3 tests/stress.py --pid $! throughput --clients 1,10,100,500 --mb 20
```

- `conns` abre conexiones SOCKS (saludo + autenticación + CONNECT) de a una y
  las deja abiertas hasta que el proxy deja de aceptarlas. Después verifica
  que todas sigan copiando datos (manda un mensaje por cada una y espera el
  eco) y que, al cerrarlas, el proxy atienda una conexión nueva.
- `throughput` lanza N clientes en paralelo; cada uno descarga la misma
  cantidad de bytes de un servidor local, primero directo y después por el
  proxy. Informa el total en MB/s, el promedio por cliente y el uso de CPU del
  proxy (de `/proc/<pid>/stat`).

Entorno: contenedor Docker `gcc:14` (Linux 6.10, 5 CPUs, 7 GB) en una Mac con
Apple Silicon. Todo corre en la misma máquina por loopback: el proxy, los
clientes y el servidor de origen compiten por los CPUs, así que los números
sirven para comparar entre sí, no como capacidad absoluta en una red real.
Servidor compilado con `-O2` (el default del Makefile).

## Conexiones simultáneas

| Límite de archivos del proceso | Conexiones abiertas a la vez | Qué pasa con las siguientes |
| ------------------------------ | ---------------------------: | --------------------------- |
| `ulimit -n 1024` (default en Linux) | 508 | reply `05 01` (falla general) y cierre, al instante |
| `ulimit -n 65536`              | 508 | ídem |
| macOS (`ulimit -n 8192`)       | 508 | ídem |

En los tres casos:

- las 508 conexiones siguen copiando datos (508/508 respondieron el eco);
- el proxy queda en 0 % de CPU mientras rechaza;
- al cerrarlas, una conexión nueva se atiende normalmente.

**Por qué 508.** El selector usa `pselect`, que sólo maneja fds menores a
`FD_SETSIZE` (1024). Cada cliente usa dos fds (el del cliente y el del
servidor de origen). Los demás están ocupados por los sockets pasivos (SOCKS
IPv4 e IPv6, administración), stdout/stderr, `access.log` y un fd de reserva
(ver abajo). Quedan lugares para 508 pares. El cliente número 509 llega a ser
aceptado, pero no queda fd para conectarse al origen: recibe REP `01` y se
cierra.

**Memoria.** Cada conexión tiene dos buffers de 64 KB. Con 508 conexiones
transfiriendo a la vez, el proceso llegó a 63 MB de memoria residente. Una
conexión ociosa ocupa menos, porque el sistema no asigna las páginas de un
buffer hasta que se escriben.

**Problema encontrado y corregido.** En Linux, con `ulimit -n 1024`, cuando
se agotaban los fds `accept()` fallaba con `EMFILE` pero la conexión quedaba
en la cola del socket pasivo. `pselect` lo marcaba listo para leer en cada
vuelta y el proxy quedaba consumiendo CPU sin avanzar, mientras el cliente
esperaba una respuesta que no llegaba. Ahora el servidor guarda un fd de
reserva abierto (`/dev/null`). Si `accept()` falla por falta de fds, lo
cierra, acepta la conexión, la cierra enseguida y vuelve a abrir la reserva
(`src/lib/fdlimit.c`). En macOS no pasaba, porque el kernel ya descarta la
conexión cuando `accept()` falla por falta de fds.

## Throughput

Descarga desde un servidor local. "Total" es la suma de todos los clientes;
"c/u" es el promedio por cliente.

| Clientes | Directo, total | Proxy, total | Proxy, c/u | CPU del proxy |
| -------: | -------------: | -----------: | ---------: | ------------: |
|        1 |      7980 MB/s |    4482 MB/s |  4482 MB/s |          99 % |
|       10 |     20765 MB/s |    3132 MB/s |   313 MB/s |          98 % |
|      100 |     14434 MB/s |    1361 MB/s |    14 MB/s |          60 % |
|      500 |     14176 MB/s |    1921 MB/s |   3,8 MB/s |          92 % |

Todas las descargas terminaron completas (500/500), sin errores ni
conexiones colgadas. Entre corridas los valores varían alrededor de ±15 %.

**Análisis.**

- El proxy usa **un solo hilo**, y en casi todas las corridas ese hilo está
  al 100 % de un CPU. Es el cuello de botella: el directo llega a 8–20 GB/s,
  así que el generador de carga no es lo que limita.
- Con un cliente pasan ~4,5 GB/s. Con más clientes el total baja a 1,4–3
  GB/s y se reparte entre todos: cada uno recibe aproximadamente total / N.
  La degradación es pareja; ninguna conexión se queda sin servicio.
- El total baja con más clientes por dos motivos:
  - por cada vuelta del selector se mueven menos bytes, porque hay más fds
    listos con poco cada uno;
  - armar y recorrer los `fd_set` en cada `pselect` cuesta proporcional al
    fd más alto registrado, no a la cantidad de fds listos.
- Con 100 clientes el CPU del proxy no llega al 100 %. Ahí el límite pasa a
  ser el generador de carga (Python, 200 hilos en la misma máquina).

### Tamaño de los buffers de copia

Mismo test, cambiando `BUFFER_SIZE` en `src/socks5/socks5nio.c` (se puede compilar con
`-DBUFFER_SIZE=...`). Throughput total por el proxy:

| Clientes | 4 KB      | 16 KB     | 64 KB     |
| -------: | --------: | --------: | --------: |
|        1 | 1658 MB/s | 3392 MB/s | 4482 MB/s |
|       10 | 1533 MB/s | 2313 MB/s | 3132 MB/s |
|      100 |  869 MB/s | 1781 MB/s | 1361 MB/s |
|      500 |  714 MB/s | 1024 MB/s | 1921 MB/s |

Con buffers más grandes, cada `recv`/`send` mueve más bytes, así que hacen
falta menos llamadas al sistema y menos vueltas del selector por MB. Pasar de
4 KB a 64 KB multiplica el throughput por 2,7 con un cliente. Por eso el
servidor usa 64 KB. El costo es memoria: 128 KB por conexión en el peor caso,
unos 65 MB con 508 conexiones.

## Limitaciones y cómo se podrían superar

| Limitación | Causa | Alternativa |
| ---------- | ----- | ----------- |
| Máximo 508 clientes | `pselect` y `FD_SETSIZE` = 1024 | `poll` (sin límite fijo) o `epoll`/`kqueue` |
| El costo de cada vuelta del selector crece con la cantidad de fds | `pselect` recorre todos los fds | `epoll`/`kqueue` devuelven sólo los fds listos |
| Usa un solo núcleo | un hilo atiende todo | varios procesos o hilos, cada uno con su selector, aceptando del mismo puerto (`SO_REUSEPORT`) |
| Cada byte se copia dos veces entre el kernel y el proceso | `recv` + `send` | `splice()` en Linux, que mueve los datos entre sockets sin pasar por el proceso |

## Nota sobre macOS

En macOS, con 500 descargas simultáneas por loopback, el kernel devolvía
`ENOBUFS` ("No buffer space available") y algunas transferencias se
trababan. Pasaba también **sin el proxy**, con las descargas directas, así
que es un límite de los buffers de red del sistema con esa carga y no del
servidor. Por eso las mediciones de este documento se hicieron en Linux.
