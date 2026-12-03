# Protocolo de administración y monitoreo de socks5d

Versión 1.

Este documento describe el protocolo con el que un administrador consulta
las métricas de `socks5d` y modifica su configuración (los usuarios del
proxy) sin reiniciarlo. La implementación del servidor está en
`src/mgmt_protocol.c` (lógica) y `src/mgmt.c` (I/O no bloqueante); la del
cliente, en `src/client/socks5ctl.c`.

Las palabras DEBE, NO DEBE, PUEDE se interpretan como en RFC 2119.

## 1. Decisiones de diseño

- **Texto por líneas**, al estilo de POP3 (RFC 1939) y SMTP. Se puede
  probar y depurar a mano con `nc`, la documentación es simple y el
  volumen de datos es mínimo, así que un formato binario no tendría
  ventajas.
- **TCP**, en un puerto distinto del proxy: por defecto `127.0.0.1:8080`,
  configurable con `-L` y `-P`. Escuchar sólo en loopback por defecto
  evita exponer la administración a la red.
- **Autenticación obligatoria** antes de cualquier comando que lea o
  modifique el estado. Los administradores (`-a`) son una lista distinta
  de los usuarios del proxy (`-u`): poder usar el proxy no da permiso para
  administrarlo.
- **Un comando, una respuesta**, en orden. El cliente PUEDE enviar varios
  comandos sin esperar las respuestas (pipelining); el servidor los
  responde de a uno y en el orden en que llegaron.

## 2. Formato

### 2.1 Líneas

- Todo el intercambio son líneas de texto ASCII terminadas en CRLF
  (`\r\n`). El servidor también acepta LF solo, para que se pueda usar
  `nc` sin opciones extra.
- Una línea DEBE tener como máximo **512 bytes contando el CRLF**. Si
  llega una más larga, el servidor la descarta entera (hasta el próximo
  LF) y responde `-ERR line too long`.
- Una línea NO DEBE contener el byte `0x00`; si lo tiene se descarta y se
  responde `-ERR invalid character in line`.

### 2.2 Comandos

```
COMANDO [ARG1 [ARG2]]
```

- El nombre del comando no distingue mayúsculas de minúsculas
  (`stats` = `STATS`).
- Las palabras se separan con uno o más espacios o tabs. Por lo tanto los
  argumentos (usuarios y contraseñas) **no pueden contener espacios**.
- Cada comando tiene una cantidad fija de argumentos; si no coincide se
  responde `-ERR wrong number of arguments, usage: <uso>`.

### 2.3 Respuestas

Cada respuesta empieza con un indicador de estado:

- `+OK [texto]`: el comando se ejecutó.
- `-ERR <motivo>`: el comando no se ejecutó. El motivo es texto para
  humanos; los clientes sólo deben mirar el indicador.

Algunas respuestas exitosas son **multilínea**: después de la línea
`+OK` vienen cero o más líneas de datos y una línea con un único punto
(`.`) que marca el final. Si una línea de datos empieza con `.`, el
servidor le agrega otro `.` adelante ("dot-stuffing", como en POP3), y el
cliente DEBE sacarlo al leerla. Así un usuario llamado `.x` no se confunde
con el final.

## 3. Sesión

```
cliente se conecta
S: +OK socks5d admin service ready
C: AUTH root toor
S: +OK welcome root
C: ...comandos...
C: QUIT
S: +OK bye
servidor cierra la conexión
```

La sesión tiene dos estados:

1. **Sin autenticar** (al conectarse). Sólo se aceptan `AUTH`, `HELP` y
   `QUIT`. Cualquier otro comando válido se responde
   `-ERR authentication required`.
2. **Autenticado**, después de un `AUTH` exitoso. Se aceptan todos los
   comandos.

Después de **3 `AUTH` fallidos** en la misma conexión el servidor
responde `-ERR invalid credentials, too many failures` y cierra la
conexión, para dificultar la prueba de contraseñas por fuerza bruta.

## 4. Comandos

| Comando                  | Requiere AUTH | Respuesta  |
| ------------------------ | :-----------: | ---------- |
| `AUTH <user> <pass>`     | no            | una línea  |
| `STATS`                  | sí            | multilínea |
| `USERS`                  | sí            | multilínea |
| `ADDUSER <user> <pass>`  | sí            | una línea  |
| `DELUSER <user>`         | sí            | una línea  |
| `PASSWD <user> <pass>`   | sí            | una línea  |
| `HELP`                   | no            | multilínea |
| `QUIT`                   | no            | una línea  |

### 4.1 `AUTH <user> <pass>`

Autentica al administrador contra la lista de `-a`.

| Respuesta                                        | Cuándo |
| ------------------------------------------------ | ------ |
| `+OK welcome <user>`                             | credenciales válidas |
| `-ERR invalid credentials`                       | credenciales inválidas |
| `-ERR invalid credentials, too many failures`    | tercer intento fallido; el servidor cierra |
| `-ERR already authenticated`                     | ya se había autenticado |

### 4.2 `STATS`

Devuelve las métricas, una por línea, con el formato `<nombre> <valor>`.
Los valores son enteros decimales sin signo. Las métricas son volátiles:
empiezan en cero cada vez que arranca el servidor.

| Nombre                                | Significado |
| ------------------------------------- | ----------- |
| `uptime_seconds`                      | segundos desde que arrancó el servidor |
| `historic_connections`                | conexiones SOCKS aceptadas desde el arranque |
| `current_connections`                 | conexiones SOCKS abiertas ahora |
| `max_concurrent_connections`          | máximo de conexiones simultáneas alcanzado |
| `bytes_upload`                        | bytes enviados a los orígenes (cliente → origen) |
| `bytes_download`                      | bytes enviados a los clientes (origen → cliente) |
| `bytes_total`                         | `bytes_upload + bytes_download` |
| `auth_failures`                       | autenticaciones SOCKS (RFC 1929) rechazadas |
| `replies_succeeded`                   | requests respondidos con REP `0x00` |
| `replies_general_failure`             | REP `0x01` |
| `replies_connection_not_allowed`      | REP `0x02` |
| `replies_network_unreachable`         | REP `0x03` |
| `replies_host_unreachable`            | REP `0x04` |
| `replies_connection_refused`          | REP `0x05` |
| `replies_ttl_expired`                 | REP `0x06` |
| `replies_command_not_supported`       | REP `0x07` |
| `replies_address_type_not_supported`  | REP `0x08` |
| `replies_other`                       | cualquier otro REP |
| `users`                               | cantidad de usuarios del proxy |

Los clientes DEBEN ignorar las métricas que no conozcan: versiones
futuras pueden agregar líneas.

```
C: STATS
S: +OK metrics follow
S: uptime_seconds 3600
S: historic_connections 1520
S: current_connections 12
S: ...
S: users 3
S: .
```

### 4.3 `USERS`

Lista los nombres de los usuarios del proxy, uno por línea, en orden de
alta. Nunca devuelve contraseñas.

```
C: USERS
S: +OK 2 users
S: ana
S: beto
S: .
```

### 4.4 `ADDUSER <user> <pass>`

Agrega un usuario del proxy. Tiene efecto inmediato para las conexiones
nuevas.

| Respuesta                          | Cuándo |
| ---------------------------------- | ------ |
| `+OK user added`                   | se agregó |
| `-ERR user already exists`         | ya existe (para cambiar la contraseña usar `PASSWD`) |
| `-ERR user database is full`       | se alcanzó el máximo de usuarios (64) |
| `-ERR invalid user or password`    | algún campo tiene más de 255 bytes |

### 4.5 `DELUSER <user>`

Borra un usuario del proxy. Las conexiones que ese usuario ya tiene
abiertas **no se cortan**; sólo no podrá abrir nuevas.

| Respuesta                 | Cuándo |
| ------------------------- | ------ |
| `+OK user deleted`        | se borró |
| `-ERR no such user`       | no existe |

### 4.6 `PASSWD <user> <pass>`

Cambia la contraseña de un usuario del proxy.

| Respuesta                    | Cuándo |
| ---------------------------- | ------ |
| `+OK password changed`       | se cambió |
| `-ERR no such user`          | no existe |
| `-ERR invalid password`      | tiene más de 255 bytes (el usuario no se modifica) |

### 4.7 `HELP`

Lista los comandos con sus argumentos, uno por línea.

### 4.8 `QUIT`

Responde `+OK bye`, termina de enviar lo pendiente y cierra la conexión.

### 4.9 Errores generales

| Respuesta                                          | Cuándo |
| -------------------------------------------------- | ------ |
| `-ERR empty command`                               | línea vacía o sólo espacios |
| `-ERR unknown command`                             | el comando no existe |
| `-ERR wrong number of arguments, usage: <uso>`     | cantidad de argumentos incorrecta |
| `-ERR authentication required`                     | comando que requiere `AUTH` |
| `-ERR line too long`                               | ver 2.1 |
| `-ERR invalid character in line`                   | ver 2.1 |

## 5. Ejemplo completo

```
$ nc 127.0.0.1 8080
+OK socks5d admin service ready
STATS
-ERR authentication required
AUTH root toor
+OK welcome root
ADDUSER beto secreto
+OK user added
USERS
+OK 2 users
ana
beto
.
QUIT
+OK bye
```

## 6. Cliente `socks5ctl`

```
socks5ctl [-L <conf addr>] [-P <conf port>] -u <admin>:<pass> COMANDO [ARG]...
```

| Opción              | Descripción                               | Default     |
| ------------------- | ----------------------------------------- | ----------- |
| `-L <conf addr>`    | dirección (IP o nombre) del servicio      | `127.0.0.1` |
| `-P <conf port>`    | puerto del servicio                       | `8080`      |
| `-u <name>:<pass>`  | credenciales de administrador             | obligatoria |
| `-h`                | ayuda                                     |             |
| `-v`                | versión                                   |             |

| Comando                   | Envía                     |
| ------------------------- | ------------------------- |
| `stats`                   | `STATS`                   |
| `users`                   | `USERS`                   |
| `adduser <user> <pass>`   | `ADDUSER <user> <pass>`   |
| `deluser <user>`          | `DELUSER <user>`          |
| `passwd <user> <pass>`    | `PASSWD <user> <pass>`    |

Por cada ejecución se conecta, espera el saludo, envía `AUTH`, envía el
comando, imprime la respuesta (sin `+OK` y, en las multilínea, sin el
terminador y deshaciendo el dot-stuffing) y cierra con `QUIT`. Si el nombre
de `-L` resuelve a varias direcciones, prueba con todas.

Códigos de salida: `0` éxito; `1` el servidor respondió `-ERR` al comando;
`2` error de uso, de conexión, de autenticación o de protocolo.

```
$ socks5ctl -u root:toor stats
uptime_seconds 3600
historic_connections 1520
...
$ socks5ctl -u root:toor adduser beto secreto
user added
$ socks5ctl -u root:toor adduser beto otra
adduser: user already exists        # en stderr, código de salida 1
```

## 7. Limitaciones

- **Sin cifrado**: las credenciales viajan en texto plano. Por eso el
  servicio escucha en loopback por defecto. Para administrar de forma
  remota se recomienda un túnel (por ejemplo `ssh -L`).
- Usuarios y contraseñas **sin espacios**, por la separación en palabras.
- `socks5ctl` recibe la contraseña de administrador como argumento, así
  que es visible en la lista de procesos (`ps`).
- Los cambios de usuarios no se guardan en disco: al reiniciar se vuelve
  a la configuración de la línea de comandos.
