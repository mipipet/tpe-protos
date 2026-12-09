# Protocolo de administración y monitoreo de socks5d

Versión 1.

## 1. Introducción

Este documento describe el protocolo con el que un administrador consulta
las métricas de un servidor proxy SOCKSv5 y modifica sus usuarios sin
reiniciarlo.

Las palabras DEBE, NO DEBE y PUEDE se interpretan como en RFC 2119.

En los ejemplos, `C:` es lo que envía el cliente y `S:` lo que envía el
servidor.

## 2. Transporte

El protocolo funciona sobre TCP. El servidor escucha en un puerto propio,
distinto del puerto del proxy. Si no se acuerda otro, el puerto es el
**8080**.

## 3. Formato

### 3.1 Líneas

- Todo el intercambio son líneas de texto ASCII terminadas en CRLF
  (`\r\n`). El servidor DEBE aceptar también LF solo.
- Una línea DEBE tener como máximo **512 bytes contando el CRLF**. Si
  llega una más larga, el servidor la descarta entera (hasta el próximo
  LF) y responde `-ERR line too long`.
- Una línea NO DEBE contener el byte `0x00`. Si lo tiene, el servidor la
  descarta y responde `-ERR invalid character in line`.

### 3.2 Comandos

```
COMANDO [ARG1 [ARG2]]
```

- El nombre del comando no distingue mayúsculas de minúsculas
  (`stats` = `STATS`).
- Las palabras se separan con uno o más espacios o tabs. Por lo tanto los
  argumentos (usuarios y contraseñas) no pueden contener espacios ni tabs.
- Cada comando tiene una cantidad fija de argumentos.

### 3.3 Respuestas

Cada respuesta empieza con un indicador de estado:

- `+OK [texto]`: el comando se ejecutó.
- `-ERR <motivo>`: el comando no se ejecutó.

El texto que sigue al indicador es para humanos. Un cliente NO DEBE
depender de él, salvo en las líneas de datos de las respuestas
multilínea.

Algunas respuestas exitosas son **multilínea**: después de la línea
`+OK` vienen cero o más líneas de datos y una línea con un único punto
(`.`) que marca el final.

Si una línea de datos empieza con `.`, el servidor le agrega otro `.`
adelante, y el cliente DEBE sacarlo al leerla. Así, un usuario llamado
`.x` no se confunde con el final:

```
S: +OK 2 users
S: ana
S: ..x
S: .
```

### 3.4 Orden

El servidor responde los comandos de a uno, en el orden en que llegaron.
El cliente PUEDE enviar varios comandos sin esperar las respuestas.

## 4. Sesión

```
   cliente se conecta
S: +OK socks5d admin service ready
C: AUTH root toor
S: +OK welcome root
C: ...comandos...
C: QUIT
S: +OK bye
   el servidor cierra la conexión
```

Al conectarse, el servidor envía un saludo `+OK`. La sesión tiene dos
estados:

```
                AUTH correcto
 +-----------+ --------------> +-------------+
 | sin       |                 | autenticado |
 | autenticar|                 |             |
 +-----------+                 +-------------+
      |  3er AUTH incorrecto         |
      v                              |
   se cierra  <------ QUIT ----------+
```

1. **Sin autenticar** (al conectarse). Sólo se aceptan `AUTH`, `HELP` y
   `QUIT`. Cualquier otro comando existente se responde
   `-ERR authentication required`.
2. **Autenticado**, después de un `AUTH` correcto. Se aceptan todos los
   comandos.

Las credenciales de administrador son independientes de las de los
usuarios del proxy.

Después de **3 `AUTH` incorrectos** en la misma conexión, el servidor
responde `-ERR invalid credentials, too many failures` y cierra la
conexión.

## 5. Comandos

| Comando                  | Requiere AUTH | Respuesta  |
| ------------------------ | :-----------: | ---------- |
| `AUTH <user> <pass>`     | no            | una línea  |
| `STATS`                  | sí            | multilínea |
| `USERS`                  | sí            | multilínea |
| `ADDUSER <user> <pass>`  | sí            | una línea  |
| `DELUSER <user>`         | sí            | una línea  |
| `PASSWD <user> <pass>`   | sí            | una línea  |
| `CONFIG`                 | sí            | multilínea |
| `SET <setting> <value>`  | sí            | una línea  |
| `HELP`                   | no            | multilínea |
| `QUIT`                   | no            | una línea  |

Usuarios y contraseñas tienen entre 1 y 255 bytes.

### 5.1 `AUTH <user> <pass>`

Autentica al administrador.

| Respuesta                                        | Cuándo |
| ------------------------------------------------ | ------ |
| `+OK welcome <user>`                             | credenciales correctas |
| `-ERR invalid credentials`                       | credenciales incorrectas |
| `-ERR invalid credentials, too many failures`    | tercer intento incorrecto; el servidor cierra |
| `-ERR already authenticated`                     | la sesión ya estaba autenticada |

### 5.2 `STATS`

Devuelve las métricas, una por línea, con el formato `<nombre> <valor>`.
Los valores son enteros decimales sin signo. Las métricas empiezan en cero
cada vez que arranca el servidor.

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

Las métricas pueden venir en cualquier orden. Un cliente DEBE ignorar las
que no conozca, porque versiones futuras pueden agregar otras.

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

### 5.3 `USERS`

Lista los nombres de los usuarios del proxy, uno por línea, sin un orden
definido. Nunca devuelve contraseñas.

```
C: USERS
S: +OK 2 users
S: ana
S: beto
S: .
```

### 5.4 `ADDUSER <user> <pass>`

Agrega un usuario del proxy. Tiene efecto inmediato para las conexiones
nuevas.

| Respuesta                          | Cuándo |
| ---------------------------------- | ------ |
| `+OK user added`                   | se agregó |
| `-ERR user already exists`         | ya existe |
| `-ERR user database is full`       | el servidor llegó a su máximo de usuarios |
| `-ERR invalid user or password`    | algún campo es demasiado largo |

### 5.5 `DELUSER <user>`

Borra un usuario del proxy. Las conexiones que ese usuario ya tiene
abiertas no se cortan; sólo no podrá abrir nuevas.

| Respuesta                 | Cuándo |
| ------------------------- | ------ |
| `+OK user deleted`        | se borró |
| `-ERR no such user`       | no existe |

### 5.6 `PASSWD <user> <pass>`

Cambia la contraseña de un usuario del proxy.

| Respuesta                    | Cuándo |
| ---------------------------- | ------ |
| `+OK password changed`       | se cambió |
| `-ERR no such user`          | no existe |
| `-ERR invalid password`      | la contraseña es demasiado larga; el usuario no se modifica |

### 5.7 `CONFIG`

Devuelve la configuración que se puede cambiar en tiempo de ejecución, una
por línea, con el formato `<nombre> <valor>`.

| Nombre             | Significado |
| ------------------ | ----------- |
| `connect_timeout`  | segundos que se espera la conexión a **cada** dirección del destino antes de probar con la siguiente |

```
C: CONFIG
S: +OK settings follow
S: connect_timeout 10
S: .
```

### 5.8 `SET <setting> <value>`

Cambia una configuración. El nombre no distingue mayúsculas de minúsculas.
El cambio afecta a los intentos de conexión que empiecen después.

| Respuesta                                       | Cuándo |
| ----------------------------------------------- | ------ |
| `+OK connect_timeout set to <value>`            | se cambió |
| `-ERR invalid value, must be between 1 and 300` | el valor no es un entero en ese rango |
| `-ERR unknown setting`                          | no existe esa configuración |

### 5.9 `HELP`

Lista los comandos con sus argumentos, uno por línea.

### 5.10 `QUIT`

El servidor responde `+OK bye`, termina de enviar lo pendiente y cierra la
conexión.

### 5.11 Errores generales

Cualquier comando puede recibir estas respuestas:

| Respuesta                                          | Cuándo |
| -------------------------------------------------- | ------ |
| `-ERR empty command`                               | línea vacía o sólo espacios |
| `-ERR unknown command`                             | el comando no existe |
| `-ERR wrong number of arguments, usage: <uso>`     | cantidad de argumentos incorrecta |
| `-ERR authentication required`                     | el comando requiere `AUTH` |
| `-ERR line too long`                               | ver 3.1 |
| `-ERR invalid character in line`                   | ver 3.1 |

## 6. Ejemplo completo

```
S: +OK socks5d admin service ready
C: STATS
S: -ERR authentication required
C: AUTH root toor
S: +OK welcome root
C: ADDUSER beto secreto
S: +OK user added
C: USERS
S: +OK 2 users
S: ana
S: beto
S: .
C: QUIT
S: +OK bye
```

## 7. Consideraciones de seguridad

- El protocolo **no cifra**: las credenciales viajan en texto plano. Se
  recomienda que el servidor escuche sólo en la interfaz de loopback y,
  para administrar de forma remota, usar un túnel (por ejemplo `ssh -L`).
- El límite de 3 `AUTH` incorrectos por conexión dificulta probar
  contraseñas por fuerza bruta, pero no lo impide: un atacante puede
  reconectarse.
- Los cambios de usuarios no son persistentes: al reiniciar el servidor
  se pierden.
