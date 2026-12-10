#!/usr/bin/env bash
#
# Prueba de integración: levanta el servidor y lo usa como lo usaría un
# cliente real (curl por el proxy y socks5ctl contra el servicio de
# administración). Necesita bash, curl y python3. Corre en CI y local:
#
#   make && tests/smoke.sh
#
# Termina con código 0 si pasó todo. Si el servidor fue compilado con
# `make SANITIZE=1`, además falla si AddressSanitizer o UBSan reportan algo.
#
set -u

# con NO_PROXY=127.0.0.1 (o localhost), curl ignora -x y va directo al
# origen: las pruebas darían resultados falsos
unset NO_PROXY no_proxy

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SERVER="$ROOT/build/socks5d"
CTL="$ROOT/build/socks5ctl"

SOCKS_PORT=${SOCKS_PORT:-21080}
MGMT_PORT=${MGMT_PORT:-28080}
ORIGIN_PORT=${ORIGIN_PORT:-28888}
CLOSED_PORT=${CLOSED_PORT:-28889}   # puerto donde no escucha nadie

for bin in "$SERVER" "$CTL"; do
    if [ ! -x "$bin" ]; then
        echo "no existe $bin: compilá primero con make" >&2
        exit 1
    fi
done

WORK=$(mktemp -d)
PIDS=()
failures=0

cleanup() {
    for p in "${PIDS[@]}"; do
        kill "$p" 2>/dev/null
    done
    rm -rf "$WORK"
}
trap cleanup EXIT

ok()   { printf '  ok    %s\n' "$1"; }
fail() { printf '  FALLA %s\n' "$1"; failures=$((failures + 1)); }

# espera hasta que haya algo escuchando en 127.0.0.1:$1
wait_port() {
    for _ in $(seq 50); do
        (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

# --- servidor de origen -------------------------------------------------------
mkdir "$WORK/www"
echo hola > "$WORK/www/index.html"
head -c 50000000 /dev/urandom > "$WORK/www/big.bin"
(cd "$WORK/www" && exec python3 -m http.server "$ORIGIN_PORT" --bind 127.0.0.1) \
    >/dev/null 2>&1 &
PIDS+=($!)

ipv6=0
if python3 -c "import socket; socket.socket(socket.AF_INET6).bind(('::1', 0))" 2>/dev/null; then
    ipv6=1
    (cd "$WORK/www" && exec python3 -m http.server "$((ORIGIN_PORT + 2))" --bind ::1) \
        >/dev/null 2>&1 &
    PIDS+=($!)
fi

# --- proxy --------------------------------------------------------------------
(cd "$WORK" && exec "$SERVER" -p "$SOCKS_PORT" -P "$MGMT_PORT" \
    -u ana:1234 -a root:toor) > "$WORK/server.out" 2>&1 &
SERVER_PID=$!
PIDS+=($SERVER_PID)

if ! wait_port "$SOCKS_PORT" || ! wait_port "$ORIGIN_PORT"; then
    echo "el servidor o el origen no arrancaron"
    cat "$WORK/server.out"
    exit 1
fi

PROXY="ana:1234@127.0.0.1:$SOCKS_PORT"
CURL=(curl -s --max-time 20)

echo "== proxy SOCKS5"

out=$("${CURL[@]}" -x "socks5://$PROXY" "http://127.0.0.1:$ORIGIN_PORT/index.html")
[ "$out" = hola ] && ok "IPv4 literal" || fail "IPv4 literal: '$out'"

# localhost resuelve a ::1 y 127.0.0.1; el origen sólo escucha en IPv4, así
# que si ::1 viene primero el proxy tiene que reintentar con la siguiente
out=$("${CURL[@]}" -x "socks5h://$PROXY" "http://localhost:$ORIGIN_PORT/index.html")
[ "$out" = hola ] && ok "nombre (lo resuelve el proxy)" || fail "nombre: '$out'"

if [ $ipv6 = 1 ]; then
    out=$("${CURL[@]}" -x "socks5://$PROXY" "http://[::1]:$((ORIGIN_PORT + 2))/index.html")
    [ "$out" = hola ] && ok "IPv6 literal" || fail "IPv6 literal: '$out'"
else
    echo "  --    IPv6 literal (no hay ::1 en esta máquina)"
fi

"${CURL[@]}" -x "socks5h://$PROXY" "http://localhost:$ORIGIN_PORT/big.bin" \
    -o "$WORK/big.out"
cmp -s "$WORK/big.out" "$WORK/www/big.bin" \
    && ok "descarga de 50 MB sin cambios" || fail "descarga de 50 MB"

"${CURL[@]}" -x "socks5://ana:mal@127.0.0.1:$SOCKS_PORT" \
    "http://127.0.0.1:$ORIGIN_PORT/" -o /dev/null
rc=$?
[ $rc -ne 0 ] && ok "contraseña incorrecta rechazada (curl $rc)" \
    || fail "contraseña incorrecta aceptada"

"${CURL[@]}" -x "socks5://$PROXY" "http://127.0.0.1:$CLOSED_PORT/" -o /dev/null
sleep 0.2
grep -q "	$CLOSED_PORT	5$" "$WORK/access.log" \
    && ok "puerto cerrado: REP 05 en access.log" || fail "puerto cerrado: no hay REP 05 en access.log"

echo "== administración"

"$CTL" -P "$MGMT_PORT" -u root:toor stats > "$WORK/stats.out" 2>&1 \
    && ok "stats" || fail "stats: $(cat "$WORK/stats.out")"

"$CTL" -P "$MGMT_PORT" -u root:toor adduser beto abcd >/dev/null 2>&1
out=$("${CURL[@]}" -x "socks5://beto:abcd@127.0.0.1:$SOCKS_PORT" \
    "http://127.0.0.1:$ORIGIN_PORT/index.html")
[ "$out" = hola ] && ok "usuario agregado en caliente" || fail "adduser: '$out'"

"$CTL" -P "$MGMT_PORT" -u root:toor deluser beto >/dev/null 2>&1
"${CURL[@]}" -x "socks5://beto:abcd@127.0.0.1:$SOCKS_PORT" \
    "http://127.0.0.1:$ORIGIN_PORT/" -o /dev/null \
    && fail "deluser: el usuario borrado sigue entrando" || ok "usuario borrado en caliente"

"$CTL" -P "$MGMT_PORT" -u root:mal stats >/dev/null 2>&1
rc=$?
[ $rc -eq 2 ] && ok "admin con contraseña incorrecta (salida 2)" \
    || fail "admin con contraseña incorrecta: salida $rc"

echo "== conexiones simultáneas"

python3 -I "$ROOT/tests/stress.py" --proxy-port "$SOCKS_PORT" \
    --origin-port "$((ORIGIN_PORT + 3))" conns --max 520 > "$WORK/conns.out" 2>&1
n=$(sed -n 's/^conexiones establecidas y abiertas a la vez: \([0-9]*\).*/\1/p' "$WORK/conns.out")
if [ "${n:-0}" -ge 500 ] && grep -q "copiando datos: $n/$n" "$WORK/conns.out" \
        && grep -q "una conexión nueva: OK" "$WORK/conns.out"; then
    ok "$n conexiones abiertas a la vez, todas copiando"
else
    fail "conexiones simultáneas:"
    cat "$WORK/conns.out"
fi

echo "== cierre"

kill -INT "$SERVER_PID"
wait "$SERVER_PID"
rc=$?
[ $rc -eq 0 ] && ok "SIGINT: el servidor terminó con código 0" \
    || fail "SIGINT: el servidor terminó con código $rc"

if grep -qE "ERROR: AddressSanitizer|ERROR: LeakSanitizer|runtime error:" "$WORK/server.out"; then
    fail "los sanitizers reportaron errores:"
    cat "$WORK/server.out"
fi

echo
if [ $failures -eq 0 ]; then
    echo "todo OK"
else
    echo "$failures prueba(s) fallaron"
    exit 1
fi
