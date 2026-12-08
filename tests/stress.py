#!/usr/bin/env python3
"""
Pruebas de stress del proxy SOCKS5 (sección "Pruebas de stress" del informe).

Levanta su propio servidor de origen en 127.0.0.1 y se conecta a él a través
del proxy, que tiene que estar corriendo.

  conns       abre conexiones SOCKS de a una y las deja abiertas, hasta
              llegar a --max o hasta que el proxy deje de responder.
              Al final verifica que todas las conexiones logradas sigan
              copiando datos y que el proxy atienda conexiones nuevas
              después de cerrarlas.

  throughput  descarga --mb MB por cliente con 1, 10, 100... clientes en
              paralelo, directo y a través del proxy, y compara.

Ejemplos:
  ulimit -n 4096
  ./build/socks5d -u ana:1234 &
  python3 tests/stress.py conns --max 700 --pid $!
  python3 tests/stress.py throughput --clients 1,10,100,500 --mb 50 --pid $!

Sólo usa la biblioteca estándar de Python 3.
"""
import argparse
import os
import selectors
import socket
import struct
import subprocess
import sys
import threading
import time


def socks_handshake(proxy, user, password, dst_port, timeout):
    """
    abre una conexión SOCKS5 a 127.0.0.1:dst_port. Manda saludo, auth y
    request juntos y lee las tres respuestas.

    @return (socket, None) si se conectó, o (None, motivo) si no
    """
    s = socket.create_connection(proxy, timeout=timeout)
    u, p = user.encode(), password.encode()
    s.sendall(b"\x05\x01\x02"
              + b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p
              + b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack(">H", dst_port))
    expected = 2 + 2 + 10
    got = b""
    why = None
    try:
        while len(got) < expected:
            chunk = s.recv(expected - len(got))
            if not chunk:
                why = "el proxy cerró la conexión"
                break
            got += chunk
    except socket.timeout:
        why = f"sin respuesta en {timeout} s"
    except OSError as e:
        why = f"error: {e.strerror}"
    if len(got) >= 6 and got[4:6] != b"\x05\x00":
        why = f"reply con REP {got[5]:02x}"
    if why is not None or got[0:2] != b"\x05\x02" or got[2:4] != b"\x01\x00":
        s.close()
        return None, why or f"respuesta inesperada {got.hex()}"
    s.settimeout(None)
    return s, None


def proxy_usage(pid):
    """(cpu acumulado en segundos, memoria residente en KB) del proceso"""
    if pid is None:
        return None
    try:
        # Linux: /proc tiene el tiempo en ticks (ps redondea a segundos)
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        with open(f"/proc/{pid}/status") as f:
            rss = next(int(l.split()[1]) for l in f if l.startswith("VmRSS:"))
        ticks = os.sysconf("SC_CLK_TCK")
        return (int(fields[11]) + int(fields[12])) / ticks, rss
    except OSError:
        pass
    out = subprocess.run(["ps", "-o", "time=,rss=", "-p", str(pid)],
                         capture_output=True, text=True).stdout.split()
    if len(out) != 2:
        return None
    t = out[0].split(":")  # [[hh:]mm:]ss.cc
    secs = 0.0
    for part in t:
        secs = secs * 60 + float(part.replace(",", "."))
    return secs, int(out[1])


# ---------------------------------------------------------------------------
# conexiones simultáneas
# ---------------------------------------------------------------------------

def echo_server(port):
    """servidor de eco en un solo hilo (selectors): devuelve lo que recibe"""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(4096)
    srv.setblocking(False)
    sel = selectors.DefaultSelector()
    sel.register(srv, selectors.EVENT_READ)

    def loop():
        while True:
            for key, _ in sel.select():
                if key.fileobj is srv:
                    try:
                        c, _ = srv.accept()
                    except OSError:
                        continue
                    c.setblocking(False)
                    sel.register(c, selectors.EVENT_READ)
                else:
                    c = key.fileobj
                    try:
                        data = c.recv(4096)
                    except OSError:
                        data = b""
                    if data:
                        try:
                            c.sendall(data)
                        except OSError:
                            pass
                    else:
                        sel.unregister(c)
                        c.close()
    threading.Thread(target=loop, daemon=True).start()


def cmd_conns(args):
    echo_server(args.origin_port)
    time.sleep(0.2)
    proxy = (args.proxy_host, args.proxy_port)

    conns = []
    failures = 0
    t0 = time.time()
    while len(conns) < args.max:
        try:
            s, why = socks_handshake(proxy, args.user, args.password,
                                     args.origin_port, args.timeout)
        except OSError as e:
            s, why = None, f"connect: {e.strerror}"
        if s is None:
            print(f"  conexión {len(conns) + failures + 1}: {why}")
            failures += 1
            if failures >= args.give_up:
                break
            continue
        failures = 0
        conns.append(s)
        if len(conns) % 100 == 0:
            print(f"  {len(conns)} conexiones abiertas "
                  f"({time.time() - t0:.1f} s)")
    elapsed = time.time() - t0
    print(f"conexiones establecidas y abiertas a la vez: {len(conns)}"
          f" (en {elapsed:.1f} s)")

    usage = proxy_usage(args.pid)
    if usage:
        print(f"memoria del proxy con {len(conns)} conexiones: "
              f"{usage[1] / 1024:.1f} MB")
        if len(conns) < args.max:
            # ¿el proxy queda girando sin poder aceptar (EMFILE)?
            time.sleep(1)
            usage2 = proxy_usage(args.pid)
            print(f"cpu del proxy durante 2 s con todos los fds en uso: "
                  f"{(usage2[0] - usage[0]) * 50:.0f} %")
            time.sleep(1)

    # todas siguen copiando?
    ok = 0
    for i, s in enumerate(conns):
        msg = b"ping %d\n" % i
        try:
            s.settimeout(5)
            s.sendall(msg)
            got = b""
            while len(got) < len(msg):
                chunk = s.recv(len(msg) - len(got))
                if not chunk:
                    break
                got += chunk
            ok += got == msg
        except OSError:
            pass
    print(f"conexiones que siguen copiando datos: {ok}/{len(conns)}")

    for s in conns:
        s.close()
    time.sleep(1)
    s, _ = socks_handshake(proxy, args.user, args.password, args.origin_port,
                           args.timeout)
    print("después de cerrarlas, una conexión nueva:",
          "OK" if s is not None else "FALLA")
    if s is not None:
        s.close()


# ---------------------------------------------------------------------------
# throughput
# ---------------------------------------------------------------------------

def source_server(port, total):
    """servidor que a cada conexión le manda `total' bytes y cierra"""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(4096)
    chunk = memoryview(bytes(1 << 20))

    def serve(c):
        left = total
        try:
            while left > 0:
                n = min(left, len(chunk))
                c.sendall(chunk[:n])
                left -= n
        except OSError:
            pass
        c.close()

    def loop():
        while True:
            c, _ = srv.accept()
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def download(args, via_proxy, results, stalled, i, total):
    try:
        if via_proxy:
            s, why = socks_handshake((args.proxy_host, args.proxy_port),
                                     args.user, args.password, args.origin_port,
                                     args.stall)
            if s is None:
                stalled.append(f"handshake: {why}")
                return
        else:
            s = socket.create_connection(("127.0.0.1", args.origin_port))
        # si no llega nada en `stall' segundos la descarga se da por colgada
        s.settimeout(args.stall)
        port = s.getsockname()[1]
        buf = bytearray(1 << 20)
        got = 0
        try:
            while True:
                n = s.recv_into(buf)
                if n == 0:
                    break
                got += n
        except socket.timeout:
            stalled.append(f"puerto local {port}: colgada después de "
                           f"{got} bytes")
        s.close()
        results[i] = got
    except OSError as e:
        stalled.append(f"error: {e.strerror}")


def cmd_throughput(args):
    total = args.mb * 1024 * 1024
    source_server(args.origin_port, total)
    time.sleep(0.2)
    print(f"{'modo':8} {'clientes':>8} {'total MB/s':>11} {'MB/s c/u':>9}"
          f" {'completas':>10} {'cpu proxy':>10}")
    for n in [int(x) for x in args.clients.split(",")]:
        for via_proxy in (False, True):
            results = [0] * n
            stalled = []
            before = proxy_usage(args.pid) if via_proxy else None
            threads = [threading.Thread(target=download,
                                        args=(args, via_proxy, results, stalled,
                                              i, total))
                       for i in range(n)]
            t0 = time.time()
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            dt = time.time() - t0
            after = proxy_usage(args.pid) if via_proxy else None
            mb = sum(results) / 1024 / 1024
            complete = sum(r == total for r in results)
            cpu = ""
            if before and after:
                cpu = f"{(after[0] - before[0]) / dt * 100:.0f} %"
            print(f"{'proxy' if via_proxy else 'directo':8} {n:8d} {mb / dt:11.0f}"
                  f" {mb / dt / n:9.1f} {complete:>5}/{n:<4} {cpu:>10}")
            for line in stalled[:10]:
                print(f"    {line}")
            sys.stdout.flush()


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--proxy-host", default="127.0.0.1")
    p.add_argument("--proxy-port", type=int, default=1080)
    p.add_argument("--user", default="ana")
    p.add_argument("--password", default="1234")
    p.add_argument("--origin-port", type=int, default=9997)
    p.add_argument("--pid", type=int,
                   help="pid del proxy, para medir su cpu y memoria")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("conns", help="máximo de conexiones simultáneas")
    c.add_argument("--max", type=int, default=1000)
    c.add_argument("--timeout", type=float, default=1.0,
                   help="segundos para completar cada handshake")
    c.add_argument("--give-up", type=int, default=5,
                   help="intentos fallidos seguidos para dejar de abrir")

    t = sub.add_parser("throughput", help="throughput directo vs. proxy")
    t.add_argument("--clients", default="1,10,100")
    t.add_argument("--mb", type=int, default=100,
                   help="MB que descarga cada cliente")
    t.add_argument("--stall", type=float, default=15,
                   help="segundos sin recibir nada para dar una descarga "
                        "por colgada")

    args = p.parse_args()
    {"conns": cmd_conns, "throughput": cmd_throughput}[args.cmd](args)


if __name__ == "__main__":
    main()
