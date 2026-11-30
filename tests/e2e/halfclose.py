"""Half-close and reset tests through the proxy.

    halfclose.py server LOG          backend on 10.10.0.7:7443 (plain TCP behind a routing ClientHello)
    halfclose.py client MODE [N]     one client connection, prints the outcome

Every client connection starts with a TLS ClientHello for halfclose.example.test (so the proxy routes it), then a
mode byte:
  A  client sends N bytes and FIN; the backend reads to EOF, waits 1 s, answers "<n> <sha256>" and closes.
  B  backend sends "server-done" and FIN first; the client then sends N bytes and FIN; the backend logs what it got.
  R  backend resets the connection at once.
"""

import hashlib
import os
import socket
import struct
import sys
import time

sys.path.insert(0, "/work/tests/e2e")
from attack import client_hello, tls_records  # noqa: E402

PROXY = ("198.51.100.1", 443)


def read_exact(s, n):
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def read_to_eof(s):
    digest, n = hashlib.sha256(), 0
    while chunk := s.recv(1 << 20):
        digest.update(chunk)
        n += len(chunk)
    return n, digest.hexdigest()


def serve(log):
    lst = socket.socket()
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind(("10.10.0.7", 7443))
    lst.listen(64)
    print("halfclose ready", flush=True)
    while True:
        conn, _ = lst.accept()
        try:
            header = read_exact(conn, 5)
            read_exact(conn, struct.unpack("!H", header[3:5])[0])  # the routing ClientHello
            mode = read_exact(conn, 1)
            if mode == b"A":
                n, sha = read_to_eof(conn)
                time.sleep(1)
                conn.sendall(f"{n} {sha}".encode())
            elif mode == b"B":
                conn.sendall(b"server-done")
                conn.shutdown(socket.SHUT_WR)
                n, sha = read_to_eof(conn)
                with open(log, "a") as f:
                    f.write(f"B {n} {sha}\n")
            elif mode == b"R":
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except (EOFError, OSError):
            pass
        conn.close()


def client(mode, n):
    payload = os.urandom(n)
    expected = f"{n} {hashlib.sha256(payload).hexdigest()}"
    s = socket.create_connection(PROXY)
    s.settimeout(30)
    head = tls_records(client_hello("halfclose.example.test")) + mode.encode()
    if mode == "A":
        # Cork so that, for small payloads, ClientHello, data and FIN leave in one segment: all of it is queued
        # before the proxy even accepts the connection.
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1)
        s.sendall(head + payload)
        s.shutdown(socket.SHUT_WR)
        got = b""
        while chunk := s.recv(65536):
            got += chunk
        print("ok" if got.decode() == expected else f"mismatch: got [{got.decode()}] want [{expected}]")
    elif mode == "B":
        s.sendall(head)
        got = b""
        while chunk := s.recv(65536):
            got += chunk
        if got != b"server-done":
            print(f"mismatch: got {got!r} before EOF")
            return
        s.sendall(payload)  # the backend already sent FIN; this direction must still work
        s.shutdown(socket.SHUT_WR)
        s.recv(1)  # wait for the backend to finish reading
        print(f"sent {expected}")
    elif mode == "R":
        s.sendall(head)
        try:
            data = s.recv(65536)
            print("closed normally (FIN)" if not data else f"got data {data!r}")
        except ConnectionResetError:
            print("reset")


if __name__ == "__main__":
    if sys.argv[1] == "server":
        serve(sys.argv[2])
    else:
        client(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 0)
