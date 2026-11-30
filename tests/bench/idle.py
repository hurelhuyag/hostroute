"""idle.py HOST N: opens N connections that each send a ClientHello for www.example.test, so the proxy routes
them to the origin, then holds them open (the origin waits for the rest of the handshake). Prints "held N"."""

import resource
import socket
import sys
import time

sys.path.insert(0, "/work/tests/e2e")
from attack import client_hello, tls_records  # noqa: E402

resource.setrlimit(resource.RLIMIT_NOFILE, (resource.getrlimit(resource.RLIMIT_NOFILE)[1],) * 2)
host, n = sys.argv[1], int(sys.argv[2])
hello = tls_records(client_hello("www.example.test"))
socks = []
for _ in range(n):
    s = socket.create_connection((host, 443))
    s.sendall(hello)
    socks.append(s)
# Let every connection reach the relaying state (origin answered the ClientHello).
for s in socks:
    s.settimeout(10)
    try:
        s.recv(1)
    except OSError:
        pass
print(f"held {len(socks)}", flush=True)
time.sleep(600)
