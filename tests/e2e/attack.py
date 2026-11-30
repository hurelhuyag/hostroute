"""Attack traffic for torture.sh. Each command prints one `key=value ...` summary line on stdout.

Spoofed packets use sources in 198.18.0.0/15, which the test host black-holes, so nothing escapes.
"""

import os
import random
import resource
import select
import socket
import struct
import sys
import time

from aioquic.quic.crypto import CryptoPair

PROXY = "198.51.100.1"
resource.setrlimit(resource.RLIMIT_NOFILE, (resource.getrlimit(resource.RLIMIT_NOFILE)[1],) * 2)


def client_hello(sni=None, pad=0, raw_sni=None):
    body = b"\x03\x03" + os.urandom(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
    ext = b"\x00\x2b\x00\x03\x02\x03\x04"
    name = raw_sni if raw_sni is not None else (sni.encode() if sni else None)
    if name is not None:
        n = len(name)
        ext += b"\x00\x00" + struct.pack("!HHBH", n + 5, n + 3, 0, n) + name
    ext += b"\x00\x15" + struct.pack("!H", pad) + b"\x00" * pad
    body += struct.pack("!H", len(ext)) + ext
    return b"\x01" + struct.pack("!I", len(body))[1:] + body


def tls_records(msg, size=16384):
    return b"".join(b"\x16\x03\x01" + struct.pack("!H", len(c)) + c for c in (msg[i : i + size] for i in range(0, len(msg), size)))


def varint(v):
    return bytes([v]) if v < 64 else struct.pack("!H", v | 0x4000)


def quic_initial(sni, dcid=None, pn=0):
    """A valid, correctly encrypted client Initial datagram (1200 bytes) carrying a ClientHello for `sni`."""
    dcid = dcid or os.urandom(8)
    hello = client_hello(sni, pad=100)
    payload = b"\x06" + varint(0) + varint(len(hello)) + hello
    header_len = 1 + 4 + 1 + len(dcid) + 1 + 0 + 1 + 2 + 1
    payload += b"\x00" * (1200 - header_len - len(payload) - 16)
    header = bytes([0xC0]) + struct.pack("!I", 1) + bytes([len(dcid)]) + dcid + b"\x00" + b"\x00"
    header += struct.pack("!H", (len(payload) + 1 + 16) | 0x4000) + bytes([pn])
    pair = CryptoPair()
    pair.setup_initial(cid=dcid, is_client=True, version=1)
    return pair.encrypt_packet(header, payload, pn)


def udp_payloads():
    """Hostile datagrams: kind -> generator of payloads."""
    forged = bytearray(quic_initial("www.example.test"))
    forged[-1] ^= 1  # breaks the AEAD tag
    return {
        "random": lambda: os.urandom(random.randint(1, 1400)),
        "short-header": lambda: bytes([0x40 | random.randint(0, 63)]) + os.urandom(1199),
        "small-initial": lambda: quic_initial("www.example.test")[:900],
        "forged-initial": lambda: bytes(forged),
        "version-negotiation": lambda: b"\xc0\x00\x00\x00\x00\x08" + os.urandom(1194),
        "unknown-version": lambda: b"\xc0\x1a\x2a\x3a\x4a\x08" + os.urandom(1194),
        "huge-dcid": lambda: b"\xc0\x00\x00\x00\x01\xff" + os.urandom(1194),
        "unmapped-sni": lambda: quic_initial("nope.example.test"),
        "no-sni": lambda: quic_initial(None),
    }


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def spoofed_ip():
    return socket.inet_ntoa(struct.pack("!I", (198 << 24 | 18 << 16) + random.randrange(1 << 17)))


def ip_header(src, dst, proto, length):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + length, 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))


def raw_socket():
    return socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)


def flood(duration, make_packet):
    s = raw_socket()
    sent, end = 0, time.time() + duration
    while time.time() < end:
        for _ in range(256):
            try:
                s.sendto(make_packet(), (PROXY, 0))
                sent += 1
            except OSError:
                pass
    return sent


def cmd_synflood(duration):
    def syn():
        src, sport = spoofed_ip(), random.randint(1024, 65535)
        tcp = struct.pack("!HHIIBBHHH", sport, 443, random.getrandbits(32), 0, 5 << 4, 0x02, 64240, 0, 0)
        pseudo = socket.inet_aton(src) + socket.inet_aton(PROXY) + struct.pack("!BBH", 0, 6, len(tcp))
        tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
        return ip_header(src, PROXY, 6, len(tcp)) + tcp

    print(f"sent={flood(float(duration), syn)}")


def cmd_udpflood(duration, kind):
    if kind == "valid-mapped":
        pool = [quic_initial("flood.example.test") for _ in range(2000)]
        payload = lambda: random.choice(pool)  # noqa: E731
    else:
        gen = udp_payloads()[kind]
        pool = [gen() for _ in range(500)]
        payload = lambda: random.choice(pool)  # noqa: E731

    def packet():
        data = payload()
        udp = struct.pack("!HHHH", random.randint(1024, 65535), 443, 8 + len(data), 0) + data
        return ip_header(spoofed_ip(), PROXY, 17, len(udp)) + udp

    print(f"sent={flood(float(duration), packet)}")


def cmd_udp_noreply():
    """Every hostile datagram from a real address: the proxy must never answer (no reflection/amplification)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((PROXY, 443))
    sent = 0
    for gen in udp_payloads().values():
        for _ in range(50):
            s.send(gen())
            sent += 1
    s.settimeout(2)
    received = 0
    try:
        while True:
            received += len(s.recv(65536))
    except (socket.timeout, ConnectionRefusedError):
        pass
    print(f"sent={sent} bytes_back={received}")


def connect(port=443):
    s = socket.create_connection((PROXY, port))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s


def readable(socks, timeout):
    poller = select.poll()
    by_fd = {s.fileno(): s for s in socks}
    for fd in by_fd:
        poller.register(fd, select.POLLIN)
    return [by_fd[fd] for fd, _ in poller.poll(timeout * 1000)]


def wait_closed(socks, timeout):
    """Waits for the proxy to close each socket. Returns (closed count, seconds to the last close, bytes received)."""
    start, last, received = time.time(), 0.0, 0
    open_socks = set(socks)
    while open_socks and time.time() - start < timeout:
        for s in readable(open_socks, 0.2):
            try:
                data = s.recv(65536)
            except OSError:
                data = b""
            received += len(data)
            if not data:
                open_socks.discard(s)
                last = time.time() - start
    for s in socks:
        s.close()
    return len(socks) - len(open_socks), last, received


def cmd_slowloris(n, interval):
    """n connections trickling a never-ending ClientHello, one byte per `interval` seconds."""
    n, interval = int(n), float(interval)
    prefix = b"\x16\x03\x01\x40\x00\x01\x00\x3f\xfc\x03\x03"
    socks = [connect() for _ in range(n)]
    start, alive = time.time(), {s: 0 for s in socks}
    while alive and time.time() - start < 30:
        for s in list(alive):
            i = alive[s]
            try:
                s.send(prefix[i : i + 1] if i < len(prefix) else b"\x00")
                alive[s] = i + 1
            except OSError:
                del alive[s]
        for s in readable(list(alive), 0):
            try:
                if not s.recv(1):
                    del alive[s]
            except OSError:
                alive.pop(s, None)
        time.sleep(interval)
    print(f"closed={n - len(alive)}/{n} seconds={time.time() - start:.1f}")
    for s in socks:
        s.close()


def cmd_idle(n, hold):
    """n connections that complete the handshake and never send a byte."""
    socks = [connect() for _ in range(int(n))]
    closed, last, received = wait_closed(socks, float(hold))
    print(f"closed={closed}/{n} last_close={last:.1f} bytes_back={received}")


def tcp_garbage():
    big_headers = b"GET / HTTP/1.1\r\n" + b"X-Pad: " + b"a" * 100 + b"\r\n"
    return {
        "random-bytes": os.urandom(4096),
        "tls-random": b"\x16" + os.urandom(4095),
        "tls-record-too-long": b"\x16\x03\x01\xff\xff" + os.urandom(100),
        "tls-zero-length-record": b"\x16\x03\x01\x00\x00",
        "tls-wrong-handshake-type": tls_records(b"\x02" + client_hello("www.example.test")[1:]),
        "tls-hello-claims-16mb": b"\x16\x03\x01\x40\x00\x01\xff\xff\xff" + os.urandom(16380) + tls_records(os.urandom(16000)),
        "tls-sni-nul": tls_records(client_hello(raw_sni=b"www.example.test\x00.evil")),
        "tls-sni-utf8": tls_records(client_hello(raw_sni="www.exämple.test".encode())),
        "tls-sni-300-chars": tls_records(client_hello("a" * 300 + ".test")),
        "tls-sni-length-overflow": tls_records(client_hello("www.example.test")[:-30] + b"\xff\xff" * 15),
        "tls-unmapped-sni": tls_records(client_hello("nope.example.test")),
        "tls-no-sni": tls_records(client_hello(None)),
        "tls-1-byte-records": tls_records(client_hello("www.example.test", pad=6000), 1)[:33000],
        "http-no-host-40k-headers": big_headers * 400,
        "http-40k-request-line": b"GET /" + b"a" * 40000 + b" HTTP/1.1\r\n",
        "http-host-userinfo": b"GET / HTTP/1.1\r\nHost: evil@www.example.test\r\n\r\n",
        "http-duplicate-host-first-unmapped": b"GET / HTTP/1.1\r\nHost: nope.example.test\r\nHost: www.example.test\r\n\r\n",
        "http-host-crlf-injection": b"GET / HTTP/1.1\r\nHost: nope.example.test\rHost: www.example.test\r\n\r\n",
        "http2-prior-knowledge": b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + os.urandom(100),
        "ssh-banner": b"SSH-2.0-OpenSSH_9.9\r\n",
        "smtp": b"EHLO attacker\r\n",
        "nul-bytes": b"\x00" * 8192,
        "lowercase-method": b"get / HTTP/1.1\r\nHost: www.example.test\r\n\r\n",
    }


def cmd_garbage(per_kind):
    """Each hostile first flight on `per_kind` connections: all must be closed, none may get a single byte back."""
    results = []
    for kind, payload in tcp_garbage().items():
        socks = []
        for _ in range(int(per_kind)):
            s = connect(80 if payload[:1] != b"\x16" else 443)
            try:
                s.sendall(payload)
            except OSError:
                pass
            socks.append(s)
        closed, last, received = wait_closed(socks, 15)
        ok = closed == len(socks) and received == 0
        results.append(ok)
        print(f"{'ok  ' if ok else 'BAD '} kind={kind} closed={closed}/{len(socks)} last_close={last:.1f} bytes_back={received}")
    print(f"summary bad={results.count(False)}")


def cmd_rst(n):
    """n connections that send a valid ClientHello for a mapped domain and immediately reset."""
    hello = tls_records(client_hello("www.example.test"))
    for _ in range(int(n)):
        s = connect()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.sendall(hello)
        s.close()
    print(f"sent={n}")


def cmd_backend_down(n, sni):
    """n connections routed to a backend that does not answer: each must be closed within the handshake timeout."""
    socks = []
    for _ in range(int(n)):
        s = connect()
        s.sendall(tls_records(client_hello(sni)))
        socks.append(s)
    closed, last, received = wait_closed(socks, 20)
    print(f"closed={closed}/{n} last_close={last:.1f} bytes_back={received}")


def cmd_sink():
    """Backend for flood.example.test: answers every datagram with a server-Initial-shaped packet carrying a fresh
    connection ID, the way a real QUIC server would. Spoofed clients never see it, so they can never confirm."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.10.0.7", 443))
    print("sink ready", flush=True)
    while True:
        data, addr = s.recvfrom(2048)
        if len(data) > 6 and data[0] & 0x80:
            scid_at = 6 + data[5]
            client_cid = data[scid_at + 1 : scid_at + 1 + data[scid_at]] if scid_at < len(data) else b""
            # Long header: DCID = the client's SCID, SCID = a fresh ID the client would have to switch to.
            reply = b"\xc0" + struct.pack("!I", 1) + bytes([len(client_cid)]) + client_cid + b"\x08" + os.urandom(8)
            s.sendto(reply + b"\x00\x40\x20" + os.urandom(32), addr)


if __name__ == "__main__":
    globals()["cmd_" + sys.argv[1].replace("-", "_")](*sys.argv[2:])
