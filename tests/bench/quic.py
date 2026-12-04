"""QUIC-shaped UDP load for bench.sh.

The proxy reads a flow's first datagrams and relays the rest unread, so loading it needs no real QUIC: each flow
starts with a valid client Initial for the name (which the proxy routes by), is confirmed with a packet addressed to
the connection ID the origin chose, and then carries short-header datagrams, which the origin echoes.

  quic.py origin ADDR PROCESSES
  quic.py load ADDR NAME PROCESSES FLOWS SIZE BATCH SECONDS     FLOWS per process; BATCH datagrams per send (GSO)
"""

import os
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e"))

UDP_SEGMENT, UDP_GRO = 103, 104
CID = b"benchcid"


def fork(n, work):
    """Runs `work(wait)` in n processes. Each calls `wait()` once it is set up; all return from it together."""
    ready, set_ready = os.pipe()
    go, set_go = os.pipe()

    def wait():
        os.write(set_ready, b"x")
        os.read(go, 1)  # returns when the parent closes the other end

    children = []
    for _ in range(n):
        pid = os.fork()
        if pid == 0:
            os.close(set_go)
            work(wait)
            os._exit(0)
        children.append(pid)
    for _ in range(n):
        os.read(ready, 1)
    os.close(set_go)
    failed = [pid for pid in children if os.waitpid(pid, 0)[1] != 0]
    if failed:
        sys.exit(f"{len(failed)} of {n} processes failed")


def origin(addr, processes):
    def serve(wait):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        s.setsockopt(socket.SOL_UDP, UDP_GRO, 1)
        s.bind((addr, 443))
        wait()
        # What a server's first packet tells the proxy: a long header whose source connection ID is the server's.
        hello = b"\xc0" + struct.pack("!I", 1) + b"\x00" + bytes([len(CID)]) + CID + b"\x00" * 40
        print("origin ready", flush=True)
        while True:
            data, ancillary, _, peer = s.recvmsg(65535, 64)
            if data[0] & 0x80:
                s.sendto(hello, peer)
                continue
            # A batch the kernel coalesced (GRO) goes back as one (GSO), as a QUIC server sends.
            size = next((struct.unpack("i", d[:4])[0] for lvl, kind, d in ancillary if kind == UDP_GRO), 0)
            if 0 < size < len(data):
                s.sendmsg([data], [(socket.SOL_UDP, UDP_SEGMENT, struct.pack("H", size))], 0, peer)
            else:
                s.sendto(data, peer)

    fork(processes, serve)


def load(addr, name, processes, flows, size, batch, seconds):
    from attack import quic_initial

    def run(wait):
        socks = []
        for _ in range(flows):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
            s.connect((addr, 443))
            s.settimeout(0.2)
            initial = quic_initial(name)
            packet = b"\x40" + CID + b"\x00" * (size - 1 - len(CID))
            for _ in range(50):  # the Initial, then the packet that proves this address to the proxy
                try:
                    s.send(initial)
                    s.recv(65535)
                    s.send(packet)
                    s.recv(65535)
                    break
                except socket.timeout:
                    pass
            else:
                os._exit(1)  # flow not established
            s.setblocking(False)
            s.setsockopt(socket.SOL_UDP, UDP_GRO, 1)
            if batch > 1:
                s.setsockopt(socket.SOL_UDP, UDP_SEGMENT, size)
            socks.append(s)
        payload = packet * batch
        wait()
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            for s in socks:
                try:
                    s.send(payload)
                except BlockingIOError:
                    pass
                try:  # the echoes; only to keep the sockets from filling up
                    while True:
                        s.recv(65535)
                except BlockingIOError:
                    pass

    fork(processes, run)


if __name__ == "__main__":
    if sys.argv[1] == "origin":
        origin(sys.argv[2], int(sys.argv[3]))
    else:
        load(sys.argv[2], sys.argv[3], *map(int, sys.argv[4:9]))
