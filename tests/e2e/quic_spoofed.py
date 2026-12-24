"""quic_spoofed.py HOST ME SNI SPOOFED_SNI: a QUIC connection to SNI goes quiet, someone sends the proxy a valid
Initial for SPOOFED_SNI from this client's address (ME) and port, and the client then asks for 100 KB. Prints
"answered" if that takes less than 3 s (it takes milliseconds undisturbed), otherwise how it went."""

import asyncio
import socket
import ssl
import struct
import sys
import time

from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection

SIZE = 100_000
QUIET = 2.5  # longer than UDP_REUSE_QUIET (src/udp.rs), so the Initial counts as a reused port


def config(sni):
    return QuicConfiguration(is_client=True, alpn_protocols=["echo"], server_name=sni, verify_mode=ssl.CERT_NONE)


def spoof(host, me, port, sni):
    """Sends the first flight of a real client, from a raw socket: nothing here ever sees the answer."""
    client = QuicConnection(configuration=config(sni))
    client.connect((host, 443), now=time.time())
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    for data, _ in client.datagrams_to_send(now=time.time()):
        udp = struct.pack("!HHHH", port, 443, 8 + len(data), 0) + data
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, socket.IPPROTO_UDP, 0,
                         socket.inet_aton(me), socket.inet_aton(host))
        raw.sendto(ip + udp, (host, 0))


async def ask(conn):
    reader, writer = await conn.create_stream()
    writer.write(f"big {SIZE}".encode())
    writer.write_eof()
    start = time.monotonic()
    got = len(await asyncio.wait_for(reader.read(), 25))
    return got, time.monotonic() - start


async def main(host, me, sni, spoofed_sni):
    async with connect(host, 443, configuration=config(sni)) as conn:
        await ask(conn)
        await asyncio.sleep(QUIET)
        spoof(host, me, conn._transport.get_extra_info("sockname")[1], spoofed_sni)
        await asyncio.sleep(0.3)
        got, took = await ask(conn)
    print("answered" if got == SIZE and took < 3 else f"{got} bytes after {took:.1f} s")


asyncio.run(main(*sys.argv[1:]))
