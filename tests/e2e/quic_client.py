"""quic_client.py HOST SNI REQUEST [SECONDS]: opens a QUIC connection, sends REQUEST on one stream, prints the reply
(or its length and sha256 for `big N`). With SECONDS, keeps the connection and sends REQUEST on a new stream every
0.2 s for that long, then prints "every request answered" if each got its reply within 5 s."""

import asyncio
import hashlib
import ssl
import sys
import time

from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration


async def ask(conn, request):
    reader, writer = await conn.create_stream()
    writer.write(request.encode())
    writer.write_eof()
    return await asyncio.wait_for(reader.read(), 5)


async def main(host, sni, request, seconds=None):
    config = QuicConfiguration(is_client=True, alpn_protocols=["echo"], server_name=sni, verify_mode=ssl.CERT_NONE)
    if seconds is not None:
        async with connect(host, 443, configuration=config, wait_connected=True) as conn:
            end = time.monotonic() + float(seconds)
            while time.monotonic() < end:
                await ask(conn, request)
                await asyncio.sleep(0.2)
        print("every request answered")
        return
    async with connect(host, 443, configuration=config, wait_connected=True) as conn:
        reader, writer = await conn.create_stream()
        writer.write(request.encode())
        writer.write_eof()
        data = await asyncio.wait_for(reader.read(), 20)
    if request.startswith("big "):
        print(len(data), hashlib.sha256(data).hexdigest())
    else:
        print(data.decode(), end="")


asyncio.run(asyncio.wait_for(main(*sys.argv[1:5]), 30 + (float(sys.argv[4]) if len(sys.argv) > 4 else 0)))
