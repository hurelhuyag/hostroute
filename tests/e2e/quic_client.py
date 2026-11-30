"""quic_client.py HOST SNI REQUEST: opens a QUIC connection, sends REQUEST on one stream, prints the reply
(or its length and sha256 for `big N`)."""

import asyncio
import hashlib
import ssl
import sys

from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration


async def main(host, sni, request):
    config = QuicConfiguration(is_client=True, alpn_protocols=["echo"], server_name=sni, verify_mode=ssl.CERT_NONE)
    async with connect(host, 443, configuration=config, wait_connected=True) as conn:
        reader, writer = await conn.create_stream()
        writer.write(request.encode())
        writer.write_eof()
        data = await asyncio.wait_for(reader.read(), 20)
    if request.startswith("big "):
        print(len(data), hashlib.sha256(data).hexdigest())
    else:
        print(data.decode(), end="")


asyncio.run(asyncio.wait_for(main(*sys.argv[1:4]), 30))
