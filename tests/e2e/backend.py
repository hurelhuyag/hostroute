"""Test backends. Every response names the peer address the backend saw, which must be the real client.

HTTP and HTTPS:  GET /         -> "peer=<ip> backend=<ip>:<port>"
                 GET /big?n=N  -> N bytes of a fixed pattern
                 POST /sha256  -> sha256 of the request body
QUIC (ALPN "echo"): a stream "peer" gets "peer=<ip> backend=quic"; "big N" gets N bytes.
"""

import asyncio
import hashlib
import http.server
import socketserver
import ssl
import sys
import threading

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived

CERT, KEY = sys.argv[1], sys.argv[2]
PATTERN = bytes(range(256)) * 4096


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/big?n="):
            n = int(self.path.split("=")[1])
            self.send_response(200)
            self.send_header("Content-Length", str(n))
            self.end_headers()
            while n > 0:
                chunk = PATTERN[: min(n, len(PATTERN))]
                self.wfile.write(chunk)
                n -= len(chunk)
            return
        host, port = self.server.server_address[:2]
        self.reply(f"peer={self.client_address[0]} backend={host}:{port}\n".encode())

    def do_POST(self):
        n = int(self.headers["Content-Length"])
        digest = hashlib.sha256()
        while n > 0:
            chunk = self.rfile.read(min(n, 1 << 20))
            if not chunk:  # the client went away mid-upload: nothing to answer
                self.close_connection = True
                return
            digest.update(chunk)
            n -= len(chunk)
        self.reply(digest.hexdigest().encode() + b"\n")

    def log_message(self, *args):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 1024

    def server_bind(self):
        # HTTPServer's version does a reverse DNS lookup, which hangs in a namespace without DNS.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class Server6(Server):
    address_family = __import__("socket").AF_INET6


def start(addr, port, tls):
    server = (Server6 if ":" in addr else Server)((addr, port), Handler)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT, KEY)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()


class Echo(QuicConnectionProtocol):
    def quic_event_received(self, event):
        if not isinstance(event, StreamDataReceived) or not event.end_stream:
            return
        request = event.data.decode()
        if request.startswith("big "):
            body = PATTERN * (int(request.split()[1]) // len(PATTERN) + 1)
            body = body[: int(request.split()[1])]
        else:
            peer = self._quic._network_paths[0].addr[0]
            body = f"peer={peer} backend=quic\n".encode()
        self._quic.send_stream_data(event.stream_id, body, end_stream=True)
        self.transmit()


async def main():
    for addr, http_port, tls_port in [("10.10.0.5", 80, 443), ("10.10.0.6", 8080, 8443), ("2001:db8:2::5", 80, 443)]:
        start(addr, http_port, False)
        start(addr, tls_port, True)
    config = QuicConfiguration(is_client=False, alpn_protocols=["echo"])
    config.load_cert_chain(CERT, KEY)
    await serve("10.10.0.5", 443, configuration=config, create_protocol=Echo)
    print("backends ready", flush=True)
    await asyncio.Future()


asyncio.run(main())
