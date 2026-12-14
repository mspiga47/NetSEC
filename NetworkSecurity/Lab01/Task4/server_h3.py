import asyncio
import hashlib
import ssl
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamReset, ConnectionTerminated
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


PORT = 4433
NAME = "server.netsec.lab"


def certificate(folder):
    # stesso certificato per entrambi i protocolli
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, NAME)
    ])

    now = datetime.now(timezone.utc)

    cert = (x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(NAME)]),
                False
            )
            .sign(key, hashes.SHA256()))

    path = Path(folder) / "server.key"

    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()
    ))

    public = Path(__file__).with_name("server.crt")
    public.write_bytes(cert.public_bytes(
        serialization.Encoding.PEM
    ))

    return str(public), str(path)


def response(method, path, protocol, digest):

    if method == "GET" and path == "/":
        return 200, b"OK"

    if method == "GET" and path == "/proto":
        return 200, protocol

    if method == "POST" and path == "/hash":
        return 200, digest.hexdigest().encode()

    return 404, b"Not found"


class HTTPS(BaseHTTPRequestHandler):

    protocol_version = "HTTP/1.1"

    def handle_request_body(self):

        digest = hashlib.sha256()

        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self.send_error(400)

        if size < 0 or self.headers.get("Transfer-Encoding"):
            return self.send_error(400)

        while size:
            block = self.rfile.read(min(size, 65536))

            if not block:
                return self.send_error(400)

            digest.update(block)
            size -= len(block)

        status, body = response(
            self.command,
            self.path,
            b"HTTP/1.1",
            digest
        )

        self.send_response(status)
        self.send_header("Alt-Svc", 'h3=":4433"')
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = handle_request_body


class HTTP3(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.http = H3Connection(self._quic)
        self.requests = {}

    def quic_event_received(self, event):

        if isinstance(event, StreamReset):
            self.requests.pop(event.stream_id, None)

        if isinstance(event, ConnectionTerminated):
            self.requests.clear()

        for item in self.http.handle_event(event):

            if not isinstance(item, (HeadersReceived, DataReceived)):
                continue

            sid = item.stream_id

            # ogni stream ha il proprio hash
            if isinstance(item, HeadersReceived) and sid not in self.requests:

                headers = dict(item.headers)

                self.requests[sid] = (
                    headers[b":method"].decode("ascii", "replace"),
                    headers[b":path"].decode("ascii", "replace"),
                    hashlib.sha256()
                )

            if sid not in self.requests:
                continue

            method, path, digest = self.requests[sid]

            # aggiungo i dati ricevuti all hash dello stream
            if isinstance(item, DataReceived):
                digest.update(item.data)

            if item.stream_ended:

                del self.requests[sid]

                status, body = response(
                    method,
                    path,
                    b"HTTP/3",
                    digest
                )

                self.http.send_headers(sid, [
                    (b":status", str(status).encode()),
                    (b"content-type", b"text/plain"),
                    (b"content-length", str(len(body)).encode())
                ])

                self.http.send_data(
                    sid,
                    body,
                    end_stream=True
                )

                self.transmit()


async def main():

    # configurazione del server https
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.set_alpn_protocols(["http/1.1"])

    # configurazione del server quic
    quic = QuicConfiguration(
        is_client=False,
        alpn_protocols=["h3"]
    )

    with TemporaryDirectory() as folder:

        cert, key = certificate(folder)

        tls.load_cert_chain(cert, key)
        quic.load_cert_chain(cert, key)

    with ThreadingHTTPServer(("0.0.0.0", PORT), HTTPS) as tcp:

        tcp.socket = tls.wrap_socket(
            tcp.socket,
            server_side=True
        )

        udp = await serve(
            "0.0.0.0",
            PORT,
            configuration=quic,
            create_protocol=HTTP3
        )

        Thread(
            target=tcp.serve_forever,
            daemon=True
        ).start()

        print("HTTPS attivo su TCP 4433")
        print("HTTP/3 attivo su UDP 4433")

        try:
            await asyncio.Event().wait()

        finally:
            udp.close()
            tcp.shutdown()


if __name__ == "__main__":
    try:
        asyncio.run(main())

    except KeyboardInterrupt:
        pass