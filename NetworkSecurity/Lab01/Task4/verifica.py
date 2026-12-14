import asyncio
import hashlib
import http.client
import os
import socket
import ssl
from pathlib import Path
from aioquic.asyncio import connect, QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration


name = "server.netsec.lab"
cert = str(Path(__file__).with_name("server.crt"))


def check_tcp():

    ctx = ssl.create_default_context(cafile=cert)
    ctx.set_alpn_protocols(["http/1.1"])

    client = http.client.HTTPSConnection(
        name, 4433, context=ctx, timeout=5
    )

    client.sock = ctx.wrap_socket(
        socket.create_connection(("127.0.0.1", 4433), 5),
        server_hostname=name
    )

    for path, expected in [
        ("/", b"OK"),
        ("/proto", b"HTTP/1.1"),
        ("/hash", hashlib.sha256(b"abc").hexdigest().encode())
    ]:

        if path == "/hash":
            client.request("POST", path, b"abc")
        else:
            client.request("GET", path)

        res = client.getresponse()

        assert res.status == 200 and res.read() == expected, path

        if path == "/":
            assert res.getheader("Alt-Svc") == 'h3=":4433"'

    client.close()

    print("OK TCP - HTTPS, Alt-Svc, /proto e /hash")


class Client(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):

        super().__init__(*args, **kwargs)

        self.http = H3Connection(self._quic)
        self.pending = {}

    def send(self, path, body=None):

        sid = self._quic.get_next_available_stream_id()

        future = asyncio.get_running_loop().create_future()

        self.pending[sid] = [future, None, bytearray()]

        self.http.send_headers(sid, [
            (b":method", b"GET" if body is None else b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"server.netsec.lab:4433"),
            (b":path", path)
        ], end_stream=body is None)

        if body is not None:
            self.http.send_data(sid, body, end_stream=True)

        self.transmit()

        return future

    def quic_event_received(self, event):

        for item in self.http.handle_event(event):

            if not isinstance(item, (HeadersReceived, DataReceived)):
                continue

            entry = self.pending[item.stream_id]

            if isinstance(item, HeadersReceived):
                entry[1] = dict(item.headers)[b":status"]

            else:
                entry[2].extend(item.data)

            if item.stream_ended:
                entry[0].set_result(
                    (entry[1], bytes(entry[2]))
                )


async def check_udp():

    config = QuicConfiguration(
        is_client=True,
        alpn_protocols=["h3"],
        server_name=name
    )

    config.load_verify_locations(cafile=cert)

    async with connect(
        "127.0.0.1",
        4433,
        configuration=config,
        create_protocol=Client
    ) as client:

        bodies = [
            os.urandom(n)
            for n in (
                0, 1, 4096, 65536,
                131072, 262144, 262144, 262144
            )
        ]

        jobs = [
            client.send(b"/"),
            client.send(b"/proto")
        ]

        jobs.extend(
            client.send(b"/hash", body)
            for body in bodies
        )

        results = await asyncio.gather(*jobs)

        assert results[:2] == [
            (b"200", b"OK"),
            (b"200", b"HTTP/3")
        ]

        for result, body in zip(results[2:], bodies):

            assert result == (
                b"200",
                hashlib.sha256(body).hexdigest().encode()
            )

        print("OK UDP - HTTP/3 e 8 hash paralleli sulla stessa connessione QUIC")


if __name__ == "__main__":

    check_tcp()

    asyncio.run(
        asyncio.wait_for(check_udp(), 20)
    )