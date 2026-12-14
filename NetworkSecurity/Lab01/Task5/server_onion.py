from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread, Lock
from urllib.parse import urlsplit
import sys


# token condiviso tra i due server
last_token = b""
lock = Lock()


class Handler(BaseHTTPRequestHandler):

    protocol_version = "HTTP/1.1"

    def reply(self, status, body=b""):

        self.send_response(status)

        self.send_header(
            "Content-Type",
            "text/plain; charset=utf-8"
        )

        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        self.wfile.write(body)

    def do_GET(self):

        path = urlsplit(self.path).path
        port = self.server.server_port

        # pagina principale del servizio onion
        if port == 8085 and path == "/":

            self.reply(200, b"Onion service is running")
            return

        # restituisco il token tramite vpn
        if port == 8090 and path == "/claim":

            with lock:
                token = last_token

            self.reply(200, token)
            return

        self.reply(404)

    def do_POST(self):

        global last_token

        path = urlsplit(self.path).path

        # accetto il token solo dal servizio onion
        if self.server.server_port != 8085:
            self.reply(405)
            return

        if path != "/claim":
            self.reply(404)
            return

        try:
            length = int(
                self.headers.get("Content-Length", "0")
            )

        except ValueError:
            self.reply(400)
            return

        if length <= 0 or length > 65536:
            self.reply(400)
            return

        token = self.rfile.read(length)

        if len(token) != length:
            self.reply(400)
            return

        # salvo il token ricevuto
        with lock:
            last_token = token

        self.reply(200, b"OK")


if __name__ == "__main__":

    if len(sys.argv) != 2:
        print("Uso: python3 server_onion.py IP_VPN")
        sys.exit(1)

    vpn_ip = sys.argv[1]

    onion_server = ThreadingHTTPServer(
        ("127.0.0.1", 8085),
        Handler
    )

    vpn_server = ThreadingHTTPServer(
        (vpn_ip, 8090),
        Handler
    )

    Thread(
        target=onion_server.serve_forever,
        daemon=True
    ).start()

    print("Server Onion locale attivo sulla porta 8085")
    print(f"Server VPN attivo su {vpn_ip}:8090")

    try:
        vpn_server.serve_forever()

    except KeyboardInterrupt:
        pass

    finally:
        onion_server.shutdown()
        onion_server.server_close()
        vpn_server.server_close()