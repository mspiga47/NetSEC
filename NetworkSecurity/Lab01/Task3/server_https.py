import json
import secrets
import ssl
import subprocess
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread, Lock
from urllib.parse import urlsplit

folder = Path(__file__).resolve().parent
cert = folder / "server.crt"
key = folder / "server.key"
sessions = {}
lock = Lock()


def make_certificate():
    # genera la chiave privata solo sul computer che avvia il server
    if cert.exists() and key.exists():
        return

    if key.exists() or cert.exists():
        raise RuntimeError("Coppia server.key e server.crt incompleta")

    subprocess.run([
        "openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
        "-sha256", "-days", "365", "-config", str(folder / "server.cnf"),
        "-keyout", str(key), "-out", str(cert)
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    key.chmod(0o600)


class Handler(BaseHTTPRequestHandler):

    def reply(self, status, data=None, token=None):
        is_json = isinstance(data, dict)
        body = (json.dumps(data) if is_json else data or "").encode()

        self.send_response(status)
        self.send_header("Content-Type", "application/json" if is_json else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")

        if token:
            self.send_header("Set-Cookie", f"session={token}; Path=/; Secure; HttpOnly")

        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.server.server_port != 8443 or urlsplit(self.path).path != "/login":
            return self.reply(404)

        try:
            size = int(self.headers.get("Content-Length", "0"))

            if not 0 < size <= 65536:
                return self.reply(400)

            data = json.loads(self.rfile.read(size).decode())

        except (ValueError, RecursionError):
            return self.reply(400)

        if not isinstance(data, dict) or not isinstance(data.get("user"), str):
            return self.reply(400)

        if data.get("password") != "netsec":
            return self.reply(401)

        token = secrets.token_urlsafe(32)

        with lock:
            sessions[token] = data["user"]

        self.reply(200, token=token)

    def do_GET(self):
        path = urlsplit(self.path).path

        if self.server.server_port == 8444:
            if path != "/whoami":
                return self.reply(404)

            # TLS ha gia verificato il certificato del client
            subject = self.connection.getpeercert()["subject"]

            for group in subject:
                for field, value in group:
                    if field == "commonName":
                        return self.reply(200, value)

            return self.reply(400)

        if path == "/":
            return self.reply(200, "OK")

        if path != "/me":
            return self.reply(404)

        cookies = SimpleCookie()

        try:
            cookies.load(self.headers.get("Cookie", ""))
            token = cookies["session"].value

        except (CookieError, KeyError):
            return self.reply(401)

        with lock:
            user = sessions.get(token)

        if user is None:
            return self.reply(401)

        self.reply(200, {"user": user})


def start_server(port):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))

    if port == 8444:
        context.load_verify_locations(cafile=str(folder / "ca.crt"))
        context.verify_mode = ssl.CERT_REQUIRED

    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)

    return server


if __name__ == "__main__":
    make_certificate()

    with start_server(8443) as https, start_server(8444) as mtls:
        Thread(target=mtls.serve_forever, daemon=True).start()

        print("HTTPS attivo sulla porta 8443")
        print("mTLS attivo sulla porta 8444")

        try:
            https.serve_forever()

        except KeyboardInterrupt:
            pass

        finally:
            mtls.shutdown()