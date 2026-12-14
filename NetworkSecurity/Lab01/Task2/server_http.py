import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count
from threading import Lock
from urllib.parse import parse_qs, urlsplit

# le note restano in memoria finche il server e attivo
notes = {}
ids = count(1)
lock = Lock()


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, data=None, allow=None):
        body = b"" if data is None else json.dumps(data).encode()
        self.send_response(status)
        if allow:
            self.send_header("Allow", allow)
        if data is not None:
            self.send_header("Content-Type", "application/json")
        if status != 204:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def create_note(self):
        if self.headers.get_content_type() != "application/json":
            return self.reply(415)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size <= 0:
                return self.reply(400)
            data = json.loads(self.rfile.read(size).decode("utf-8"), parse_constant=reject_constant)
        except (ValueError, OverflowError, RecursionError):

            return self.reply(400)
        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            return self.reply(400)

        with lock:
            note_id = next(ids)
            notes[note_id] = data["text"]
        self.reply(201, {"id": note_id})


    def route(self):
        url = urlsplit(self.path)
        method = self.command
        if url.path in ("/", "/echo"):
            if method != "GET":
                return self.reply(405, allow="GET")
            if url.path == "/":
                return self.reply(200)
            # parse_qs decodifica gli spazi e i caratteri speciali
            params = parse_qs(url.query, keep_blank_values=True)
            return self.reply(200, {"msg": params.get("msg", [""])[0]})

        if url.path == "/notes":
            if method != "POST":
                return self.reply(405, allow="POST")
            return self.create_note()

        match = re.fullmatch(r"/notes/([0-9]+)", url.path)
        if not match:
            return self.reply(404)
        try:
            note_id = int(match.group(1))
        except ValueError:
            return self.reply(404)
        if method not in ("GET", "DELETE"):
            return self.reply(405, allow="GET, DELETE")

        with lock:
            text = notes.get(note_id)
            if method == "DELETE":
                notes.pop(note_id, None)
        if text is None:
            return self.reply(404)
        if method == "DELETE":
            return self.reply(204)
        self.reply(200, {"id": note_id, "text": text})

    # anche i metodi non previsti passano dal controllo della rotta
    def __getattr__(self, name):
        if name.startswith("do_"):
            return self.route
        raise AttributeError(name)


def reject_constant(value):
    raise ValueError(value)

if __name__ == "__main__":
    with ThreadingHTTPServer(("0.0.0.0", 8080), Handler) as server:
        print("Server HTTP in ascolto sulla porta 8080")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
