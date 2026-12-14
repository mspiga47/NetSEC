import socketserver
from threading import Lock

# tutti i client usano lo stesso dizionario
store = {}
lock = Lock()


def execute(line):
    if line == b"PING":
        return b"PONG"

    command, space, args = line.partition(b" ")

    if command == b"ECHO" and space:
        return args

    if command == b"SET":
        key, _, value = args.partition(b" ")
        if not key or not value:
            return b"ERR"
        with lock:
            store[key] = value
        return b"OK"

    if command == b"GET" and args and b" " not in args:
        with lock:
            return store.get(args, b"NOT_FOUND")

    return b"ERR"


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            # aspetta una riga completa anche se arriva in piu pezzi
            for line in self.rfile:
                if not line.endswith(b"\n"):
                    break

                # tolgo solo il newline per mantenere gli spazi
                response = execute(line[:-1])
                self.wfile.write(response + b"\n")

        except ConnectionError:
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    with Server(("0.0.0.0", 9001), Handler) as server:
        print("Server TCP in ascolto sulla porta 9001")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass