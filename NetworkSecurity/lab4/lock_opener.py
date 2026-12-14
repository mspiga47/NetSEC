#!/usr/bin/env python3
import socket
import zlib

KEY = bytes.fromhex("8433dc89c21679e9d9b532")
OP_OPEN = 0x01

counter = 1000


def build_frame(counter_value: int, challenge: bytes) -> bytes:
    plaintext = bytes([OP_OPEN]) + counter_value.to_bytes(2, "little") + challenge
    crc = zlib.crc32(plaintext) & 0xFFFFFFFF
    plaintext += crc.to_bytes(4, "little")
    return bytes(a ^ b for a, b in zip(plaintext, KEY))


def handle_connection(conn: socket.socket):
    global counter
    f = conn.makefile("rwb")

    raw = f.readline()
    print("RX raw:", repr(raw))
    if not raw:
        print("!! connessione chiusa subito dal checker (nessuna riga ricevuta)")
        return

    line = raw.decode(errors="replace").strip()
    print("RX:", line)
    parts = line.split()
    if not parts or parts[0] != "NOTIFY":
        print(f"!! riga inattesa, mi aspettavo 'NOTIFY ...': {line!r}")
        return

    challenge_handle = parts[1]
    challenge = bytes.fromhex(parts[2])

    counter += 1

    cmd_handle_int = int(challenge_handle, 16) + 3
    cmd_handle = f"0x{cmd_handle_int:04x}"

    frame = build_frame(counter, challenge)
    reply = f"WRITE {cmd_handle} {frame.hex()}\n"
    print("TX:", reply.strip())
    f.write(reply.encode())
    f.flush()

    status_raw = f.readline()
    print("RX raw:", repr(status_raw))
    print("RX:", status_raw.decode(errors="replace").strip())


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 9101))
    srv.listen(5)
    print("In ascolto su 0.0.0.0:9101 ...")
    while True:
        conn, addr = srv.accept()
        print("Connessione da", addr)
        try:
            handle_connection(conn)
        except Exception:
            import traceback
            print("!! ERRORE durante la gestione della connessione:")
            traceback.print_exc()
        finally:
            conn.close()


if __name__ == "__main__":
    main()
