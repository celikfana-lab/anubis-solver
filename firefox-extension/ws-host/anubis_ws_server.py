#!/usr/bin/env python3
"""anubis_ws_server.py — local WebSocket host for the Firefox extension.

This is the same solver protocol as native-host/anubis_native.py, but instead of
Firefox launching a process and framing JSON over stdin/stdout, a small daemon
listens on loopback and speaks RFC 6455 WebSocket text frames.

    python3 firefox-extension/ws-host/anubis_ws_server.py
    # -> ws://127.0.0.1:8765/

Commands and frames are exactly the native host's:

    {"cmd": "ping"}                       -> {"ok": true, "pong": true}
    {"cmd": "info"}                       -> version/threads/backend info
    {"cmd": "get_backends"}               -> per-algorithm choices
    {"cmd": "set_backend", ...}           -> save one choice
    {"cmd": "autotune", "budgetMs": ...}  -> benchmark and save the winners
    {"cmd": "solve_stream", ...}          -> start / progress / done frames

Security: binds 127.0.0.1 by default, rejects browser-page Origins (only
moz-extension:// and chrome-extension:// are accepted when an Origin is sent),
and optionally requires a shared token (--token or ANUBIS_WS_TOKEN) that the
extension appends as ?token=... from the stored anubis_ws_token key.

No third-party dependencies: the WebSocket handshake/framing is implemented
with the standard library, like everything else in this project.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import struct
import sys
import threading
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAX_FRAME = 1 << 20


def _log(*parts: object) -> None:
    print("[anubis-ws]", *parts, file=sys.stderr, flush=True)


def _load_native_module():
    """Import anubis_native.py from the checkout or a dist directory."""
    for root in (HERE, HERE.parent, HERE.parent / "native-host"):
        if (root / "anubis_native.py").exists():
            sys.path.insert(0, str(root))
            break
    else:
        raise SystemExit(
            "cannot find anubis_native.py next to the WS host; looked in "
            f"{HERE}, {HERE.parent}, {HERE.parent / 'native-host'}"
        )
    import anubis_native  # noqa: PLC0415
    return anubis_native


WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class WebSocket:
    """Minimal server-side RFC 6455 connection (text frames + ping/pong/close)."""

    def __init__(self, sock: socket.socket, leftover: bytes = b""):
        self.sock = sock
        self.buf = bytearray(leftover)

    def _read_exact(self, n: int) -> bytes | None:
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                return None
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_frame(self):
        header = self._read_exact(2)
        if header is None:
            return None
        b1, b2 = header[0], header[1]
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            raw = self._read_exact(2)
            if raw is None:
                return None
            length = struct.unpack("!H", raw)[0]
        elif length == 127:
            raw = self._read_exact(8)
            if raw is None:
                return None
            length = struct.unpack("!Q", raw)[0]
        if length > MAX_FRAME:
            raise ValueError(f"frame of {length} bytes exceeds {MAX_FRAME}")
        mask = self._read_exact(4) if masked else None
        payload = self._read_exact(length) if length else b""
        if payload is None:
            return None
        if mask:
            payload = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        return fin, opcode, payload

    def send(self, opcode: int, payload: bytes) -> None:
        header = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            header.append(n)
        elif n < 65536:
            header.append(126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(127)
            header.extend(struct.pack("!Q", n))
        self.sock.sendall(bytes(header) + payload)

    def send_json(self, obj: dict) -> None:
        self.send(1, json.dumps(obj, separators=(",", ":")).encode("utf-8"))

    def close(self) -> None:
        try:
            self.send(8, b"")
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def handshake(sock: socket.socket, token: str | None):
    """Read the HTTP upgrade, validate it, return a WebSocket or None."""
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            return None
        data.extend(chunk)
        if len(data) > 65536:
            return None
    head, _, leftover = bytes(data).partition(b"\r\n\r\n")
    lines = head.decode("latin1").split("\r\n")
    parts = lines[0].split()
    if len(parts) < 3 or parts[0].upper() != "GET":
        sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
        return None
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    if (headers.get("upgrade", "").lower() != "websocket" or
            "upgrade" not in headers.get("connection", "").lower()):
        sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
        return None
    origin = headers.get("origin")
    if origin and not (origin.startswith("moz-extension://") or
                       origin.startswith("chrome-extension://")):
        sock.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
        return None
    parsed = urllib.parse.urlsplit(parts[1])
    if token:
        supplied = urllib.parse.parse_qs(parsed.query).get("token", [""])[0]
        if not supplied or supplied != token:
            sock.sendall(b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n")
            return None
    key = headers.get("sec-websocket-key")
    if not key:
        sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
        return None
    accept = base64.b64encode(
        hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
    ).decode("ascii")
    response = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n"
        "\r\n"
    )
    sock.sendall(response.encode("ascii"))
    return WebSocket(sock, leftover)


class Server:
    def __init__(self, host_module, token: str | None = None):
        self.native = host_module
        self.token = token
        self.host = host_module.SolverHost(log=_log)
        self.lock = threading.Lock()

    def handle_client(self, sock: socket.socket, addr) -> None:
        try:
            ws = handshake(sock, self.token)
            if ws is None:
                try:
                    sock.close()
                except OSError:
                    pass
                return
            _log(f"client {addr[0]}:{addr[1]} connected")
            fragments = bytearray()
            while True:
                frame = ws.read_frame()
                if frame is None:
                    break
                fin, opcode, payload = frame
                if opcode == 8:                       # close
                    ws.close()
                    break
                if opcode == 9:                       # ping
                    ws.send(10, payload)
                    continue
                if opcode == 10:                      # pong
                    continue
                if opcode in (1, 0):
                    if opcode == 1:
                        fragments = bytearray(payload)
                    else:
                        fragments.extend(payload)
                    if not fin:
                        continue
                    try:
                        request = json.loads(fragments.decode("utf-8"))
                    except Exception as err:
                        ws.send_json({"ok": False,
                                      "error": f"bad JSON: {err}"})
                        continue
                    fragments = bytearray()
                    with self.lock:
                        reply = self.native.handle_request(
                            request, self.host.get_solver,
                            lambda frame: ws.send_json(frame),
                        )
                    if reply is not None:
                        ws.send_json(reply)
                    continue
                ws.send_json({"ok": False,
                              "error": f"unsupported opcode {opcode}"})
        except (ConnectionError, OSError, ValueError) as err:
            _log("client error:", err)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def serve(self, bind_host: str, port: int) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((bind_host, port))
        listener.listen(16)
        actual_port = listener.getsockname()[1]
        shown = "127.0.0.1" if bind_host in ("", "0.0.0.0") else bind_host
        _log(f"listening on ws://{shown}:{actual_port}/")
        try:
            while True:
                sock, addr = listener.accept()
                thread = threading.Thread(
                    target=self.handle_client, args=(sock, addr), daemon=True
                )
                thread.start()
        except KeyboardInterrupt:
            pass
        finally:
            listener.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Local WebSocket solver host for the Anubis Firefox extension"
    )
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address (default 127.0.0.1)")
    parser.add_argument("--port", type=int,
                        default=int(os.environ.get("ANUBIS_WS_PORT", "8765")),
                        help="TCP port (default 8765; 0 picks a free port)")
    parser.add_argument("--token", default=os.environ.get("ANUBIS_WS_TOKEN", ""),
                        help="require ?token=... on the WebSocket URL")
    args = parser.parse_args(argv)
    if args.host not in ("127.0.0.1", "::1", "localhost"):
        _log("warning: binding a non-loopback address exposes the solver to "
             "the network; keep --token set")
    native = _load_native_module()
    server = Server(native, args.token or None)
    server.serve(args.host, args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
