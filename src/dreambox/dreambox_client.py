#!/usr/bin/env python3
"""Send a command to the DM500 Anubis solver and print its replies.

The DM500 listens on TCP 8765 with the same line protocol as the ESP32-S3
port. A scan is just:

    python3 dreambox_client.py --host 192.168.1.64 scan \\
        0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 12

The LOG lines carry live tries/rate/percent/ETA; SOLVED carries the nonce and
32-byte response as JSON; PASS has the same fields in query-string form.
"""
from __future__ import annotations

import argparse
import socket
import sys
import time


def send_command(sock: socket.socket, line: str) -> None:
    sock.sendall(line.encode("ascii") + b"\n")


def read_lines(sock: socket.socket, terminal, idle_timeout: float):
    """Yield decoded lines until terminal(line) is true or the socket idles."""
    buf = b""
    last = time.monotonic()
    sock.settimeout(0.2)
    while True:
        try:
            data = sock.recv(4096)
        except socket.timeout:
            data = b""
        if data:
            last = time.monotonic()
            buf += data
        elif buf and time.monotonic() - last > idle_timeout:
            break
        elif time.monotonic() - last > idle_timeout:
            break
        while b"\n" in buf:
            raw, buf = buf.split(b"\n", 1)
            line = raw.decode("utf-8", "replace").rstrip("\r")
            if line:
                yield line
                if terminal is not None and terminal(line):
                    return


def main() -> int:
    ap = argparse.ArgumentParser(description="DM500 Anubis solver client")
    ap.add_argument("--host", default="192.168.1.64")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--timeout", type=float, default=15.0,
                    help="seconds without a reply before giving up")
    sub = ap.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="solve a challenge")
    scan.add_argument("hex", help="challenge as hex (normally 64 digits)")
    scan.add_argument("bits", type=int, help="leading zero bits, 1..32")
    scan.add_argument("start", nargs="?", default=None,
                      help="starting nonce (optional)")
    scan.add_argument("id", nargs="?", default=None,
                      help="job id for the SOLVED/PASS reply (optional)")

    sub.add_parser("stop", help="stop the running scan")
    sub.add_parser("status", help="show current tries/rate/state")
    sub.add_parser("caps", help="show firmware/screen/protocol caps")
    sub.add_parser("ping", help="PONG")
    sub.add_parser("help", help="show the server's command list")
    sub.add_parser("quit", help="restore Enigma and exit the solver")

    args = ap.parse_args()

    if args.cmd == "scan":
        parts = ["SCAN", args.hex, str(args.bits)]
        if args.start is not None:
            parts.append(args.start)
        if args.id is not None:
            parts.append(args.id)
        command = " ".join(parts)
    else:
        command = args.cmd.upper()

    if args.cmd == "scan":
        terminal = lambda line: (
            line.startswith("PASS ")
            or line.startswith("STOPPED ")
            or line.startswith("EXHAUSTED ")
            or line.startswith("ERR ")
        )
        idle = args.timeout
    elif args.cmd == "stop":
        terminal = lambda line: line.startswith(("STOPPED ", "ERR "))
        idle = args.timeout
    elif args.cmd == "status":
        terminal = lambda line: line.startswith("STATUS ")
        idle = args.timeout
    elif args.cmd == "caps":
        terminal = lambda line: line.startswith("CAPS ")
        idle = args.timeout
    elif args.cmd == "ping":
        terminal = lambda line: line == "PONG"
        idle = args.timeout
    elif args.cmd == "quit":
        terminal = lambda line: line == "BYE"
        idle = args.timeout
    else:  # help
        terminal = None
        idle = 0.8

    try:
        with socket.create_connection((args.host, args.port),
                                      timeout=args.timeout) as sock:
            send_command(sock, command)
            last = None
            for line in read_lines(sock, terminal, idle):
                print(line, flush=True)
                last = line
                if terminal is not None and terminal(line):
                    break
            if args.cmd == "scan" and last is not None:
                if last.startswith(("ERR ", "STOPPED ", "EXHAUSTED ")):
                    return 1
            return 0
    except OSError as exc:
        print(f"dreambox: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
