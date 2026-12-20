#!/usr/bin/env python3
"""Measure the DM500 solver's sustained rate over the TCP protocol.

The scan runs at difficulty 32 so it cannot finish during the sample window.
Every trial starts a fresh SCAN, polls STATUS for the requested duration, then
STOPs. The rate is `tries * 1000 / elapsed_ms`, using the server's own clock and
attempt counter.

    python3 benchmark.py --host 192.168.1.64
    python3 benchmark.py --host 192.168.1.64 --trials 5 --seconds 5 --warmup 3
"""
from __future__ import annotations

import argparse
import json
import select
import socket
import statistics
import time

DEFAULT_CHALLENGE = (
    "0123456789abcdef0123456789abcdef"
    "0123456789abcdef0123456789abcdef"
)


class Box:
    def __init__(self, host: str, port: int):
        self.sock = socket.create_connection((host, port), timeout=5)
        self.sock.setblocking(False)
        self.buf = b""
        self.lines: list[str] = []

    def close(self) -> None:
        self.sock.close()

    def send(self, line: str) -> None:
        self.sock.sendall(line.encode("ascii") + b"\n")

    def pump(self, timeout: float) -> None:
        readable, _, _ = select.select([self.sock], [], [], timeout)
        if not readable:
            return
        data = self.sock.recv(4096)
        if not data:
            raise EOFError("DM500 closed the connection")
        self.buf += data
        while b"\n" in self.buf:
            raw, self.buf = self.buf.split(b"\n", 1)
            self.lines.append(raw.decode("utf-8", "replace").rstrip("\r"))

    def wait_for(self, prefix: str, timeout: float = 5.0) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            while self.lines:
                line = self.lines.pop(0)
                if line.startswith(prefix):
                    return line
            self.pump(min(0.2, max(0.0, deadline - time.monotonic())))
        raise TimeoutError(f"no {prefix!r} from DM500")

    def command(self, command: str, prefix: str, timeout: float = 5.0) -> str:
        self.send(command)
        return self.wait_for(prefix, timeout)


def run_trial(host: str, port: int, challenge: str, difficulty: int,
              seconds: float, trial_id: str) -> dict:
    box = Box(host, port)
    try:
        box.wait_for("LOG anubis-dreambox ready", 2.0)
        box.send(f"SCAN {challenge} {difficulty} {trial_id}")
        box.wait_for("LOG kernel sha-sw", 5.0)
        start = time.monotonic()
        last = {}
        while time.monotonic() - start < seconds:
            line = box.command("STATUS", "STATUS ", 3.0)
            try:
                last = json.loads(line.split(" ", 1)[1])
            except (IndexError, json.JSONDecodeError):
                last = {}
            time.sleep(0.25)
        box.command("STOP", "STOPPED ", 3.0)
    finally:
        box.close()
    tries = int(last.get("tries", 0))
    elapsed_ms = int(last.get("elapsed_ms", 0))
    rate = tries * 1000.0 / elapsed_ms if elapsed_ms else 0.0
    return {
        "id": trial_id,
        "seconds": seconds,
        "tries": tries,
        "elapsed_ms": elapsed_ms,
        "rate_hs": rate,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="DM500 sustained SHA-256 rate")
    ap.add_argument("--host", default="192.168.1.64")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--seconds", type=float, default=5.0)
    ap.add_argument("--warmup", type=float, default=3.0)
    ap.add_argument("--challenge", default=DEFAULT_CHALLENGE)
    ap.add_argument("--difficulty", type=int, default=32)
    ap.add_argument("--json", action="store_true", help="also print raw trials")
    args = ap.parse_args()

    warm = run_trial(args.host, args.port, args.challenge, args.difficulty,
                     args.warmup, "warmup")
    print(f"warm-up {args.warmup:g}s: {warm['rate_hs']:.0f} H/s "
          f"({warm['tries']} tries, {warm['elapsed_ms']} ms)")

    trials = []
    for i in range(1, args.trials + 1):
        r = run_trial(args.host, args.port, args.challenge, args.difficulty,
                      args.seconds, f"bench{i}")
        trials.append(r)
        print(f"trial {i} ({args.seconds:g}s): {r['rate_hs']:.0f} H/s "
              f"({r['tries']} tries, {r['elapsed_ms']} ms)")

    rates = [r["rate_hs"] for r in trials]
    mean = statistics.mean(rates)
    print(f"mean {mean:.0f} H/s = {mean / 1000.0:.2f} kH/s; "
          f"median {statistics.median(rates):.0f} H/s; "
          f"range {min(rates):.0f}-{max(rates):.0f} H/s")
    if args.json:
        print(json.dumps({"warmup": warm, "trials": trials}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
