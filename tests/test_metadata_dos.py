#!/usr/bin/env python3
"""Live bounded test for Anubis v1.29.x challenge-metadata amplification (3-1).

Starts the local betterAnusbis gate and, when a working Anubis binary is
available, an upstream Anubis beside a throwaway backend. Each gate is sent a
small bounded burst of 900 KiB User-Agent requests and its RSS delta is read
from /proc. No attempt is made to exhaust memory: the default is 20 requests.

Usage:
    python3 tests/test_metadata_dos.py
    ANUBIS_BIN=/path/to/anubis python3 tests/test_metadata_dos.py --requests 20
    python3 tests/test_metadata_dos.py --skip-anubis
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import anubis_solver as a

FAILS = 0


def check(name: str, cond: bool, detail: object = "") -> None:
    global FAILS
    if cond:
        print(f"ok   {name}")
    else:
        FAILS += 1
        print(f"FAIL {name}: {detail}")


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: object) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def rss_kb(pid: int) -> int:
    try:
        lines = Path(f"/proc/{pid}/status").read_text().splitlines()
    except OSError:
        return 0
    for line in lines:
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return 0


def wait_port(port: int, proc: subprocess.Popen[bytes], timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited with {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), 0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def run_gate(
    name: str,
    cmd: list[str],
    port: int,
    *,
    requests_n: int,
    header_bytes: int,
    cwd: str | None = None,
) -> dict:
    log = tempfile.NamedTemporaryFile(prefix=f"{name}-", suffix=".log", delete=False)
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, cwd=cwd)
    result: dict = {"name": name}
    try:
        wait_port(port, proc)
        base = f"http://127.0.0.1:{port}"
        with a.AnubisClient(
            base,
            use_probes=True,
            allow_remote_probes=True,
            x_real_ip="127.0.0.1",
        ) as client:
            probe = client.probe_metadata_amplification("/", size=header_bytes)
            result["single"] = probe.details
        before = rss_kb(proc.pid)
        pairs = [
            ("User-Agent", "Mozilla/5.0 " + "A" * (header_bytes - 12)),
            ("X-Real-IP", "127.0.0.1"),
        ]
        issued = 0
        for _ in range(requests_n):
            try:
                status, _, _ = a.raw_http_request(base + "/", pairs, timeout=15)
                if status in (200, 401, 403):
                    issued += 1
            except Exception:
                pass
        after = rss_kb(proc.pid)
        result.update(
            requests=requests_n,
            challenges=issued,
            rss_before_kb=before,
            rss_after_kb=after,
            rss_delta_kb=after - before,
        )
    finally:
        proc.terminate()
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()
        Path(log.name).unlink(missing_ok=True)
    return result


def write_policy(directory: str) -> Path:
    path = Path(directory) / "botPolicies.yaml"
    path.write_text(
        "bots:\n"
        "  - name: challenge-all\n"
        "    user_agent_regex: .*\n"
        "    action: CHALLENGE\n"
        "    challenge:\n"
        "      algorithm: fast\n"
        "      difficulty: 2\n"
        "thresholds: []\n"
    )
    return path


def find_anubis(explicit: str | None) -> list[str]:
    candidates = [explicit] if explicit else []
    env = os.environ.get("ANUBIS_BIN")
    if env:
        candidates.append(env)
    candidates += [
        "/tmp/anubis-build/anubis-1.29.1",
        "/tmp/anubis-build/anubis",
        shutil.which("anubis"),
    ]
    found: list[str] = []
    for candidate in candidates:
        if (
            candidate
            and Path(candidate).is_file()
            and os.access(candidate, os.X_OK)
            and candidate not in found
        ):
            found.append(candidate)
    return found


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--requests", type=int, default=20)
    parser.add_argument("--header-bytes", type=int, default=900 * 1024)
    parser.add_argument("--anubis-bin", default=None)
    parser.add_argument("--skip-anubis", action="store_true")
    parser.add_argument("--anubis-cwd", default=None)
    args = parser.parse_args()

    backend_port = free_port()
    backend = ThreadingHTTPServer(("127.0.0.1", backend_port), Backend)
    backend.daemon_threads = True
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    target = f"http://127.0.0.1:{backend_port}"
    workdir = tempfile.mkdtemp(prefix="metadata-dos-")
    policy = write_policy(workdir)

    gate_port = free_port()
    gate = run_gate(
        "betterAnusbis",
        [
            str(ROOT / "betterAnusbis" / "betterAnusbis"),
            "--listen", f"127.0.0.1:{gate_port}",
            "--target", target,
            "--policy", str(policy),
            "--algorithm", "fast",
            "--difficulty", "2",
        ],
        gate_port,
        requests_n=args.requests,
        header_bytes=args.header_bytes,
    )
    print(json.dumps(gate, sort_keys=True))
    check(
        "betterAnusbis does not issue a challenge for a 900 KiB header",
        not gate.get("single", {}).get("challenge_issued", False)
        and gate["challenges"] == 0,
        gate,
    )
    check(
        "betterAnusbis RSS stays bounded during the burst",
        gate["rss_delta_kb"] < 4096,
        gate,
    )

    upstream = None
    candidates = [] if args.skip_anubis else find_anubis(args.anubis_bin)
    if not args.skip_anubis and not candidates:
        print("skip upstream Anubis: no binary found")
    for anubis_bin in candidates:
        upstream_port = free_port()
        try:
            upstream = run_gate(
                "anubis",
                [
                    anubis_bin,
                    "-bind", f"127.0.0.1:{upstream_port}",
                    "-metrics-bind", f"127.0.0.1:{free_port()}",
                    "-target", target,
                    "-policy-fname", str(policy),
                    "-cookie-secure=false",
                    "-cookie-partitioned=false",
                    "-cookie-same-site=Lax",
                    "-slog-level", "ERROR",
                ],
                upstream_port,
                requests_n=args.requests,
                header_bytes=args.header_bytes,
                cwd=args.anubis_cwd,
            )
        except RuntimeError as exc:
            print(f"skip upstream Anubis ({anubis_bin}): {exc}")
            continue
        break
    if upstream is not None:
        print(json.dumps(upstream, sort_keys=True))
        check(
            "upstream Anubis reflects the oversized header into metadata",
            bool(upstream.get("single", {}).get("amplified")),
            upstream,
        )
        check(
            "upstream Anubis RSS grows with the stored challenges",
            upstream["rss_delta_kb"] > 1024,
            upstream,
        )

    backend.shutdown()
    backend.server_close()
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
