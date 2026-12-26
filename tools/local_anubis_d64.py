#!/usr/bin/env python3
"""Run official Anubis locally with a sha256 difficulty-64 (or custom) gate.

This starts the real TecharoHQ/anubis binary in subrequest-auth mode
(``-target ""``) behind a small Python forward-auth proxy, using the shipped
``keep-internet-working`` ALLOW rules and a catch-all rule that challenges every
visitor with ``sha256`` difficulty 64. That PoW is effectively unsolvable, so a
client only gets through with the X-Original-Uri subrequest bypass from
``docs/anubis-additional-findings.md`` (Finding A).

Usage:
    python3 tools/local_anubis_d64.py
    python3 tools/local_anubis_d64.py --port 8765 --binary /tmp/anubis-build/anubis
    python3 tools/local_anubis_d64.py --patched   # strip X-Original-Uri, to test refusal
    python3 tools/local_anubis_d64.py --difficulty 32 --patched --port 8766

Open http://127.0.0.1:<port>/ in Firefox with the extension loaded. With Auto
skip challenges on (and loopback allowed by default), the extension should show
the bypass takeover, then replace the page with the protected page immediately.
"""

from __future__ import annotations

import argparse
import http.client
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
from urllib.parse import quote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ANUBIS_SRC = Path(os.environ.get("ANUBIS_SRC", ROOT.parent / "anubis")).resolve()
DEFAULT_ANUBIS_BIN = Path("/tmp/anubis-build/anubis")

POLICY = """\
bots:
  - import: (data)/common/keep-internet-working.yaml
  - name: impossible-sha256-{difficulty}
    user_agent_regex: .
    action: CHALLENGE
    challenge:
      algorithm: sha256
      difficulty: {difficulty}
status_codes:
  CHALLENGE: 401
  DENY: 403
"""

PROTECTED_PAGE = """\
<!doctype html>
<html><head><meta charset="utf-8"><title>PAST THE WALL</title></head>
<body style="font:16px system-ui;padding:2rem;background:#10141a;color:#e8eaf0">
  <h1>PAST THE WALL</h1>
  <p>Official Anubis subrequest gate bypassed with the
     <code>X-Original-Uri</code> policy bypass.</p>
  <p>If you can read this, the impossible sha256 difficulty-64 challenge was
     skipped completely &mdash; no PoW and no metarefresh wait.</p>
</body></html>
"""


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ensure_anubis(binary: Path | None, src: Path) -> Path:
    if binary is not None:
        if not binary.exists():
            raise SystemExit(f"Anubis binary not found: {binary}")
        return binary
    if DEFAULT_ANUBIS_BIN.exists():
        return DEFAULT_ANUBIS_BIN
    if not src.exists():
        raise SystemExit(
            f"Anubis source not found at {src}; pass --binary or --anubis-src"
        )
    out = DEFAULT_ANUBIS_BIN
    out.parent.mkdir(parents=True, exist_ok=True)
    print(f"building official Anubis from {src} ...", flush=True)
    build_src = Path("/tmp/anubis-d64-src")
    if build_src.exists():
        shutil.rmtree(build_src)
    build_src.mkdir(parents=True)
    if (src / ".git").exists():
        archive = subprocess.Popen(
            ["git", "-C", str(src), "archive", "HEAD"], stdout=subprocess.PIPE
        )
        extract = subprocess.run(
            ["tar", "-x", "-C", str(build_src)], stdin=archive.stdout
        )
        archive.wait()
        if archive.returncode != 0 or extract.returncode != 0:
            raise SystemExit("could not archive the Anubis source tree")
    else:
        shutil.copytree(
            src, build_src, dirs_exist_ok=True,
            ignore=shutil.ignore_patterns(".git"),
        )
    # Browser-only embeds absent from a source checkout; stubs are enough for
    # the server to compile. The gate serves the sha256 challenge page, and the
    # extension bypasses it before its wasm would run.
    for rel in (
        "lib/challenge/preact/static/app.js",
        "lib/challenge/challengepage/static/js/bootstrap.mjs",
        "lib/challenge/proofofwork/static/js/bootstrap.mjs",
    ):
        stub = build_src / rel
        if not stub.exists():
            stub.parent.mkdir(parents=True, exist_ok=True)
            stub.write_text("/* stub */\n")
    version = (src / "VERSION").read_text().strip() if (src / "VERSION").exists() else "devel"
    proc = subprocess.run(
        [
            "go", "build", "-o", str(out),
            "-ldflags", f"-X 'github.com/TecharoHQ/anubis.Version={version}'",
            "./cmd/anubis",
        ],
        cwd=build_src,
        text=True,
    )
    if proc.returncode != 0:
        raise SystemExit("go build failed")
    return out


def wait_http(port: int, proc: subprocess.Popen, log_path: Path) -> None:
    deadline = time.time() + 30
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SystemExit(
                f"Anubis exited with {proc.returncode}; log:\n"
                + log_path.read_text(errors="replace")
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.15)
    raise SystemExit("Anubis did not listen in time")


class GateHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "local-anubis-d64"

    def log_message(self, fmt: str, *args: object) -> None:
        pass

    def _send(self, status: int, body: bytes, ctype: str = "text/html",
              headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers or []:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _forward_anubis(self) -> None:
        """Proxy /.within.website/* directly to the official Anubis server."""
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.server.anubis_port, timeout=30
        )
        headers = {
            k: v for k, v in self.headers.items()
            if k.lower() not in ("connection", "proxy-connection", "keep-alive")
        }
        headers["Host"] = self.headers.get("Host", f"127.0.0.1:{self.server.server_port}")
        try:
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            out_headers = [
                (k, v) for k, v in resp.getheaders()
                if k.lower() not in ("connection", "transfer-encoding", "content-length")
            ]
            self._send(resp.status, data, resp.getheader("Content-Type", "text/html"), out_headers)
        except OSError as exc:
            self._send(502, f"Anubis proxy error: {exc}".encode(), "text/plain")
        finally:
            conn.close()

    def _auth_check(self) -> int:
        """Return the status from Anubis /api/check for this protected request."""
        parsed = urlsplit(self.path)
        original_uri = self.path
        headers = {
            k: v for k, v in self.headers.items()
            if k.lower() not in ("connection", "proxy-connection", "keep-alive", "content-length")
        }
        if self.server.patched:
            headers = {
                k: v for k, v in headers.items()
                if k.lower() != "x-original-uri"
            }
        # Forward-auth semantics: the proxy supplies the real URI; the client
        # may still have supplied X-Original-Uri (Finding A/CVE-2026-62314).
        headers["X-Forwarded-Uri"] = original_uri
        headers["X-Forwarded-Method"] = self.command
        headers["X-Forwarded-Proto"] = "http"
        headers["X-Forwarded-Host"] = headers.get(
            "Host", f"127.0.0.1:{self.server.server_port}"
        )
        headers.setdefault("X-Real-IP", self.client_address[0])
        headers["Host"] = f"127.0.0.1:{self.server.anubis_port}"
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.server.anubis_port, timeout=30
        )
        try:
            conn.request(
                "GET",
                "/.within.website/x/cmd/anubis/api/check",
                headers=headers,
            )
            resp = conn.getresponse()
            resp.read()
            return resp.status
        except OSError:
            return 502
        finally:
            conn.close()

    def _handle(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path.startswith("/.within.website"):
            self._forward_anubis()
            return
        status = self._auth_check()
        spoof = self.headers.get("X-Original-Uri")
        if status == 200:
            print(
                f"[gate] {self.command} {self.path} "
                f"X-Original-Uri={spoof!r} -> 200 ALLOW",
                flush=True,
            )
            self._send(200, PROTECTED_PAGE.encode())
            return
        print(
            f"[gate] {self.command} {self.path} "
            f"X-Original-Uri={spoof!r} -> {status} blocked/challenged",
            flush=True,
        )
        if status in (401, 403):
            if status == 401:
                full = f"http://127.0.0.1:{self.server.server_port}{self.path}"
                loc = f"/.within.website/?redir={quote(full, safe='')}"
                self._send(307, b"", "text/plain", [("Location", loc)])
            else:
                self._send(403, b"DENY", "text/plain")
            return
        self._send(502, b"auth check failed", "text/plain")

    do_GET = _handle
    do_HEAD = _handle
    do_POST = _handle
    do_PUT = _handle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765,
                        help="public localhost port (default: 8765)")
    parser.add_argument("--anubis-port", type=int, default=None)
    parser.add_argument("--binary", type=Path, default=None)
    parser.add_argument("--anubis-src", type=Path, default=DEFAULT_ANUBIS_SRC)
    parser.add_argument("--patched", action="store_true",
                        help="strip client X-Original-Uri to simulate a fixed gate")
    parser.add_argument("--no-bypass", action="store_true",
                        help="alias for --patched: never honor client X-Original-Uri")
    parser.add_argument("--difficulty", type=int, default=64,
                        help="sha256 difficulty in leading zero bits (default: 64)")
    args = parser.parse_args(argv)
    if not 0 <= args.difficulty <= 64:
        raise SystemExit("--difficulty must be 0..64")
    patched = args.patched or args.no_bypass

    binary = ensure_anubis(args.binary, args.anubis_src)
    try:
        anubis_version = subprocess.run(
            [str(binary), "--version"], capture_output=True, text=True, timeout=5
        ).stdout.strip() or "official Anubis"
    except (OSError, subprocess.SubprocessError):
        anubis_version = "official Anubis"
    anubis_port = args.anubis_port or free_port()
    metrics_port = free_port()
    policy_dir = Path(tempfile.mkdtemp(prefix="anubis-d64-"))
    policy = policy_dir / "policy.yaml"
    policy.write_text(POLICY.format(difficulty=args.difficulty))
    log_path = policy_dir / "anubis.log"

    cmd = [
        str(binary),
        "-bind", f"127.0.0.1:{anubis_port}",
        "-metrics-bind", f"127.0.0.1:{metrics_port}",
        "-target", "",
        "-policy-fname", str(policy),
        "-cookie-secure=false",
        "-cookie-partitioned=false",
        "-cookie-same-site=Lax",
        "-use-remote-address",
        "-slog-level", "INFO",
    ]
    log = open(log_path, "wb")
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    try:
        wait_http(anubis_port, proc, log_path)
        server = ThreadingHTTPServer(("127.0.0.1", args.port), GateHandler)
        server.anubis_port = anubis_port
        server.patched = patched
        print(
            f"{anubis_version} ({binary}) listening internally on 127.0.0.1:{anubis_port}\n"
            f"open http://127.0.0.1:{args.port}/ in Firefox\n"
            f"policy: sha256 difficulty {args.difficulty}, keep-internet-working ALLOW rules\n"
            f"{'PATCHED mode: X-Original-Uri stripped by proxy (bypass disabled)' if patched else 'VULNERABLE mode: Finding A subrequest X-Original-Uri spoof accepted'}\n"
            f"Anubis log: {log_path}\n"
            "Ctrl-C to stop.\n",
            flush=True,
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nstopping...", flush=True)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
