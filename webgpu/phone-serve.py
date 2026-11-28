#!/usr/bin/env python3
"""Serve the repository to a phone and collect the harness's own result.

    python3 webgpu/phone-serve.py --port 8093 --out /tmp/phone-report.jsonl

Why a server instead of the DevTools protocol: Chrome on a phone can be driven
over CDP (tools/webgpu-phone.mjs), but Firefox for Android has no CDP endpoint,
and a desktop-side driver needs a debugger socket either way. Every WebGPU page
here already sets `window.__result`; with `?report=1` (webgpu/report-beacon.js)
it also POSTs that object to `/__report`. This server appends it as one JSON
line and prints it, so the shell script that started the run can read a result
from any browser that can load the page.

Binds 127.0.0.1 on purpose: the phone reaches it over `adb reverse tcp:PORT
tcp:PORT`, so nothing is exposed to the network the phone is on.
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPORT_PATH = "/__report"


class Handler(SimpleHTTPRequestHandler):
    out = None  # set in main()

    def do_POST(self) -> None:  # noqa: N802 - the base class spells it this way
        if self.path.split("?")[0] != REPORT_PATH:
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 4 << 20:
            self.send_error(400, "bad report length")
            return
        raw = self.rfile.read(length)
        try:
            report = json.loads(raw)
            url = str(report["url"])
            result = report["result"]
        except (ValueError, KeyError, TypeError):
            self.send_error(400, "report is not {url, result} JSON")
            return

        line = json.dumps({"url": url, "result": result}, separators=(",", ":"))
        if self.out:
            with open(self.out, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        print("REPORT " + line, flush=True)

        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST")
        self.send_header("Access-Control-Allow-Headers", "content-type")
        self.end_headers()

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        # One line per request is noise when a page fetches six kernels; keep
        # only the failures, and the report is printed by do_POST anyway.
        if args and str(args[1]).startswith(("4", "5")):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8093)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    ap.add_argument("--out", type=Path, default=Path("/tmp/phone-report.jsonl"))
    args = ap.parse_args()

    Handler.out = args.out
    handler = lambda *a, **kw: Handler(*a, directory=str(args.root), **kw)  # noqa: E731
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    print(f"serving {args.root} on http://127.0.0.1:{args.port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
