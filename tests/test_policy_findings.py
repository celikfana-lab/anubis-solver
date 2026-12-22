#!/usr/bin/env python3
"""Local unit/integration tests for the policy-findings additions.

Starts a small fake Anubis-like server that can run in "vulnerable" (v1.29.x
behaviour) or "strict" mode and exercises:

  * metarefresh / preact solving and pass-challenge parameter names
  * css-load challenge extension preflight
  * cross-policy challenge transfer / downgrade (opt-in)
  * subrequest X-Original-Uri and query probes (opt-in)
  * duplicate User-Agent raw header probe (opt-in)
  * X-Real-IP and OpenGraph probes (opt-in)
  * JWT payload decoding
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import anubis_solver as a


def _jwt(claims: dict) -> str:
    def enc(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(claims)}.sig"


class State:
    def __init__(self, strict: bool = False) -> None:
        self.strict = strict
        self.lock = threading.Lock()
        self.seq = 0
        self.challenges: dict[str, dict] = {}
        self.css_hits: list[str] = []
        self.seen_uas: list[list[str]] = []
        self.issued: list[dict] = []

    def issue(self, algorithm: str, difficulty: int, rules: dict | None = None,
              extensions: list[str] | None = None) -> dict:
        with self.lock:
            self.seq += 1
            cid = f"c{self.seq}"
            random_data = hashlib.sha256(cid.encode()).hexdigest()
            chall = {
                "id": cid,
                "randomData": random_data,
                "method": "POST",
                "extensions": extensions or [],
            }
            payload = {
                "challenge": chall,
                "rules": {
                    "algorithm": algorithm,
                    "difficulty": difficulty,
                    "extensions": extensions or [],
                },
            }
            self.challenges[cid] = {
                "payload": payload,
                "algorithm": algorithm,
                "difficulty": difficulty,
                "extensions": list(extensions or []),
                "random_data": random_data,
                "issued_at": time.monotonic(),
                "css_seen": False,
                "spent": False,
            }
            self.issued.append(self.challenges[cid])
            return payload


STATE = State()


def page(payload: dict, extra: str = "") -> str:
    return (
        "<html><head>" + extra + "</head><body>"
        '<script id="anubis_challenge" type="application/json">'
        + json.dumps(payload)
        + "</script>Anubis</body></html>"
    )


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: object) -> None:
        pass

    def _send(self, status: int, body: str, ctype: str = "text/html",
              headers: dict | None = None) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _auth_ok(self) -> bool:
        cookie = self.headers.get("Cookie", "")
        return "anubis-auth" in cookie

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        q = parse_qs(parsed.query)

        if path == "/meta":
            if self._auth_ok():
                self._send(200, "PAST META")
                return
            self._send(401, page(STATE.issue("metarefresh", 1)))
            return
        if path == "/preact":
            if self._auth_ok():
                self._send(200, "PAST PREACT")
                return
            self._send(401, page(STATE.issue("preact", 1)))
            return
        if path == "/css":
            if self._auth_ok():
                self._send(200, "PAST CSS")
                return
            self._send(
                401,
                page(STATE.issue("metarefresh", 0, extensions=["css-load"])),
            )
            return
        if path.startswith("/.within.website/x/cmd/anubis/ext/css-load/"):
            cid = path.rsplit("/", 1)[-1]
            STATE.css_hits.append(cid)
            with STATE.lock:
                c = STATE.challenges.get(cid)
                if c is not None:
                    c["css_seen"] = True
            self._send(200, "ok", "text/plain")
            return
        if path == "/.within.website/x/cmd/anubis/api/pass-challenge":
            self._pass(q)
            return
        if path == "/.within.website/x/cmd/anubis/api/check":
            self._check()
            return
        if path == "/cel":
            uas = self.headers.get_all("User-Agent") or []
            STATE.seen_uas.append(list(uas))
            if uas and "EvilBot" in uas[0]:
                self._send(403, "denied")
            else:
                self._send(200, "allowed")
            return
        if path == "/ogpage":
            extra = '<meta property="og:title" content="Protected Title">'
            self._send(401, page(STATE.issue("metarefresh", 0), extra))
            return
        if path == "/xri":
            if self.headers.get("X-Real-IP") == "10.0.0.1":
                self._send(200, "allowed")
            else:
                self._send(401, page(STATE.issue("metarefresh", 0)))
            return
        if path == "/secure":
            if self._auth_ok():
                self._send(200, "PAST SECURE")
            else:
                self._send(401, page(STATE.issue("slow", 2)))
            return
        if path == "/meta-large":
            ua = self.headers.get("User-Agent", "")
            payload = STATE.issue("metarefresh", 0)
            payload["challenge"]["metadata"] = {
                "User-Agent": ua[:200] if STATE.strict else ua,
                "X-Real-IP": self.headers.get("X-Real-IP", ""),
                "Referer": self.headers.get("Referer", ""),
            }
            self._send(401, page(payload))
            return
        if path in ("/app../admin", "/app%2e%2e/admin"):
            if STATE.strict:
                self._send(400, "Bad Request", "text/plain")
            else:
                self._send(200, "PAST BASE PREFIX", "text/plain")
            return
        if path in ("/", "/admin/secret", "/public/hello"):
            self._send(401, page(STATE.issue("metarefresh", 0)))
            return
        self._send(404, "not found")

    def _check(self) -> None:
        if STATE.strict:
            uri = (
                self.headers.get("X-Forwarded-Uri")
                or self.headers.get("X-Original-Uri")
                or ""
            )
            if not uri:
                self._send(500, "original URI header missing")
            elif uri.startswith("/admin"):
                self._send(403, "DENY")
            else:
                self._send(200, "ALLOW", "text/plain")
            return
        uri = (
            self.headers.get("X-Original-Uri")
            or self.headers.get("X-Forwarded-Uri")
            or ""
        )
        # Vulnerable v1.29.x: URL.Path fallback matches the allow rule that
        # covers the internal check endpoint regardless of the protected path.
        self._send(200, "ALLOW", "text/plain")

    def _pass(self, q: dict) -> None:
        cid = (q.get("id") or [""])[0]
        with STATE.lock:
            c = STATE.challenges.get(cid)
            if c is None or c["spent"]:
                self._send(403, "bad or spent challenge")
                return
            redir = (q.get("redir") or ["/"])[0]
            if c["extensions"] and "css-load" in c["extensions"] and not c["css_seen"]:
                self._send(403, "css-load not satisfied")
                return
            if c["algorithm"] == "metarefresh":
                supplied = (q.get("challenge") or [""])[0]
                if supplied != c["random_data"]:
                    self._send(403, "wrong challenge")
                    return
                elapsed = float((q.get("elapsedTime") or ["0"])[0])
                if elapsed < c["difficulty"] * 800:
                    self._send(403, "too fast")
                    return
                if c["difficulty"] == 0 and elapsed < 0:
                    self._send(403, "too fast")
                    return
            elif c["algorithm"] == "preact":
                want = hashlib.sha256(c["random_data"].encode()).hexdigest()
                if (q.get("result") or [""])[0] != want:
                    self._send(403, "wrong result")
                    return
            # Cross-rule binding check for /secure.
            if STATE.strict and redir.endswith("/secure"):
                if c["algorithm"] != "slow" or "css-load" not in c["extensions"]:
                    self._send(403, "challenge does not bind to target rule")
                    return
            c["spent"] = True
        claims = {
            "challenge": cid,
            "method": "slow" if redir.endswith("/secure") else c["algorithm"],
            "policyRule": "securehash" if redir.endswith("/secure") else "mildhash",
            "action": "CHALLENGE",
            "exp": int(time.time()) + 3600,
        }
        token = _jwt(claims)
        self._send(
            302,
            "",
            headers={
                "Location": redir,
                "Set-Cookie": f"techaro.lol-anubis-auth={token}; Path=/",
            },
        )


class PolicyFindingsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True
        )
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        global STATE
        STATE = State(strict=False)

    def test_metarefresh_and_preact_parity(self) -> None:
        solver = a.AnubisSolver()
        with a.AnubisClient(self.base, solver=solver) as client:
            r = client.get("/meta")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(len(client.solutions), 1)
            self.assertEqual(client.solutions[0].algorithm, "metarefresh")
            self.assertGreater(client.solutions[0].wait_ms, 0)
        with a.AnubisClient(self.base, solver=solver) as client:
            r = client.get("/preact")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(client.solutions[0].algorithm, "preact")
            self.assertEqual(len(client.solutions[0].response), 64)

    def test_css_load_extension_preflight(self) -> None:
        with a.AnubisClient(self.base) as client:
            resp = client.session.get(self.base + "/css")
            challenge = a.parse_challenge(resp.text)
            self.assertIsNotNone(challenge)
            self.assertEqual(challenge.extensions, ["css-load"])
            self.assertEqual(challenge.method, "POST")
            r = client.get("/css")
            self.assertEqual(r.status_code, 200)
            self.assertTrue(STATE.css_hits)

    def test_jwt_decode(self) -> None:
        token = _jwt({"policyRule": "abc", "method": "slow", "action": "CHALLENGE"})
        claims = a.decode_jwt_payload(token)
        self.assertEqual(claims["policyRule"], "abc")
        with self.assertRaises(ValueError):
            a.decode_jwt_payload("not-a-jwt")

    def test_transfer_downgrade_opt_in_and_guard(self) -> None:
        global STATE
        with a.AnubisClient(self.base) as client:
            with self.assertRaises(a.SolverError):
                client.try_transfer_downgrade("/meta", "/secure")
        with a.AnubisClient(
            self.base, use_downgrade=True, allow_remote_downgrade=True
        ) as client:
            result = client.try_transfer_downgrade(
                "/meta", "/secure", wait_ms=800
            )
            self.assertTrue(result.accepted)
            self.assertEqual(result.policy_rule, "securehash")
            self.assertEqual(result.method, "slow")
        STATE = State(strict=True)
        with a.AnubisClient(
            self.base, use_downgrade=True, allow_remote_downgrade=True
        ) as client:
            result = client.try_transfer_downgrade(
                "/meta", "/secure", wait_ms=800
            )
            self.assertFalse(result.accepted)

    def test_subrequest_probes(self) -> None:
        global STATE
        with a.AnubisClient(self.base) as client:
            with self.assertRaises(a.SolverError):
                client.probe_subrequest_spoof("/admin/secret", "/public/hello")
        with a.AnubisClient(
            self.base, use_probes=True, allow_remote_probes=True
        ) as client:
            spoof = client.probe_subrequest_spoof("/admin/secret", "/public/hello")
            self.assertTrue(spoof.allowed)
            self.assertEqual(spoof.status, 200)
            query = client.probe_subrequest_query("/protected?danger=1")
            self.assertTrue(query.allowed)
            self.assertEqual(query.details["check_request_query"], "")
        STATE = State(strict=True)
        with a.AnubisClient(
            self.base, use_probes=True, allow_remote_probes=True
        ) as client:
            strict = client.probe_subrequest_spoof("/admin/secret", "/public/hello")
            self.assertFalse(strict.allowed)

    def test_duplicate_user_agent_probe(self) -> None:
        with a.AnubisClient(
            self.base, use_probes=True, allow_remote_probes=True
        ) as client:
            report = client.probe_duplicate_user_agent("/cel", "EvilBot")
            self.assertEqual(report.status, 200)
            self.assertEqual(len(STATE.seen_uas[-1]), 2)

    def test_metadata_amplification_probe(self) -> None:
        global STATE
        with a.AnubisClient(
            self.base, use_probes=True, allow_remote_probes=True
        ) as client:
            report = client.probe_metadata_amplification(
                "/meta-large", size=8192
            )
            self.assertTrue(report.challenged)
            self.assertTrue(report.details["amplified"])
            self.assertGreaterEqual(report.details["reflected_bytes"], 8000)
        STATE = State(strict=True)
        with a.AnubisClient(
            self.base, use_probes=True, allow_remote_probes=True
        ) as client:
            report = client.probe_metadata_amplification(
                "/meta-large", size=8192
            )
            self.assertTrue(report.challenged)
            self.assertFalse(report.details["amplified"])
            self.assertLessEqual(report.details["reflected_bytes"], 200)

    def test_subrequest_path_fallback_probe(self) -> None:
        global STATE
        with a.AnubisClient(
            self.base, use_probes=True, allow_remote_probes=True
        ) as client:
            report = client.probe_subrequest_path_fallback("/admin/secret")
            self.assertTrue(report.allowed)
            self.assertTrue(report.details["path_fallback_suspected"])
            missing = client.probe_subrequest_path_fallback(
                "/admin/secret", send_uri_header=False
            )
            self.assertTrue(missing.allowed)
            self.assertFalse(missing.details["uri_header_sent"])
        STATE = State(strict=True)
        with a.AnubisClient(
            self.base, use_probes=True, allow_remote_probes=True
        ) as client:
            report = client.probe_subrequest_path_fallback("/admin/secret")
            self.assertFalse(report.allowed)
            missing = client.probe_subrequest_path_fallback(
                "/admin/secret", send_uri_header=False
            )
            self.assertFalse(missing.allowed)
            self.assertEqual(missing.status, 500)

    def test_strip_base_prefix_probe(self) -> None:
        global STATE
        with a.AnubisClient(
            self.base, use_probes=True, allow_remote_probes=True
        ) as client:
            report = client.probe_strip_base_prefix("/app", "/admin")
            self.assertTrue(report.allowed)
            self.assertTrue(report.details["bypass"])
            self.assertEqual(len(report.details["variants"]), 2)
            self.assertTrue(
                all(v["allowed"] for v in report.details["variants"])
            )
        STATE = State(strict=True)
        with a.AnubisClient(
            self.base, use_probes=True, allow_remote_probes=True
        ) as client:
            report = client.probe_strip_base_prefix("/app", "/admin")
            self.assertFalse(report.allowed)
            self.assertFalse(report.details["bypass"])
            self.assertFalse(
                any(v["allowed"] for v in report.details["variants"])
            )

    def test_og_and_x_real_ip_probes(self) -> None:
        with a.AnubisClient(
            self.base, use_probes=True, allow_remote_probes=True
        ) as client:
            og = client.probe_og_prefetch("/ogpage", forwarded_host="x.example")
            self.assertTrue(og.details["og_prefetch_visible"])
            self.assertIn("og:title", og.details["og_tags"])
            xri = client.probe_x_real_ip("/xri", "10.0.0.1")
            self.assertTrue(xri.allowed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
