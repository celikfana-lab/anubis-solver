"""
mitmproxy / mitmweb addon.

Randomizes opencode session headers + W3C / Zipkin trace headers
while preserving their exact shape.

Shapes preserved:
  x-opencode-project     : 40 hex
  x-opencode-session     : "ses_" + 26 alnum
  x-opencode-session-id  : "ses_" + 26 alnum
  x-session-affinity     : "ses_" + 26 alnum
  x-session-id           : "ses_" + 26 alnum
  b3                     : {32 hex}-{16 hex}-{sampling}-{16 hex}
  traceparent            : {2 hex}-{32 hex}-{16 hex}-{2 hex}

Consistency:
  * same original value -> same scrambled value (per-run cache by default)
  * trace-id in b3 == trace-id in traceparent (always)
  * span-id in b3  == span-id  in traceparent (always)
  * sampling flag ("1" in b3 / "01" in traceparent) is kept intact
    -> flipping it would drop traces on the backend

Toggle RANDOMIZE_PER_REQUEST = True if you want a fresh value on
every request (consistency within the request is still preserved).

Usage:
  mitmweb  -s scramble_headers.py
  mitmdump -s scramble_headers.py
"""

import re
import string
import secrets
from mitmproxy import http, ctx

HEX   = "0123456789abcdef"
ALNUM = string.ascii_letters + string.digits

SESSION_HEADERS = {
    "x-opencode-project",
    "x-opencode-session",
    "x-opencode-session-id",
    "x-session-affinity",
    "x-session-id",
}

B3_RE = re.compile(
    r"^([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{1,2})(?:-([0-9a-f]{16}))?$"
)
TRACEPARENT_RE = re.compile(
    r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$"
)

# True = fresh random on every request (within-request consistency kept).
# False = stable mapping per-run (default).
RANDOMIZE_PER_REQUEST = False


def _rand(chars: str, n: int) -> str:
    return "".join(secrets.choice(chars) for _ in range(n))


class Scrambler:
    def __init__(self):
        self._hex32   = {}   # original 32-hex  -> scrambled 32-hex
        self._hex16   = {}   # original 16-hex  -> scrambled 16-hex
        self._session = {}   # original session -> scrambled session

    # ---------- generic ----------
    def _pick(self, cache: dict, orig: str, gen):
        if RANDOMIZE_PER_REQUEST:
            return gen()
        if orig not in cache:
            cache[orig] = gen()
        return cache[orig]

    def _hex(self, value: str, cache: dict) -> str:
        return self._pick(cache, value, lambda: _rand(HEX, len(value)))

    def _session_value(self, value: str) -> str:
        def gen():
            if value.startswith("ses_"):
                return "ses_" + _rand(ALNUM, len(value) - 4)
            if all(c in HEX for c in value):
                return _rand(HEX, len(value))
            return _rand(ALNUM, len(value))
        return self._pick(self._session, value, gen)

    # ---------- session headers ----------
    def _scrub_sessions(self, headers) -> None:
        for name in list(headers.keys()):
            if name.lower() in SESSION_HEADERS:
                orig = headers[name]
                if orig:
                    new = self._session_value(orig)
                    if new != orig:
                        ctx.log.info(f"[scrambler] {name}: {orig} -> {new}")
                        headers[name] = new

    # ---------- trace headers ----------
    def _scrub_traces(self, headers) -> None:
        b3_match = B3_RE.match(headers.get("b3", ""))
        tp_match = TRACEPARENT_RE.match(headers.get("traceparent", ""))

        if not b3_match and not tp_match:
            return

        # canonical trace/span ids (traceparent wins if both present)
        if tp_match:
            trace_id, span_id = tp_match.group(2), tp_match.group(3)
        else:
            trace_id, span_id = b3_match.group(1), b3_match.group(2)

        new_trace = self._hex(trace_id, self._hex32)
        new_span  = self._hex(span_id,  self._hex16)

        if tp_match:
            version, _, _, flags = tp_match.groups()
            new_tp = f"{version}-{new_trace}-{new_span}-{flags}"
            if new_tp != headers["traceparent"]:
                ctx.log.info(f"[scrambler] traceparent: {headers['traceparent']} -> {new_tp}")
                headers["traceparent"] = new_tp

        if b3_match:
            _, _, sampling, parent_span = b3_match.groups()
            parts = [new_trace, new_span, sampling]
            if parent_span:
                parts.append(self._hex(parent_span, self._hex16))
            new_b3 = "-".join(parts)
            if new_b3 != headers["b3"]:
                ctx.log.info(f"[scrambler] b3: {headers['b3']} -> {new_b3}")
                headers["b3"] = new_b3

    # ---------- mitmproxy hooks ----------
    def request(self, flow: http.HTTPFlow) -> None:
        self._scrub_sessions(flow.request.headers)
        self._scrub_traces(flow.request.headers)

    def response(self, flow: http.HTTPFlow) -> None:
        if flow.response:
            self._scrub_sessions(flow.response.headers)
            self._scrub_traces(flow.response.headers)


addons = [Scrambler()]
