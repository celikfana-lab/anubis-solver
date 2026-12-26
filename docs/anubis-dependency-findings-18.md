# Anubis v1.29.1: Dependency Findings 18 (public honeypot `WARN` duplicates `id`/`userAgent` and expands an attacker path to a 6× JSON log line)

Companion to:

* [anubis-dependency-findings-16.md](anubis-dependency-findings-16.md)
* [anubis-dependency-findings-17.md](anubis-dependency-findings-17.md)
* [anubis-additional-findings-7.md](anubis-additional-findings-7.md)
* [anubis-additional-findings-13.md](anubis-additional-findings-13.md)
* [anubis-additional-findings-14.md](anubis-additional-findings-14.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the isolated
copy at `/tmp/opencode/anubis-audit` with Go 1.27.5. The target checkout
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

Audit test added under
`/tmp/opencode/anubis-audit/internal/honeypot/naive/audit_honeypot_log_test.go`.
It primes the honeypot network counter to 255, serves the real
`GET /honeypot/{id}/{stage}` route behind a real Go `net/http` server, and sends
one raw HTTP/1.1 request with a 900,000-byte `0xff` `id` and a 60,000-byte
`0xff` `User-Agent`:

```sh
cd /tmp/opencode/anubis-audit
go test ./internal/honeypot/naive -run TestAuditHoneypotWarnLog -v -count=1
```

## Summary

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | The default public honeypot handler calls `internal.GetRequestLogger`, which already attaches the full `path` and `user_agent`, and then its `WarnContext` explicitly adds the same data again as `id` and `userAgent`. `slog.JSONHandler` expands each invalid UTF-8 byte to the 3-byte replacement rune, so a raw 900,000-byte `0xff` `id` produces ~2.7 MB in `path` and another ~2.7 MB in `id`; duplicating a raw `0xff` `User-Agent` adds another ~6× its size across `user_agent` and `userAgent`. A 960,102-byte request (900 KB path + 60 KB UA) produced a **5,760,321-byte WARN log line (6.00×)**, ~47–58 MB of handler allocations, and a claim that takes no challenge/cookie: the one-in-256 warning branch only requires the shared per-`/24` (or per-`/48`) network counter to reach 256. | Low–Medium (unauthenticated default-configuration synchronous log amplification and per-request CPU/memory DoS; 256-hit counter gate and raw obs-text path bytes needed for the full 6× ratio) | Shipped default policy (`honeypot.enabled: true`, `naive` implementation, default `INFO` JSON logger); a direct Go server or front proxy that passes raw invalid UTF-8 bytes in the request target/header; an attacker can advance the clamped network counter to a multiple of 256 (255 cheap setup requests, then the large request) and supplies a non-`init` `stage`. At `DEBUG` level the duplicate fields are logged on every request, removing the counter gate. |

## Finding 1 (Low–Medium): Honeypot `WARN` re-serializes attacker path and User-Agent already present in the request logger

### Root cause and exposure

The default shipped policy enables the naive honeypot (`data/botPolicies.yaml`
`honeypot.enabled: true`, `implementation: naive`). `lib.New` mounts the public
route below the static prefix and bypasses the normal challenge middleware:

```go
// lib/config.go:217-220
if opts.Policy.Honeypot != nil && opts.Policy.Honeypot.Enabled {
    mazeGen, err := naive.New(opts.Policy.Honeypot, result.store, result.logger)
    if err == nil {
        registerWithPrefix(anubis.APIPrefix+"honeypot/{id}/{stage}",
            internal.NoStoreCache(mazeGen), http.MethodGet)
```

`naive.Impl.ServeHTTP` first attaches the standard request logger, then reads
the attacker-controlled `id` from the path and logs both fields again in the
periodic warning:

```go
// internal/honeypot/naive/naive.go:218-254 (abridged)
lg := internal.GetRequestLogger(i.lg, r)
id := r.PathValue("id")
...
networkCount := i.incrementNetwork(r.Context(), network.String())
stage := r.PathValue("stage")

if stage == "init" {
    lg.DebugContext(r.Context(), "found new entrance point",
        "id", id, "stage", stage, "userAgent", r.UserAgent(), "clampedIP", network)
} else {
    switch networkCount % 256 {
    case 0:
        lg.WarnContext(r.Context(), "found possible crawler",
            "id", id, "network", network, "userAgent", r.UserAgent())
    }
}
```

`GetRequestLogger` (`internal/log.go:31-46`) already does:

```go
return base.With(
    "host", host,
    "method", r.Method,
    "path", r.URL.Path,
    "user_agent", r.UserAgent(),
    "accept_language", r.Header.Get("Accept-Language"),
    "priority", r.Header.Get("Priority"),
    "x-forwarded-for", r.Header.Get("X-Forwarded-For"),
    "x-real-ip", r.Header.Get("X-Real-IP"),
)
```

Thus the warning line contains `path` + `id` (both the same path bytes) and
`user_agent` + `userAgent` (both the same header bytes). The path already
contains the `id` wildcard as a segment, so an attacker-chosen `id` is counted
twice at the JSON-encoding layer before the fixed path prefix/suffix.

The JSON handler used by `InitSlog` is `slog.NewJSONHandler`. It writes JSON
strings directly from Go values and replaces each invalid UTF-8 byte with the
3-byte UTF-8 encoding of U+FFFD. Therefore a raw `0xff` byte becomes 3 bytes in
each field, and the duplicated `path`/`id` pair produces 6 bytes of log output
per byte of raw attacker path. Quotes and backslashes expand 2× per field
(4× duplicated); raw invalid bytes are the largest case at 3× per field (6×
duplicated).

The warning condition is `stage != "init"` and `networkCount % 256 == 0` after
`incrementNetwork` (`naive.go:159-165`). The counter is keyed by
`SHA256sum(network.String())`, where `network` is the `/24` or `/48` clamp of
the request's real/`X-Real-IP` address. It refreshes a one-hour TTL on every
hit. The attacker can make 255 cheap setup requests to advance the counter to
255, then place the large `id`/`User-Agent` on request 256. The handler logs
before its up-to-1000 ms tarpit sleep (`naive.go:253-258`), so the warning is
written synchronously before the tarpit delay. At `DEBUG` logging level, the
`stage == "init"` branch logs the same duplicate `id`/`userAgent` fields on
every request without the counter gate.

### Verification

`TestAuditHoneypotWarnLog` starts the real route in an `httptest` server, sets
the network counter to 255 via the same `store.JSON[int]` key the handler uses,
and sends a raw HTTP/1.1 request with:

* `id`: 900,000 bytes of raw `0xff`;
* `User-Agent`: 60,000 bytes of raw `0xff`;
* `stage`: `x`;
* `X-Real-IP`: `1.2.3.4`;
* `Host`: `example.test`.

The total raw request was 960,102 bytes. Observed output:

```text
reqlen=960102 statusline="HTTP/1.1 200 OK" bodylen=6715 elapsed=1.136368402s loglen=5760321
```

The response was the normal small honeypot page (`200 OK`, random spintax body
length), while the single synchronous `WARN` JSON line was **5,760,321 bytes**,
exactly 6.00× the request bytes. The log contained `"level":"WARN"`,
`"msg":"found possible crawler"`, and `"id":"` followed by the U+FFFD-expanded
payload. The ~1.14 s wall time includes the mandatory `min(256², 1000) = 1000
ms` tarpit sleep after the log is written.

A direct-handler allocation measurement run on the same payload (path-only:
900,012-byte path, 5,400,342-byte log, 8,360-byte body; with 60 KB UA:
5,760,319-byte log, 8,977-byte body) reported `totalalloc` of 47,438,240 bytes
and 57,782,872 bytes respectively, i.e. ~47–58 MB allocated per warning plus the
normal request parsing. The previous run with a path-only payload already
produced 5.4 MB of log from 900 KB of request path.

### Impact

* **Synchronous log amplification:** one accepted request can make
  `slog.JSONHandler` write up to ~6 MB of JSON log text (about 6× the raw
  request bytes) while holding the honeypot handler goroutine; if the log sink
  is slow or blocking, this is direct backpressure/CPU cost.
* **Memory/CPU pressure:** the test payload allocates ~47–58 MB transiently
  per warning, in addition to the normal HTTP parser and response work. Since
  the warning is emitted before the tarpit sleep, concurrent requests are not
  serialized by Anubis's per-network sleep.
* **No challenge, cookie, or valid ID required:** the public honeypot route is
  mounted directly under `/.within.website/x/cmd/anubis/api/honeypot/...`,
  bypassing `maybeReverseProxy` and all challenge validation. The endpoint is
  already unauthenticated and enabled by default.
* **Repeatable per network:** the network counter is shared and TTL-refreshed;
  every 256th subsequent hit (512, 768, …) can emit another oversized warning.
  An attacker controlling multiple `/24` or `/48` networks (or with a direct
  deployment where the trusted `X-Real-IP` header can be varied) can prime and
  trigger many warning requests concurrently.

### Distinctness from earlier findings

* [Dependency Findings 16](anubis-dependency-findings-16.md) covers the single
  `path` field serialized by the normal request logger on an INFO event (up to
  3× for raw `0xff`). This finding is a **new sink and duplication** in the
  public honeypot handler: `id` and `userAgent` are added to the logger *in
  addition to* the base `path`/`user_agent`, doubling the path/UA bytes to 6×,
  and it is reached through the static-prefix honeypot route with its own
  per-network 256-hit gate. It does not require a challenge-triggering request.
* [Dependency Findings 5](anubis-dependency-findings-5.md) covers the request
  logger's ordinary header fields and `user_agent_regex` CPU; it does not cover
  honeypot's `WarnContext` duplicate `id`/`userAgent` fields.
* [Additional Findings 7](anubis-additional-findings-7.md) covers the
  honeypot's shared network-counter policy-weight poisoning and mentions the
  tarpit sleep, but not the warning log's attacker-controlled duplicated fields.
* [Dependency Findings 14](anubis-dependency-findings-14.md),
  [15](anubis-dependency-findings-15.md), and
  [Additional Findings 14](anubis-additional-findings-14.md) cover `%q`/error
  echo amplification on `pass-challenge` validation paths; they are different
  handlers and error paths.
* [Additional Findings 13](anubis-additional-findings-13.md) and
  [14](anubis-additional-findings-14.md) cover response/template/redirect
  amplification, not the honeypot warning log.

### Remediation

1. **Do not duplicate attacker-controlled logger fields.** In the honeypot
   handler, omit `id` and `userAgent` from the `Debug`/`Warn` calls (or replace
   them with a bounded identifier/hash); `GetRequestLogger` already records
   `path` and `user_agent`. If the warning needs the `id`, log only a short
   hash or truncated prefix, never the full wildcard value.
2. **Sanitize/bound request-derived log fields.** Truncate `path`, `user_agent`,
   and other request fields before attaching them to any logger, and validate
   or replace invalid UTF-8 at the boundary. A per-event size budget prevents a
   single request from creating a multi-megabyte log record.
3. **Protect the public honeypot route.** Apply a request-line/header byte cap
   at the proxy/server (smaller than Go's ~1 MiB default), and rate-limit or
   require a short-lived token on the honeypot endpoint. This also limits the
   existing 25-hit policy-weight mutation and the tarpit cost.
4. **Add a regression test** that sends an oversized raw-byte `id`/`User-Agent`
   to `honeypot/{id}/{stage}` at a warning count and asserts that the emitted
   log record stays below a fixed bound (and that `path`/`id` and
   `user_agent`/`userAgent` are not both serialized in full).
