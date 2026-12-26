# Anubis v1.29.1: Dependency Findings 14 (`fmt` `%q` + `slog.JSONHandler` double-escapes a `pass-challenge` store-key error into a 4–5× ERROR log line)

Companion to:

* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
* [anubis-additional-findings.md](anubis-additional-findings.md)
* [anubis-additional-findings-2.md](anubis-additional-findings-2.md)
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md)
* [anubis-additional-findings-4.md](anubis-additional-findings-4.md)
* [anubis-additional-findings-5.md](anubis-additional-findings-5.md)
* [anubis-additional-findings-6.md](anubis-additional-findings-6.md)
* [anubis-additional-findings-7.md](anubis-additional-findings-7.md)
* [anubis-additional-findings-8.md](anubis-additional-findings-8.md)
* [anubis-additional-findings-9.md](anubis-additional-findings-9.md)
* [anubis-additional-findings-10.md](anubis-additional-findings-10.md)
* [anubis-additional-findings-11.md](anubis-additional-findings-11.md)
* [anubis-additional-findings-12.md](anubis-additional-findings-12.md)
* [anubis-additional-findings-13.md](anubis-additional-findings-13.md)
* [anubis-dependency-findings.md](anubis-dependency-findings.md)
* [anubis-dependency-findings-2.md](anubis-dependency-findings-2.md)
* [anubis-dependency-findings-3.md](anubis-dependency-findings-3.md)
* [anubis-dependency-findings-4.md](anubis-dependency-findings-4.md)
* [anubis-dependency-findings-5.md](anubis-dependency-findings-5.md)
* [anubis-dependency-findings-6.md](anubis-dependency-findings-6.md)
* [anubis-dependency-findings-7.md](anubis-dependency-findings-7.md)
* [anubis-dependency-findings-8.md](anubis-dependency-findings-8.md)
* [anubis-dependency-findings-9.md](anubis-dependency-findings-9.md)
* [anubis-dependency-findings-10.md](anubis-dependency-findings-10.md)
* [anubis-dependency-findings-11.md](anubis-dependency-findings-11.md)
* [anubis-dependency-findings-12.md](anubis-dependency-findings-12.md)
* [anubis-dependency-findings-13.md](anubis-dependency-findings-13.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` with Go 1.27.5 and the dependency
versions from `anubis-dep/`. The target checkout
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

Audit tests added under `/tmp/opencode/anubis-audit/lib/`:

* `audit_idlog2_test.go` (`TestAuditIDErrLog2`) — size sweep, wall time,
  `TotalAlloc`, response body and log-byte count with quotes in `id`.
* `audit_idlog3_test.go` (`TestAuditIDHigh`) — raw `0xff` bytes and mixed
  high-byte `id` inputs; 5.00× log result.
* `audit_idlog_sample_test.go` / `audit_idlog_sample2_test.go` — captured
  JSON log lines for quote and `0xff` IDs.
* `audit_utf8log_test.go` (`TestAuditUTF8Log`) — related worst-case JSON
  escaping of ordinary request-logger fields (`User-Agent`).

```sh
cd /tmp/opencode/anubis-audit
go test ./lib -run 'TestAuditIDErrLog2|TestAuditIDHigh|TestAuditIDLogSample' -v -count=1
go test ./lib -run TestAuditUTF8Log -v -count=1
```

## Summary

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | A missing `id` on `pass-challenge` reaches `getChallenge`, where the default memory store returns `fmt.Errorf("%w: %q", ErrNotFound, "challenge:"+id)`. `PassChallenge` logs that error at `ERROR` (`getChallenge failed`) with `lg.ErrorContext`. `%q` turns each byte of `id` into its escaped form, and `slog.JSONHandler` escapes the resulting backslashes and quotes **again** when writing JSON. A 900,000-byte raw `"` ID becomes a **3,600,424-byte ERROR log line (4.00×)**; a 900,000-byte `0xff` ID becomes a **4,500,424-byte ERROR log line (5.00×)**. The request also spends **~55–91 MiB** in allocations and **~82–182 ms** per unauthenticated call across `makeCode`/`rot13`/gzip and JSON encoding; the response itself is small (7.5–12.5 KiB). | Medium (unauthenticated synchronous ERROR-log amplification and per-request CPU/memory DoS) | Default policy and default store; a request target that keeps raw `"` or `0xff` bytes in the query (direct Go server, or a proxy that forwards them); a syntactically valid `X-Real-IP`; any value in the verification cookie (fixed default cookie name). No challenge solution or valid `id` is required. |

## Finding 1 (Medium): `fmt` `%q` plus `slog.JSONHandler` double-escapes a `pass-challenge` store-key error to 4–5× in the ERROR log

### Root cause and call path

`PassChallenge` reads `id` from the query/form and uses it as a store key:

```go
// lib/anubis.go:148-155
func (s *Server) getChallenge(r *http.Request) (*challenge.Challenge, error) {
    id := r.FormValue("id")
    j := store.JSON[challenge.Challenge]{Underlying: s.store}

    chall, err := j.Get(r.Context(), "challenge:"+id)

    return &chall, err
}
```

The default memory store formats a miss with `%q`, embedding the whole
attacker-sized key in the returned error:

```go
// lib/store/memory/memory.go:47-53
func (i *impl) Get(_ context.Context, key string) ([]byte, error) {
    result, ok := i.store.Get(key)
    if !ok {
        return nil, fmt.Errorf("%w: %q", store.ErrNotFound, key)
    }

    return result, nil
}
```

`store.ErrNotFound` is `errors.New("store: key not found")` (`lib/store/interface.go:14`).
The bbolt store (`lib/store/bbolt/bbolt.go:95-99`) and its other miss branches
use the same `%w: %q` format; the memory store is the default.

`PassChallenge` acquires its striped lock, calls `getChallenge`, and on any
error logs the full error before responding:

```go
// lib/anubis.go:664-673
lockIndex := sha256.Sum256([]byte(r.FormValue("id")))
lock := &s.challengeLocks[lockIndex[0]]
lock.Lock()
defer lock.Unlock()

chall, err := s.getChallenge(r)
if err != nil {
    lg.ErrorContext(r.Context(), "getChallenge failed", "err", err)
    s.respondWithError(w, r, fmt.Sprintf("%s: %s", localizer.T("internal_server_error"), "getChallenge failed"), makeCode(err))
    return
}
```

`lg` was created by `s.getRequestLogger(r)`, and the production logger is a
`slog.JSONHandler` (`internal.InitSlog`, `internal/log.go`). `ERROR` events are
emitted at the default `INFO` level and are serialized synchronously inside the
request goroutine. The error path then calls `respondWithError(..., makeCode(err))`:

```go
// lib/http.go:247-267
func makeCode(err error) string {
    var buf bytes.Buffer
    gzw := gzip.NewWriter(&buf)
    errStr := fmt.Sprintf("internal error: %v", err)

    fmt.Fprintln(gzw, rot13(errStr))
    ...
    enc := base64.StdEncoding.EncodeToString(buf.Bytes())
    ...
}
```

`rot13` allocates `make([]rune, len(s))` (4 bytes per rune for its input), and
`fmt.Fprintln`/gzip/base64 process the already-expanded error string.
For `id = "\"" * 900,000`, the error string is ~1.8 MB (2 bytes per quote);
for `id = 0xff * 900,000`, it is ~3.6 MB (4 bytes per invalid UTF-8 byte,
`\xff`). The response body stays small because gzip compresses the repetitive
escaped strings, but the CPU/allocation work and the uncompressed log write
happen on every request.

### Why the log line is 4–5× the ID

The expansion happens in two layers:

1. **`fmt.Errorf("%q", key)`** quotes the key. A raw `"` becomes the two-byte
   sequence `\"`; a raw invalid UTF-8 byte `0xff` becomes the four-byte sequence
   `\xff`; a raw backslash becomes `\\`.
2. **`slog.JSONHandler`** then encodes the error string as a JSON string. Every
   backslash in layer 1's output is escaped to `\\`, and every `"` to `\"`.
   A quote's `\"` therefore becomes the four-byte JSON sequence `\\\"`.
   An invalid byte's `\xff` becomes the five-byte JSON sequence `\\xff`.

A captured raw log line for `id = "\"" * 20` (with the default policy, JSON
logger at `INFO`, and a dummy verification cookie):

```json
{"time":"2026-12-23T22:57:56.912053781+01:00","level":"ERROR","msg":"getChallenge failed","host":"example.test","method":"GET","path":"/.within.website/x/cmd/anubis/api/pass-challenge","user_agent":"Mozilla/5.0","accept_language":"","priority":"","x-forwarded-for":"","x-real-ip":"127.0.0.1","check_result":{"name":"threshold/moderate-suspicion","rule":"CHALLENGE","weight":10},"err":"store: key not found: \"challenge:\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\"\""}
```

Each quote after `challenge:` is four raw JSON bytes (`\\\"`). For
`id = "\xff" * 5`, the same field ends with `"challenge:\\xff\\xff\\xff\\xff\\xff\""`;
each invalid byte is five raw JSON bytes (`\\xff`), following the `%q` form
`\xff` (and the `\"` wrapper generated by `%q`).

### Preconditions and reachability

* **No challenge solve, no valid ID.** Send a `GET` to
  `/.within.website/x/cmd/anubis/api/pass-challenge?redir=%2F&id=<payload>`.
  The `id` is deliberately absent from the store, so `getChallenge` returns the
  quoted `ErrNotFound` error.
* **A syntactically valid `X-Real-IP` is required.** `PassChallenge` calls
  `s.check(r, lg)` after replacing `r.URL` with the validated `redirURL`
  (`/`). With the default policy, a browser-style `User-Agent` evaluates to
  `threshold/moderate-suspicion` (`CHALLENGE`, weight 10), which does not stop
  `PassChallenge` from proceeding to `getChallenge`. Deployments behind a
  reverse proxy or the documented XFF/`--use-remote-address` middleware supply
  the header; the test wraps the server with `internal.RemoteXRealIP` to
  mirror that production middleware.
* **The verification cookie only has to be present.** `PassChallenge` runs
  `r.Cookie(s.cookieName(anubis.TestCookieName))`; it never validates the
  cookie value at this point. With default options the name is
  `techaro.lol-anubis-cookie-verification`, so `Cookie:
  techaro.lol-anubis-cookie-verification=x` is enough. If
  `DynamicCookieSuffix` is enabled, an attacker can read the suffixed name from
  any ordinary challenge response's `Set-Cookie`; no solve is needed.
* **`redir=%2F` passes `validateRedirect`.** The `s.check` evaluation runs on
  the redirect target `/` with the browser UA and reaches `getChallenge`.
* **Go's default server accepts raw `"` and raw `0xff` in the request target.**
  The tests send raw HTTP/1.1 over TCP. (A reverse proxy that rejects or
  percent-encodes non-ASCII bytes/`"` reduces the on-the-wire ratio —
  `%22`/`%FF` cost three request bytes per decoded byte — but the decoded ID
  still produces the same 4×/5× error and log encoding. A proxy with a lower
  URI/header limit also lowers the maximum payload.)
* **Size limit.** Go's `http.Server` default 1 MiB request-line/header budget
  (plus bufio slop) accommodates the measured 900,000-byte ID plus the small
  required request headers. The response is a normal `500` error page; the
  `getChallenge failed` event is logged at `ERROR` before the response is
  rendered.

### Measured results

Environment: Go 1.27.5 `linux/amd64`; server built with
`LoadPoliciesOrDefault(ctx, "", 4, "info", false)`, default options, JSON
`slog.JSONHandler` at `INFO`; `httptest.Server` wrapped in
`internal.RemoteXRealIP(true, "tcp", ...)`; raw HTTP/1.1 requests; log writer
counts writes in memory (disk/network sink time is additional); response
`Accept-Encoding: identity`. `TotalAlloc` is the `runtime.MemStats` delta
around the request.

| `id` payload (raw query bytes) | Status | ERROR log bytes | Log / ID ratio | Response body | Wall time | TotalAlloc |
|---|---:|---:|---:|---:|---:|---:|
| `missing` (7 B) | 500 | 431 B | — | 2,517 B | 1.6–2.1 ms (warm) | 2.2 MiB |
| `"` × 10,000 | 500 | 40,424 B | 4.04× | 2,547 B | 2.4 ms | 2.6 MiB |
| `"` × 100,000 | 500 | 400,424 B | 4.00× | 3,032 B | 13.1–22.2 ms | 7.4–7.5 MiB |
| `"` × 400,000 | 500 | 1,600,424 B | 4.00× | 4,698 B | 38.3–46.7 ms | 23.5 MiB |
| `"` × 900,000 | 500 | **3,600,424 B** | **4.00×** | 7,473 B | 82.5–106.1 ms (one 187 ms outlier) | **55.1 MiB** |
| `0xff` × 900,000 | 500 | **4,500,424 B** | **5.00×** | 12,475 B | 170–182 ms | **87.7–91.0 MiB** |

(`"` × 900,000 total allocations were 55.1 MiB across runs; the `0xff`
constant-byte case reached 87.7–91.0 MiB because the error string is ~3.6 MB
and `rot13` allocates a 4-byte rune slice over it before gzip. A mixed random
high-byte ID produced 3,010,592 log bytes / 3.35× and 61.0 MiB, showing the
result depends on invalid-UTF-8 density.)

### Impact

* **Synchronous ERROR-log amplification:** an unauthenticated client can make
  the default `INFO` JSON logger emit a **3.6 MB / 4.5 MB single log event per
  900 KB request** (4.0–5.0× the advertised `id` bytes). `INFO` is the default
  log level, and `ERROR` is not suppressed at that level. Log rotation,
  stdout/pipe backpressure, and log collector ingestion all see the full
  event; if the log sink blocks, the handler goroutine blocks with it.
* **CPU and memory DoS:** each 900 KB quote request allocates ~55 MiB and costs
  roughly 80–120 ms on the test host; a 900 KB `0xff` request allocates
  ~88–91 MiB and costs roughly 170–182 ms. Concurrent requests multiply both
  and stack with the existing `User-Agent` regex cost.
* **No response bandwidth needed:** the 500 response remains only 7.5–12.5 KB
  because gzip compresses the repeated escapes. This finding is about the
  uncompressed log path plus the `makeCode` CPU/allocation work, not response
  egress.
* **Repeated requests are unlimited at this layer:** the only per-request work
  before the error is the normal `s.check` policy pass and the striped lock;
  a missing `id` returns immediately after the log/error work. There is no
  challenge-solve prerequisite and no rate limit specific to missing IDs.

### Related measurements and corrections to earlier findings

The same `slog.JSONHandler` encoding affects the ordinary request-logger fields
from `GetRequestLogger` (the `User-Agent` table below uses the same
`httptest` challenge request as Dependency Findings 5 Finding 2, with
`900,000` repeated bytes plus `" Mozilla"`):

| `User-Agent` bytes (900,008 B total) | Response status | Log bytes | Log / header | Response body |
|---|---:|---:|---:|---:|
| `A` × 900,000 + `" Mozilla"` | 200 | 900,306 | 1.00× | 907,027 |
| `"` × 900,000 + `" Mozilla"` | 200 | 1,800,306 | 2.00× | 1,807,027 |
| `0xff` × 900,000 + `" Mozilla"` | 200 | 2,700,306 | 3.00× | 2,707,026 |
| `<` × 900,000 + `" Mozilla"` | 200 | 900,306 | 1.00× | 5,407,027 |

* Dependency Findings 5 Finding 2 measured the request-logger fields with
  ASCII `A` and reported ~1× log bytes; that is the ASCII-only case. Plain
  quotes/backslashes already double to 2×, and invalid UTF-8 bytes expand to
  3× in `slog.JSONHandler` on Go 1.27.5 (the new input here expands further
  because the store error adds the `%q` layer first).
* On Go 1.27.5, both `encoding/json` and `slog.JSONHandler` encode an invalid
  UTF-8 byte as the **three-byte U+FFFD replacement character**, not the
  six-byte `\ufffd` escape mentioned parenthetically in [Dependency Findings
  13](anubis-dependency-findings-13.md). That note's `<`, `>`, and `&` six-byte
  escapes still hold (the `<` row above confirms the 6× body result: 5.4 MB
  challenge page), and the new `id` path reaches 5× in the **log** through
  `%q` + JSON backslash escaping rather than through HTML escaping.

### Distinctness from earlier findings

* [anubis-dependency-findings-5.md](anubis-dependency-findings-5.md) Finding 2
  covers `GetRequestLogger` serializing attacker-sized request-header fields
  (~1× for ASCII) on INFO events. This finding uses a different input (`id` in
  the `pass-challenge` query, which `GetRequestLogger` does **not** log), a
  different error path (`getChallenge`'s `store.ErrNotFound` message), and two
  expansion layers (store `%q` then `slog` JSON) yielding 4–5×. The quote/UTF-8
  rows above also tighten that finding's worst-case header measurements.
* [anubis-dependency-findings-9.md](anubis-dependency-findings-9.md) covers an
  invalid `X-Real-IP` header reaching `s.check`'s error and `makeCode` response
  amplification. Here the input is the `id` query field after a valid
  `X-Real-IP`, the error comes from the memory store's quoted key, and the
  measured body stays small; the target is the `ERROR` event's `err` field plus
  `makeCode` CPU/allocation. The two paths share Go's `%q`/`slog` pattern but
  require separate fixes (X-Real-IP validation does not sanitize store keys,
  and truncating request-logger fields does not truncate this `err` field).
* [anubis-additional-findings-13.md](anubis-additional-findings-13.md) covers
  the raw `redir` passed to `http.Redirect` in the missing-cookie retry branch
  (response body amplification, no valid test cookie). This finding requires a
  present test cookie so execution reaches `getChallenge`, uses `id` instead of
  `redir`, and does not amplify the response body.
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md) and
  [anubis-additional-findings-12.md](anubis-additional-findings-12.md) cover
  stored challenge metadata and argon2 verification replay; neither exercises
  the missing-ID `ErrNotFound` path.
* [anubis-additional-findings-9.md](anubis-additional-findings-9.md) and
  [anubis-additional-findings-10.md](anubis-additional-findings-10.md) cover
  `metarefresh`/post-solve `Referer` escaping; this is an ERROR-log path before
  any challenge solve.

### Remediation

1. **Do not quote or echo unbounded store keys in errors.** Cap the `id` (for
   example a UUID length limit, or a few hundred bytes) before
   `"challenge:"+id`, and return a fixed `store.ErrNotFound` (or log only a
   hash/prefix of the key) from `store.Get`/`store.Delete`. Apply the same
   bound in the memory, bbolt, and S3/Valkey backends' error formatting.
2. **Bound `err` before logging.** In `getRequestLogger`/`PassChallenge`, log a
   bounded error summary or truncated message for expected store misses; do
   not pass attacker-sized error strings to `lg.ErrorContext("err", err)`.
   Alternatively cap the message at the `slog.Handler`/logger boundary.
3. **Bound `makeCode` input.** Already noted in Dependency Findings 9: cap
   `errStr` before `rot13`/`fmt.Fprintln`/gzip/base64 so a store-key error
   cannot allocate a 3.6 MB rune slice and compress a multi-megabyte string.
4. **Validate `id` early in `PassChallenge`.** Require a syntactically valid
   challenge ID (UUID/UUIDv7) before hashing it for the lock or touching the
   store; a missing or malformed ID can return a fixed 400/404 without logging
   the supplied bytes.
5. **Regression tests.** Add a test that sends a large quoted/high-byte `id`
   to `pass-challenge` with a dummy verification cookie and asserts:
   the store lookup error is bounded, the ERROR log event stays within a small
   fixed size, and the request's CPU/allocation stays bounded.

No code in the target checkout was modified for this report.
