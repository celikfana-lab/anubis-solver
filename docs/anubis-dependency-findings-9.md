# Anubis v1.29.1: Dependency Findings 9 (invalid `X-Real-IP` `%q` expansion plus `makeCode` gzip/base64 response amplification)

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
* [anubis-dependency-findings.md](anubis-dependency-findings.md)
* [anubis-dependency-findings-2.md](anubis-dependency-findings-2.md)
* [anubis-dependency-findings-3.md](anubis-dependency-findings-3.md)
* [anubis-dependency-findings-4.md](anubis-dependency-findings-4.md)
* [anubis-dependency-findings-5.md](anubis-dependency-findings-5.md)
* [anubis-dependency-findings-6.md](anubis-dependency-findings-6.md)
* [anubis-dependency-findings-7.md](anubis-dependency-findings-7.md)
* [anubis-dependency-findings-8.md](anubis-dependency-findings-8.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` with temporary Go test
`lib/audit_xreal_e2e_test.go`; the target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | An invalid `X-Real-IP` value is put through Go's `fmt` `%q` verb in `s.check` (`fmt.Errorf("[misconfiguration] %q is not an IP address", host)`), then passed to `makeCode`, which allocates a `[]rune` of `len(s)` (`rot13`), gzip-compresses it, base64-encodes it, and inserts a newline every 16 characters before rendering the full string into the HTTP 500 error page. For bytes `0x80`–`0xff`, `%q` turns each input byte into a 4-byte `\xNN` escape: a 900,000-byte `X-Real-IP` header produced a **1,781,239-byte** HTML 500 response (~1.98× input; 302 ms request time, ~102 MB allocated with the default `INFO` JSON logger; the same error log was 5,439,610 bytes, ~6.05× input). A 900,000-byte printable-ASCII value produced a 1,277,618-byte response (~1.42×, 69 ms, ~37 MB allocated). The response grows linearly with the attacker-sized header and is generated on the hot request path before any policy rule or challenge is evaluated; unauthenticated concurrency multiplies the allocations, CPU, and response bandwidth. | Medium (unauthenticated CPU/memory and response amplification DoS) | A deployment where the attacker can supply a non-IP `X-Real-IP` header: Anubis exposed directly with the default `--use-remote-address=false` (no proxy overwriting the header), or a proxy that forwards the client's `X-Real-IP` unchanged. A request must be allowed through the default middleware chain (`XForwardedForUpdate`, `XForwardedForToXRealIP`, `RemoteXRealIP` no-op at the default setting); the header must be within Go's default ~1 MiB request-header budget. No valid challenge/cookie is needed. |

The issue is in the Go standard library string/quote + `compress/gzip` +
`encoding/base64` path used by Anubis's error page helper; it is not a CVE in
a vendored library, but it is dependency/stdlib-rooted request amplification
reachable on the default handler before policy evaluation.

## Finding 1 (Medium): invalid `X-Real-IP` is quoted, rune-copied, gzip'd, base64'd, and echoed as a multi-megabyte HTML response

### Root cause and exposure

`Server.check` reads the raw `X-Real-IP` header and rejects a non-IP value by
formatting the entire header with `%q`:

```go
// lib/anubis.go:897-910
func (s *Server) check(r *http.Request, lg *slog.Logger) (policy.CheckResult, *policy.Bot, error) {
    ...
    host := r.Header.Get("X-Real-IP")
    if host == "" {
        return ..., nil, fmt.Errorf("[misconfiguration] X-Real-IP header is not set")
    }

    addr := net.ParseIP(host)
    if addr == nil {
        return ..., nil, fmt.Errorf("[misconfiguration] %q is not an IP address", host)
    }
```

The caller logs the error and renders it through `makeCode` into the error page:

```go
// lib/anubis.go:338-344
cr, rule, err := s.check(r, lg)
if err != nil {
    lg.ErrorContext(r.Context(), "check failed", "err", err)
    localizer := localization.GetLocalizer(r)
    s.respondWithError(w, r, fmt.Sprintf("%s \"maybeReverseProxy\"", localizer.T("internal_server_error")), makeCode(err))
    return
}
```

`makeCode` deliberately turns the error into a compressed, rotated,
base64-encoded "error code" (the same value shown to users so operators can
decode it):

```go
// lib/http.go:237-270
func rot13(s string) string {
    rotated := make([]rune, len(s))
    for i, c := range s {
        ...
        rotated[i] = c
    }
    return string(rotated)
}

func makeCode(err error) string {
    var buf bytes.Buffer
    gzw := gzip.NewWriter(&buf)
    errStr := fmt.Sprintf("internal error: %v", err)
    fmt.Fprintln(gzw, rot13(errStr))
    ...
    enc := base64.StdEncoding.EncodeToString(buf.Bytes())
    var builder strings.Builder
    for i := 0; i < len(enc); i += width {
        end := min(i+width, len(enc))
        builder.WriteString(enc[i:end])
        builder.WriteByte('\n')
    }
    return builder.String()
}
```

`respondWithError` renders the returned string into the full HTML page (the
error path is not behind the challenge page's gzip middleware). No policy
rule is consulted: the invalid-IP return at `lib/anubis.go:909` is before the
policy loop at `lib/anubis.go:915`.

The header value is also attached to the request logger
(`internal/log.go:31-47`, `x-real-ip`) and the error is logged at `INFO`/`ERROR`
with `lg.ErrorContext(r.Context(), "check failed", "err", err)`. Both the
header and the `%q`-expanded error add log bytes.

### Why `%q` matters

Go's HTTP header parser accepts obs-text bytes `0x80`–`0xff` in a field value.
`fmt`'s `%q`/`strconv.Quote` escapes every invalid-UTF-8 byte as `\xNN`, i.e.
four bytes per input byte. A 900,000-byte binary header therefore becomes an
error string of ~3.6 MB before `makeCode` runs. The subsequent `rot13` helper
also allocates `[]rune` of `len(s)` elements (4 bytes each, ~14.4 MB for that
string). The already-escaped high-entropy string is then gzip-compressed,
base64-encoded (4/3), and line-wrapped with one newline per 16 base64 chars,
producing a ~1.78 MB response from the 900 KB request. Printable ASCII expands
only ~1 byte per input byte in `%q`, hence the lower (but still ~1.42×)
response ratio.

### Verification

Temporary end-to-end test `TestAuditXRealIPErrorEchoE2E` in
`/tmp/opencode/anubis-audit/lib/audit_xreal_e2e_test.go`:

* starts Anubis with `spawnAnubis(t, Options{})` (whose `XForwardedForUpdate` +
  `XForwardedForToXRealIP` wrapper mirrors the default command middleware
  around `Server`, with the default `--use-remote-address=false` no-op);
* sets `internal.InitSlog("info", countingWriter)` so the production `INFO`
  JSON logger cost and output size are measured without printing;
* sends a raw HTTP/1.1 `GET /` with an attacker-chosen binary `X-Real-IP`
  value and no other oversized headers;
* reads the response body, measures wall time and `runtime.MemStats.TotalAlloc`
  delta around the request, and reads the logger byte delta.

Observed output (`go test ./lib -run TestAuditXRealIPErrorEchoE2E -v -count=1`):

```text
baseline status=500 bodyLen=2537 dt=996.62µs alloc=1MB logBytes=435
highbytes-100000 status=500 bodyLen=200987 ratio=2.01 dt=38.78515ms alloc=11MB logBytes=604920
highbytes-500000 status=500 bodyLen=991036 ratio=1.98 dt=177.058074ms alloc=56MB logBytes=3024983
highbytes-900000 status=500 bodyLen=1781239 ratio=1.98 dt=302.443225ms alloc=102MB logBytes=5439610
ascii-900000 status=500 bodyLen=1277618 ratio=1.42 dt=69.373743ms alloc=37MB logBytes=1800417
```

The "highbytes" inputs are uniformly random bytes in `0x80`–`0xff`
(accepted by `net/http` as header value bytes); the ASCII input is 900,000
random printable bytes. The baseline is `X-Real-IP: not-an-ip`. Response bodies
begin with the ordinary Anubis error page
(`<!doctype html><html lang="en"><head><title>Oh noes!</title>...`) and include
the multi-megabyte base64 code block.

### Impact

* **Response bandwidth / cache amplification:** one small request (well under
  the ~1 MiB header cap) yields a ~2× larger 500 response for binary values
  (1.78 MB from 900 KB; ~2.2 MB at the full default header budget). Repeating
  or pipelining concurrent requests multiplies egress bandwidth and client-side
  parsing.
* **Server CPU and allocation:** each request costs hundreds of milliseconds
  and ~100 MB of allocations at 900 KB (`highbytes-900000`: 302 ms, 102 MB;
  the same input as ASCII: 69 ms, 37 MB). Go's GC and request goroutines absorb
  this per concurrent request; no challenge or rate limit is reached first.
* **Log amplification:** the same request writes ~5.4 MB to the default
  `INFO` log sink (error event's `err` field plus request logger's
  `x-real-ip`), ~6× the input. This stacks with the log-sink backpressure
  concern in [anubis-dependency-findings-5.md](anubis-dependency-findings-5.md)
  Finding 2, but here the quoted error string adds a second expansion layer.
* **Error-page amplification is independent of the policy:** any request that
  reaches the Anubis handler with an invalid `X-Real-IP` returns the response
  before rule matching; no bot UA/cookie or challenge flow is required.

The earlier X-Real-IP trust findings cover spoofing/bypass preconditions
([anubis-additional-findings.md](anubis-additional-findings.md) and
[anubis-additional-findings-3.md](anubis-additional-findings-3.md)); this
finding uses the same header as an oversized-error-value carrier and measures
the resulting response/CPU/memory cost. If a deployment unconditionally
overwrites `X-Real-IP` with a validated peer address, this path is not
reachable; direct exposure with the default flag or a header-forwarding proxy
is.

## Distinctness from earlier findings

* [anubis-dependency-findings-3.md](anubis-dependency-findings-3.md) covers
  `golang-jwt/v5` unverified claim decoding and Prometheus label retention;
  [anubis-dependency-findings-4.md](anubis-dependency-findings-4.md) covers
  `goautoneg` `/metrics` `Accept` and OG SNI client retention;
  [anubis-dependency-findings-5.md](anubis-dependency-findings-5.md) covers
  `user_agent_regex` and INFO request-log amplification; none exercise the
  invalid-`X-Real-IP` error formatter or `makeCode`.
* [anubis-dependency-findings-6.md](anubis-dependency-findings-6.md) covers
  OG cache-key retention and stale-key memory-store behavior;
  [anubis-dependency-findings-7.md](anubis-dependency-findings-7.md) covers
  FCrDNS lookups; [anubis-dependency-findings-8.md](anubis-dependency-findings-8.md)
  covers OG HTML parse/cache-value retention. None involve `%q`, `rot13`,
  gzip/base64 error codes, or the 500 error response.
* The metadata-store finding ([anubis-additional-findings-3.md](anubis-additional-findings-3.md))
  and `metadata-dos.md` cover stored challenge metadata; the earlier note in
  that document mentioning `makeCode` only observed that the preact/metarefresh
  expected value can echo input. It did not analyze invalid `X-Real-IP` `%q`
  4× expansion, the `makeCode` rune/gzip/base64 path, or its CPU/memory/
  response cost. Here the amplification is generated from the header itself
  via the `%q` error string, with no challenge needed.

## Remediation

1. **Do not echo the raw header.** Validate `X-Real-IP` with a bounded check
   and use a fixed error message (or log only a truncated/hashed value). Never
   pass attacker-sized header contents into `fmt.Errorf("%q", ...)` or into the
   user-visible error page. Cap the value before formatting (e.g. a few
   hundred bytes) and reject oversized `X-Real-IP` early with a fixed 400.
2. **Bound the error code.** In `makeCode`, cap the input string length before
   `rot13`/gzip/base64 (e.g. 1–4 KiB) or replace it with a fixed ID plus a
   short hash; avoid `make([]rune, len(s))` for arbitrary-sized strings.
3. **Enforce response/page caps.** Limit the rendered error page and base64
   block size and add/allow gzip for error responses if the code is retained.
4. **Harden proxy IP handling.** Document and enforce that the reverse proxy
   overwrites `X-Real-IP`; consider validating `X-Real-IP` length at the
   middleware boundary (`net.ParseIP` before `s.check`), and rate-limit repeated
   malformed IP headers per client.
5. **Regression tests.** Add an end-to-end test with a ~900 KB high-byte
   `X-Real-IP` header asserting bounded response size, bounded allocations, and
   bounded log output.
