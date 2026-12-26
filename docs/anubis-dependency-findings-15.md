# Anubis v1.29.1: Dependency Findings 15 (`strconv.Atoi` `nonce` error enters `makeCode`/`slog.JSONHandler`, yielding a 5x ERROR log and a 1.5x failed-challenge response)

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
* [anubis-dependency-findings-14.md](anubis-dependency-findings-14.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the isolated
copy at `/tmp/opencode/anubis-audit` with Go 1.27.5 and the dependency versions
from `anubis-dep/`. The target checkout
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

Audit tests added under `/tmp/opencode/anubis-audit/lib/`:

* `audit_nonce_echo_test.go` (`TestAuditNonceErrorEcho`) — default-policy
  challenge flow plus raw HTTP size/timing/allocation table for `nonce`
  payloads.
* `audit_nonce_echo_extra_test.go` (`TestAuditNonceEchoHighEntropy`) — random
  high-byte `nonce` proving the 1.50x response body result.
* `audit_nonce_echo_sample_test.go` (`TestAuditNonceEchoSample`) — captured
  JSON log lines for quoted and invalid-UTF-8 nonces.

```sh
cd /tmp/opencode/anubis-audit
go test ./lib -run 'TestAuditNonceErrorEcho|TestAuditNonceEchoHighEntropy|TestAuditNonceEchoSample' -v -count=1
```

## Summary

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | `proofofwork.Validate` parses the attacker-controlled `nonce` form/query value with `strconv.Atoi`. On a non-numeric value, `strconv.NumError.Error()` embeds `strconv.Quote(nonce)`, including escaped quotes and invalid UTF-8 bytes. `PassChallenge` logs that full error at `ERROR` through `slog.JSONHandler` (double-escaping quotes and backslashes) and passes it to `makeCode`, where `rot13`/gzip/base64 turn it into the 500 error page. A 900,000-byte `"` nonce produces a **3,600,575-byte ERROR log line (4.00x)**; a 900,000-byte `0xff` nonce produces a **4,500,574-byte ERROR log line (5.00x)** and **12,453-byte response**. A 900,000-byte random `0x80`–`0xbf` nonce produces **1,349,072 response bytes (1.50x)** plus the **4.50 MB ERROR line**, **126.8 MiB allocations**, and **~309 ms** per unauthenticated request. | Medium (unauthenticated synchronous ERROR-log amplification, response amplification, and per-request CPU/memory DoS) | Shipped default policy (`generic-browser` weights `Mozilla`/`Opera` +10, `threshold/moderate-suspicion` issues a `fast` challenge), default JSON logger, default memory store. One ordinary challenge GET is needed to obtain a live challenge ID and verification cookie; no solve or difficulty wait is required. Raw `"`/high bytes in the request target work on a direct Go server; percent-encoding reduces the ratio. |

## Finding 1 (Medium): `strconv.Atoi` error for `nonce` echoes attacker input through `makeCode` and `slog.JSONHandler`

### Root cause and call path

`proofofwork.Validate` (the `fast` and `slow` challenge implementations) reads
`nonce` from the request and immediately parses it as an integer. The WASM
challenge implementations (`sha256`, `argon2id`, `hashx`) contain the identical
`strconv.Atoi(nonceStr)` wrap at
`lib/challenge/wasm/wasm.go:58-62`, so the same echo occurs there:

```go
// lib/challenge/proofofwork/proofofwork.go:44-53
nonceStr := r.FormValue("nonce")
if nonceStr == "" {
    return chall.NewError("validate", "invalid response", fmt.Errorf("%w nonce", chall.ErrMissingField))
}

_, err := strconv.Atoi(nonceStr)
if err != nil {
    return chall.NewError("validate", "invalid response", fmt.Errorf("%w: nonce: %w", chall.ErrInvalidFormat, err))
}
```

`strconv.Atoi` returns a `*strconv.NumError` whose `Error()` method formats the
input with `strconv.Quote`:

```go
// Go 1.27.5 strconv/atoi.go
func (e *NumError) Error() string {
    return "strconv." + e.Func + ": " + "parsing " + Quote(e.Num) + ": " + e.Err.Error()
}
```

`challenge.NewError` wraps that error as `PrivateReason`, and
`challenge.Error.Error()` includes it verbatim:

```go
// lib/challenge/error.go:32-34
func (e *Error) Error() string {
    return fmt.Sprintf("challenge: error when processing challenge: %s: %v", e.Verb, e.PrivateReason)
}
```

`PassChallenge` catches the `ErrInvalidFormat` branch, logs the complete error
at `ERROR`, then sends it through `makeCode`:

```go
// lib/anubis.go:713-716
case errors.Is(err, challenge.ErrInvalidFormat), errors.Is(err, challenge.ErrMissingField):
    lg.ErrorContext(r.Context(), "invalid challenge format", "err", err)
    s.respondWithError(w, r, cerr.PublicReason, makeCode(err))
    return
```

`s.respondWithError` receives an error code computed by `makeCode`:

```go
// lib/http.go:252-271 (abridged)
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

`rot13` allocates `[]rune` over the full error string (4 bytes per rune),
gzip compresses it, and base64 expands the compressed bytes by 4/3 before the
result is inserted into the HTML error page. The production logger is
`slog.JSONHandler` (`internal.InitSlog`, `internal/log.go`), which JSON-escapes
the `err` field in the same request goroutine.

The same pattern exists for the next field, `elapsedTime`:
`chall.ParseElapsedTime` calls `strconv.ParseFloat`, whose `NumError` also
quotes the raw input, and its out-of-range branch uses
`fmt.Errorf("elapsed time %q ...", raw, ...)` (`lib/challenge/metrics.go:31-39`).
A valid integer `nonce` plus a huge invalid `elapsedTime` reaches the same
logging/`makeCode` path. The tests use `nonce` because it fails first and needs
no challenge arithmetic.

### Why the log line is 4-5x the nonce

Two escaping layers apply, exactly as in Dependency Findings 14, but the first
layer now comes from `strconv.NumError` (`strconv.Quote`) rather than a store's
`fmt.Errorf("%q")`:

1. `strconv.Quote(nonce)` turns each raw `"` into `\"` (2 bytes), a raw
   backslash into `\\` (2 bytes), and each invalid UTF-8 byte into `\xHH`
   (4 bytes).
2. `slog.JSONHandler` then encodes the error string as a JSON string, escaping
   every backslash and quote again. A quote becomes `\\\"` (4 bytes), and an
   invalid byte becomes `\\xff` (5 bytes). For a random invalid byte the
   `\xHH` hex digits vary, so gzip compresses them far less than repeated bytes;
   after base64 the 500 page grows to 1.50x the nonce.

An abridged captured `err` field for a 20-byte quote nonce (surrounding event
fields are the same `invalid challenge format` ERROR record as Dependency
Findings 14; the event also carries `check_result` =
`threshold/moderate-suspicion`, weight 10):

```text
"err":"challenge: error when processing challenge: validate: challenge: field has invalid format: nonce: strconv.Atoi: parsing \"\\\"...\": invalid syntax"
```

For five raw `0xff` bytes the same field contains
`parsing \"\\xff\\xff\\xff\\xff\\xff\"` (each byte is five raw JSON bytes).

### Preconditions and reachability

* **Default policy challenge flow.** In shipped `data/botPolicies.yaml`,
  `generic-browser` matches `Mozilla|Opera` and adds weight `+10`; the
  `moderate-suspicion` threshold (`10 <= weight < 20`) returns `CHALLENGE` with
  `algorithm: fast` and `difficulty: 2`. A `GET /` with User-Agent
  `Mozilla/5.0` therefore returns the normal challenge page containing an `id`
  and sets `techaro.lol-anubis-cookie-verification`. No solve, patience, or
  WASM execution is needed.
* **Trigger request.** Send `GET
  /.within.website/x/cmd/anubis/api/pass-challenge?id=<id>&redir=%2F&nonce=<payload>`
  with the verification cookie and a valid `X-Real-IP` header (`127.0.0.1` in
  tests; production XFF/remote-address middleware supplies it). `PassChallenge`
  reaches `proofofwork.Validate`; `strconv.Atoi` fails on the very first
  non-numeric byte, before `elapsedTime`, `response`, or SHA-256 work.
* **Redirect and cookie checks.** `redir=%2F` passes `validateRedirect`;
  `s.check` on `/` with the same `Mozilla/5.0` UA returns the moderate-suspicion
  challenge, and `PassChallenge` proceeds. The verification cookie is only
  checked for presence at this stage.
* **Request bytes.** Go's `net/http` accepts raw `"` and raw obs-text bytes
  (for example `0xff` or random `0x80`–`0xbf`) in the request target; the
  query value is passed to `FormValue` without UTF-8 validation, so
  `strconv.Quote` sees the raw bytes. A reverse proxy may reject or
  percent-encode them, in which case the on-the-wire request is larger and the
  ratio drops; the ASCII quote payload is proxy-safe in many setups, while
  plain ASCII letters give a 1x log baseline.
* **Size limit.** Go's default 1 MiB request-line/header budget (plus bufio
  slop) fits a 900,000-byte `nonce` plus the small required headers. The
  response is a normal `500` HTML error page with the encoded `makeCode` text.

### Measured results

Environment: Go 1.27.5 `linux/amd64`; server built with
`LoadPoliciesOrDefault` on `data/botPolicies.yaml` with default Options, default
memory store, and a JSON `slog.JSONHandler` at `ERROR` (the production handler
is at `INFO`; `ERROR` events are emitted either way). Raw HTTP/1.1 sent over TCP
to an `httptest.Server`; no proxy; the log handler writes to an in-memory
buffer (disk/network sink time is additional). Each row is one fresh request
against a live unspent challenge ID (a failed validation does not spend it);
durations are single-run host observations.

| `nonce` payload (900,000 raw bytes) | Status | Response body | ERROR log bytes | Log / nonce | Wall time | TotalAlloc |
|---|---:|---:|---:|---:|---:|---:|
| `A` repeated | 500 | 4,948 B | 900,574 B | 1.00x | 67 ms | 25.6 MiB |
| `"` repeated | 500 | 7,451 B | **3,600,575 B** | **4.00x** | 117 ms | 64.9 MiB |
| `\` repeated | 500 | 7,451 B | **3,600,575 B** | **4.00x** | 105 ms | 61.4 MiB |
| `0xff` repeated | 500 | 12,453 B | **4,500,574 B** | **5.00x** | 203 ms | 110.7 MiB |
| random `0x80`–`0xbf` | 500 | **1,349,072 B** | **4,500,575 B** | **5.00x** | 309 ms | **126.8 MiB** |

The request line in each case was about 900,290 bytes. The random high-byte
row is the worst response probe: because each byte is encoded as a distinct
`\xHH` sequence, gzip cannot collapse it to a tiny payload, and the base64
`makeCode` page reaches 1.50x the nonce bytes. A reverse proxy that only allows
URL-safe ASCII can still pass the repeated `"` or `A` rows, which already
produce a 3.6 MB ERROR line and 65 MiB allocation per request.

### Impact

* **Synchronous ERROR-log amplification in the default configuration.** An
  unauthenticated client can make the default JSON logger emit a 3.6 MB or
  4.5 MB single event from a 900 KB request (4-5x nonce bytes), without solving
  a challenge or waiting for the difficulty timer. Log rotation, stdout/pipe
  backpressure, and collector ingestion all see the full event.
* **Response amplification.** With raw high bytes, the same request returns a
  1.35 MB 500 error page (1.50x request), adding egress and client-independent
  server work on top of the log write.
* **CPU and memory DoS.** Each request allocates 61-127 MiB and spends roughly
  100-309 ms on the test host in `strconv.Quote`, `slog` JSON encoding,
  `makeCode`'s rune copy/ROT13/gzip/base64, and the HTML error renderer.
  Concurrent requests multiply this and stack with the existing policy regex
  and metadata costs.
* **Cheap reachability.** Only one ordinary `GET /` with a browser User-Agent
  is needed before the attack request; no proof of work, no valid response, and
  no spent-challenge state is required.

### Distinctness from earlier findings

* [Dependency Findings 14](anubis-dependency-findings-14.md) uses a missing `id`
  and the memory store's `fmt.Errorf("%w: %q", ErrNotFound, key)` path. This
  finding uses a **valid live challenge** and an existing verification cookie
  (normal flow), supplies `nonce` instead of `id`, and the quoted expansion
  comes from `strconv.Atoi`'s internal `NumError`/`strconv.Quote`. It also
  reaches `makeCode` while the challenge is live and can amplify the 500
  response body (1.5x), whereas the missing-ID path returns a small body.
* [Dependency Findings 9](anubis-dependency-findings-9.md) covers `%q` formatting
  of an invalid `X-Real-IP` header before `s.check`; this is a different input
  (`nonce`), a different subsystem (`proofofwork.Validate`), and requires no
  invalid header.
* [Dependency Findings 5](anubis-dependency-findings-5.md) and [Additional
  Findings 13](anubis-additional-findings-13.md) cover request-logger headers
  and the missing-cookie `redir` redirect, respectively; neither exercises the
  challenge validator error path.
* [Additional Findings 12](anubis-additional-findings-12.md) covers argon2
  replay after a failed validation, which still spends WASM work; this path
  fails on a trivial `strconv.Atoi` call but pays the large error encoding and
  log cost.

### Remediation

1. **Validate `nonce` without echoing it.** Bound the accepted length (for
   example a small decimal nonce, at most 20 bytes) before `strconv.Atoi`, and
   return a fixed error such as `invalid nonce` instead of wrapping
   `*strconv.NumError`. Never include the raw `nonce` in an error value that
   can reach logs or `makeCode`.
2. **Apply the same rule to `elapsedTime`.** Avoid `strconv.ParseFloat` errors
   and the `%q` branch in `ParseElapsedTime` carrying attacker-sized input in
   the error; bound the string and log only a fixed reason. Also bound
   `response` before the leading-zero comparison/error formatting.
3. **Bound error text at the logging and `makeCode` boundaries.** Cap or
   summarize `err` before `lg.ErrorContext` and before `makeCode`'s
   `fmt.Sprintf`/`rot13`/gzip/base64 pipeline; this complements the fixes for
   Dependency Findings 9 and 14.
4. **Regression test.** Add a test that obtains a default-policy `fast`
   challenge, sends `nonce` values containing raw quotes and invalid bytes, and
   asserts that the ERROR log line, response body, and per-request allocation
   stay bounded.

No code in the target checkout was modified for this report.
