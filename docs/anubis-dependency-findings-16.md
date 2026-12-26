# Anubis v1.29.1: Dependency Findings 16 (request-logger `path` field and raw non-UTF-8 fields expand up to 3× in `slog.JSONHandler`)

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
* [anubis-additional-findings-14.md](anubis-additional-findings-14.md)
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
* [anubis-dependency-findings-15.md](anubis-dependency-findings-15.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the isolated
copy at `/tmp/opencode/anubis-audit` with Go 1.27.5. The target checkout
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

Audit test added under `/tmp/opencode/anubis-audit/lib/`:

* `audit_log_fields_test.go` — `TestAuditRequestLoggerPathAmp` and
  `TestAuditRequestLoggerMethodAmp`, raw HTTP size/timing/allocation tables
  against the shipped default policy and the default JSON logger.

```sh
cd /tmp/opencode/anubis-audit
go test ./lib -run 'TestAuditRequestLoggerPathAmp|TestAuditRequestLoggerMethodAmp' -v -count=1
```

## Summary

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | `internal.GetRequestLogger` attaches the attacker-controlled request `path` (and `method`) to every log event as raw string values. `slog.JSONHandler` renders `encoding/json`-style escaping: a raw `"` or `\` becomes 2 bytes, and each raw non-UTF-8 byte (`0xff`) becomes U+FFFD (3 UTF-8 bytes), so a 900,000-byte raw path becomes a **2,700,459-byte INFO log line (3.00×)**. Combined with the request-line budget this lets one unauthenticated request write up to ~3× its bytes into the default INFO log at challenge issuance, allocating ~50 MB and costing ~59 ms on the test host. | Low–Medium (unauthenticated synchronous log-volume amplification; default configuration; same class as Dependency Findings 5, but a new field and higher ratio for non-UTF-8/quote payloads) | Default shipped policy (`data/botPolicies.yaml`), default JSON logger at `INFO`, a challenge-issuing request (the built-in `generic-browser` rule matches a `Mozilla` User-Agent), and raw obs-text bytes permitted in the request target (a direct Go server accepts them; percent-encoding them changes the on-wire ratio to 1×). |

## Finding 1 (Low–Medium): `path` log field expands up to 3× through `slog.JSONHandler`

### Root cause

Every request handler calls `getRequestLogger`, which delegates to
`internal.GetRequestLogger`:

```go
// internal/log.go:33-45
func GetRequestLogger(base *slog.Logger, r *http.Request) *slog.Logger {
	host := r.Host
	if host == "" {
		host = r.Header.Get("X-Forwarded-Host")
	}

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
}
```

`path` is the decoded `r.URL.Path`, including raw obs-text bytes that Go's
HTTP server accepts in the request target. The production logger is
`slog.NewJSONHandler` (`internal.InitSlog`, `internal/log.go:22-26`). When an
`INFO` event fires — for example the `new challenge issued` event at
`lib/anubis.go:227` — the entire logger context is serialized. Go's slog JSON
string encoding:

* leaves ordinary ASCII and `<`/`>`/`&` unchanged;
* escapes `"` and `\` to two bytes;
* replaces each invalid UTF-8 byte with U+FFFD (3 bytes).

`Dependency Findings 5` recorded a 1× log line for oversized request headers
using ASCII `A` payloads and listed `User-Agent`, `Accept-Language`, `Priority`,
`X-Forwarded-For`, `X-Real-IP`, and `Host`. It did not include `path` (or
`method`), and did not observe the 2×/3× escape factors for quotes/backslashes
and non-UTF-8 bytes.

### Reproduction and measurements

The test starts Anubis with the shipped default policy via
`LoadPoliciesOrDefault(ctx, "", 4, "info", false)`, sets `Logger` to a
`slog.NewJSONHandler` at `INFO`, and sends raw HTTP/1.1 requests to an
`httptest.Server` wrapped with `internal.RemoteXRealIP(true, "tcp", srv)`.
The request has `User-Agent: Mozilla/5.0 audit-path`, which selects the default
`moderate-suspicion` `fast` challenge and therefore emits one `INFO`
`new challenge issued` event containing the logger's `path` field.

| path payload (900,000 bytes unless noted) | Status | Request bytes | Response bytes | Log bytes | Log / request | Time | TotalAlloc |
|---|---:|---:|---:|---:|---:|---:|---:|
| `A` × 100k | 200 | 100,090 | 7,372 | 100,459 | 1.00× | 2.7 ms | 2.43 MB |
| `A` × 900k | 200 | 900,090 | 7,372 | 900,459 | 1.00× | 16.0 ms | 12.64 MB |
| `<` × 100k | 200 | 100,090 | 7,372 | 100,459 | 1.00× | 4.8 ms | 2.90 MB |
| `<` × 900k | 200 | 900,090 | 7,372 | 900,459 | 1.00× | 27.3 ms | 16.94 MB |
| `"` × 900k | 200 | 900,090 | 7,372 | **1,800,459** | **2.00×** | 57.7 ms | 40.18 MB |
| `\` × 900k | 200 | 900,090 | 7,372 | **1,800,459** | **2.00×** | 52.1 ms | 38.55 MB |
| raw `0xff` × 900k | 200 | 900,090 | 7,372 | **2,700,459** | **3.00×** | 59.0 ms | 50.17 MB |
| `%FF` × 300k (900k on wire) | 200 | 900,090 | 7,372 | 900,458 | 1.00× | 22.5 ms | 22.11 MB |

The response body is only ~7 KB (the ordinary `fast` challenge page); the
amplification is entirely in the default `INFO` log line. A raw high byte is
preserved by `net/http` request-target parsing into `r.URL.Path`; each byte is
then emitted as the 3-byte UTF-8 replacement character in the JSON log. If a
front proxy requires valid ASCII URLs, the `"` and `\` rows still yield 2× log
growth (900 KB → 1.8 MB).

The same behavior applies to any other logger field populated from raw
attacker input (for example `X-Real-IP`, `X-Forwarded-For`, `User-Agent`,
`Host`), and `method` accepts token bytes such as `&`; in this run a 900 KB
`&` method stayed 1× because slog does not HTML-escape `&`. `path` is the
simplest field because it is always attached by `GetRequestLogger` and is not
mentioned in Dependency Findings 5.

### Impact

* One unauthenticated challenge-triggering request can write a 2.7 MB JSON log
  event from a 0.9 MB request line (3×), or 1.8 MB with `"`/`\` (2×).
* At ~50 MB allocation and ~59 ms per request on the test host, concurrent
  requests combine log-pipeline ingestion, disk/stdout backpressure, and
  allocation pressure with the existing request-log header amplification.
* Any `INFO` event carrying the request logger (challenge issuance, DNSBL hit,
  explicit deny, accepted challenge) includes these fields.

### Distinctness from earlier findings

* [Dependency Findings 5](anubis-dependency-findings-5.md) measures 1× log
  growth for ASCII header values (`User-Agent`, `Accept-Language`, `Priority`,
  `X-Forwarded-For`, `X-Real-IP`, `Host`) and does not cover the `path` field
  or non-UTF-8/quote JSON escaping (2×–3×).
* [Dependency Findings 9](anubis-dependency-findings-9.md),
  [14](anubis-dependency-findings-14.md), and
  [15](anubis-dependency-findings-15.md) use `%q`/`strconv.Quote` error strings
  that double-escape through slog to 4×–5×; this finding is the direct logger
  context from `GetRequestLogger`, not an error path or `makeCode` response.
* [Additional Findings 9](anubis-additional-findings-9.md) and
  [14](anubis-additional-findings-14.md) cover response amplification on the
  challenge page/redirect; this finding is the synchronous JSON log line.

### Remediation

1. **Bound and sanitize request-derived logger fields.** Truncate `path`,
   `method`, `host`, `user_agent`, and the forwarded/real-IP fields to a sane
   maximum (for example 1–2 KiB) before attaching them to the request logger,
   or emit only a hash/length for oversized values. Keep full values out of
   the default `INFO` event context.
2. **Normalize invalid UTF-8 before logging.** Replace or drop invalid byte
   sequences at ingestion (`strings.ToValidUTF8`) so each input byte maps to at
   most one output byte and logs remain bounded.
3. **Add a regression test** that sends raw high bytes, quotes, and backslashes
   in the request path and asserts that the emitted log line stays below a
   fixed cap while the response remains a normal challenge.
