# Anubis v1.29.1: Dependency Findings 11 (`--cookie-dynamic-domain` rescans an attacker-sized `Host` through Go `regexp` on every cookie operation)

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

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit`; the target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.
Tests are the audit-only files
`lib/hostbench_test.go` and `lib/audit_hostregex_e2e_test.go` (the latter also
contains the baseline and single-label checks below). Run with the repository's
Go 1.27.5 toolchain (`go test ./lib -run 'TestHostBench|TestAuditHostRegex'`).

## Summary

| # | Finding | Severity | Precondition |
|---|---|---|---|
| 1 | `SetCookie`/`ClearCookie` run Go `regexp` over the raw `Host` header on every cookie operation when `--cookie-dynamic-domain` is enabled | Low–Medium (CPU DoS) | `--cookie-dynamic-domain` (default `false`); server or front proxy accepts a large `Host` header (Go's default `MaxHeaderBytes` is ~1 MiB; common proxy defaults are much smaller) |

One 900 KB `Host` costs ~120–194 ms of Go `regexp` CPU per
`domainMatchRegexp.MatchString` call. A single unauthenticated request that
performs two cookie operations (for example `pass-challenge` with no test
cookie, or any request with an invalid auth cookie) costs **~298–366 ms of CPU
and ~6.8 MB transient allocations**. With the flag off the same request takes
**~12 ms** (the long header alone) and the regexp cost is absent.

## Finding 1 (Low–Medium): `--cookie-dynamic-domain` revalidates the attacker-sized `Host` regex on every `SetCookie` / `ClearCookie`

### Root cause and exposure

`lib/http.go:32` defines:

```go
var domainMatchRegexp = regexp.MustCompile(`^((xn--)?[a-z0-9]+(-[a-z0-9]+)*\.)+[a-z]{2,}$`)
```

Both `SetCookie` (`lib/http.go:148`) and `ClearCookie` (`lib/http.go:193`) do:

```go
if s.opts.CookieDynamicDomain && domainMatchRegexp.MatchString(cookieOpts.Host) {
    if etld, err := publicsuffix.EffectiveTLDPlusOne(cookieOpts.Host); err == nil {
        domain = etld
    }
}
```

`cookieOpts.Host` is the raw request `r.Host` at every call site
(`lib/anubis.go:374`, `381`, `390`, `398`, `406`, `413`, `420`, `441`, `464`,
`483`, `585`, `641`, …). It is never length-checked, canonicalized, or memoized
per request. Go's HTTP server accepts a `Host` header up to the default
`MaxHeaderBytes` (~1 MiB), so an attacker can make every call scan ~900 KB
through the regexp engine.

The regexp itself is RE2 (linear, not catastrophic backtracking), but it has a
high constant factor on paths dominated by the repeated
`([a-z0-9]+(-[a-z0-9]+)*\.)+` group. Host shapes that all match reach
120–194 ms per call. If the Host fails the regexp, a malformed tail still costs
~194 ms before failing.

`publicsuffix.EffectiveTLDPlusOne` is not the bottleneck for the labelled-host
shape: it adds only 0.3–6.4 ms (see `TestHostBench`). The cost is the Go
`regexp` scan.

### Measured results

#### Direct regexp (`TestHostBench`, Go 1.27.5)

| Host shape | Length | `MatchString` | `EffectiveTLDPlusOne` |
|---|---:|---:|---:|
| `a.` × 450,000 + `com` (valid labels) | 900,003 B | **163.9 ms** | 0.32 ms |
| one 899,999-byte label + `.aa` | 900,003 B | **136.8 ms** | 5.1 ms |
| `a-` × 450,000 + `aa.aa` | 900,005 B | **120.1 ms** | 6.4 ms |
| `a.` × 450,000 + `a_` (fails match) | 900,002 B | **194.3 ms** | not called |

#### End-to-end (`TestAuditHostRegexDynamicDomainE2E`)

Isolated Anubis with default policy, `RemoteXRealIP`, raw TCP client, `GET /`
with `Accept-Encoding: gzip` and `User-Agent: Mozilla/5.0 audit`:

| `CookieDynamicDomain` | Host length | Status | Time | Alloc |
|---|---:|---:|---:|---:|
| `false` | 12 B | 200 | 13.3 ms (cold) | 4.3 MB |
| `false` | 100,003 B | 200 | 2.96 ms | 2.1 MB |
| `false` | 400,003 B | 200 | 8.55 ms | 5.0 MB |
| `false` | 900,003 B | 200 | **20.9 ms** | 10.8 MB |
| `true` | 12 B | 200 | 2.08 ms (warm) | 1.0 MB |
| `true` | 100,003 B | 200 | 24.5 ms | 2.1 MB |
| `true` | 400,003 B | 200 | 83.6 ms | 4.1 MB |
| `true` | 900,003 B | 200 | **194.1 ms** | 10.8 MB |

`GET /` issues the test-cookie `SetCookie`, i.e. one regexp scan.

#### Two cookie operations in one request (`TestAuditHostRegexSingleLabelResponse`, `TestAuditHostRegexBaselines`)

`/.within.website/x/cmd/anubis/api/pass-challenge?redir=%2F&id=missing` with
no cookies enters the missing-verification-cookie branch and calls
`ClearCookie` twice (`lib/anubis.go` pass-challenge handler):

```go
s.ClearCookie(w, CookieOpts{Path: cookiePath, Host: r.Host})
s.ClearCookie(w, CookieOpts{Name: anubis.TestCookieName, Host: r.Host})
```

| Case | Host | Status | Time | Alloc |
|---|---:|---:|---:|---:|
| flag off, short host | 12 B | 500 | 9.49 ms (cold) | 3.3 MB |
| flag on, short host | 12 B | 500 | **0.68 ms** (warm) | 0.1 MB |
| flag off, 900,002 B valid labels | 900,002 B | 500 | **12.4 ms** | 6.8 MB |
| flag on, 900,002 B valid labels | 900,002 B | 500 | **298.3 ms** | 6.8 MB |
| flag on, 900,002 B single long label | 900,002 B | 500 | **305.9 ms** | 13.7 MB |

Another common route to two scans is any request carrying an invalid or expired
`techaro.lol-anubis-auth` cookie: `maybeReverseProxy` clears the cookie
(`ClearCookie`) and then renders a fresh challenge (`SetCookie`).

Response headers do **not** become huge for the single-label shape:
`http.SetCookie` sanitizes and drops the oversized `Domain` attribute (observed
`Set-Cookie` lengths were 136 B for the challenge and 77/97 B for the two
clears). The finding is CPU, not response amplification.

### Impact and saturation estimate

With `--cookie-dynamic-domain` enabled and ~900 KB of `Host` accepted:

* one cookie operation costs ~120–194 ms CPU;
* a two-operation request costs ~298–366 ms CPU (~430× the warm short-host
  request);
* one core is saturated by roughly 2.7–3.4 such requests per second
  (~3 MB/s of request-header ingress);
* attacker concurrency stacks across cores and also adds ~6.8–13.7 MB of
  transient allocations per request.

This is a modest CPU amplification, not a remote code execution or policy
bypass. Its practical impact depends heavily on the front proxy's Host limit:
nginx's default `large_client_header_buffers` is 4×8 KB, which reduces the
per-scan cost to the sub-millisecond range. It matters for direct Anubis
exposure, misconfigured/permissive proxies, and deployments that raise header
limits while enabling `--cookie-dynamic-domain`.

### Preconditions and caveats

* `--cookie-dynamic-domain` defaults to `false` (`cmd/anubis/main.go:49`).
  With the flag off, `domainMatchRegexp` is not called.
* Go `net/http.Server.MaxHeaderBytes` defaults to ~1 MiB; the 900 KB request was
  accepted and returned the normal challenge/error status. A server configured
  with a lower `MaxHeaderBytes`, or a front proxy that rejects/caps large `Host`
  headers, reduces or removes the exposure.
* No authentication, cookie, or request body is needed; the attacker only sends
  a `Host` header and picks any request that performs a cookie operation.
* The `x/net/publicsuffix` call is reachable only for hosts that match the
  regexp; it is not the main cost. No `publicsuffix` quadratic behavior was
  found (labelled hosts were linear, ~0.3–6.4 ms at 900 KB).

### Distinctness from earlier findings

* Dependency Findings 5 covers default-policy `user_agent_regex` rules scanning
  an oversized `User-Agent` (multiple rules × two scans, cap 1 MB, default
  config). This is the `Host` header, the `--cookie-dynamic-domain` cookie
  path, and is repeated on each `SetCookie`/`ClearCookie` operation.
* Dependency Findings 3/4 cover Prometheus Host-label retention, XFF parsing,
  and `Accept` negotiation; none touch `domainMatchRegexp`.
* Dependency Findings 9 covers `X-Real-IP` through `%q`/`rot13`/gzip/base64;
  this is a regexp scan of `Host`.
* Dependency Findings 10 covers `mime.ParseMediaType` on OpenGraph upstream
  `Content-Type`; this is Go `regexp` + `publicsuffix.EffectiveTLDPlusOne` on
  the request `Host`.
* No earlier document mentions `CookieDynamicDomain`, `domainMatchRegexp`, or
  `EffectiveTLDPlusOne`.

## Remediation notes

Validate the hostname once at the request boundary (or before cookie
set/clear) instead of matching it again on every cookie operation:

1. Reject or strip port and trailing dot; enforce DNS limits before regexp —
   total name ≤253 bytes and each label ≤63 bytes.
2. Use a cheap label validator (ASCII letters/digits/hyphen, no empty labels,
   TLD ≥2 letters) rather than a large regexp over an unbounded string.
3. Cache the computed dynamic cookie domain on the request context or a local
   value so multiple `SetCookie`/`ClearCookie` calls do not rescan the same
   `Host`.
4. Optionally restrict the dynamic-domain path to Host values already accepted
   by the front proxy; if the proxy caps Host to a few KiB the issue is largely
   mitigated, but the length check is still the robust fix.

No code in the target checkout was modified for this report.
