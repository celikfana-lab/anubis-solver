# Anubis v1.29.1: Dependency Findings 12 (Prometheus `/metrics` `Accept-Encoding` parsing through bundled gddo `header.ParseAccept`)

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
* [anubis-dependency-findings-11.md](anubis-dependency-findings-11.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` using the dependency versions
from `anubis-dep/`. The target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

Audit test: `/tmp/opencode/anubis-audit/lib/metrics/audit_accept_encoding_test.go`.
Run with the Go 1.27.5 toolchain:

```sh
cd /tmp/opencode/anubis-audit
go test ./lib/metrics -run TestAuditPromhttpAcceptEncoding -v -count=1
# pure-parse timing (GC disabled):
GOGC=off go test ./lib/metrics -run TestAuditPromhttpAcceptEncodingDirect -v -count=1
```

## Summary

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | The default Prometheus `/metrics` handler independently negotiates `Accept-Encoding` by calling `prometheus/client_golang`'s bundled gddo `header.ParseAccept`. A 932 KB `Accept-Encoding` header of `a,` repeated 466,000 times appends 466,000 `AcceptSpec` entries into an ever-growing slice, costing **~62.3 MiB (~65 MB) of transient allocations (~70× the header bytes)**, ~29–38 ms of parse CPU with GC disabled, and **~65–188 ms per request with normal Go GC**. The endpoint still returns `200 OK` with a tiny metrics body. | Medium (unauthenticated CPU/memory DoS) | The separate metrics server is enabled (default bind `:9090`), reachable by the attacker, and has no configured basic auth; Go's default ~1 MiB request-header budget permits the payload |

This is a second, independent parser in the default `/metrics` handler, not a
variant of Dependency Findings 4. Finding 4 covers the `Accept` header parsed
by `expfmt.Negotiate` → `goautoneg.ParseAccept`; this finding covers the
`Accept-Encoding` header parsed by `promhttp.negotiateEncodingWriter` →
`github.com/prometheus/client_golang/internal/github.com/golang/gddo/httputil`
→ `header.ParseAccept`. The two use different inputs, source files, parser
code, and allocation profiles.

## Finding 1 (Medium): `Accept-Encoding` on default `/metrics` triggers unbounded `AcceptSpec` slice growth in bundled gddo parser

### Root cause and exposure

Anubis starts a separate metrics server by default:

```go
// cmd/anubis/main.go:63
metricsBind = flag.String("metrics-bind", ":9090", "network address to bind metrics to")
```

At startup, `main` starts `metrics.Server` whenever the default non-empty bind
is active:

```go
// cmd/anubis/main.go:377-394
if *metricsBind != "" || policy.Metrics != nil {
    ...
    go ms.Run(ctx, wg.Done)
}
```

The metrics server registers the stock Prometheus handler with no
authentication unless `s.Config.BasicAuth` is explicitly set:

```go
// lib/metrics/metrics.go:46
mux.Handle("/metrics", promhttp.Handler())
```

`promhttp.Handler()` enables compression by default, so `HandlerFor` builds a
non-empty `compressions` allow-list (identity/gzip, plus zstd when built) and
passes every request to `negotiateEncodingWriter`:

```go
// prometheus/client_golang@v1.24.1/prometheus/promhttp/http.go:269-279
var compressions []string
if !opts.DisableCompression {
    offers := defaultCompressionFormats()
    ...
    for _, comp := range offers {
        compressions = append(compressions, string(comp))
    }
}
...
// http.go:326
w, encodingHeader, closeWriter, err := negotiateEncodingWriter(req, rsp, compressions)
```

Because `len(compressions) > 0`, `negotiateEncodingWriter` unconditionally calls
the bundled gddo implementation:

```go
// prometheus/client_golang@v1.24.1/prometheus/promhttp/http.go:644-650
func negotiateEncodingWriter(r *http.Request, rw io.Writer, compressions []string) (...) {
    if len(compressions) == 0 {
        return rw, string(Identity), func() {}, nil
    }

    // TODO(mrueg): Replace internal/github.com/gddo once ...
    selected := httputil.NegotiateContentEncoding(r, compressions)
```

That helper unconditionally parses the full attacker-controlled header:

```go
// internal/github.com/golang/gddo/httputil/negotiate.go:19-30
func NegotiateContentEncoding(r *http.Request, offers []string) string {
    bestOffer := "identity"
    bestQ := -1.0
    specs := header.ParseAccept(r.Header, "Accept-Encoding")
    for _, offer := range offers {
        for _, spec := range specs {
            if spec.Q > bestQ &&
                (spec.Value == "*" || spec.Value == offer) {
                    bestQ = spec.Q
                    bestOffer = offer
            }
        }
    }
```

`header.ParseAccept` is a hand-written comma-splitting parser with no cap on
the number of accepted specs. For every valid token followed by a comma it
appends a 24-byte `AcceptSpec` (`string` header + `float64`) to a slice:

```go
// internal/github.com/golang/gddo/httputil/header/header.go:57-94
type AcceptSpec struct {
    Value string
    Q     float64
}

func ParseAccept(header http.Header, key string) (specs []AcceptSpec) {
loop:
    for _, s := range header[key] {
        for {
            var spec AcceptSpec
            spec.Value, s = expectTokenSlash(s)
            if spec.Value == "" {
                continue loop
            }
            spec.Q = 1.0
            s = skipSpace(s)
            if strings.HasPrefix(s, ";") {
                ...
            }
            specs = append(specs, spec)
            s = skipSpace(s)
            if !strings.HasPrefix(s, ",") {
                continue loop
            }
            s = skipSpace(s[1:])
        }
    }
    return specs
}
```

A header made of the two-byte clause `a,` repeated 466,000 times is 932,000
bytes, fits inside Go's default header budget, and produces 466,000 appended
`AcceptSpec` entries (terminated only by the end of the header). Because the
slice grows from nil, the cumulative allocation is dominated by the geometric
`append` growth copies rather than just the final ~11 MiB slice backing array.
After parsing, `NegotiateContentEncoding` walks the whole slice once per
offered compression (`len(offers) × len(specs)` comparisons), even though none
of the attacker clauses match an offer. The request then returns the normal
small metrics exposition with `200 OK`.

The parser is vendored inside
`github.com/prometheus/client_golang@v1.24.1/internal/github.com/golang/gddo`,
so this path does not depend on any separate gddo module in `go.mod`; it is
compiled into Anubis through the Prometheus client dependency.

### Measured results

#### Direct `promhttp.Handler` call (Go 1.27.5)

Payload shape: `strings.Repeat("a,", n)` in `Accept-Encoding`. Baseline is no
`Accept-Encoding` header. Values are median of 5 runs after `runtime.GC()`.

| Header | Bytes | Specs | Time (GOGC=off median) | Time (normal GC median / range) | TotalAlloc |
|---|---:|---:|---:|---:|---:|
| baseline | 0 | 0 | 1.2–1.5 ms | 1.3 ms | 0.27–0.31 MiB |
| `Accept-Encoding` | 100,000 | 50,000 | 3.8 ms | 10.0 ms | 6.3 MiB |
| `Accept-Encoding` | 400,000 | 200,000 | 12.1–17.4 ms | 37.8 ms | 25.2 MiB |
| `Accept-Encoding` | 932,000 | 466,000 | **28.9–38.1 ms** | **134.7 ms / 84.8–188.1 ms** | **62.28 MiB** |
| `Accept-Encoding` | 1,000,000 | 500,000 | **28.6–29.1 ms** | **84.2 ms / 72.7–112.5 ms** | **62.28 MiB** |
| control: `Accept: a/b;p=v,` | 932,000 | 116,500 | 72.0–84.7 ms | 107.6 ms | 42.97 MiB |

The allocation is ~62.3 MiB (~65.3 MB) for a 932 KB header, about **70× the
header bytes** and about 45% more transient allocation than the `Accept`
`goautoneg` path in Dependency Findings 4. With normal GC enabled, allocating
and collecting 62 MiB adds substantial GC work, producing the 65–188 ms
observed per request; even with GC disabled, parse CPU alone is ~29–38 ms.
The 1,000,000-byte case is accepted and shows the same ~62.3 MiB allocation
(the append capacity threshold is already reached; timing varies with GC/heap
state). Across repeated test runs, normal-GC median timing varied with heap/GC
state (direct median ~117–135 ms; E2E median ~83–159 ms; overall observed
65–188 ms), while the 62.28 MiB TotalAlloc was stable and the `GOGC=off`
parse-only timing stayed at ~29–38 ms.

#### End-to-end raw HTTP through `internal.NewHTTPServer(promhttp.Handler())`

The test server uses the same `internal.NewHTTPServer` wrapper and
`promhttp.Handler()` as `lib/metrics.Server.run`, with Go's default
`MaxHeaderBytes` (~1 MiB). Raw TCP client, `GET /metrics HTTP/1.1`, median of
5 runs:

| `Accept-Encoding` payload | Bytes | Status | Response body | Time median / range |
|---|---:|---:|---:|---:|
| none | 0 | 200 | 8,751 B | 1.87 ms |
| `a,` × 200,000 | 400,000 | 200 | 8,740 B | 45.9 ms / 31.3–48.8 ms |
| `a,` × 466,000 | 932,000 | 200 | 8,735 B | **158.5 ms / 76.3–182.4 ms** |
| `a,` × 500,000 | 1,000,000 | 200 | 8,737 B | **86.1 ms / 77.7–103.8 ms** |
| control: `Accept: a/b;p=v,` × 116,500 | 932,000 | 200 | 8,742 B | 131.3 ms / 102.7–167.9 ms |

The body is the ordinary Go/process metrics exposition (~8.7 KB) and does not
grow with the header; the cost is entirely pre-response negotiation.

### Impact and saturation estimate

With the default metrics listener reachable and ~932 KB of `Accept-Encoding`
accepted:

* each request costs ~29–38 ms of parser CPU before GC and ~65–188 ms
  wall/CPU time under normal GC, while allocating ~62.3 MiB;
* one core is saturated by roughly 5–12 such requests per second in normal-GC
  steady state (and the allocations create heavy GC pressure across all
  goroutines);
* attacker concurrency multiplies both CPU and transient heap use. The payload
  needs no cookie, no challenge solution, no session, and no access to the main
  Anubis challenge path.

This is a remote unauthenticated CPU/memory DoS against the metrics listener,
not a policy bypass or code-execution finding. As with the other `/metrics`
finding, deployments that bind `:9090` only to loopback/private networks or
put an authenticating proxy in front are not directly exposed; the default
`--metrics-bind :9090` is reachable if the host/network exposes it.

### Distinctness from earlier findings

* Dependency Findings 4 Finding 1 is `Accept` → `expfmt.Negotiate` →
  `goautoneg.ParseAccept`: it splits clauses, allocates a map per clause,
  and sorts 116,500 clauses (~43 MB for 932 KB). This finding is
  `Accept-Encoding` → `promhttp.negotiateEncodingWriter` → bundled gddo
  `header.ParseAccept`: it appends `AcceptSpec` values into a growing slice
  (~62 MiB for 932 KB) and then scans the slice per offered compression. The
  source packages and trigger headers are different.
* Dependency Findings 4 Finding 2 (`clientForSNI` retention) is Open Graph
  client-cache retention; this is metrics content-encoding negotiation.
* Dependency Findings 3 (Prometheus `Host` label retention, JWT cookie,
  XFF), Finding 5 (`user_agent_regex` / log amplification), Finding 10
  (`mime.ParseMediaType`), and Finding 11 (`--cookie-dynamic-domain` `Host`
  regexp) do not touch `Accept-Encoding` or `negotiateEncodingWriter`.
* Earlier reports mention `Accept-Encoding` only as a client request header
  used to disable compression while exercising other paths; no previous
  document identifies the Prometheus `Accept-Encoding` parser.

### Remediation

* Do not expose the metrics listener to untrusted networks; bind it to
  `127.0.0.1`/a private interface and/or require TLS + basic auth/network
  policy. Set `--metrics-bind ""` if metrics are not needed.
* Reject or cap `Accept-Encoding` on the metrics HTTP handler (for example,
  limit the header to a few KiB and reject requests with excessive comma/
  encoding tokens) before the request reaches `promhttp.Handler()`.
* If response compression is not needed on `/metrics`, construct the handler
  with `promhttp.HandlerFor(reg, promhttp.HandlerOpts{DisableCompression:
  true})`; this makes `len(compressions) == 0` and returns before parsing
  `Accept-Encoding`. (The stock `promhttp.Handler()` used by Anubis currently
  leaves compression enabled.)
* Upstream, replace the bundled gddo `header.ParseAccept` path with a bounded
  parser or impose a token/spec limit and avoid unbounded slice append for
  attacker-controlled `Accept-Encoding` headers.

No code in the target checkout was modified for this report.
