# Anubis v1.29.1: Dependency Findings 4 (`goautoneg` `Accept` amplification, SNI client-cache host retention)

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

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` using the dependency versions
from `anubis-dep/`. The target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | The default Prometheus `/metrics` listener passes the attacker-controlled `Accept` header to `expfmt.Negotiate` → `goautoneg.ParseAccept`. A single ~932 KiB `Accept` header of repeated media-range clauses forces ~116,500 clause parses, ~116,500 `map[string]string` allocations, and a sort, costing ~129 ms and ~42.7 MB of allocations per request (raw HTTP server: 182 ms vs 1 ms baseline). | Medium (unauthenticated CPU/memory DoS) | The separate metrics server is enabled (default bind `:9090`), reachable by the attacker, and has no configured basic auth; Go's default ~1 MiB header budget permits the payload |
| 2 | With Open Graph passthrough and `--target-sni=auto` enabled, `OGTagCache.clientForSNI` caches an `http.Client` per raw client-controlled `Host`/SNI string in an unbounded-length, 128-entry map. Shaping 128 unique ~1 MiB hostnames retains ~123 MiB after `runtime.GC()` indefinitely (one entry is evicted only when the 129th arrives). | Low–Medium (persistent memory retention / container OOM) | `openGraph.enabled: true` (or `--og-passthrough`) and `--target-sni=auto`; `--target-host` must be empty so the client `Host` is used as SNI; attacker can reach the challenge page and send near-1 MiB `Host` headers |

## Finding 1 (Medium, DoS): unauthenticated `/metrics` `Accept` parsing amplification through `goautoneg`

### Root cause and exposure

Anubis starts a separate metrics HTTP server by default:

```go
// cmd/anubis/main.go:63
metricsBind = flag.String("metrics-bind", ":9090", "network address to bind metrics to")
```

That server registers the standard Prometheus handler directly, with no
authentication unless `s.Config.BasicAuth` is explicitly configured:

```go
// lib/metrics/metrics.go:46
mux.Handle("/metrics", promhttp.Handler())
```

`promhttp.Handler()` uses the default `HandlerOpts` (`EnableOpenMetrics` is
false), so each request reaches `expfmt.Negotiate(req.Header)`:

```go
// prometheus/client_golang@v1.24.1/prometheus/promhttp/http.go:318-323
var contentType expfmt.Format
if opts.EnableOpenMetrics {
    contentType = expfmt.NegotiateIncludingOpenMetrics(req.Header)
} else {
    contentType = expfmt.Negotiate(req.Header)
}
```

`expfmt.NegotiateAccept` unconditionally parses the entire header with
`goautoneg.ParseAccept`:

```go
// prometheus/common@v0.72.0/expfmt/encode.go:133-135
func NegotiateAccept(h http.Header, accepted ...Format) Format {
    escapingScheme := Format("; escaping=" + model.NameEscapingScheme.String())
    for _, ac := range goautoneg.ParseAccept(h.Get(hdrAccept)) {
```

In `goautoneg@v0.0.0-20191010083416-a7dc8b61c822`, `ParseAccept` makes two full
passes over the attacker string. The first counts commas to size the slice.
The second splits out every clause, and for every clause with parameters
allocates a fresh `map[string]string` and inserts the parameters, before
sorting the whole slice:

```go
// github.com/munnerz/goautoneg/autoneg.go:93-162
partsCount := 0
remaining := header
for len(remaining) > 0 {
    partsCount++
    _, remaining = nextSplitElement(remaining, ",")
}
accept := make(acceptSlice, 0, partsCount)
...
for len(remaining) > 0 {
    part, remaining = nextSplitElement(remaining, ",")
    ...
    a.Params = make(map[string]string)
    for len(remainingPart) > 0 {
        ...
        a.Params[token] = strings.TrimFunc(sp1, stringTrimSpaceCutset)
    }
    accept = append(accept, a)
}
sort.Sort(accept)
```

There is no cap on the number of clauses. A header consisting of the repeated
valid clause `a/b;p=v,` makes every iteration allocate a map and append a
slice entry; `sort.Sort` then sorts 116,500 entries.

### Measured results

Direct `promhttp.HandlerFor` measurement with an `Accept` value of 932,000
bytes (`strings.Repeat("a/b;p=v,", 116500)`) versus no `Accept` header:

```text
baseline no Accept:     ~0.23 ms
Accept 932,000 bytes:   ~129 ms, ~42.7 MB allocated
Accept 1,000,000 bytes (no params, strings.Repeat("a/b,", 250000)):
                        ~88 ms, ~11.4 MB allocated
```

End-to-end raw HTTP request through `internal.NewHTTPServer` with
`promhttp.HandlerFor` and Go's default server limits:

```text
baseline requestBytes=62 firstLine="HTTP/1.1 200 OK" bodyLinesBytes=251 respTime=991.351µs
accept-932k requestBytes=932072 firstLine="HTTP/1.1 200 OK" bodyLinesBytes=251 respTime=182.473848ms
```

The payload fits within Go's default 1 MiB request-header budget and returns
`200 OK` while the full parse completes.

### Distinctness and remediation

* This is in the Prometheus metrics endpoint's content negotiation, not in the
  main Anubis challenge/LRP path. It does not require solving or even reaching
  a challenge, does not require any cookie, and is independent of the
  `Accept-Language` (`x/text`), JWT, JA4H, XFF, and Prometheus `Host`-label
  findings.
* Bind the metrics server to loopback or a private interface (`--metrics-bind
  127.0.0.1:9090`) and configure metrics basic auth/TLS/network policy.
* Cap the accepted `Accept` header length (for example, 1–8 KiB) before
  passing the request to `promhttp`, or wrap `/metrics` with a middleware that
  rejects oversized `Accept` headers.
* Update or replace `goautoneg.ParseAccept` with a parser that caps clause
  count and avoids per-clause maps for unused parameters.

## Finding 2 (Low–Medium): `OGTagCache.clientForSNI` retains up to 128 attacker-sized hostnames/clients

### Root cause and trigger

With Open Graph enabled, a challenge render calls `GetOGTags` with the raw
client `Host` (`r.Host`), which reaches the fetcher as `originalHost`
(`lib/http.go:335-342`). When `--target-host` is not set, the fetcher uses
`originalHost` directly as the upstream `Host` and as the SNI name passed to
`clientForSNI` (`internal/ogtags/fetch.go:29-53`).

`clientForSNI` returns the shared client unless `--target-sni=auto` is
configured, in which case it uses the complete, attacker-controlled
`serverName` as a map key:

```go
// internal/ogtags/sni.go:9-48
func (c *OGTagCache) clientForSNI(serverName string) *http.Client {
    if !c.targetSNIAuto || serverName == "" {
        return c.client
    }
    ...
    c.sniClients[serverName] = cli
    return cli
}
```

The map is inserted into **after** constructing a cloned transport and
`http.Client` for the name, and before the network request is made
(`client.Do` happens in `fetchHTMLDocumentWithCache` after `clientForSNI`).
Thus the map retains the full raw serverName string and a client/transport for
each unique value even if the subsequent upstream fetch fails or times out.
The only eviction is when `len(c.sniClients) >= 128`, at which point one
arbitrary existing entry is deleted before inserting the new one. Up to 128
full-length strings therefore remain pinned, and continued requests keep the
cache at that size.

`openGraph.enabled: true` is opt-in, and `targetSNIAuto` requires the
`--target-sni=auto` target option. The default metrics-only and challenge-only
deployments are unaffected. The `Host` header is accepted up to about 1 MiB
by Go's default HTTP server, so the retention is roughly 128 MiB per
`OGTagCache` instance.

### Measured results

A temporary test using the actual `OGTagCache`/`clientForSNI` path with 128
unique ~1 MiB server names, followed by `runtime.GC()`:

```text
clients=128
heapDelta=123.1MB
totalAllocDelta=246.2MB
retained after runtime.GC(): all 128 keys/values
```

The retained heap is dominated by the 128 raw ~1 MiB host strings (plus the
128 clients/transports); once the map reaches its 128-entry ceiling, new
requests evict only one entry at a time, so the ~123 MiB floor is maintained
until the process restarts.

### Distinctness and remediation

* This is separate from the prior Open Graph cache-poisoning finding
  (`anubis-additional-findings-8.md`), which concerns the shared OG result
  cache key omitting `Host`. Here the driver is the per-SNI `http.Client`
  cache retaining the raw `Host`/SNI keys and transports, and the impact is
  persistent heap memory regardless of whether OG metadata extraction
  succeeds.
* Cap the SNI/Host length (for example, 253 bytes per DNS name) before
  creating clients or forwarding the request. Reject invalid hostnames early.
* Key the SNI-client cache by a fixed-size hash or canonical validated
  hostname, and/or limit SNI auto-discovery to an allowlist instead of
  caching a client for every arbitrary client-supplied host.
* Avoid creating a distinct transport per untrusted SNI; reuse a single
  transport where possible, or bound the cache by total bytes rather than
  entry count alone.
