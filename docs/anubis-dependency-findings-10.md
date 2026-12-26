# Anubis v1.29.1: Dependency Findings 10 (OpenGraph `Content-Type` `mime.ParseMediaType` RFC 2231 continuation amplification)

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
* [anubis-dependency-findings-9.md](anubis-dependency-findings-9.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` with temporary Go test
`lib/audit_og_mime_e2e_test.go`; the target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | The OpenGraph fetcher passes the upstream response's `Content-Type` header verbatim to Go's `mime.ParseMediaType`. That parser allocates a nested `map[string]map[string]string` for every distinct RFC 2231 continuation base name (`foo*0=v`). A 900 KB header costs ~323 ms and ~71 MB allocated; an 8 MB header (well below the client's 10 MiB response-header limit) costs **~2.55 s CPU and ~560 MB allocated per cache-miss challenge request**, while the fetched HTML body is tiny. Unique path/query spellings bypass the OG cache, so unauthenticated concurrency stacks the parse cost. | Medium (unauthenticated CPU/memory DoS where the attacker can influence upstream response headers; ~70× allocation amplification over the header bytes) | OpenGraph enabled (`openGraph.enabled: true` or `--og-passthrough`); a request that reaches `RenderIndex` (challenge render); the configured backend can be made to return `200` with a large `Content-Type` parameter list (for example attacker-controlled user pages/vhosts on the same backend, response-header reflection, or cache poisoning). The body can be a minimal HTML document. |

## Finding 1 (Medium): OpenGraph fetch parses an unbounded upstream `Content-Type` with quadratic-in-parameters map construction

### Root cause and exposure

`OGTagCache.fetchHTMLDocumentWithCache` checks the upstream response's
`Content-Type` before applying any body limit:

```go
// internal/ogtags/fetch.go:83-98
ct := resp.Header.Get("Content-Type")
if ct == "" {
    return nil, fmt.Errorf("missing Content-Type header")
} else {
    mediaType, _, err := mime.ParseMediaType(ct)
    if err != nil {
        slog.DebugContext(ctx, "og: malformed Content-Type header", "url", urlStr, "contentType", ct)
        return nil, fmt.Errorf("%w malformed Content-Type header: %w", ErrOgHandled, err)
    }

    if mediaType != "text/html" && mediaType != "application/xhtml+xml" {
        slog.DebugContext(ctx, "og: unsupported Content-Type", "url", urlStr, "contentType", mediaType)
        return nil, fmt.Errorf("%w unsupported Content-Type: %s", ErrOgHandled, mediaType)
    }
}

resp.Body = http.MaxBytesReader(nil, resp.Body, maxContentLength)
```

`mime.ParseMediaType` parses RFC 2231 parameter continuations into a map of
base name → parameter name → value:

```go
// Go 1.27.5 src/mime/mediatype.go (continuation setup)
var continuation map[string]map[string]string
...
if baseName, _, ok := strings.Cut(key, "*"); ok {
    if continuation == nil {
        continuation = make(map[string]map[string]string)
    }
    if pmap, ok = continuation[baseName]; !ok {
        continuation[baseName] = make(map[string]string)
        pmap = continuation[baseName]
    }
}
```

Every distinct base name in a parameter of the form `name*0=value` causes a
fresh inner map allocation. With 1 MB of headers containing unique base names,
the parser builds ~125,000 nested maps and, after parsing, iterates all of them
to stitch continuations. The cost is linear in the number of parameters but has
a very large constant factor (~70 bytes allocated per input byte) and runs
synchronously on the request goroutine before the `maxContentLength` body cap
or the 5 s `httpTimeout` applies (the timeout is only checked at I/O and after
the synchronous parse).

The OG transport is cloned from `http.DefaultTransport`
(`internal/ogtags/ogtags.go:80`), so `MaxResponseHeaderBytes` is unset and the
Go client's default **10 MiB** response-header limit applies. An upstream can
therefore return a `Content-Type` up to ~10 MiB; the header is accepted and
parsed. `httpTimeout` is 5 s (`internal/ogtags/ogtags.go:20`), which bounds a
single parse at roughly 10 MiB before the request deadline, but does not stop
concurrent requests from each spending that CPU and memory.

### Measured results

The isolated test starts an upstream `httptest.Server` that returns `200` with
a tiny HTML body and a generated `Content-Type` of the form:

```text
text/html; boundary=x;<uniqueToken>*0=v;<uniqueToken>*0=v;...
```

and an Anubis server with `OpenGraph{Enabled: true, TimeToLive: time.Hour}`
targeting it. Each request uses a distinct path/query (to force an OG cache
miss) and `User-Agent: Mozilla/5.0 audit` (challenge-eligible). Allocations are
`runtime.MemStats.TotalAlloc` deltas around one request, with `runtime.GC()`
before the request; the logger is set to `ERROR` so the measurement excludes
the optional debug log line.

```text
baseline     ctLen=0        status=200 dt=15.979ms    alloc=4.3MB
mime-ct-900000  ctLen=900006   status=200 dt=322.967ms   alloc=70.8MB
mime-ct-2000000 ctLen=2000001  status=200 dt=668.892ms   alloc=161.8MB
mime-ct-4000000 ctLen=4000008  status=200 dt=1299.664ms  alloc=296.5MB
mime-ct-8000000 ctLen=8000004  status=200 dt=2571.572ms  alloc=560.0MB
mime-repeat-8M  ctLen=8000004  status=200 dt=2549.986ms  alloc=561.6MB
```

The response is the normal HTTP 200 Anubis challenge page; the cost is
incurred on the OG fetch before the page is rendered. At the 10 MiB default
client header limit the linear scaling implies roughly 3.2 s and ~700 MB
allocated for one request. Unique path/query spellings bypass the OG cache
(the same cache-miss property as [anubis-dependency-findings-8.md](anubis-dependency-findings-8.md)),
so concurrent requests multiply both CPU and live heap, and each request's
temporary maps can pressure the GC/container limit.

Secondary: on a malformed header (for example a duplicate parameter after
building many continuations), the debug log records `"contentType", ct`,
copying the entire attacker-sized header into the log line when debug logging
is enabled.

### Preconditions and caveats

* OpenGraph must be enabled (`openGraph.enabled: true` or `--og-passthrough`).
* The request must reach `RenderIndex` (a challenge-eligible policy decision),
  which is the same precondition used by the earlier OG findings.
* The attacker must be able to influence the upstream response's
  `Content-Type` header for a path Anubis fetches. Anubis fetches a
  target-derived URL built from the attacker's path/query; the header itself
  is chosen by the upstream application. This is realistic when the protected
  backend serves attacker-controlled content or vhosts (the OG request also
  forwards the original `Host`), reflects request data into response headers,
  or shares a cache with attacker-controlled responses. If the backend always
  emits a fixed, short `Content-Type`, this finding is not reachable.
* The fetched body can be minimal (`<html>...`); the cost is in the header
  parser, not the HTML parser (which is the separate finding in
  [anubis-dependency-findings-8.md](anubis-dependency-findings-8.md)).
* Go's client response-header limit (~10 MiB) and the 5-second OG timeout cap a
  single header at the observed ~3 s / ~700 MB range; they do not bound
  concurrency or GC pressure.

### Distinctness from earlier findings

* [anubis-dependency-findings-8.md](anubis-dependency-findings-8.md) covers the
  8 MiB HTML **body** parsed by `golang.org/x/net/html` and retention of OG
  meta values. Here the body is ~60 bytes; the cost is in Go's
  `mime.ParseMediaType` parsing the response **header** before the body cap.
* [anubis-dependency-findings-4.md](anubis-dependency-findings-4.md) covers
  `goautoneg` `Accept` parsing on `/metrics`; that is a request-header parser
  on a different endpoint, not the OG response `Content-Type` parser.
* [anubis-dependency-findings-6.md](anubis-dependency-findings-6.md) covers OG
  cache-key retention and store behavior; this finding is CPU/heap
  amplification during a cache-miss fetch.
* [anubis-dependency-findings-9.md](anubis-dependency-findings-9.md) covers
  invalid `X-Real-IP` `%q`/`makeCode` error-page amplification; neither uses
  `mime.ParseMediaType` or the OG fetcher.
* Earlier OpenGraph findings cover path-prefix/cache/host retention/SNI
  clients; none measure the `Content-Type` parser.

### Remediation

1. **Bound the header before parsing.** Reject or truncate a `Content-Type`
   longer than a small limit (for example 1–2 KiB) before calling
   `mime.ParseMediaType`; treat an oversized value as `ErrOgHandled` and return
   a fixed error.
2. **Avoid parsing irrelevant parameters.** Only the media type and a small
   allowlist of parameters matter for the `text/html` check. Parse the base
   type with a bounded scan and ignore/cap the rest, or strip parameters before
   `mime.ParseMediaType`.
3. **Bound response headers on the OG client.** Set
   `Transport.MaxResponseHeaderBytes` (for example 64 KiB) in
   `NewOGTagCache`; the OG fetcher only needs a small HTML response header.
4. **Do not log full oversized headers.** Truncate `contentType` in the debug
   log (and never include the full raw value on error).
5. **Regression test.** Add an end-to-end test with an 8 MiB continuation
   `Content-Type` asserting either rejection or bounded parse time/allocs, and
   keep the test's fetched body minimal.
