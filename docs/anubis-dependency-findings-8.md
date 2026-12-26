# Anubis v1.29.1: Dependency Findings 8 (`x/net/html` OpenGraph parse amplification and cached meta-value retention)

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

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` with temporary Go tests
(`lib/audit_og_html_test.go`); the target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | OpenGraph HTML parsing through `golang.org/x/net/html` accepts up to the 8 MiB `maxContentLength` cap and has no node/CPU/concurrency bound. An 8,388,606-byte HTML body made only of `<p>` tags inflated to ~2.8 million DOM nodes, allocated 332.4 MiB (`totalAllocDelta`) / left a 303.7 MiB heap delta, and held one challenge request for 1.21 s. Every cache miss triggers a fresh fetch and parse; unique path/query spellings bypass the OG cache, so concurrent requests stack the parse cost and can exhaust a container's memory/CPU. | Medium (unauthenticated application-layer CPU/memory DoS) | OpenGraph enabled (`openGraph.enabled: true` or `--og-passthrough`); a request reaching `RenderIndex` (challenge render) on the default policy; the configured backend returns `200` with `Content-Type: text/html` (or `application/xhtml+xml`) for attacker-chosen paths; the backend returns a large HTML document, or reflects attacker-influenced markup/body content |
| 2 | The OG cache stores the full extracted `map[string]string` **value** in the default memory store without a byte/value limit. A 7,340,075-byte HTML page containing one approved-format `<meta property="og:description" content="…">` with 7 MiB content left 34.2 MiB live after `runtime.GC()` for 5 unique path/query entries (~6.8 MiB per entry). The default memory store caps entries (`maxEntries = 10000`), not bytes: at that cap, the measured per-entry value extrapolates to ~68 GiB retained until TTL cleanup (default 24 h; combined with dependency-findings-6 Finding 2, the key strings themselves remain after TTL). | Medium (attacker-driven memory retention / OOM) | Same OpenGraph and backend-response preconditions as Finding 1; default `store.backend: memory` (bbolt/Valkey/S3 also accept attacker-sized values, though memory is the default); attacker can generate distinct cached paths/queries; backend returns approved meta tags with large content (fixed or reflected/attacker-controlled) |

Both findings are rooted in the `internal/ogtags` dependency path and its
`golang.org/x/net/html` parser + cache value handling. They are resource
exhaustion issues, not policy/authentication bypasses: the test requests
received the normal HTTP 200 challenge page.

## Finding 1 (Medium): openGraph HTML parsing amplifies an 8 MiB response into ~300 MiB and ~1.2 s

### Root cause and exposure

When OpenGraph is enabled, challenge rendering synchronously calls the OG
cache on every request that reaches `RenderIndex`:

```go
// lib/http.go:334-342
var ogTags map[string]string = nil
if s.opts.OpenGraph.Enabled {
    var err error
    ogTags, err = s.OGTags.GetOGTags(r.Context(), r.URL, r.Host)
    ...
}
```

`GetOGTags` derives the cache key from the target URL built from the
attacker-controlled request path and raw query, and on a cache miss fetches the
backend page:

```go
// internal/ogtags/cache.go:21-30
target := c.getTarget(url)
cacheKey := c.generateCacheKey(target, originalHost)
...
doc, err := c.fetchHTMLDocumentWithCache(ctx, target, originalHost, cacheKey)
```

The fetched body is only bounded by a byte limit and then handed directly to
`x/net/html`:

```go
// internal/ogtags/ogtags.go:18-20
const (
    maxContentLength = 8 << 20 // 8 MiB is enough for anyone
    httpTimeout      = 5 * time.Second
)

// internal/ogtags/fetch.go:99-101
resp.Body = http.MaxBytesReader(nil, resp.Body, maxContentLength)
doc, err := html.Parse(resp.Body)
```

`extractOGTags` then recursively walks every parsed node:

```go
// internal/ogtags/parse.go:14-27
var traverseNodes func(*html.Node)
traverseNodes = func(n *html.Node) {
    if isOGMetaTag(n) {
        ...
    }
    for child := n.FirstChild; child != nil; child = child.NextSibling {
        traverseNodes(child)
    }
}
traverseNodes(doc)
```

There is no cap on the parsed node count or DOM size, no per-request parse
budget, and no concurrency semaphore around OG fetches/parses. The 5-second
HTTP client timeout does not prevent an 8 MiB parse from spending ~1.2 s of CPU
and ~332 MiB of allocations well inside its window. A request with a unique
query string (or path) is a cache miss because the cache key includes the full
escaped path and raw query; an attacker does not need to control the HTML body
if the backend has any large 200 `text/html` response reachable for arbitrary
paths/queries (for example an SPA fallback serving the same large `index.html`
for every route/query).

`x/net/html`'s parser guard rejects some deeply nested inputs ("open stack of
elements exceeds 512 nodes"), but a flat sequence of auto-closing tags avoids
that guard: every 3-byte `<p>` creates a sibling element node, so an 8 MiB body
becomes ~2.8 million nodes.

### Verification

Temporary test `TestAuditOGHTMLParseAmplification` in
`/tmp/opencode/anubis-audit/lib/audit_og_html_test.go` started a backend that
returns `200`, `Content-Type: text/html`, with body
`strings.Repeat("<p>", (8<<20)/3)` (8,388,606 bytes). It spawned Anubis with
OpenGraph enabled (`Enabled: true, TimeToLive: time.Hour`) and sent one normal
challenge request with a test User-Agent.

Observed output (`go test ./lib -run TestAuditOGHTMLParseAmplification -v -count=1`):

```text
html8MB status=200 dt=1.214315502s totalAllocDelta=332.4MB heapDelta=303.7MB bodyLen=8388606
```

A standalone parser measurement (the same `html.Parse` call) confirmed the
node count and allocation growth:

```text
divs           len=8388605 err=html: open stack of elements exceeds 512 nodes
openp          len=8388606 parse=1.132062685s nodes=2796206 heapDelta=303.6MB totalAlloc=320.0MB maxDepth=0
metas          len=7922544 parse=394.107353ms nodes=233020 heapDelta=62.9MB totalAlloc=76.5MB maxDepth=0
attrs          len=8388606 parse=332.355168ms nodes=5 heapDelta=14.1MB totalAlloc=32.0MB maxDepth=0
comments       len=8388608 parse=339.876772ms nodes=1048580 heapDelta=112.0MB totalAlloc=112.0MB maxDepth=0
```

The test request received the ordinary challenge page (`status=200`); the
issue is the parser work performed before the challenge is rendered. Because
the cache key includes the request path and query, varying a query parameter
causes another miss and another parse. Several concurrent such requests run in
parallel without an OG concurrency cap, multiplying the 300 MiB heap delta and
1.2 s CPU cost per request.

## Finding 2 (Medium): cached OG meta values retain up to the response size per cache entry

### Root cause and exposure

On a successful 200 HTML response, `GetOGTags` extracts every approved meta tag
into a map (`og:`/`twitter:`/`fediverse:` prefixes and exact `description`,
`keywords`, `author`) and stores the entire map in the store under the
attacker-controlled cache key:

```go
// internal/ogtags/cache.go:42-46
ogTags := c.extractOGTags(doc)
// Store in cache, the error doesn't matter
_ = c.cache.Set(ctx, cacheKey, ogTags, c.ogTimeToLive)
```

`store.JSON.Set` JSON-marshals the map and stores the resulting bytes verbatim
(`lib/store/interface.go:80-90`). The default memory store limits the number of
entries to 10,000 (`lib/store/memory/memory.go:26`), not bytes:

```go
// lib/store/memory/memory.go:56-70
func (i *impl) Set(_ context.Context, key string, value []byte, expiry time.Duration) error {
    i.lock.Lock()
    defer i.lock.Unlock()
    if _, exists := i.positions[key]; !exists {
        old := i.slots[i.next]
        ...
    }
    i.store.Set(key, value, expiry)
    return nil
}
```

Meta content is not truncated or total-budgeted before caching. A single
approved meta tag can carry nearly the entire 8 MiB response body as its
`content` value. Combined with Finding 1's cache-busting paths/queries and the
24-hour default TTL, each unique request can pin a near-response-sized value
in memory.

### Verification

Temporary test `TestAuditOGCachedMetaValueAmplification` in the same file used
a backend returning a 7,340,075-byte HTML page:

```html
<meta property="og:description" content="aaaa…(7 MiB)…">
```

It sent 5 challenge requests with distinct paths (`/audit-og-meta-0` …
`/audit-og-meta-4`), then forced `runtime.GC()` twice and read `HeapAlloc`.

Observed output (`go test ./lib -run TestAuditOGCachedMetaValueAmplification -v -count=1`):

```text
meta7MB n=5 pageLen=7340075 dt=393.799347ms heapBefore=12.9MB heapAfter=47.1MB retained=34.2MB perEntry=6.8MB
```

Each distinct path pinned ~6.8 MiB after GC (7 MiB of `content` plus the
`og:description` key/JSON bytes, minus measurement rounding). At the memory
store's 10,000-entry cap this extrapolates to roughly **68 GiB** of retained
values for one cache-key family, before counting the key strings themselves
(dependency-findings-6 Finding 1 covers attacker-sized keys; this finding
covers attacker/backend-sized values). Even a few hundred unique URLs with
multi-megabyte metadata retain gigabytes for the TTL; with the stale-key
behavior in dependency-findings-6 Finding 2, the keys (and with them the
structure that references the entries) outlive TTL expiration until the ring
overwrites them.

The cached values are only approved meta tags, so an attacker using reflected
HTML must use an allowed name/prefix (e.g. `property="og:description"` or
`name="description"`). The content itself is not length-limited beyond the
8 MiB page cap.

## Distinctness from earlier findings

* [anubis-additional-findings-8.md](anubis-additional-findings-8.md) covers
  cross-host OpenGraph cache poisoning (wrong page metadata served to another
  Host). Here the cache key is used normally; the issue is the cost and size of
  parsing/storing the server-side backend response.
* [anubis-dependency-findings-6.md](anubis-dependency-findings-6.md) Finding 1
  measures attacker-sized **cache keys** from request paths, using non-200/404
  backend responses that store an empty map. This document measures the
  **parsed HTML** cost (`x/net/html` node/CPU/alloc amplification) and
  **cache values** from a successful 200 HTML response.
* [anubis-dependency-findings-7.md](anubis-dependency-findings-7.md) is outbound
  DNS work from FCrDNS; [anubis-dependency-findings-5.md](anubis-dependency-findings-5.md)
  is oversized User-Agent regex/log amplification; [anubis-dependency-findings-4.md](anubis-dependency-findings-4.md)
  is SNI client-map retention. None involve HTML parsing or cached meta values.
* The earlier OpenGraph findings do not cover `x/net/html` node inflation from
  flat auto-closing tags, nor the memory store's lack of a byte budget for
  cached values.

## Remediation

1. **Bound and shorten the HTML parse.** Use `html.NewTokenizer` and stop after
   the document head / a small number of meta tags, with explicit limits on
   tokens, nodes, attribute bytes and total meta bytes. Lower `maxContentLength`
   from 8 MiB to a realistic metadata ceiling (for example 256–512 KiB), and
   reject bodies over the limit before parsing.
2. **Do not retain unbounded values.** Truncate each cached meta value (for
   example to 1–4 KiB) and enforce a per-page total value budget before
   `cache.Set`; alternatively cache only the specific fields rendered by the
   template. Consider storing a bounded JSON struct instead of an arbitrary map.
3. **Cap concurrency and memory for OG work.** Put a small semaphore/queue
   around OG fetch+parse (like the WASM validation slots), and enforce a total
   byte budget in the store rather than only an entry count. Evict entries by
   bytes/size as well as TTL.
4. **Avoid attacker-keyed cache amplification.** Key the cache by a hash of the
   target URL instead of the raw path/query, normalize/reject query strings
   that are not meaningful for the backend, and consider rate-limiting cache
   misses per client/IP. For high-traffic public deployments where OpenGraph
   metadata is optional, leave `--og-passthrough` disabled.
5. **Regression tests.** Add tests with an 8 MiB flat-tag HTML body and a
   multi-megabyte approved meta value, asserting bounded parse allocations,
   bounded cached bytes, and bounded concurrent OG work.

## Notes / non-issues verified

* The tests only used the isolated copy; the target checkout was not modified.
* Finding 1 does not require a malformed request or a large request header: a
  single ordinary GET with a unique query string triggers the cache miss.
* The 5-second `httpTimeout` and `html.Parse`'s 512-node open-element guard do
  not bound this input: flat auto-closing tags avoid the depth guard and finish
  the parse in ~1.2 s, well inside the timeout.
* `extractOGTags` does filter properties/prefixes; Finding 2 uses
  `og:description`, which is one of the approved entries, and the content value
  is unconstrained.
