# Anubis v1.29.1: Dependency Findings 17 (cached OpenGraph meta values expand ~5× through `templ` attribute escaping on every challenge render)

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
* [anubis-dependency-findings-16.md](anubis-dependency-findings-16.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the isolated
copy at `/tmp/opencode/anubis-audit` with Go 1.27.5. The target checkout
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

Audit tests added under `/tmp/opencode/anubis-audit/lib/`:

* `audit_og_escape_test.go` — size sweep for an approved `og:description`
  meta value rendered into the challenge page.
* `audit_og_escape_repeat_test.go` — three consecutive requests for the same
  path to show the amplification repeats from the OG cache with one backend
  hit.

```sh
cd /tmp/opencode/anubis-audit
go test ./lib -run 'TestAuditOGEscapeAmplification|TestAuditOGEscapeRepeat' -v -count=1
```

## Summary

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | An approved OpenGraph meta value cached in the OG store (up to the 8 MiB `maxContentLength` response cap) is rendered into `<meta property={key} content={value}>` on every challenge page through `templ.ResolveAttributeValue` → `templ.EscapeString` → `html.EscapeString`. In an HTML attribute, `'` becomes `&#39;` (5 bytes), so an 8,388,491-byte upstream page containing one `og:description` value of 8,388,408 apostrophes produces a **41,949,129-byte challenge response (5.00×)** and allocates **~312–371 MB** per request. Once cached, every repeat request for that path serves the same ~42 MB body and allocation cost without another backend fetch (backend hits stayed 1 across three requests). | Medium (unauthenticated response-size/CPU/memory amplification once an approved OG value is cached; OpenGraph must be enabled and the backend must return an approved OG meta value with large attacker-influenced content) | OpenGraph enabled (`openGraph.enabled: true` or `--og-passthrough`); the configured backend returns `200`, `Content-Type: text/html` for an attacker-reachable path, with an approved `<meta property="og:…|twitter:…|fediverse:…|description|keywords|author" content="…">` value containing large text the attacker can influence (for example a user-controlled meta description or query reflection); the attacker sends ordinary challenge-triggering requests for that path. |

## Finding 1 (Medium): `templ` attribute escaping turns a cached 8 MiB OG meta value into a ~42 MB challenge response on every request

### Root cause and exposure

When OpenGraph is enabled, `RenderIndex` fetches/caches the upstream page's
approved OG tags and passes them to the challenge page:

```go
// lib/http.go:335-342
var ogTags map[string]string = nil
if s.opts.OpenGraph.Enabled {
    var err error
    ogTags, err = s.OGTags.GetOGTags(r.Context(), r.URL, r.Host)
    ...
}

// lib/http.go:386-394 (abridged)
page := web.BaseWithChallengeAndOGTags(
    "Making sure you're not a bot!",
    body,
    s.opts.Policy.Impressum,
    s.opts.Policy.Honeypot,
    chall,
    &s.opts.Policy.Challenge,
    in.OGTags,
    ...
)
```

The base template renders each cached entry directly as an HTML attribute:

```templ
// web/index.templ:20-22
for key, value := range ogTags {
    <meta property={ key } content={ value }/>
}
```

The generated template calls `templ.ResolveAttributeValue` on both the key and
the value (`web/index_templ.go:84-110`). For `string` values,
`ResolveAttributeValue` calls `templ.EscapeString` (`templ@v0.3.1070/runtime.go:697-708`),
which is Go's `html.EscapeString`. `html.EscapeString` encodes:

* `'` → `&#39;` (5 bytes, 5× expansion),
* `"` → `&#34;` (5×),
* `&` → `&amp;` (5×),
* `<` / `>` → `&lt;` / `&gt;` (4×).

A double-quoted HTML attribute can contain raw apostrophes, so the upstream
HTML body needs no entities for this payload: an attribute value consisting of
raw `'` bytes is parsed verbatim by `x/net/html` and stored verbatim in the OG
cache, then expands 5× every time the cached map is rendered.

The OG fetch caps the response body at `maxContentLength = 8 << 20` bytes
(`internal/ogtags/ogtags.go:18-20`). That caps the cached value at ~8 MiB, but
the render path has no output-size cap and no escaping budget. Unlike the
request-header amplification findings, the payload is cached: the attacker
only needs the backend to serve the 8 MiB OG value once for a path; subsequent
challenge requests for that same path render the same ~42 MB escaped body from
cache.

### Verification

`TestAuditOGEscapeAmplification` starts an `httptest` backend that returns
`200`, `Content-Type: text/html` and a body of the form:

```html
<html><head><meta property="og:description" content="'''…'"></head><body>x</body></html>
```

It builds an Anubis server with `OpenGraph{Enabled: true, TimeToLive: time.Hour}`,
`Target` set to the backend, and the default challenge policy. Each row sends
one normal challenge-triggering `GET /some/path?q=…` request with a Mozilla
User-Agent and reads the full response.

Observed output with `go test ./lib -run TestAuditOGEscapeAmplification -v -count=1`:

```text
n=0         bodyIn=83       status=200 outLen=7089      ratio=85.41 dt=18.424066ms  alloc=4.4MB
n=1048576   bodyIn=1048659  status=200 outLen=5249968   ratio=5.01  dt=62.560168ms  alloc=34.7MB
n=4194304   bodyIn=4194387  status=200 outLen=20978608  ratio=5.00  dt=166.192711ms alloc=141.0MB
n=8388408   bodyIn=8388491  status=200 outLen=41949129  ratio=5.00  dt=384.71142ms  alloc=367.7MB
```

`TestAuditOGEscapeRepeat` requests the same path three times against an
8,388,408-apostrophe value and counts backend hits:

```text
request=0 status=200 bodyIn=8388491 out=41949129 ratio=5.00 dt=488.150512ms alloc=370.9MB backendHits=1
request=1 status=200 bodyIn=8388491 out=41949129 ratio=5.00 dt=238.360747ms alloc=311.6MB backendHits=1
request=2 status=200 bodyIn=8388491 out=41949129 ratio=5.00 dt=256.105782ms alloc=311.6MB backendHits=1
```

Only the first request missed the cache; each cache-hit request still emitted
~42 MB and allocated ~312 MB because the escaping happens during every
challenge page render. The challenge response status remained the normal
`200`.

### Impact

* **Response bandwidth amplification:** 8.4 MB of upstream HTML becomes a
  42 MB response body (5.00×) on every challenge for the cached path.
* **Server CPU and heap pressure:** every request costs ~312–371 MB of
  allocations and ~238–488 ms on the test host (escaping plus writing the
  page); concurrent requests stack without an OG render/escape bound.
* **Cache-hit persistence:** after one priming fetch, the attacker can trigger
  the ~42 MB response repeatedly for the OG cache TTL (24 h by default) with
  normal unauthenticated requests, without controlling the backend response
  each time.
* **Not script execution:** the value is HTML-escaped, so this is resource
  exhaustion / response amplification, not XSS.

### Distinctness from earlier findings

* [Dependency Findings 8](anubis-dependency-findings-8.md) measures the
  **input** side of OpenGraph (`x/net/html` parse cost for an 8 MiB HTML body)
  and **retention** of the raw cached meta value in the store. It does not
  measure the rendered challenge response or the 5× `templ` attribute-escaping
  expansion on repeat cache hits.
* [Additional Findings 13](anubis-additional-findings-13.md) covers
  `templ.JSONScript`/`encoding/json` escaping of **request metadata**
  (`Referer`, `User-Agent`, `X-Real-IP`) into the `anubis_challenge` script
  (up to ~6× from bounded headers). This finding is the **OpenGraph cached map**
  rendered by `templ.ResolveAttributeValue`/`html.EscapeString` in a `<meta>`
  attribute, reaching a larger cached value (8 MiB) and repeating on every
  cache-hit challenge render.
* [Additional Findings 8](anubis-additional-findings-8.md) describes
  cross-host OG cache poisoning; the values are noted as templ-escaped but the
  escaping amplification is not measured, and no poisoning is required here.
* [Dependency Findings 9](anubis-dependency-findings-9.md),
  [Additional Findings 10](anubis-additional-findings-10.md),
  [11](anubis-additional-findings-11.md), and
  [14](anubis-additional-findings-14.md) cover amplification/reflection of
  request fields into responses or logs (`%q`, `QueryEscape`, redirects), not
  `templ` attribute escaping of an OG cache value.
* [Dependency Findings 10](anubis-dependency-findings-10.md) covers the
  upstream response **header** `Content-Type` parse in the OG fetch, not the
  cached meta **body** value rendered into the challenge page.

### Remediation

1. **Bound OG meta value size before caching and rendering.** Truncate
   approved meta values to a small limit (for example 512–1024 bytes) in
   `extractOGTags`, or reject/drop values above the limit. OG snippets are
   previews; multi-megabyte values are never legitimate.
2. **Bound the challenge response size.** If arbitrary OG values are retained,
   cap their escaped output or pre-escape/validate at extraction time; do not
   let one cached attribute multiply into a multi-megabyte response.
3. **Limit OG total cache value bytes.** Enforce per-entry and aggregate byte
   budgets in the OG cache/store, separate from the entry-count cap.
4. **Add a regression test** with an 8 MiB approved meta value containing
   `'`/`&`/`<` and assert the rendered challenge body and allocation stay
   below a fixed bound (and that values are truncated on extraction).
