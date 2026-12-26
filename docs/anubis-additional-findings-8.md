# Anubis v1.29.1: Additional Findings 8 (Cross-Host Open Graph Cache Poisoning)

Companion to:

* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
* [anubis-additional-findings.md](anubis-additional-findings.md)
* [anubis-additional-findings-2.md](anubis-additional-findings-2.md)
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md)
* [anubis-additional-findings-4.md](anubis-additional-findings-4.md)
* [anubis-additional-findings-5.md](anubis-additional-findings-5.md)
* [anubis-additional-findings-6.md](anubis-additional-findings-6.md)
* [anubis-additional-findings-7.md](anubis-additional-findings-7.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against an isolated
copy at `/tmp/opencode/anubis-audit` with a temporary Go test; the target
checkout was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | With OpenGraph enabled and the default `ConsiderHost=false`, the OG cache key omits the HTTP Host while the fetch request's `Host`, `X-Forwarded-Host`, and auto-SNI are taken from the unauthenticated client's Host. An attacker who requests a path with a chosen Host primes the shared cache entry for that path; every other host receives the attacker's cached `og:*`/`twitter:*`/`description` metadata (or a cached empty result) for the TTL (24h default) | Medium (cross-host metadata spoofing / cache poisoning and OG suppression; values are templ-escaped so not XSS) | OpenGraph enabled (`openGraph.enabled: true` or `--og-passthrough`); default `ConsiderHost=false` (the documented default); one Anubis instance serves multiple hosts or the backend routes/reflects Host or `X-Forwarded-Host`; attacker can send a request that reaches a challenge page before the victim |

## Summary

When Anubis renders a challenge page and Open Graph passthrough is enabled, it
calls the OG cache with the request URL and the raw client-controlled `Host`
header:

```go
// lib/http.go:335-342
var ogTags map[string]string = nil
if s.opts.OpenGraph.Enabled {
    var err error
    ogTags, err = s.OGTags.GetOGTags(r.Context(), r.URL, r.Host)
    ...
}
```

`GetOGTags` builds the cache key from the target URL (configured target origin
+ request path/query), and includes `originalHost` **only** when
`ogCacheConsiderHost` is true. The default is false:

```go
// internal/ogtags/cache.go:21-22, 51-60
target := c.getTarget(url)
cacheKey := c.generateCacheKey(target, originalHost)
...
func (c *OGTagCache) generateCacheKey(target string, originalHost string) string {
    var cacheKey string
    if c.ogCacheConsiderHost {
        cacheKey = target + "|" + originalHost
    } else {
        cacheKey = target
    }
    return cacheKey
}
```

The value fetched for that shared key does depend on the client's Host. The
fetcher sets the upstream `Host` header to the original client Host unless
`--target-host` pins it, always forwards the original Host as
`X-Forwarded-Host`, and with `--target-sni auto` also uses it as TLS SNI:

```go
// internal/ogtags/fetch.go:29-53
var hostForRequest string
switch {
case c.targetHost != "":
    hostForRequest = c.targetHost
case originalHost != "":
    hostForRequest = originalHost
}
if hostForRequest != "" {
    req.Host = hostForRequest
}

req.Header.Set("X-Forwarded-Proto", "https")
// Forward Host header as X-Forwarded-Host for webapps to dispatch against
if originalHost != "" {
    req.Header.Set("X-Forwarded-Host", originalHost)
}
...
serverName := hostForRequest
if serverName == "" {
    serverName = req.URL.Hostname()
}
client := c.clientForSNI(serverName)
```

The extracted tags are then stored under the Host-less key for
`ogTimeToLive` (24 hours by default):

```go
// internal/ogtags/cache.go:42-47
ogTags := c.extractOGTags(doc)
_ = c.cache.Set(ctx, cacheKey, ogTags, c.ogTimeToLive)
```

Non-200 responses also write a shared `emptyMap` for the full TTL, and timeouts
write one for half the TTL (`internal/ogtags/fetch.go:59-63, 75-80`).

`ConsiderHost=false` is the CLI default (`cmd/anubis/main.go:81`) and the
shipped policy file uses `considerHost: false`
(`data/botPolicies.yaml:173`). The documentation recommends keeping it false
"in most cases", while warning that enabling it prevents tags from one host
being served to another host's users
(`docs/docs/admin/configuration/open-graph.mdx:87-95`). That is the behavior
verified below: the same cache entry is served across hosts, and the first
client to request a path chooses its contents.

Even `--target-host` does not fully prevent the cross-host variation: the
original client Host is still sent as `X-Forwarded-Host`, which the
documentation explicitly describes as the mechanism backends (for example
WordPress multisite) use to select per-host content, and the cache key still
omits it.

## Distinctness from earlier Open Graph findings

Previous findings already cover:

* **Pre-auth OG GET** (`anubis-additional-findings.md`): the challenge page
  causes an upstream GET before the client solves a challenge.
* **OG target path escape** (`anubis-additional-findings-3.md` Finding 2): a
  configured target path prefix is dropped during the OG fetch, widening the
  SSRF scope.

This finding is a **cross-request cache-poisoning consequence**: the fetch uses
the client's Host, but the resulting metadata (including negative/empty
results) is cached under a key that omits Host. An attacker does not need to
control the backend globally; a single request with a chosen Host is enough to
persist host-specific content or a failed lookup for every other host that
later visits the same path. It is also distinct from forwarding-header leakage
to the normal upstream proxy (findings-4): this occurs on the unauthenticated
challenge-page OG fetch and is persisted in the shared OG cache.

## Verified proof of concept

Temporary test `internal/ogtags/audit_og_poison_test.go` in the isolated copy.
It starts an `httptest` backend whose OG title depends on `r.Host` (and returns
404 for an unknown host), builds `NewOGTagCache` with `ConsiderHost: false`
(the default), and calls `GetOGTags` for the same path with two different
`originalHost` values:

```go
ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    hits[r.Host+" "+r.URL.Path]++
    if r.Host == "unknown.example" {
        http.NotFound(w, r)
        return
    }
    title := "legit-title"
    if r.Host == "attacker.example" {
        title = "ATTACKER-CONTROLLED-TITLE"
    }
    w.Header().Set("Content-Type", "text/html")
    fmt.Fprintf(w, `<!doctype html><html><head><meta property="og:title" content="%s"><meta property="og:description" content="%s"></head><body>x</body></html>`, title, r.Host)
}))

cache := NewOGTagCache(ts.URL, config.OpenGraph{
    Enabled:      true,
    TimeToLive:   time.Hour,
    ConsiderHost: false,
}, memory.New(t.Context()), TargetOptions{})
```

Observed output with `go test ./internal/ogtags -run TestAuditOGHostCachePoisoning -v -count=1`:

```text
=== RUN   TestAuditOGHostCachePoisoning
=== RUN   TestAuditOGHostCachePoisoning/ConsiderHost=false_default
    audit_og_poison_test.go:54: attacker Host cached: map[og:description:attacker.example og:title:ATTACKER-CONTROLLED-TITLE]
    audit_og_poison_test.go:61: victim Host received: map[og:description:attacker.example og:title:ATTACKER-CONTROLLED-TITLE]
    audit_og_poison_test.go:67: upstream hits: map[attacker.example /page:1]
=== RUN   TestAuditOGHostCachePoisoning/ConsiderHost=true
    audit_og_poison_test.go:86: ConsiderHost=true victim received: map[og:description:victim.example og:title:legit-title]
=== RUN   TestAuditOGHostCachePoisoning/attacker_Poisons_Null_Entry
    audit_og_poison_test.go:102: attacker/unknown Host result: tags=map[] err=<nil>
    audit_og_poison_test.go:106: victim Host result: tags=map[] err=<nil>
    audit_og_poison_test.go:108: cache entry for victim key: len=0 map[string]string{}
    audit_og_poison_test.go:113: upstream hits: map[unknown.example /secret:1]
--- PASS: TestAuditOGHostCachePoisoning (0.01s)
    --- PASS: TestAuditOGHostCachePoisoning/ConsiderHost=false_default (0.00s)
    --- PASS: TestAuditOGHostCachePoisoning/ConsiderHost=true (0.00s)
    --- PASS: TestAuditOGHostCachePoisoning/attacker_Poisons_Null_Entry (0.00s)
PASS
```

The first subtest shows that after the attacker's request with
`Host: attacker.example` for `/page`, the victim request with
`Host: victim.example` receives the attacker's title/description from cache and
the backend is never contacted for the victim host. The `ConsiderHost=true`
control test shows the victim receiving their own title. The last subtest shows
that an unknown Host producing a 404 caches an empty result for the path; the
victim's request is then a cache hit with no upstream fetch and no OG metadata.

## Impact

* **Cross-host metadata spoofing / phishing:** on a shared Anubis deployment
  (multiple tenant domains/subdomains, or a backend that varies or reflects
  `Host` / `X-Forwarded-Host`), any unauthenticated client that can trigger a
  challenge page for a path with a chosen Host can permanently (for the OG TTL,
  24h by default) replace the title, description, image URL, `twitter:*`,
  `fediverse:*`, `keywords`, and `author` metadata shown on every host's
  challenge page for that path. Values are HTML-escaped by templ, so this is
  spoofing/phishing rather than script execution.
* **Cache-entry poisoning with negative results:** choosing a Host the backend
  rejects (or a path that returns non-200 only for that Host) caches an empty
  result for all hosts, suppressing legitimate OG previews for the path for the
  TTL.
* **Shared-state persistence:** the poisoned value survives across clients and
  requests for the cache lifetime and is stored in the configured backend
  (memory, bbolt, Valkey, or S3), so it is not limited to the attacker's
  connection or session.
* **SNI/SNI-client cache side effect:** with `--target-sni auto`, the
  attacker-chosen Host becomes the SNI key in the per-host client cache
  (`sniClients`), consuming one of the 128 slots and selecting a client whose
  TLS `ServerName` matches the attacker's Host.

## Remediation

1. Include the effective host in every OG cache key. Treat `ConsiderHost=false`
   as safe only when the backend provably returns identical content for every
   Host/`X-Forwarded-Host`; otherwise default to including the host (or remove
   the option and always key by `(host, path, query)`).
2. Do not take the `Host`, `X-Forwarded-Host`, or SNI used for the OG fetch from
   an unvalidated client header. When an operator has configured a canonical
   target host/SNI, use it for the fetch; if virtual-host dispatch is required,
   validate the incoming Host against an allowlist before using it as a cache
   dimension or request header.
3. Always include the host in negative-result/timeout cache entries as well, so
   one host's 404/timeout cannot suppress OG metadata for other hosts.
4. Add regression tests that prime a path with host A and assert host B still
   receives host B's own metadata, and that a 404 from host A does not create a
   cache hit for host B.
