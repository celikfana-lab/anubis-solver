# Anubis v1.29.1: Dependency Findings 6 (OpenGraph cache-key retention, memory-store expired-key retention)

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

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit`; the target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | With Open Graph metadata enabled, `OGTagCache.GetOGTags` builds the cache key from the target origin plus the full attacker-controlled escaped request path and raw query, then stores that key verbatim in the default in-memory store. Non-200 backend responses (404/414), timeouts, and successful pages all populate the cache. Because the default store caps entries, not bytes, unique near-1 MiB request paths pin ~0.9 MiB of key memory per entry: 50 unique 900,000-byte paths pinned 44.9 MiB of live heap after `runtime.GC()` in 2.83 s, and 200 unique 500,000-byte paths pinned 97.9 MiB. Combined with Finding 2, at the 10,000-entry cap this is ~8.8 GiB retained **indefinitely**, even after the 24 h TTL expires. | Low–Medium (persistent attacker-sized memory retention / container OOM; also one backend fetch per unique path) | `openGraph.enabled: true` (or `--og-passthrough`, whose `--og-expiry-time` default is 24 h), default `store.backend: memory`, and a request that reaches `RenderIndex` with a near-1 MiB request target accepted by the front path. The target backend only needs to return any HTTP response (404/414/200) or time out |
| 2 | The default memory store's TTL cleanup removes expired entries from `decaymap` but never removes their key strings from `slots [10000]string` or `positions map[string]int`. 200 unique 500,000-byte keys with a 10 ms TTL, followed by `Cleanup()` and `runtime.GC()`, left `decayEntries=0` yet `positions=200`, `slotsNonEmpty=200`, and 96.4 MiB live. Without an attacker-sized-key producer the keys are short, but with OpenGraph (Finding 1) this makes the ~0.9 MiB-per-entry retention survive TTL expiry indefinitely until 10,000 newer unique `Set` calls overwrite the ring. | Low on its own; Medium combined with Finding 1 (TTL no longer bounds the leak) | Default `store.backend: memory`; for material memory impact, a caller that stores attacker-sized keys (Finding 1: OpenGraph enabled) |

## Finding 1 (Low–Medium): OpenGraph cache key retains full attacker-sized request paths

### Root cause and exposure

Open Graph metadata is opt-in (`--og-passthrough` or `openGraph.enabled: true`).
When it is enabled, every challenge render asks the OpenGraph cache for tags
for the current request URL:

```go
// lib/http.go:335-342
var ogTags map[string]string = nil
if s.opts.OpenGraph.Enabled {
    var err error
    ogTags, err = s.OGTags.GetOGTags(r.Context(), r.URL, r.Host)
    if err != nil {
        lg.ErrorContext(r.Context(), "failed to get OG tags", "err", err)
    }
}
```

`GetOGTags` derives the cache key directly from the request target, with no
length bound, truncation, or hashing:

```go
// internal/ogtags/cache.go:21-22
target := c.getTarget(url)
cacheKey := c.generateCacheKey(target, originalHost)
```

`getTarget` concatenates the configured target origin, the request's escaped
path, and its raw query string (`internal/ogtags/ogtags.go:137-168`):

```go
var escapedPath = u.EscapedPath()
...
sb.WriteString(c.targetURL.Scheme)
sb.WriteString("://")
sb.WriteString(c.targetURL.Host)
sb.WriteString(escapedPath)
if u.RawQuery != "" {
    sb.WriteByte('?')
    sb.WriteString(u.RawQuery)
}
return sb.String()
```

With the default `ConsiderHost=false` (also the default of
`--og-cache-consider-host`), `generateCacheKey` returns `target` unchanged
(`internal/ogtags/cache.go:51-60`). Thus the cache key's length is controlled
by the unauthenticated client's request target, up to the Go HTTP server's
default ~1 MiB header budget.

A cache miss fetches the target and always caches the result, including empty
results for common errors:

```go
// internal/ogtags/fetch.go:56-80
resp, err := client.Do(req)
if err != nil {
    var netErr net.Error
    if errors.As(err, &netErr) && netErr.Timeout() {
        // half TTL
        _ = c.cache.Set(ctx, cacheKey, emptyMap, c.ogTimeToLive/2)
    }
    return nil, fmt.Errorf("http get failed: %w", err)
}
...
if resp.StatusCode != http.StatusOK {
    // full TTL
    _ = c.cache.Set(ctx, cacheKey, emptyMap, c.ogTimeToLive)
    return nil, fmt.Errorf("%w: page not found", ErrOgHandled)
}
```

For a 200 HTML response, `GetOGTags` stores `ogTags` under the same full key
with `c.ogTimeToLive` (`internal/ogtags/cache.go:43-46`). Therefore the attacker
does not need the backend to return HTML, valid tags, or even a successful
response: a 404/414 reply caches an empty map for the full TTL, and a timeout
caches it for half the TTL.

The OG cache is backed by `store.JSON[map[string]string]` with prefix
`"ogtags:"` (`internal/ogtags/ogtags.go:112-116`). `store.JSON.Set` prepends
that prefix to the already attacker-sized key and passes the complete string
to the underlying store (`lib/store/interface.go:80-95`). The default policy
uses the memory backend (`data/botPolicies.yaml:232-234`), and Anubis's three
default CLI settings are:

```go
// cmd/anubis/main.go:79-81
ogPassthrough       = flag.Bool("og-passthrough", false, ...)
ogTimeToLive        = flag.Duration("og-expiry-time", 24*time.Hour, ...)
ogCacheConsiderHost = flag.Bool("og-cache-consider-host", false, ...)
```

When `--og-passthrough` is used with no `openGraph` policy block, these values
are copied into `policy.OpenGraph` (`cmd/anubis/main.go:489-495`). The memory
store has a fixed 10,000-entry FIFO ring, with no per-key or total-byte limit:

```go
// lib/store/memory/memory.go:26-33, 56-69
const maxEntries = 10000
type impl struct {
    lock      sync.Mutex
    slots     [maxEntries]string
    positions map[string]int
    next      int
    store     *decaymap.Impl[string, []byte]
}
...
i.slots[i.next] = key
i.positions[key] = i.next
...
i.store.Set(key, value, expiry)
```

The cache entry expires from `decaymap` after its TTL (24 h by default under
`--og-passthrough`), but as Finding 2 shows, the key string itself is not
released from the store's `slots`/`positions` index on expiry. Thus entries
remain pinned until the ring is overwritten by 10,000 newer unique `Set` calls
or the process exits, not merely until the TTL passes. Unlike a
successful-page-only cache, the negative result path means attackers can
populate it with requests that a normal upstream answers with 404/414/405
without needing any attacker-controlled page content.

### Measured results

All measurements used the isolated checkout at `/tmp/opencode/anubis-audit`
with the repository's dependency versions, Go 1.27.5, the real
`OGTagCache`/memory store, and Go's default HTTP server limit. The test files
are:

* `/tmp/opencode/anubis-audit/internal/ogtags/audit_og_key_test.go`
* `/tmp/opencode/anubis-audit/lib/audit_og_e2e_test.go`
* `/tmp/opencode/anubis-audit/lib/audit_og_max_test.go`
* `/tmp/opencode/anubis-audit/lib/store/memory/audit_leak_test.go`

#### Direct cache path (unit)

Target backend returns `404` for every path. `memory.New(ctx)` is the store;
`OpenGraph{Enabled: true, TimeToLive: time.Hour}`; 200 unique paths of length
500,000 each:

```text
n=200 pathLen=500000 dt=4.215267326s heapDelta=97.9MB totalAllocDelta=1352MB
cache-hit tags=map[]
```

The second request for the first path was served from the cache (`map[]`), not
from the backend. After `runtime.GC()`, 97.9 MiB remained live.

#### End-to-end HTTP (20 x 500,000-byte paths)

A real `httptest.NewServer` in front of `spawnAnubis` with `OpenGraph` enabled
and a backend returning `404`; requests use `User-Agent: Mozilla/5.0 audit`:

```text
status=200
n=20 pathLen=500000 dt=1.508415728s heapDelta=13.9MB totalAllocDelta=680MB
```

All 20 challenged requests returned HTTP 200, i.e. the large target reached the
challenge page before the OG lookup and cache write.

#### End-to-end HTTP, near-limit paths at 24 h TTL

With `OpenGraph{Enabled: true, TimeToLive: 24 * time.Hour}` (the
`--og-passthrough` default expiry), single requests with 899,000-byte and
950,000-byte paths both returned 200:

```text
single pathLen=899000 status=200
single pathLen=950000 status=200
```

Then 50 unique 900,000-byte paths were requested:

```text
n=50 pathLen=900000 dt=2.827741005s heapDelta=44.9MB totalAllocDelta=1246MB
```

After `runtime.GC()`, the 50 cached keys retained 44.9 MiB live, about
0.90 MiB per entry (50 x 900,000 bytes of raw path is 42.9 MiB). Extrapolating
linearly, 1,000 entries would retain ~0.9 GiB and the 10,000-entry memory-store
cap would retain ~8.8 GiB; Finding 2 shows this remains pinned after the TTL
expires as well. The per-request cost at 900 KB is
also substantial work before caching: ~1,246 MiB of cumulative allocations over
50 requests (~25 MiB per request, mostly transient copies of the path through
the HTTP server, request logger/policy, URL construction, and OG fetch); those
transient allocations are reclaimable and are not what pins memory, but the
key itself is.

The exact eviction boundary is the store ring: after 10,001 unique paths the
oldest entry is evicted, so an attacker can only pin at most the current 10,000
entries, but each entry can be ~0.9 MiB with the default server. If a front
proxy caps the URI at a smaller size, the finding scales linearly: 500 KB
paths pinned 97.9 MiB across 200 entries, and even shorter paths pin
correspondingly less per entry with no aggregate byte bound. Expiry does not
free these keys even after `decaymap.Cleanup` (Finding 2), so the attacker
does not need to keep sending requests to keep the memory pinned.

## Finding 2 (Low alone; Medium with Finding 1): memory store TTL cleanup never releases expired key strings

### Root cause

The memory store keeps two side indexes alongside `decaymap`:
`positions map[string]int` and `slots [maxEntries]string`
(`lib/store/memory/memory.go:28-33`). `Set` inserts a new key into both and
`decaymap`, and if a slot is reused it deletes the evicted key from both
(`lib/store/memory/memory.go:56-69`). The TTL cleanup ticker calls only
`i.store.Cleanup()` on `decaymap` (`lib/store/memory/memory.go:77-88`); it
never removes the expired keys from `positions` or clears their `slots`
entries. The store's `Delete` method also deletes from `decaymap`/`positions`
but leaves the string in `slots` until that ring index is reused.

Consequently, after a key expires (or is explicitly deleted), `decaymap.Len()`
drops to zero and cache reads correctly miss, but the key string stays strongly
referenced by `slots` and `positions` until 10,000 newer unique `Set`
operations overwrite that slot. With attacker-sized OG keys this turns the
24 h TTL bound into indefinite retention; without a source of large keys, the
leaked key strings are short (challenge IDs, IP addresses), so the standalone
impact is low.

### Verified reproduction

Test `/tmp/opencode/anubis-audit/lib/store/memory/audit_leak_test.go` sets 200
unique keys of 500,000 bytes (each key prefixed with a sequence number) with a
10 ms TTL, sleeps 30 ms, calls `s.store.Cleanup()`, runs `runtime.GC()`, and
prints the live index sizes and heap delta:

```text
after expire+Cleanup: decayEntries=0 positions=200 slotsNonEmpty=200 heapDelta=96.4MB
--- PASS: TestAuditExpiredKeysRetained (0.16s)
```

The backing data and JSON values were freed (`decayEntries=0`), but all 200
key strings remained reachable from the side indexes (96.4 MiB live after GC),
so the unaudited expectation that TTL expiry frees cached keys is false.

### Distinctness

Finding 1 is the OpenGraph-side failure to bound/hash the cache key; Finding 2
is the independent memory-store bookkeeping failure that keeps any expired key
alive. Fixing only the memory store still leaves the OG keys large for the TTL
and the entry-count-only cap; fixing only OG key hashing bounds the per-entry
size but the store still leaks all unrelated keys until the ring wraps.

### Distinctness

* This is not the earlier OpenGraph cache findings. [Additional Findings 3,
  Finding 2](anubis-additional-findings-3.md) covers the fetch target ignoring
  the configured path prefix; [Additional Findings 8, Finding 1](anubis-additional-findings-8.md)
  covers the default cache key omitting `Host` and cross-host cache poisoning.
  Here the cache key is *too large* and attacker-sized, independent of host
  handling.
* It is not [Dependency Findings 4, Finding 2](anubis-dependency-findings-4.md)
  (`clientForSNI` caching 128 clients with `--target-sni=auto`), nor
  [Dependency Findings 3, Finding 2](anubis-dependency-findings-3.md)
  (Prometheus `host` label retention), nor the challenge-metadata DoS in
  [metadata-dos.md](metadata-dos.md). This finding requires none of the
  `--target-sni=auto` or host-label paths and does not depend on challenge
  metadata or rendered HTML size: the retained value can be the empty map from
  a 404.
* The 404 test proves the attack works against an ordinary target that simply
  rejects unknown paths (or a 414 proxy response, which is also non-200 and
  cached); no attacker-controlled upstream content is required.

### Remediation

1. Do not use the raw URL as the cache key. Hash the canonical target (for
   example SHA-256 over scheme, host, escaped path, raw query, and host when
   `ConsiderHost` is enabled) and store a bounded key/hash in the cache. The
   full URL is only needed for the fetch, not for the cache identity.
2. Reject or avoid caching for request targets above a small configurable
   length cap; at minimum do not negative-cache oversized unique paths.
3. Enforce a maximum key length and/or total-byte cap in the memory store
   (and document/vendor limits for bbolt, Valkey, and S3), or use a bounded
   negative cache keyed by a normalized path/hash.
4. Make memory-store cleanup/delete remove expired keys from `positions` and
   clear the corresponding `slots` entries (for example track each key's slot
   index and delete both when `decaymap` expires, or evict/reindex on expiry),
   rather than waiting for the 10,000-entry ring to overwrite them.
