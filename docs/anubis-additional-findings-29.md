# Anubis v1.29.1: Additional Findings 29 (Default Memory Store FIFO Eviction Lets Unauthenticated Challenge Requests Reset Honeypot Policy State and Evict Pending Challenges)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Shared-store state eviction / policy-state bypass / challenge DoS  
**Severity:** Low–Medium (any unauthenticated client can clear its own `/24` or `/48` `+30` honeypot weight after being flagged, returning the challenge from difficulty 6 to difficulty 2, and can evict other clients' pending challenge records and other security-relevant entries from the default in-memory store)

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/store/memory/memory.go` (`maxEntries = 10000`, FIFO `Set` eviction at lines 26-33 and 56-71), `lib/anubis.go` (`issueChallenge` writes `challenge:<uuid>` on every unauthenticated challenge render at lines 196-225; `RenderIndex` calls it at `lib/http.go:318-323`), `internal/honeypot/naive/naive.go` (`incrementNetwork` stores `honeypot:network<sha256(/24 or /48)>` at lines 159-165), `data/botPolicies.yaml` (default `store.backend: memory` at lines 232-234 and `honeypot.enabled: true` at lines 126-130) |
| Root cause | The default memory store is one global 10,000-slot FIFO ring shared by every store user: pending challenges, honeypot weights, CSS-load validation/seen markers, OpenGraph cache entries, DNSBL verdict cache entries, and cookie-retry markers. `Set` inserts any new key into the next ring slot and deletes the oldest key with no priority, per-namespace quota, or authentication. Every unauthenticated request that renders a challenge mints a fresh UUID and writes a new `challenge:<uuid>` key, so any client can force 10,000 new key insertions and evict every older key in the store. |
| Prerequisite | Default configuration (shipped `data/botPolicies.yaml` uses the in-memory store and enables the naive honeypot). No authentication, forged IP header, victim interaction, or admin misconfiguration is required. The attacker only needs to issue challenge GETs (about 10,000 in the worst case) to the protected site, which any client can do without solving them. |
| Verified effect | With the real shipped default policy and an in-process Anubis server: (1) a browser request from `127.0.0.42` before poisoning got difficulty 2; (2) 25 honeypot GETs from `127.0.0.42` created store key `honeypot:network<sha256("127.0.0.0/24")>` with value `25`, after which both `127.0.0.42` and `127.0.0.99` got difficulty 6; (3) 10,000 ordinary challenge GETs from the same `/24` (each writing only a new `challenge:<uuid>` key) evicted the honeypot key, and the next request from both `127.0.0.42` and `127.0.0.99` returned to difficulty 2; (4) an unrelated pending challenge key captured before the flood was also gone after the flood. |
| Impact | A client that the honeypot flagged can erase its own `/24` or `/48` penalty and any future penalty for another network, defeating the persistent policy weight and returning to the easier default challenge. The same eviction deletes arbitrary older store entries: other clients' in-flight challenge records (making their subsequent `pass-challenge` fail with `getChallenge failed` and forcing re-challenge), CSS-load validation/seen entries, cookie-retry markers, OpenGraph cache entries (forcing backend refetches), and DNSBL verdict cache entries (forcing fresh lookups, and failing closed with 503 if the lookup errors). |

## Background: one global FIFO for unauthenticated attacker-writable keys

The shipped default policy explicitly selects the memory store:

```yaml
# data/botPolicies.yaml:126-130, 232-234
honeypot:
  enabled: true

store:
  backend: memory
  parameters: {}
```

The memory store keeps a fixed ring of 10,000 slots and evicts whichever key occupies the next ring position, regardless of what that key represents:

```go
// lib/store/memory/memory.go:26-33, 56-71
const maxEntries = 10000

type impl struct {
	lock      sync.Mutex
	slots     [maxEntries]string
	positions map[string]int
	next      int
	store     *decaymap.Impl[string, []byte]
}

func (i *impl) Set(_ context.Context, key string, value []byte, expiry time.Duration) error {
	i.lock.Lock()
	defer i.lock.Unlock()
	if _, exists := i.positions[key]; !exists {
		old := i.slots[i.next]
		if index, exists := i.positions[old]; exists && index == i.next {
			i.store.Delete(old)
			delete(i.positions, old)
		}
		i.slots[i.next] = key
		i.positions[key] = i.next
		i.next = (i.next + 1) % maxEntries
	}
	i.store.Set(key, value, expiry)
	return nil
}
```

The naive honeypot stores an integer weight for the caller's clamped `/24` (IPv4) or `/48` (IPv6) under a hashed key with a one-hour lifetime (`internal/honeypot/naive/naive.go:159-165`). `lib.New` appends a `WEIGH +30` rule when the stored value reaches 25 (`lib/config.go:217-232`, `internal/honeypot/naive/naive.go:167-185`). That weight is the only thing keeping the flagged network at the harder challenge once the 25 hits stop.

In contrast, every ordinary challenge page render creates a fresh, unique, attacker-triggerable store key:

```go
// lib/anubis.go:196-225 (called from RenderIndex)
id, err := uuid.NewV7()
...
idStr := id.String()
...
j := store.JSON[challenge.Challenge]{Underlying: s.store}
if err := j.Set(ctx, "challenge:"+idStr, chall, 30*time.Minute); err != nil {
	return nil, err
}
```

The key is written before the client solves anything, and an unauthenticated GET to any path that selects a CHALLENGE rule is enough. A browser-like User-Agent against the default policy (`generic-browser`, weight +10 → `moderate-suspicion`) does this on every request.

## Proof of concept

Test file: `/tmp/opencode/anubis-contentlength-audit/lib/audit_memory_store_eviction_test.go` (in the package of an isolated checkout; the target checkout was not modified).

The test loads the actual shipped `data/botPolicies.yaml` through `policy.ParseConfig`, constructs the server with `lib.New` (which installs the honeypot route and `honeypot/network` rule), and uses real `Server.ServeHTTP` requests:

1. A baseline browser request from `127.0.0.42` receives a difficulty-2 challenge. The test extracts the pending challenge ID and confirms `challenge:<id>` exists in the server's store.
2. The client issues 25 unauthenticated GETs to `/.within.website/x/cmd/anubis/api/honeypot/audit-<n>/init` from `127.0.0.42`. This creates the shared `/24` state key `honeypot:network<sha256("127.0.0.0/24")>` with value `25`.
3. Another request from `127.0.0.42` (and a control request from `127.0.0.99` in the same `/24`) receives difficulty 6.
4. The client sends 10,000 ordinary challenge GETs to `/` from addresses in the same `/24`, using only normal headers (`User-Agent: Mozilla/5.0 ... Firefox/140.0`, `Accept-Encoding: gzip`, no forged special headers, no solved challenges). Each request writes one new `challenge:<uuid>` key.
5. The store lookup for the honeypot key returns `store.ErrNotFound`; the unrelated pending challenge key captured in step 1 is also gone. Subsequent requests from `127.0.0.42` and `127.0.0.99` receive difficulty 2 again.

Run:

```shell
cd /tmp/opencode/anubis-contentlength-audit
go test ./lib -run TestAuditMemoryStoreEvictionResetsHoneypotPenalty -v -count=1
```

Observed output:

```text
=== RUN   TestAuditMemoryStoreEvictionResetsHoneypotPenalty
    audit_memory_store_eviction_test.go:113: before honeypot penalty: difficulty=2
    audit_memory_store_eviction_test.go:153: honeypot key honeypot:networke7e13cb2ace4ff338bdb43e71b72e6525b52e0bb8235a0addffbc04f93b3ec30 value=25 after 25 hits
    audit_memory_store_eviction_test.go:157: after honeypot penalty: difficulty=6
    audit_memory_store_eviction_test.go:194: honeypot key evicted after 10000 unauthenticated challenge requests (err=store: key not found: "honeypot:networke7e13cb2ace4ff338bdb43e71b72e6525b52e0bb8235a0addffbc04f93b3ec30")
    audit_memory_store_eviction_test.go:198: unrelated pending challenge key challenge:01a2c263-1c7e-7d14-8d36-5f7f3a836adc also evicted
    audit_memory_store_eviction_test.go:202: after eviction: difficulty=2
    audit_memory_store_eviction_test.go:209: same /24 after eviction: difficulty=2
--- PASS: TestAuditMemoryStoreEvictionResetsHoneypotPenalty (11.04s)
PASS
ok  	github.com/TecharoHQ/anubis/lib	11.076s
```

The flood was 10,000 in-process requests in about 11 seconds (roughly 900 requests/second on the test host). In a network deployment the exact cost is dominated by the challenge page size and available bandwidth, but the requests do not need to be solved, and the client can abort after the response headers. If a policy also enabled the `css-load` extension, each challenge render would insert an additional `ext:css-load:valid:<id>` key, halving the number of requests needed (about 5,000 for two keys per render, more with the `seen` event handler).

## Distinctness from earlier findings

- [Additional findings 7](anubis-additional-findings-7.md) establishes that 25 unauthenticated honeypot hits poison a shared `/24` or `/48` with `+30` weight for one hour. This finding is the inverse: the default store's global FIFO lets an unauthenticated client evict that state (and any other security state) with ordinary challenge requests, so the finding-7 penalty is bypassable without waiting an hour and without stopping the honeypot hits. The honeypot endpoint in this test is used only to create the penalty state that is then erased; the eviction primitive itself is the normal challenge-issuance path and does not touch the honeypot route.
- [Additional findings 3](anubis-additional-findings-3.md) Finding 1 (challenge metadata memory amplification) and [dependency findings 6](anubis-dependency-findings-6.md) Finding 2 (expired-key retention) describe memory exhaustion and the 10,000-entry boundary as a limit on how much attacker-sized data can be pinned (noting that the oldest entry is evicted after 10,000 newer paths). Neither documents eviction as a *state-reset attack* against other namespaces, nor that a client can clear its own honeypot policy weight or invalidate other clients' pending challenge records with small, ordinary requests.
- [Dependency findings 8](anubis-dependency-findings-8.md) covers OpenGraph parser amplification and cached value retention; this finding does not require OpenGraph or any large value. Every key used by the successful PoC is short (the honeypot hash and normal UUID challenge keys).
- The challenge-lifecycle findings (for example [additional findings 20](anubis-additional-findings-20.md) on concurrent redemption across Valkey replicas) concern replay/double-spend of a challenge; here an older challenge is simply deleted, so the later `pass-challenge` fails rather than succeeding twice.
- The `X-Real-IP`/XFF findings require header spoofing or a misconfigured proxy. Here the client is behind a correctly configured proxy and sends its real IP; the only capability exercised is making ordinary unauthenticated HTTP requests.

## Remediation

1. Isolate store namespaces or allocate per-namespace quotas so that expiration/eviction of `challenge:*` entries can never evict `honeypot:*`, `dronebl:*`, or other policy-relevant keys. Security-relevant weights (honeypot network/UA weight) must not share a single global FIFO with unbounded attacker-created challenge records.
2. Do not write a new `challenge:<uuid>` store entry on every unauthenticated challenge render. Rate-limit challenge issuance per client/network and/or keep pending challenges in a per-client bounded structure, or avoid persisting a record until a `make-challenge`/solve attempt, and cap the number of live challenges per IP/network.
3. Make eviction informed rather than strictly FIFO: prefer deleting expired or low-value cache entries before live challenge records or security counters, and consider protected namespaces with their own limits and TTLs. Even with that, do not let an unauthenticated actor remove another client's or administrator's policy state.
4. Add a regression test alongside the default memory backend that fills the store with ordinary challenge requests and asserts that (a) a previously recorded honeypot weight is still present and effective and (b) an unrelated pending challenge remains retrievable until its TTL expires. Also test with `css-load` enabled, where each render currently writes additional keys.
