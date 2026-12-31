# Anubis v1.29.1: Additional Finding 34 (`remote_addresses_url` starts empty asynchronously, failing open for `DENY`/`CHALLENGE` rules and freezing/nondeterminizing `policyRule` hashes)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Startup policy fail-open / asynchronous policy-identity race  
**Severity:** Medium (a `DENY` rule using `remote_addresses_url` lets listed clients through until the feed loads, and a feed failure or malformed/4xx response leaves it empty for up to a 24-hour refresh window; the hash race also causes cross-replica JWT rejection like finding 32)

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/policy/remote_addresses_url.go` (`NewRemoteAddressesURLChecker` lines 55-77, `Check` lines 89-112, `refreshOnce` lines 145-190, `handleRetryable`/`delayUntilNextCycle` lines 224-243), `lib/policy/policy.go` (`ParseConfig` lines 172-178 and 259), `lib/policy/bot.go` (`Bot.Hash` lines 23-31), `lib/anubis.go` (`maybeReverseProxy` line 411) |
| Root cause | `NewRemoteAddressesURLChecker` starts with an empty BART table and an empty-list hash (`FastHash("")`), launches the initial HTTP fetch in a goroutine, and returns immediately. `ParseConfig` then caches `parsedBot.hash = parsedBot.Hash()` before the fetch can complete, and `Check` treats the empty table as an ordinary non-match (`false, nil`). There is no initialization barrier and no fail-closed error while the list is unloaded. |
| Prerequisite | A policy uses the dynamic IP-list field `remote_addresses_url` in a rule whose match is security-sensitive, especially `action: DENY` (the shipped policy uses static `remote_addresses` in `DENY` rules for XAI/Tencent/Huawei ranges), or a multi-replica deployment using shared store/signing keys and JWT `policyRule` binding. The shipped default policy contains no `remote_addresses_url` rule, so default-config deployments are unaffected. |
| Verified effect | With `dynamic-deny-list` (`action: DENY`, `remote_addresses_url` pointing at a test feed) followed by a catch-all `ALLOW`: while the initial feed response was held, a request from listed IP `20.42.10.176` to `/secret` matched the catch-all, returned `200`, and reached the upstream. After the feed loaded, the same request returned `403` and the upstream was not called again; an unlisted IP still returned `200`. The cached `Bot.Hash()` did not change after the list loaded even though `Rules.Hash()` did. Parsing the same YAML after the feed was already available also produced a different cached `Bot.Hash()` when the fetch won the race against the rest of `ParseConfig`. |
| Impact | (1) Fail-open: until the initial fetch succeeds, any `DENY`/`CHALLENGE`/`WEIGH` rule that includes `remote_addresses_url` cannot match, so an attacker whose IP is on the list is evaluated by later rules or the default allow. A slow, unreachable, 4xx, invalid-JSON, or empty-prefix feed leaves the list empty for up to the 24-hour refresh cycle (5xx/network failures retry five times at 15-minute intervals, then skip to the next 24-hour window; 4xx/parse failures wait the full cycle immediately). This is a particularly easy policy bypass during startup or provider outages. An `ALLOW` good-bot rule using the field fails closed instead (extra challenges), which is a functional regression but not an authentication bypass. (2) Hash race: because `policyRule` is frozen from the checker state at parse time while the fetch runs asynchronously, identical YAML can produce different `Bot.Hash()` values depending on whether the feed completed before `parsedBot.hash = parsedBot.Hash()`. Multi-replica deployments with sticky-less load balancing then reject each other's JWTs at `policyRule != rule.Hash()` (cookie cleared, re-challenge loop), and restarts where feed latency differs can invalidate every previously issued JWT. A later successful refresh changes `Rules.Hash()` but never the cached `Bot.Hash()`, so the identity reflects whichever state happened to exist at the instant of parse, not the rule's current list. |

## Root cause

The checker begins empty and does not wait for an initial list:

```go
// lib/policy/remote_addresses_url.go:64-77
c := &RemoteAddressesURLChecker{
    url:             rawURL,
    logger:          logger,
    client:          &http.Client{Timeout: remoteAddressesURLHTTPTimeout, CheckRedirect: remoteAddressesRedirect},
    prefixTable:     new(bart.Lite),
    hash:            internal.FastHash(""),
    refreshInterval: remoteAddressesURLRefreshInterval,
    retryInterval:   remoteAddressesURLRetryInterval,
    maxRetries:      remoteAddressesURLMaxRetries,
    stopped:         make(chan struct{}),
}

go c.run(ctx)
return c, nil
```

The empty table is indistinguishable from a loaded list that does not contain the client's address:

```go
// lib/policy/remote_addresses_url.go:89-112
c.mu.RLock()
table := c.prefixTable
c.mu.RUnlock()

if table == nil {
    return false, nil
}

return table.Contains(addr), nil
```

`ParseConfig` calls the constructor and immediately caches the hash of the not-yet-populated checker list:

```go
// lib/policy/policy.go:172-178
if b.RemoteAddressesURL != nil {
    c, err := NewRemoteAddressesURLChecker(ctx, *b.RemoteAddressesURL, result.Logger.With("rule", b.Name))
    if err != nil {
        validationErrs = append(validationErrs, fmt.Errorf("while processing rule %s remote addresses url: %w", b.Name, err))
    } else {
        cl = append(cl, c)
    }
}

// ... later rules/checkers are constructed, giving the background fetch
// a chance to finish on some runs but not others ...
// lib/policy/policy.go:259
parsedBot.hash = parsedBot.Hash()
```

`RemoteAddressesURLChecker.Hash()` reads the current list hash (`lib/policy/remote_addresses_url.go:115-119`), but `Bot.Hash()` returns the cached `parsedBot.hash` whenever it is non-empty (`lib/policy/bot.go:23-31`). Thus the identity is captured at one instant during startup and stays fixed even after `applyList` updates the checker table and hash.

On failures before any list was loaded, the checker retains its empty table:

* Network errors and 5xx responses retry five times (`consecutiveFail < maxRetries`) at `remoteAddressesURLRetryInterval` (15 minutes), then call `delayUntilNextCycle()` and wait out the remaining 24-hour window.
* 4xx, malformed JSON, invalid CIDR, or empty prefix lists call `delayUntilNextCycle()` immediately for the same 24-hour window.
* `applyList` rejects empty feeds (`len(cidrs) == 0`), which preserves a previously loaded list during refresh but cannot help on first startup, where there is no previous list.

## Verification

Temporary audit test `/tmp/opencode/anubis-audit/lib/audit_remote_list_test.go` (removed after verification; target checkout left clean). It parses this policy through `policy.ParseConfig` and serves it with a minimal `lib.Server`:

```yaml
bots:
  - name: dynamic-deny-list
    action: DENY
    remote_addresses_url: "http://127.0.0.1:<port>/searchbot.json"
  - name: catchall-allow
    path_regex: .*
    action: ALLOW
status_codes:
  DENY: 403
  CHALLENGE: 200
```

The feed returns:

```json
{
  "creationTime": "2025-01-02T03:04:05.000000",
  "prefixes": [{"ipv4Prefix": "20.42.10.176/28"}]
}
```

Run:

```shell
cd /tmp/opencode/anubis-audit
GOTOOLCHAIN=go1.27.5 go test ./lib \
  -run 'TestAuditRemoteAddressesURL(StartupFailOpen|HashSnapshot|SameYAMLHashRace)$' \
  -v -count=1
```

Observed output:

```text
=== RUN   TestAuditRemoteAddressesURLStartupFailOpen
    after ParseConfig: rule check=false botHash=6a180c390cd5f9e3 rulesHash=2055f11c1ea9cc12
    before feed release: GET /secret from listed IP -> status=200 body="upstream:127.0.0.1:33137 /secret" upstreamHits=1
    after list loaded: rule check=true botHash=6a180c390cd5f9e3 rulesHash=5994dec23cbf1e83
    after list loaded: GET /secret from listed IP -> status=403 bodyPrefix="<!doctype html>...Access Denied..." upstreamHits=1
    after list loaded: GET /secret from unlisted IP -> status=200 body="upstream:127.0.0.1:33137 /secret" upstreamHits=2
--- PASS: TestAuditRemoteAddressesURLStartupFailOpen (0.04s)
=== RUN   TestAuditRemoteAddressesURLSameYAMLHashRace
    same YAML slow: Bot.Hash=cf0571d3ce452c7d rulesInitial=93e3358f1c630d17 rulesLoaded=d4e52e6b6b31720c
    same YAML fast: Bot.Hash=f98a0a93b319c8b4 rulesNow=d4e52e6b6b31720c
--- PASS: TestAuditRemoteAddressesURLSameYAMLHashRace (0.12s)
=== RUN   TestAuditRemoteAddressesURLHashSnapshot
    before release: Bot.Hash=9c5e4c7ea0b36ee0 Rules.Hash=2055f11c1ea9cc12
    after load: Bot.Hash=9c5e4c7ea0b36ee0 Rules.Hash=5994dec23cbf1e83 changedRules=true changedBot=false
--- PASS: TestAuditRemoteAddressesURLHashSnapshot (0.01s)
```

The controls are in the same test:

* The request before feed release was from `20.42.10.176`, which is inside the loaded list; after release the exact same request became `403 DENY`, proving the rule was valid but unloaded during startup.
* The unlisted `198.51.100.9` request still reached the upstream after the feed loaded, proving the `DENY` did not become a blanket denial.
* The same-YAML race test kept one feed URL and YAML constant, delaying the feed for 100 ms on the first parse and using no delay on the second. The fast parse captured the loaded-list hash (`Bot.Hash == FastHash("dynamic-rule::" + rulesNow)`), while the slow parse captured the empty-list hash (`Bot.Hash == FastHash("dynamic-rule::" + rulesInitial)`). The `expression` padding was a single deterministic CEL string, so the difference is not finding 32's map-order nondeterminism.
* `Rules.Hash()` changed when `applyList` ran, while `Bot.Hash()` kept its pre-fetch value, showing the cached identity never reflects list updates.

## Distinctness from earlier findings

* [Additional finding 32](anubis-additional-findings-32.md) covers `headers_regex` Go map iteration producing order-sensitive `checker.List.Hash()` values. This finding is specific to `remote_addresses_url`: the checker hash is a placeholder `FastHash("")` until an asynchronous HTTP fetch completes, `ParseConfig` snapshots that hash before the fetch is guaranteed to finish, and the empty checker table causes a deterministic startup policy bypass independent of map ordering.
* [Challenge policy binding](anubis-challenge-policy-binding.md) and [additional findings 3](anubis-additional-findings-3.md) cover redemption of a challenge issued under a different rule/algorithm. Here the rule match itself changes over time: a request that should match a `DENY` rule does not match while the dynamic list is unloaded.
* [Additional finding 29](anubis-additional-findings-29.md) covers global memory-store eviction of honeypot/challenge keys. This finding does not rely on store eviction; it occurs with an empty fresh store and a valid, reachable feed.
* [Additional finding 33](anubis-additional-findings-33.md) covers `Host` missing from `r.Header`. It is unrelated to dynamic IP-list initialization.

## Remediation

1. Make the initial list load synchronous during policy parsing (with a bounded timeout already configured in `remoteAddressesURLHTTPTimeout`), and do not return a usable `ParsedConfig` until every `remote_addresses_url` checker has either loaded a valid list or failed policy validation. Preserve a previously persisted/last-known list across restarts if high availability is required. Starting with an empty list is unsafe for `DENY` semantics.
2. If synchronous startup is intentionally rejected, make the checker fail closed while uninitialized: track an `initialized`/`ready` flag and return an error from `Check` until the first list is loaded, and have startup/readiness fail or hold traffic until all such checkers are ready. Do not silently return `false, nil` for the empty table.
3. Derive the rule's `policyRule` identity from stable policy configuration (including the URL) rather than the asynchronously loaded list hash, or ensure the initial list is loaded and hashed deterministically before accepting traffic and make refresh updates consistent across replicas. At minimum, `parsedBot.hash` must be computed after synchronous initialization so identical replicas and restarts agree.
4. Add regression tests for: (a) `ParseConfig` with `remote_addresses_url` in a `DENY` rule denies a listed IP immediately on return, never forwarding it upstream; (b) a stalled/4xx/malformed feed cannot leave a `DENY` rule silently empty; (c) the same YAML parsed with fast vs slow feed latency yields the same `Bot.Hash()`.
