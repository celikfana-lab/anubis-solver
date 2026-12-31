# Anubis v1.29.1: Additional Finding 32 (`headers_regex` policy hashes are nondeterministic across parses/replicas, breaking `policyRule` JWT binding)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Policy identity nondeterminism / multi-instance challenge-rejection (availability and correctness)  
**Severity:** Low (operational: requires a policy rule with a multi-entry `headers_regex` map; causes challenge loops under non-sticky load balancing and invalidates all issued JWTs on restart)

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/policy/checker.go` (`NewHeadersChecker` lines 166-191), `lib/policy/checker/checker.go` (`List.Hash` lines 47-57), `lib/policy/policy.go` (`ParseConfig` lines 200 and 259), `lib/policy/bot.go` (`Bot.Hash` lines 23-31), `lib/anubis.go` (`maybeReverseProxy` line 411) |
| Root cause | `NewHeadersChecker` builds a `checker.List` by ranging over the `headers_regex` Go map, and `List.Hash()` hashes the checker hashes in slice order. Go randomizes map iteration order each time, so parsing the same policy file produces a different `Bot.Hash()` (the `policyRule` JWT claim) for any rule whose `headers_regex` has two or more entries. |
| Prerequisite | A `CHALLENGE`/`DENY`/`ALLOW` bot rule that uses a `headers_regex` map with at least two headers (the shipped default only has the single-entry `CF-Worker: .*` rule, so default-config deployments are not affected). |
| Verified effect | Parsing the same YAML (four `headers_regex` entries) 100 times in one process produced 4 distinct `policyRule` hashes with frequencies 68/11/12/9. Calling `NewHeadersChecker` 200 times on the same five-entry map produced 5 distinct hashes (25/97/29/25/24). The hash is cached on the `Bot` at parse time and never recomputed, so each process lifetime keeps its randomly chosen ordering. |
| Impact | In a multi-replica deployment with the documented shared store and shared JWT signing key, identical replicas compute different `policyRule` hashes for the same rule. A challenge GET answered by replica A, redeemed on replica B, mints a JWT carrying B's hash; the next protected request routed to A fails `claims["policyRule"] == rule.Hash()` (line 411), which clears the cookie and re-issues a challenge, producing a challenge loop for legitimate clients under non-sticky load balancing. A single-instance restart likewise changes the hash and invalidates every previously issued JWT (all users must re-solve). It also makes rules with the same semantic `headers_regex` map but different map iteration order produce unrelated policy identities. |

## Root cause

`NewHeadersChecker` ranges directly over the `headermap` Go map and appends one checker per entry:

```go
// lib/policy/checker.go:166
func NewHeadersChecker(headermap map[string]string) (checker.Impl, error) {
	var result checker.List
	for key, rexStr := range headermap {
		if rexStr == ".*" {
			result = append(result, headerExistsChecker{strings.TrimSpace(key)})
			continue
		}
		...
		result = append(result, &HeaderMatchesChecker{key, rex, internal.FastHash(key + ": " + rexStr)})
	}
	return result, nil
}
```

`List.Hash()` (and `List.Check()`) is order-sensitive:

```go
// lib/policy/checker/checker.go:47
func (l List) Hash() string {
	var sb strings.Builder
	for _, c := range l {
		fmt.Fprintln(&sb, c.Hash())
	}
	return internal.FastHash(sb.String())
}
```

`ParseConfig` constructs the list once and caches the resulting bot hash:

```go
// lib/policy/policy.go:200
c, err := NewHeadersChecker(b.HeadersRegex)
...
// lib/policy/policy.go:259
parsedBot.hash = parsedBot.Hash()
```

`Bot.Hash()` derives the JWT `policyRule` value from that list hash:

```go
// lib/policy/bot.go:23
func (b Bot) Hash() string {
	if b.hash != "" {
		return b.hash
	}
	...
	return internal.FastHash(b.Name + "::" + rulesHash)
}
```

Go's runtime randomizes map iteration order on every range, so the slice order (and therefore the hash) differs between parses even inside one process, and is fixed only for the lifetime of a parsed `Bot`.

## Verification

Temporary audit test `/tmp/opencode/anubis-audit/lib/policy/audit_headers_hash_test.go` parsed the same policy YAML 100 times through `policy.ParseConfig`:

```yaml
bots:
  - name: header-map-rule
    action: CHALLENGE
    headers_regex:
      X-A: "a"
      X-B: "b"
      X-C: "c"
      X-D: "d"
    challenge:
      algorithm: fast
      difficulty: 2
```

Output:

```text
identical YAML parsed 100 times -> distinct policyRule hashes: 4
  308b9e2830dc6018 x68
  d375f72d5afb993c x9
  df5fc02ee77e2753 x11
  c0fc9de92534290 x12
```

A direct test calling `policy.NewHeadersChecker` 200 times on the same five-header map produced 5 distinct `Hash()` values:

```text
distinct hashes=5
95efee9f05b61c3a 25
237e18e48079e521 97
f45fbc21afe48b3 29
b879df1fad1c53c5 25
ee6013d24ab78a6d 24
```

The downstream rejection path is the existing JWT `policyRule` comparison in `lib/anubis.go:411`, which treats a hash mismatch as an invalid token and clears the cookie.

## Remediation

* Make `NewHeadersChecker` deterministic: sort the map keys before appending checkers, and/or make `List.Hash()` order-independent (for example sort the individual checker hashes before hashing).
* Add a test that parsing the same policy file twice yields identical `Bot.Hash()` values, including for multi-entry `headers_regex` maps.
* Consider hashing the canonical policy config for all bot rules so any semantic difference (including action/challenge) yields a stable, unique identity.

## Notes (non-security)

* `HeaderMatchesChecker` and `NewHeadersChecker` hash the raw `rexStr`/header strings while compiling the trimmed versions, so adding leading/trailing whitespace changes the rule identity without changing semantics (merely causes the same token-invalidation effect on policy edit).
* `lib/geoip/checker.go` (`GeoIPChecker.Hash`) returns the raw builder string `"GeoIPChecker\n<countries...>"` instead of `internal.FastHash(...)`; it is still deterministic, but the `policyRule` value encoded in the client-visible JWT payload is a hash of a raw config fragment rather than a uniform 64-bit hex digest.
