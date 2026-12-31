# Anubis v1.29.1: Additional Findings 20 (Multi-Instance Challenge Single-Use Bypass)

Companion to:

* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
* [anubis-additional-findings.md](anubis-additional-findings.md)
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md)
* [anubis-additional-findings-12.md](anubis-additional-findings-12.md)

**Target:** `TecharoHQ/anubis` v1.29.1 (`1b50fc19`, 2026-12-20)
**Class:** Distributed race / one-time challenge spend bypass (challenge replay across replicas)
**Severity:** Medium — one solved challenge can authorize multiple independent clients when Anubis runs in the documented multi-instance Valkey worker-pool setup

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | Challenge single-use enforcement uses a process-local lock and an unconditional store overwrite. Two or more Anubis replicas sharing Valkey can all read `Spent: false`, validate the same challenge, and each mint a valid JWT cookie. | Medium (single-use challenge bypass / anti-bot policy bypass) | Shared `valkey` (or Redis) store and more than one Anubis instance — the configuration the documentation recommends for worker pools; concurrent redemption of one challenge while it is unspent |

## Summary

`Server.PassChallenge` serializes redemption with a per-process lock stripe and
then reads the challenge record from the configured store:

```go
// lib/anubis.go:664-680
lockIndex := sha256.Sum256([]byte(r.FormValue("id")))
lock := &s.challengeLocks[lockIndex[0]]
lock.Lock()
defer lock.Unlock()

chall, err := s.getChallenge(r)
...
if chall.Spent {
    lg.ErrorContext(r.Context(), "double spend prevented", "reason", "double_spend")
    s.respondWithError(w, r, fmt.Sprintf("%s: %s", localizer.T("internal_server_error"), "double_spend"), "")
    return
}
```

After validation, it marks the record spent by writing the whole challenge back
unconditionally:

```go
// lib/anubis.go:740-746
chall.Spent = true
j := store.JSON[challenge.Challenge]{Underlying: s.store}
if err := j.Set(r.Context(), "challenge:"+chall.ID, *chall, 30*time.Minute); err != nil {
    ...
}
```

The lock is a member of one `*Server` in one process. `challengeLocks` is not
shared between replicas. The store interface has no compare-and-swap, and
`store.JSON.Set` simply serializes the value and calls the backend's `Set`:

```go
// lib/store/interface.go:80-93
func (j *JSON[T]) Set(ctx context.Context, key string, value T, expiry time.Duration) error {
    ...
    data, err := json.Marshal(value)
    ...
    return j.Underlying.Set(ctx, key, data, expiry)
}
```

The Valkey backend is a plain `SET`, not an atomic check-and-set transaction:

```go
// lib/store/valkey/valkey.go:29-31
func (s *Store) Set(ctx context.Context, key string, value []byte, expiry time.Duration) error {
    return s.client.Set(ctx, key, value, expiry).Err()
}
```

This is directly relevant to a supported deployment mode. The documentation
describes the Valkey backend as allowing multiple Anubis instances to share
state and says it is "ideal if you are running multiple instances of Anubis in
a worker pool (eg: Kubernetes Deployments with a copy of Anubis in each Pod)"
(`docs/docs/admin/policies.mdx:365-375`).

## Verified proof of concept

A temporary test, `lib/audit_multi_instance_spend_test.go` in the isolated
checkout at `/tmp/opencode/anubis-audit`, constructs two `lib.Server`
instances with the same shared store wrapper and the same Ed25519 signing key,
mimicking two replicas using a shared Valkey backend.

The shared-store wrapper is only a barrier around `Get("challenge:...")`: both
replicas are allowed to complete their read of the same record before either
proceeds. This deterministically models the window that exists in production
while `impl.Validate` runs between the `Get` and the `Set`; it is not injecting
a forged store result. Both replicas then run the normal `PassChallenge`
validation path with a correctly solved challenge, two different
`X-Real-IP` values, and a test cookie.

The test produced:

```text
replica 0: status=302 auth_cookie=true location="/" body_prefix="<a href=\"/\">Found</a>.\n\n"
replica 1: status=302 auth_cookie=true location="/" body_prefix="<a href=\"/\">Found</a>.\n\n"
```

Both replicas returned `302` and a non-empty auth cookie from one challenge ID.
The existing single-process test `TestChallengeSpendIsExclusive`
(`lib/challenge_spend_test.go`) still shows only one accepted redemption on one
server; the bypass requires the multi-instance deployment.

## Exploit flow

1. A deployment runs multiple Anubis replicas behind a load balancer with the
   documented Valkey store and a shared `ED25519_PRIVATE_KEY_HEX` /
   `HS512_SECRET`.
2. An attacker obtains one challenge (for example, an expensive `slow` or
   `argon2id` challenge, or any challenge whose target rule is worth bypassing).
3. The attacker solves it once and sends the same `id` and correct response
   concurrently to different replicas, for example one request per pod.
4. Each replica's local `challengeLocks` stripe is independent. All replicas
   read `Spent: false` from Valkey before the first `Spent: true` write is
   visible.
5. Each replica validates the response, overwrites the shared record with
   `Spent: true`, and mints a JWT for its own request. With
   `JWTRestrictionHeader` set to the client IP (the default in the shipped
   command), each successful request receives a token bound to its own
   client's IP/header value, so the tokens are independently usable by those
   clients.

The race window starts at the `Get` and ends at the `Set`. It includes the
challenge validator. For a `fast` proof-of-work solution the validator is very
short, but repeated synchronized attempts with fresh challenges can win the
race; for the built-in `argon2id` WASM validator, the validation window is on
the order of the DOM/CPU cost of the WASM verification (additional-findings-12
measured roughly 140–212 ms per request on a test host), making the concurrent
read across replicas easy to arrange. The barrier in the test makes the same
window deterministic.

## Impact

* **Single-use challenge bypass:** A challenge is intended to authorize one
  client after one proof-of-work solve. Under a shared-store worker pool, one
  solved challenge can mint one auth cookie per replica that catches the
  unspent record. The result is bounded by the number of replicas and by
  concurrent requests, not by a single clearance per solve.
* **Fan-out to distinct clients:** The challenge record is not bound to the
  redeeming client's IP or User-Agent, and `PassChallenge` only checks that a
  test cookie is present (the pre-existing test-cookie presence issue). An
  attacker can distribute the solved challenge ID and response to many bot
  clients; each successful replica mints a token with `restriction` computed
  from that client's own request. A larger worker pool therefore multiplies a
  single expensive solve into multiple independently usable clearances.
* **Anti-bot resource bypass:** For deployments that use expensive challenges
  as a rate-limit or anti-scraping control, the attacker pays the solve cost
  once while several clients obtain clearance.

This does not give arbitrary reuse on a single instance; the existing
in-process lock prevents that. The flaw is specifically the non-atomic,
process-local enforcement of a state transition that the architecture exposes
through a shared backend.

## Distinctness from earlier findings

* **Single-instance double-spend test** (`lib/challenge_spend_test.go`) covers
  concurrent redemptions on one `Server`; it does not cover multiple replicas.
* **Cross-rule challenge binding** ([anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md))
  covers which method/extensions are used when a challenge is redeemed against a
  different target rule. It still assumes one redemption consumes the challenge.
* **Test-cookie presence / metadata not bound** findings
  ([anubis-additional-findings-3.md](anubis-additional-findings-3.md) Finding 6
  and the base findings) describe one client redeeming a challenge without a
  matching cookie/UA/IP. They do not describe concurrent redemption across
  multiple processes sharing a store. Even if the challenge record were bound
  to the client or the test cookie were made exact, the distributed spend race
  would remain.
* **Failed-validation replay / WASM slot starvation**
  ([anubis-additional-findings-12.md](anubis-additional-findings-12.md)) involves
  validation failures leaving `Spent` false on one instance. Here validation
  succeeds and the spend write races.

## Preconditions and limitations

* The deployment must use a shared store supported for multi-instance use (in
  the shipped code, Valkey/Redis; the memory backend is per-process, and bbolt
  takes an exclusive database lock).
* All replicas must sign with the same key if the issued tokens are to be
  interchangeable across replicas; deployments following the multi-instance
  documentation do this. The race still exists per replica even if keys are
  distinct, because each minted token is usable against the replica that issued
  it.
* The number of successful redemptions for one challenge is bounded by the
  number of replicas that read the record before the first write becomes
  visible, but an attacker can retry with new challenges and use a bot fleet to
  target all replicas concurrently.
* No live Valkey server was required: the test uses the production
  `store.Interface` contract with a shared in-process backend and only uses a
  barrier to make the race deterministic. The real Valkey backend's `Get` and
  `Set` operations are plain network calls and provide no additional atomic
  spend operation.

## Remediation

* Make the unspent-to-spent transition atomic in the shared store. For Valkey,
  use a short Lua script (`GET` + JSON/field check + `SET` with `Spent=true`
  only if the stored record is still unspent) or a transactional
  compare-and-swap (`WATCH`/`EVAL`), and treat a failed conditional update as
  `double_spend` without minting a token.
* Alternatively, claim the challenge with an atomic `SETNX` on a
  `challenge-spent:<id>` key before performing expensive validation, then
  verify and populate the challenge result. Make the claim and final state
  visible across all replicas.
* If the store cannot support atomic conditional writes, keep challenge
  clearance single-instance (for example, pin a challenge to the replica that
  issued it or require sticky routing), and do not present the shared Valkey
  store as enabling replay-safe multi-instance challenge spending.
* Serialize the entire read-validate-mark-spent operation with a distributed
  lock keyed by challenge ID if conditional updates are not feasible, and add a
  multi-process/multi-server regression test that launches two servers over one
  shared store and asserts exactly one successful clearance per challenge.
* In addition, bind the challenge record to the intended client (IP/UA or a
  signed test cookie) so a single clearance cannot be fanned out to unrelated
  clients even if a spend race or store failure occurs.

## Reproduction

From the isolated audit copy:

```bash
cd /tmp/opencode/anubis-audit
go test ./lib -run TestAuditMultiInstanceChallengeSpendRace -v -count=1
```

The target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was not modified.
