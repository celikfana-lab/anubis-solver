# Anubis v1.29.1: Additional Findings 12 (Unlimited failed `argon2id` WASM verification replays cost ~140 ms and ~22 MB per ~194-byte request)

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

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`), dependency sources from
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis-dep/` (`argon2`
0.5.3 in `cargo/`). Verified against the isolated copy at
`/tmp/opencode/anubis-audit` with temporary Go tests
`wasm/audit_argon2_bench_test.go`, `wasm/audit_wasm_all_bench_test.go`, and
`lib/audit_argon2_replay_test.go`; the target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | `pass-challenge` leaves a challenge unspent when `impl.Validate` returns an error. For an `argon2id` challenge, each failed attempt with a well-formed 64-hex-character `response` still runs the full Argon2id hash inside WASM before rejecting it. A ~194-byte replayed request costs ~140–212 ms and ~22.5 MB of allocations server-side, and the same unspent challenge can be replayed indefinitely. Multiple challenge IDs run concurrently across the global 4-slot `verificationSlots` semaphore, letting a tiny request rate (~10–30 req/s) occupy every WASM verification slot and starve legitimate challenge validation. | Medium (unauthenticated replayable server-side CPU/memory DoS; ~194-byte request causes ~140 ms CPU and ~22.5 MB allocations; infinite retries per challenge) | An attacker-reachable policy rule uses the built-in `argon2id` challenge algorithm (not the default `fast` challenge). The attacker can request that rule's challenge page to obtain an ID and verification cookie (measured ~1 ms). A deployment using only default `fast`/`slow` or non-WASM challenges is unaffected; WASM `sha256` and `hashx` verifications are ~1.2 ms and ~3.8 ms respectively. |

## Finding 1 (Medium): failed `argon2id` validation attempts are unlimited and never spend the challenge

### Root cause and vulnerable code

Anubis separates challenge validation from challenge spending. In
`Server.PassChallenge`, the challenge is loaded and passed to the configured
implementation's `Validate` method; when that method returns an error, the
handler records a metric, clears the client's auth cookie, and returns early.
The challenge is only marked spent and written back to the store after
`impl.Validate` succeeds:

```go
// lib/anubis.go:664-740 (abridged)
lockIndex := sha256.Sum256([]byte(r.FormValue("id")))
lock := &s.challengeLocks[lockIndex[0]]
lock.Lock()
defer lock.Unlock()

chall, err := s.getChallenge(r)
...
in := chall.ValidateInput{
    Challenge: chall,
    Rule:      rule,
    Store:     s.store,
}

if err := impl.Validate(r, lg, in); err != nil {
    failedValidations.WithLabelValues(rule.Challenge.Algorithm, asn, asnDesc).Inc()
    ...
    s.ClearCookie(w, CookieOpts{Path: cookiePath, Host: r.Host})
    ...
    return
}
...
chall.Spent = true
j := store.JSON[challenge.Challenge]{Underlying: s.store}
if err := j.Set(r.Context(), "challenge:"+chall.ID, *chall, 30*time.Minute); err != nil {
    ...
}
```

The WASM implementation validates every syntactically well-formed `response`
by calling the WASM module, even when the response is wrong:

```go
// lib/challenge/wasm/wasm.go:55-108 (abridged)
nonceStr := r.FormValue("nonce")
...
elapsedTimeStr := r.FormValue("elapsedTime")
...
response := r.FormValue("response")
...
challengeBytes, err := hex.DecodeString(in.Challenge.RandomData)
...
gotBytes, err := hex.DecodeString(response)
...
ok, err := i.runner.Verify(r.Context(), challengeBytes, gotBytes, uint32(nonce), uint32(in.Rule.Challenge.Difficulty))
...
if !ok {
    return chall.NewError("verify", "client calculated wrong data",
        fmt.Errorf("%w: response invalid: %s", chall.ErrFailed, response))
}
```

For `argon2id`, the guest's `anubis_validate` computes the full
`Argon2::default()` hash before checking either the difficulty bits or the
submitted verification hash:

```rust
// wasm/pow/argon2id/src/lib.rs
fn compute_hash(nonce: u32) -> [u8; 32] {
    ...
    let argon2 = Argon2::default();
    argon2
        .hash_password_into(&data_slice, &nonce, &mut result)
        .unwrap();
    result
}

#[unsafe(no_mangle)]
pub extern "C" fn anubis_validate(nonce: u32, difficulty: u32) -> bool {
    let computed = compute_hash(nonce);
    let valid = validate(&computed, difficulty);
    if !valid {
        return false;
    }

    let verification = VERIFICATION_HASH.lock().unwrap();
    computed == *verification
}
```

The default parameters come from the vendored `argon2` 0.5.3 crate
(`anubis-dep/cargo/argon2/src/params.rs`): `m_cost = 19 * 1024` KiB,
`t_cost = 2`, `p_cost = 1`. The difficulty does not reduce the server-side
cost because the full hash is computed before the difficulty prefix is tested.
Each verification also instantiates a fresh transient WASM module inside
wazero (`wasm/wasm.go:278-300`), with a module memory limit of 512 pages and
approximately 19 MiB of linear memory used by Argon2id.

All WASM verifier algorithms share one global four-slot semaphore:

```go
// wasm/wasm.go:34-46
var verificationSlots = make(chan struct{}, 4)

func acquireVerification(ctx context.Context) (func(), error) {
    if err := ctx.Err(); err != nil {
        return nil, err
    }
    select {
    case verificationSlots <- struct{}{}:
        return func() { <-verificationSlots }, nil
    case <-ctx.Done():
        return nil, ctx.Err()
    }
}
```

`Verify` holds a slot for the whole module instantiation and WASM execution.
Once all four slots are occupied, every other WASM verification (including
legitimate `argon2id`, `hashx`, and `sha256` challenge submissions) blocks in
`acquireVerification` until a slot is released.

### Exploit flow

1. Send a request that matches an `argon2id` CHALLENGE rule. The challenge page
   returns a fresh challenge ID and the verification/test cookie without doing
   any Argon2id work (measured ~1.06 ms).
2. Repeat a request to
   `/.within.website/x/cmd/anubis/api/pass-challenge` with that `id`, the
   verification cookie, and:

   ```text
   redir=%2F&nonce=0&elapsedTime=0&response=0000...0000 (64 hex zeros)
   ```

   `redir=/` passes `validateRedirect`, `nonce=0`/`elapsedTime=0` pass
   parsing, and the 64 hex characters decode to a 32-byte verification value,
   so `writeVerification` accepts it and `anubis_validate` runs the full
   Argon2id computation. Validation then fails and returns `403`, but the
   stored challenge still has `Spent == false`; the same request can be sent
   again immediately.
3. To use all four verification slots, issue a handful of challenge IDs (for
   example 4–16) and send the same invalid request concurrently for the
   different IDs. The per-ID `challengeLocks` only serializes attempts for the
   same ID, so distinct IDs run independently up to the global four-slot cap.
4. Keep enough concurrent requests in flight to keep the slots busy. The
   attacker does not need to solve any proof of work, and the requests are only
   ~194 bytes each (path + query).

### Measured results

#### Direct WASM runner cost

Using the locally built `web/static/wasm/simd128/*.wasm` modules and the
`Runner.Verify` API with a 64-byte challenge, 32-byte zero verification hash,
nonce `0`, and difficulty `1`:

```text
algorithm  concurrency  total wall   per-request  total allocated
sha256     1            1.24 ms      1.24 ms      1.2 MB
hashx      1            3.83 ms      3.83 ms      2.6 MB
argon2id   1            141.31 ms    141.31 ms    21.3 MB
sha256     4            3.71 ms      0.93 ms      4.9 MB
hashx      4            12.46 ms     3.12 ms      10.2 MB
argon2id   4            321.72 ms    80.43 ms     85.4 MB
```

The `argon2id` cost is roughly 37× `hashx` and 114× SHA-256 per verification
in this isolated measurement, with ~21 MB of allocation per call.

#### End-to-end HTTP replay

The isolated test `lib/audit_argon2_replay_test.go` builds an Anubis server with
a temporary policy that selects `argon2id` difficulty 1 for every request,
issues a challenge by `GET /`, extracts the verification cookie, and then
replays `pass-challenge` over HTTP:

```text
issued id=01a2a468-3ad0-7a2f-849a-8255d5b4bd20 cookie=techaro.lol-anubis-cookie-verification
issue-baseline=1.06ms

missing-nonce status=500 len=2436 dt=0.93ms
replay-0 status=403 len=2418 dt=212.13ms alloc=22.5MB
replay-1 status=403 len=2418 dt=145.60ms alloc=22.5MB
replay-2 status=403 len=2418 dt=138.97ms alloc=22.5MB

parallel-1 status=403 len=2418 dt=468.11ms
parallel-2 status=403 len=2418 dt=470.05ms
parallel-3 status=403 len=2418 dt=470.40ms
parallel-0 status=403 len=2418 dt=621.63ms
parallel-total=621.94ms
```

* The full request target is 194 bytes:
  `/.within.website/x/cmd/anubis/api/pass-challenge?id=<uuid>&redir=%2F&nonce=0&elapsedTime=0&response=<64 zeros>`.
* Three sequential replays of the **same** challenge each took ~139–212 ms
  and allocated ~22.5 MB, and none returned a double-spend error; the
  challenge remained usable because failed validation returns before the
  `chall.Spent = true` write.
* A request missing the `nonce` field fails in ~0.93 ms, showing that the
  ~140 ms cost is the Argon2id verification reached by the well-formed invalid
  response rather than generic request handling or error rendering.
* Four concurrent requests with distinct challenge IDs took ~622 ms total
  end-to-end, confirming that the global four-slot path is exercised and that
  each in-flight request holds a verification slot for ~140–200 ms.

The failed response body is only ~2.4 KiB (a 403 error page), so the
amplification is not a large HTTP response: it is server-side CPU and memory
from a tiny request. At this rate, roughly 7–30 requests per second are
enough to keep all four verification slots occupied; the attacker's request
bandwidth is only a few KiB/s.

### Preconditions and caveats

* The challenging policy rule must use `challenge.algorithm: argon2id`. The
  shipped default policy's threshold uses `fast` (Go proof-of-work, not
  Argon2id), so the default configuration is not directly affected. Deployments
  that explicitly choose `argon2id` for browser/suspicious-traffic rules are
  affected. `hashx` and WASM `sha256` use the same replayable validation path
  but are substantially cheaper per request in these measurements.
* The attacker must obtain a live challenge ID and matching verification cookie
  for the rule. Under the affected policy this is a single cheap `GET /`
  request; the cookie is sent by the client on pass-challenge.
* `response` must be 64 hex characters (32 decoded bytes); otherwise
  `writeVerification` rejects it before running Argon2id. A syntactically
  valid 32-byte wrong value is sufficient to force the computation.
* The same challenge ID is serialized by `challengeLocks[sha256(id)[0]]`, so
  same-ID parallel requests do not consume multiple verification slots. The
  attacker can fetch multiple challenge IDs and choose IDs with different
  lock/slot usage; retries on a single ID remain unlimited serially.
* The WASM runtime and argon2id module must be present in the deployment.
  Official builds include the generated WASM assets; distributions that omit
  them cannot reach this path. The measurements above used modules built from
  the checkout's `wasm/pow` crates against the vendored dependency cache.
* The 4-slot cap bounds transient WASM memory to roughly 4 × 21 MB = ~85 MB,
  so this is primarily CPU/slot starvation rather than unbounded heap growth.
  Waiting requests also occupy goroutines and connections while blocked in
  `acquireVerification`.

### Distinctness from earlier findings

* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
  covers obtaining clearance for a stronger rule by solving a cheaper rule's
  challenge (method/extension confusion). This finding does not use cross-rule
  confusion or mint a token: it replays a failed `argon2id` validation against
  the same rule to force repeated server-side hashing.
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md) and
  [metadata-dos.md](metadata-dos.md) cover large attacker-sized challenge
  metadata being stored and retained in the challenge store. This finding uses
  a normal ~194-byte request and a normal small challenge; the amplification is
  the Argon2id computation and per-attempt module allocation.
* [anubis-dependency-findings-5.md](anubis-dependency-findings-5.md),
  [anubis-dependency-findings-9.md](anubis-dependency-findings-9.md),
  [anubis-dependency-findings-10.md](anubis-dependency-findings-10.md), and the
  response-amplification findings in additional findings 9–11 rely on
  oversized attacker headers or reflected values and different parsers/sinks.
  Here the request and response are small; the cost comes from the `argon2`
  0.5.3 default KDF parameters executed through wazero on unlimited failed
  attempts.
* [anubis-additional-findings-10.md](anubis-additional-findings-10.md) notes
  that a malformed `pass-challenge` response can clear auth cookies via CSRF.
  This finding instead keeps a valid-format response repeatedly failing
  validation before the spend step, causing computation rather than cookie
  clearing.

### Remediation

1. **Limit failed validation attempts per challenge.** Increment an attempt
   counter in the stored challenge before/around `impl.Validate`; after a
   small number of failures (for example 2–5), mark the challenge spent or
   delete it so subsequent requests fail immediately without running WASM.
   Alternatively, spend the challenge on the first validation attempt,
   accepting that a legitimate user must fetch a new challenge after a typo or
   transient error.
2. **Add per-IP and global verification rate limits.** Apply a token bucket or
   concurrency budget to failed `pass-challenge` requests (especially when the
   selected algorithm is `argon2id`) independent of the four-slot WASM
   semaphore, and return `429`/`503` when the budget is exhausted instead of
   queueing unlimited validation work.
3. **Avoid queueing unbounded work behind `verificationSlots`.** Bound the
   number of waiters or use a short acquisition timeout for unauthenticated
   validation attempts so attacker requests cannot indefinitely occupy the
   queue ahead of legitimate users.
4. **Review the server-side Argon2id cost.** If `argon2id` is intended for
   high-value rules, consider whether the server must verify it for every
   unauthenticated request without a prior cheap gate, and document the
   expected per-attempt memory/CPU cost in deployment guidance.
5. **Regression test.** Add a test that replays an invalid `response` on one
   `argon2id` challenge and asserts the challenge becomes unusable after the
   configured failure threshold, returns quickly afterward, and does not block
   a legitimate verification attempt behind concurrent invalid requests.
