# Altcha

[Altcha](https://altcha.org) is a self-hosted, open-source CAPTCHA (MIT,
`altcha` 3.8.0 is the JavaScript reference this port was written against). It
has no tracking and no third-party call: the site's own backend issues a
challenge and verifies the proof.

This engine speaks the **SHA** KDF family the widget's `sha` algorithm
implements (SHA-256, SHA-384 or SHA-512; `/api/challenge` issues SHA-256 by
default) and **PBKDF2-HMAC** over the same three hashes.

## The equation

A v3 challenge is a parameters object plus an HMAC signature:

```json
{
  "parameters": {
    "algorithm": "SHA-512",
    "nonce": "39baf91a19d671f8231217f9e28342a6",
    "salt": "5e00d5d152e1a5db7d44fb6404a40a5e",
    "cost": 5000,
    "keyLength": 32,
    "keyPrefix": "00"
  },
  "signature": "..."
}
```

The work is:

```
password = nonce_bytes || counter_bytes
key      = H^cost(salt_bytes || password)
valid    = key[0:keyLength] starts with keyPrefix
```

* `H` is SHA-256 (32-byte digest), SHA-384 (48) or SHA-512 (64).
* `cost` is the number of hash rounds. Round 2 hashes round 1's *full digest*,
  not the original message; `cost = 0` behaves as `1`. For SHA-384/512 that
  means round 2 feeds 48 or 64 bytes, and the key is truncated to `keyLength`
  only after the last round. A SHA-512 `cost=10`, `keyLength=32` challenge is
  therefore nine 64-byte hashes, then a cut.
* The counter is a **big-endian u32** in v3 and **decimal text** in the v1
  format.
* `keyLength` shorter than the digest truncates the reported key; longer
  clamps to the digest size (which is also how JavaScript's
  `slice(0, keyLength)` behaves).
* `keyPrefix` is hex and may have an **odd** length: then the last nibble is
  compared against the high half of the next digest byte, exactly like the
  reference's `hex.startsWith(prefix)`.

## PBKDF2

`PBKDF2/SHA-256|384|512` is a different construction from the chained family:

```
password = nonce_bytes || counter_bytes
key      = PBKDF2-HMAC-SHA-<n>(password, salt, iterations = cost,
                               dkLen = keyLength)
```

The challenge salt is the PBKDF2 salt (not concatenated), `cost` is the
iteration count, and `keyLength` is **exact** — `crypto.subtle.deriveBits`
returns that many bytes, so a key longer than the digest spans several PBKDF2
blocks (up to the 64 bytes the search carries). `keyPrefix` is still compared
against `key[0:keyLength]`, odd nibble included.

PBKDF2 is CPU-only: the PTX kernels implement the chained SHA family. On one
core of the development box, a SHA-256 candidate takes ~0.7 ms at `cost=1000`
and ~63 ms at `cost=100000` (SHA-384/512 are ~5x slower because their
compression has no hand-written assembly yet).

## The v1 wire format

Older Altcha servers issue:

```json
{"algorithm": "SHA-256", "challenge": "<64 hex>", "salt": "salt?expires=...", "signature": "..."}
```

The widget converts that to the same equation: `challenge` becomes the
keyPrefix, the salt's **text bytes** become the nonce, the salt is empty,
`cost` is 1 and the counter is decimal. That makes v1 a full-digest equality
search over the server's `maxnumber`, and it is handled here by the same code
path (`string_counter=1`). v1 is SHA-256 only in practice; the GPU path leaves
decimal counters to the CPU.

## Python

```python
import json
from anubis_solver import AltchaChallenge, AnubisSolver

challenge = AltchaChallenge.from_challenge(json.loads(challenge_json))
solution = challenge.solve(AnubisSolver())   # any supported algorithm

print(solution.counter, solution.derived_key)
print(solution.payload_base64())   # the widget's hidden-field value
```

The algorithm is carried by the challenge; `challenge.digest_bytes` is 32, 48
or 64 and `challenge.kdf` is `ALTCHA_KDF_SHA` (0) or `ALTCHA_KDF_PBKDF2` (1). `from_challenge()` also accepts a recorded widget payload
(`{"challenge": {"parameters": ...}, "solution": ...}`), so a captured request
can be replayed offline. `solution.payload()` returns the exact JSON the server
verifies; the issued `parameters` object is kept byte-for-byte because the
server's HMAC covers it.

`ARGON2ID` and `SCRYPT` are different constructions again and raise
`UnsupportedAlgorithm`.

## C

```c
uint64_t counter;
char key[129];
double ms;

/* SHA-256 (the original entry points, kept as the default) */
anubis_altcha_solve(nonce_hex, salt_hex, cost, key_length, key_prefix,
                    /*string_counter=*/0, threads, budget_ms,
                    &counter, key, sizeof key, &ms);
anubis_altcha_verify(nonce_hex, salt_hex, cost, key_length, key_prefix,
                     /*string_counter=*/0, counter, key);
anubis_altcha_derive(nonce_hex, salt_hex, cost, key_length,
                     /*string_counter=*/0, counter, key, sizeof key);

/* SHA-384/512 take the digest size in bits */
anubis_altcha_solve_alg(nonce_hex, salt_hex, cost, key_length, key_prefix,
                        /*string_counter=*/0, ANUBIS_ALTCHA_SHA512,
                        threads, budget_ms, &counter, key, sizeof key, &ms);
anubis_altcha_verify_alg(..., ANUBIS_ALTCHA_SHA512, counter, key);
anubis_altcha_derive_alg(..., ANUBIS_ALTCHA_SHA384, counter, key, sizeof key);

/* PBKDF2 takes a kdf selector as well */
anubis_altcha_solve_kdf(nonce_hex, salt_hex, cost, key_length, key_prefix,
                        /*string_counter=*/0, ANUBIS_ALTCHA_SHA256,
                        ANUBIS_ALTCHA_KDF_PBKDF2, threads, budget_ms,
                        &counter, key, sizeof key, &ms);
```

`budget_ms > 0` bounds the search. `anubis_altcha_solve()` returns
`ANUBIS_ERR_UNSOLVED` when the budget expires or the counter space runs out
(`2^32` in v3, `2^64-1` in the string mode), and `ANUBIS_ERR_ARG` for a
malformed challenge (bad hex, empty prefix, oversized fields, unknown
algorithm).

## GPU: the PTX tier

Altcha's chains are long enough that the GPU wins, so `libanubis_solver.so`
carries two kernels: `altcha_sha512.ptx` (SHA-384 and SHA-512, 64-bit words,
80 rounds) and `altcha_sha256.ptx` (32-bit words, 64 rounds), both generated
by `src/nvidia/ptx/gen_altcha_ptx.py` and JITed through the CUDA driver the
same way as the SHA-256 kernels: no nvcc, no cubin, no CUDA toolkit at run
time. One thread tries one counter; the `cost` rounds are a serial chain
inside that thread, so counters are the parallelism.

It engages automatically when a device is present and the KDF is the SHA
family (PBKDF2 stays on the CPU); `ANUBIS_PTX_ALTCHA=0` forces the CPU, and
`ANUBIS_PTX_ALTCHA_CHUNK` (default 2^20, clamped to 2^10..2^24) is the number
of counters per launch pair.

Every GPU hit is re-derived by the CPU path before it is accepted, so a kernel
bug costs one chunk, never a wrong answer; if the re-derivation disagrees the
search falls back to the CPU.

Measured on a Colab T4 (`results/altcha-t4-2026-12-11.json`):

| algorithm | cost 1 | cost 10 | cost 100 | cost 1000 |
|---|---:|---:|---:|---:|
| SHA-256 | 270M counters/s | 305M compressions/s | 538M compressions/s | 149k counters/s |
| SHA-384 | 96M | 102M | 173M | 58k |
| SHA-512 | 96M | 100M | 170M | 56k |

One thread per counter, so high `cost` is a serial chain and the kernel becomes
latency-bound rather than throughput-bound. SHA-256 wins per compression by
~3x because its rounds are 32-bit and there are 64 of them against 80 rounds
over 128-byte blocks; at `cost=1` its per-counter lead (270M vs 96M) is mostly
the smaller digest and block.

One const-addressing trap, learned the hard way: `ld.const` wants the address
*in the const state space*, which is what `mov.u64 %rd, c_k512` produces.
`cvta.const.u64 %rd, c_k512` converts to a generic address, and on a T4 the
loads came back as zero — every round constant zero, every digest wrong,
while the simulator was green. The kernel dumps `K[0..3]` and
`altcha_gpu_selftest.py` checks them first, so a relapse fails loudly.

The C entry point, if you want it directly:

```c
anubis_ptx_altcha_solve(base, base_len, is384, cost, key_len,
                        prefix, prefix_len, prefix_nibble,
                        start, count, budget_ms,
                        &counter, key_hex, &ms);
```

It returns `0` hit, `1` range/budget exhausted, `-1` backend failure, like the
other PTX solvers. The device buffer layout is documented in
`src/nvidia/ptx/README.md`.

## CLI

```bash
python3 anubis_solver.py --altcha challenge.json
curl -s https://site.example/api/challenge | python3 anubis_solver.py --altcha -
```

It prints the JSON payload and, on the next line, the base64 string the widget
puts in its hidden input.

## Tests

* `tests/test_altcha.py` checks the C KDF against the golden vectors shipped in
  `altcha` 3.8.0's `tests/algorithms/{sha,pbkdf2}.test.ts` (the SHA ones are
  the `altcha-lib-cpp` fixtures) for all three digest sizes, *and* against an
  independent hashlib implementation, over message lengths across the
  128-byte block and padding edges, and PBKDF2 key lengths 1..64.
* `src/nvidia/ptx/test_altcha_ptx.py` runs the checked-in PTX in the offline
  simulator (`ptxsim.py`) and compares every hit and key with hashlib, for both
  algorithms and both even-byte and odd-nibble prefixes.
* `src/nvidia/ptx/test_altcha_ptx_gpu.py` runs the kernel through the library
  on a real CUDA device and prints counters/s and compressions/s (needs a
  build).
* `src/nvidia/ptx/altcha_gpu_selftest.py` is the clone-only version: it drives
  the checked-in PTX through the CUDA driver with ctypes, checks K[0..3] (the
  constant table), 8 digest rows, the hit path and throughput, and also runs
  the C loader test when `libanubis_solver.so` exists. No build, no notebook:

  ```bash
  python3 src/nvidia/ptx/altcha_gpu_selftest.py
  ```

One note for whoever compares the string-mode vectors: upstream's two
fixtures pass the internal `password.buffer` to `deriveKey()` instead of the
value `setCounter()` returns, so they hash `nonce || 00000000`. The widget's
real solve path (and this port) uses the return value; those two vectors are
therefore regenerated here rather than copied.

## What is not ported

* The scrypt and Argon2id Altcha KDFs.
* Server-side challenge creation and HMAC signing: that needs the site's
  secret, and is the server library's job.
* The code challenge (image/audio) and the widget UI.
* The GPU kernels handle the v3 u32 counter only; v1 decimal counters are
  solved on the CPU.
