# Altcha port backlog

What is still missing from the Altcha support, in rough order of value per unit
of work. Everything here is about Altcha's own protocol; the Anubis tiers are
tracked in `SPEED.md`/`EVOLUTION.md` instead.

Status: `[ ]` not started, `[~]` in progress, `[x]` done.

Already in: SHA-256/384/512 on the CPU (`anubis_altcha_*_alg`), SHA-384/512 on
the PTX tier, the v1 wire format, the widget payload, the challenge parser and
`/api/challenge` fetching. See `docs/altcha.md`.

## 1. The other KDF families

They all look like SHA mode from outside — the counter goes in the password,
the prefix goes on the derived key — but `salt` becomes a real KDF salt and
`cost` stops meaning "chained digest rounds". The C `altcha_ctx` (base =
salt‖nonce, chained rounds) does not carry over, and neither does the PTX
kernel.

- [x] **PBKDF2/SHA-256|384|512**
  `password = nonce‖counter`, `salt = salt`, `iterations = cost`, output
  `keyLength` bytes (`crypto.subtle.deriveBits`, so no clamp to the digest).
  Needs HMAC for all three digest sizes — a private `hmac_sha256()` already
  exists in `src/core/anubis_solver.c` (CrowdSec, ~L5210) and SHA-384/512
  compression now exists, so this was mostly plumbing. Checked against altcha
  3.8.0's `pbkdf2.test.ts` vectors and hashlib for keyLength 1..64.
  *Follow-up: each HMAC call rehashes the ipad/opad key block; precomputing the
  two midstates once per challenge (then 2 compressions per iteration instead
  of 4) should roughly halve the cost. SHA-384/512 PBKDF2 has no hand-written
  compression either and is ~5x slower than SHA-256 for that reason.*
- [ ] **ARGON2ID** (small-medium)
  `iterations = cost`, `memorySize = memoryCost` KB (default 16384),
  `parallelism` (default 1), `hashLength = keyLength`, `password =
  nonce‖counter`, `salt = salt`. `third_party/argon2` is already vendored and
  wired into the Anubis `argon2id` tier, including CUDA (`src/nvidia/cuda/
  cuda_argon2.cu`), Vulkan (`src/vulkan/argon2id.spv`) and Level Zero
  (`src/intel/levelzero/argon2id_l0.spv`) kernels — so the GPU half is a
  dispatch question, not a kernel. Parser must expose `memoryCost` and
  `parallelism`.
- [ ] **SCRYPT** (medium)
  `blockSize = memoryCost` (default 8), `costFactor = cost`, `parallelism`,
  `hashLength = keyLength`. Needs PBKDF2-SHA256 + the Salsa20/8 core; nothing
  reusable in-tree today.

## 2. Server half

- [ ] **`createChallenge`** (small): random nonce/salt; optional deterministic
  `counter` mode (derive the key at that counter and set `keyPrefix` from it);
  keys sorted, because the HMAC covers the serialized parameters.
- [ ] **`signChallenge`** (small): HMAC over the sorted `parameters` JSON with
  SHA-256/384/512, plus the optional second secret (`hmacKeySignatureSecret`,
  HMAC over the derived key). HMAC-SHA384/512 become available with the new
  compression; only HMAC-SHA256 exists today.
- [ ] **`verifySolution`'s expiry check** (tiny): `expiresAt` is parsed into
  `AltchaChallenge.expires_at` and then ignored, so an expired challenge is
  still accepted. Compare against the current fractional second, like the
  reference does.
- [ ] **`verifyFieldsHash` / `verifyServerSignature`** (medium, form
  integrations only): fields joined with `\n`, hashed with the payload
  algorithm, then HMAC'd; plus `parseVerificationData` for the URL-encoded
  verification string.

## 3. GPU

- [x] **SHA-256 Altcha on the PTX tier**: `altcha_sha256.ptx` (32-bit words,
  64 rounds) plus the loader picking a module by algorithm; the core's
  `algorithm != ALTCHA_SHA256` guard is gone. Kernel and loader are checked in
  `ptxsim` (K table, digests) and on a T4: 270M counters/s at cost 1, 538M
  compressions/s at cost 100 (`results/altcha-t4-2026-12-11.json`).
- [ ] **v1 decimal counters on the GPU** (probably never): an ASCII counter
  needs a per-thread division loop; the CPU already covers v1.
- [ ] **Kernel headroom** (medium, numbers only): one thread per counter, the
  schedule in local memory, no ILP. The `sha256_opt` family shows the levers
  (register-resident schedule, ILP lanes); ~1.5-2x is realistic at cost >= 10.

## 4. Browser-only

Never planned for this project, listed so the boundary is explicit: the code
challenge (image/audio tile), the obfuscation plugin, i18n and the widget UI.

## 5. Loose ends from the SHA-384/512 port

- [ ] **C loader on a real GPU**: `anubis_ptx_altcha_solve` is exercised by the
  notebook-free `src/nvidia/ptx/altcha_gpu_selftest.py` only when
  `libanubis_solver.so` exists. On the T4 session: `make -j8` then rerun the
  script; it runs `test_altcha_ptx_gpu.py` at the end.
- [x] `ptx_embedded.h` regenerated; the selftest prints the kernel's sha256 and
  fails on a stale checkout.

## Where each piece lands

| piece | C/Python | tests |
|---|---|---|
| PBKDF2 / Argon2id / Scrypt | `AltchaChallenge` algorithm dispatch, new KDF in `src/core/anubis_solver.c` | upstream `tests/algorithms/*.test.ts` vectors + hashlib/argon2-cffi cross-check |
| server half | new `anubis_altcha_create/sign/verify_solution` exports, `include/anubis-solver.h`, Python wrappers | altcha 3.8.0's `signChallenge`/`verifySolution` fixtures (recompute with OpenSSL) |
| SHA-256 PTX | `gen_altcha_ptx.py` mode, loader module table, core guard | `test_altcha_ptx.py` (ptxsim) + `altcha_gpu_selftest.py` (T4) |

## Ground rules

- Every GPU hit stays re-verified on the CPU before it is accepted (`AGENTS.md`);
  no KDF gets a GPU path without the same rule.
- A new KDF is not done until the reference vectors pass *and* the challenge
  parser rejects malformed parameters (`memoryCost`/`parallelism` missing where
  the algorithm needs them).
- Numbers go into `results/` as one file per session, with the harness command
  and the kernel identity, as `altcha-sha512-t4-2026-12-10.json` does.
