# mCaptcha

[mCaptcha](https://mcaptcha.org) is a proof-of-work CAPTCHA, and its PoW is a
different shape from every Anubis tier. The client asks an mCaptcha instance for
a fresh configuration, finds a nonce, and posts the proof back. The instance
returns a one-use token that the protected site's own backend validates.

## The protocol

The widget (or this library with `MCaptchaClient`) speaks two JSON endpoints:

```text
POST /api/v1/pow/config   {"key": "<sitekey>"}
  -> {"string": "...", "difficulty_factor": 5000, "salt": "...",
      "max_recorded_nonce": 0}

POST /api/v1/pow/verify   {"string": "...", "result": "...",
                           "nonce": 12345, "key": "<sitekey>"}
  -> {"token": "..."}
```

`<sitekey>` is the public key from the widget URL
(`/widget/?sitekey=...`) or the host page's configuration. The token is what the
host page submits, conventionally in the `m-captcha-response` form field; the
host's backend then calls `/api/v1/pow/siteverify` with its secret key, which is
outside the client-side protocol and not something this library can do.

There is no page-body marker to detect: the host page loads the widget from an
instance URL that only the site's own configuration knows, so `MCaptchaClient`
takes the origin and the sitekey explicitly. (The Anubis/CrowdSec/go-away
`detect_provider()` has nothing to add here.)

## The work

mCaptcha uses [`mcaptcha_pow_sha256`](https://crates.io/crates/mcaptcha_pow_sha256),
which hashes a bincode-serialized `String`:

```text
input  = salt || u64_le(len(string)) || string || decimal(nonce)
digest = sha256(input)
score  = digest[0..16] read as a big-endian u128
target = u128_max - u128_max / difficulty_factor
valid  = score >= target        and       result == decimal(score)
```

Three details matter when reimplementing it:

- **The length prefix.** The crate calls `prove_work(&work.string, ...)` where
  the type is `String`, and bincode 1.x encodes that as a `u64` little-endian
  byte length followed by the UTF-8 bytes. Hashing `salt || string || nonce`
  without the prefix produces proofs mCaptcha rejects.
- **The difficulty factor is a rate, not a bit count.** Factor `D` accepts
  roughly one hash in `D` (`u128_max / D` is the size of the rejected tail), so
  `5000` means about five thousand hashes. It is layered per site and per
  traffic level; values like `50`, `500`, `1000`, `5000` are common.
- **`result` is the decimal score**, not a hex digest. The server checks
  `result == calculated_score.to_string()` as well as the threshold, so a
  non-canonical string (a leading zero, a hex rendering) is rejected even when
  the nonce is good.

The crate's own loop starts at nonce 1. This implementation does the same for a
single thread, which makes its nonces match the Rust reference exactly (the
tests use that as the interoperability check). The server records the nonce as a
`u32`, so the search stays inside that range.

The configuration is single use and expires in about 30 seconds: solve one
configuration and post it, then request another for the next submission.

## Python

```python
from anubis_solver import MCaptchaClient, MCAPTCHA_TOKEN_FIELD

with MCaptchaClient("https://mcaptcha.example") as client:
    solution = client.solve(sitekey="pHy0AktWyOKuxZDzFfoaewncWecCHo23")
    print(solution.token)
    print(f"{MCAPTCHA_TOKEN_FIELD}={solution.token}")   # the form field
```

One configuration at a time, without the client:

```python
from anubis_solver import AnubisSolver, MCaptchaChallenge

solver = AnubisSolver(threads=8)
challenge = MCaptchaChallenge(salt=salt, string=string,
                              difficulty_factor=factor, sitekey=key)
solution = challenge.solve(solver)
print(solution.nonce, solution.result, f"{solution.elapsed_ms:.1f} ms")

# after posting solution.payload(key) to /api/v1/pow/verify:
print(solution.token)
```

Lower still, the solver methods map directly to the C ABI:

```python
nonce, result, ms = solver.mcaptcha_pow(salt, string, difficulty_factor)
solver.mcaptcha_verify(salt, string, nonce, result, difficulty_factor)
```

`solver.mcaptcha_pow` returns the decimal score string, not a hex digest.
`mcaptcha_verify` mirrors the server's two checks (score threshold and exact
decimal result).

## C

```c
uint64_t nonce;
char result[40];
double ms;

int rc = anubis_mcaptcha_pow(salt, string, difficulty_factor, 8, 0,
                             &nonce, result, sizeof result, &ms);
if (rc == ANUBIS_OK &&
    anubis_mcaptcha_verify(salt, string, nonce, result, difficulty_factor) == ANUBIS_OK) {
    /* post {"string", "result", "nonce", "key"} to /api/v1/pow/verify */
}
```

`anubis_mcaptcha_pow()` needs 40 bytes for the decimal score. It returns
`ANUBIS_ERR_ARG` for a zero difficulty factor or a short buffer, and
`ANUBIS_ERR_UNSOLVED` when `budget_ms` runs out.

## CLI

```bash
python3 anubis_solver.py https://mcaptcha.example \
    --mcaptcha pHy0AktWyOKuxZDzFfoaewncWecCHo23
# solved mCaptcha difficulty_factor=5000 nonce=8437 in 1.8 ms
# m-captcha-response=...
```

## Tests

`tests/test_mcaptcha.py` pins the wire format with golden vectors generated by
`mcaptcha_pow_sha256` 0.5.0 — the crate `libmcaptcha` 0.2.4 and mCaptcha use —
so the length prefix, 128-bit score and factor target are all checked against
the Rust implementation rather than against a second copy of our own logic. The
client half runs against a local fake instance; set `MCAPTCHA_URL` and
`MCAPTCHA_SITEKEY` to run the same flow against a live one.

Authorized use only, as with every other tier here.
