# Altcha

[Altcha](https://altcha.org) is a self-hosted, open-source CAPTCHA (MIT,
`altcha` 3.8.0 is the JavaScript reference this port was written against). It
has no tracking and no third-party call: the site's own backend issues a
challenge and verifies the proof.

This engine speaks the **SHA-256** KDF, which is the one the widget bundles and
the one `/api/challenge` issues by default.

## The equation

A v3 challenge is a parameters object plus an HMAC signature:

```json
{
  "parameters": {
    "algorithm": "SHA-256",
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
key      = SHA256^cost(salt_bytes || password)
valid    = key[0:keyLength] starts with keyPrefix
```

* `cost` is the number of hash rounds. Round 2 hashes round 1's *digest*, not
  the original message; `cost = 0` behaves as `1`.
* The counter is a **big-endian u32** in v3 and **decimal text** in the v1
  format.
* `keyLength` shorter than the digest truncates the reported key;
  longer (the reference allows 64) clamps to 32 bytes, which is also how
  JavaScript's `slice(0, keyLength)` behaves.
* `keyPrefix` is hex and may have an **odd** length: then the last nibble is
  compared against the high half of the next digest byte, exactly like the
  reference's `hex.startsWith(prefix)`.

## The v1 wire format

Older Altcha servers issue:

```json
{"algorithm": "SHA-256", "challenge": "<64 hex>", "salt": "salt?expires=...", "signature": "..."}
```

The widget converts that to the same equation: `challenge` becomes the
keyPrefix, the salt's **text bytes** become the nonce, the salt is empty,
`cost` is 1 and the counter is decimal. That makes v1 a full-digest equality
search over the server's `maxnumber`, and it is handled here by the same code
path (`string_counter=1`).

## Python

```python
import json
from anubis_solver import AltchaChallenge, AnubisSolver

challenge = AltchaChallenge.from_challenge(json.loads(challenge_json))
solution = challenge.solve(AnubisSolver())

print(solution.counter, solution.derived_key)
print(solution.payload_base64())   # the widget's hidden-field value
```

`from_challenge()` also accepts a recorded widget payload
(`{"challenge": {"parameters": ...}, "solution": ...}`), so a captured request
can be replayed offline. `solution.payload()` returns the exact JSON the server
verifies; the issued `parameters` object is kept byte-for-byte because the
server's HMAC covers it.

Only SHA-256 is implemented. `SHA-384`, `SHA-512`, `PBKDF2/SHA-*`, `ARGON2ID`
and `SCRYPT` raise `UnsupportedAlgorithm` with a message that says so.

## C

```c
uint64_t counter;
char key[65];
double ms;

anubis_altcha_solve(nonce_hex, salt_hex, cost, key_length, key_prefix,
                    /*string_counter=*/0, threads, budget_ms,
                    &counter, key, sizeof key, &ms);

anubis_altcha_verify(nonce_hex, salt_hex, cost, key_length, key_prefix,
                     /*string_counter=*/0, counter, key);

anubis_altcha_derive(nonce_hex, salt_hex, cost, key_length,
                     /*string_counter=*/0, counter, key, sizeof key);
```

`budget_ms > 0` bounds the search. `anubis_altcha_solve()` returns
`ANUBIS_ERR_UNSOLVED` when the budget expires or the counter space runs out
(`2^32` in v3, `2^64-1` in the string mode), and `ANUBIS_ERR_ARG` for a
malformed challenge (bad hex, empty prefix, oversized fields).

## CLI

```bash
python3 anubis_solver.py --altcha challenge.json
curl -s https://site.example/api/challenge | python3 anubis_solver.py --altcha -
```

It prints the JSON payload and, on the next line, the base64 string the widget
puts in its hidden input.

## Tests

`tests/test_altcha.py` checks the C KDF against the golden vectors shipped in
`altcha` 3.8.0's `tests/algorithms/sha.test.ts` (which are themselves the
`altcha-lib-cpp` fixtures) *and* against an independent hashlib
implementation of the equation. One note for whoever compares the two: that
upstream file's two "string mode" fixtures pass the internal `password.buffer`
to `deriveKey()` instead of the value `setCounter()` returns, so they hash
`nonce || 00000000`. The widget's real solve path (and this port) uses the
return value; those two vectors are therefore regenerated here rather than
copied.

The reference checkout is not part of this repository; `altcha/` is ignored.

## What is not ported

* SHA-384/SHA-512 (this tree has no SHA-512 compression), PBKDF2-HMAC,
  scrypt and Argon2id Altcha KDFs.
* Server-side challenge creation and HMAC signing: that needs the site's
  secret, and is the server library's job.
* The code challenge (image/audio) and the widget UI.
