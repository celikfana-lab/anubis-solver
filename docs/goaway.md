# go-away: js-pow-sha256

[go-away](https://git.gammaspectra.live/git/go-away) is a self-hosted abuse gate
with several challenge runtimes. The one this library supports is the built-in
**`js-pow-sha256`**: a SHA-256 proof of work whose key is bound to the client's
network and a fixed set of request headers.

## The protocol

1. The protected URL answers **418** with a page whose final script tag is

   ```html
   <script async type="module"
           src="/.goaway/challenge/js-pow-sha256/script.mjs?cacheBust=..."></script>
   ```

2. `script.mjs` is the loader template, rendered per request. It carries:

   ```js
   setup({ Path: "/.goaway/challenge/js-pow-sha256", Parameters: "" })
   __goaway_challenge: "js-pow-sha256"
   __goaway_id: "<32 hex chars>"
   ```

3. `POST <path>/make-challenge` (no body) returns

   ```json
   {"challenge": "<32-byte hex>", "target": "<hex>", "difficulty": 12}
   ```

   Internally `challenge = sha256(LE64(difficulty) || key)`, where `key`
   includes the `/24` (IPv4) or `/64` (IPv6) prefix, `User-Agent`,
   `Accept-Language`, `Accept-Encoding`, `Sec-Ch-Ua`, `Sec-Ch-Ua-Platform`,
   the challenge expiry window and the server's private key.

4. Pick any 8-byte nonce. The token is

   ```
   token = hex( challenge_bytes || nonce_le64 )
   ```

   and is accepted when `sha256(challenge_bytes || nonce)` has `difficulty`
   leading zero bits. The exact nonce does not matter; the browser increments it
   little-endian, and the native search does the same.

5. `GET <path>/verify-challenge?__goaway_token=<token>&__goaway_challenge=
   js-pow-sha256&__goaway_redirect=<page>&__goaway_id=<id>&__goaway_elapsedTime=<ms>`

   answers **307** to the page and sets the encrypted `.go-away-*-state` cookie.
   Re-request the original URL with that cookie.

## What matters for a client

`make-challenge` and `verify-challenge` must derive the same `key`. So both
requests need:

- the same network prefix (obvious locally),
- the same `User-Agent`, `Accept-Language`, `Accept-Encoding`, `Sec-Ch-Ua`,
  `Sec-Ch-Ua-Platform`,
- the same expiry window (`Expiration` rounds to the challenge duration; a
  7-day window in the default config, so this is only a boundary concern).

The Python client keeps one `requests.Session` for every step and never
overrides a header mid-flow.

## Library surface

| C entry | job |
|---|---|
| `anubis_goaway_pow` | search the 8-byte nonce, write the hex token |
| `anubis_goaway_verify` | re-check one token |
| `anubis_detect_provider` | also sets `ANUBIS_PROVIDER_GOAWAY` |

Python mirrors them on `AnubisSolver` (`goaway_pow`, `goaway_verify`) and
adds `GoAwayChallenge`, `GoAwaySolution`, `GoAwayClient`.

Detection is marker-based: the project footer link, or a `/challenge/` path
plus `script.mjs`. go-away's default template is deliberately Anubis-looking,
but it never carries `anubis_challenge` or the `/.within.website` assets, so the
two do not collide.

## Scope

Only the built-in `js-pow-sha256` runtime is solved. go-away's other runtimes
(`cookie`, `http`, `preload-link`, `resource-load`, `dnsbl`, `refresh`) check
browser or network properties rather than a hash; a JS/WASM module supplied by
an operator can also implement an arbitrary challenge, and this library cannot
know its interface. Detection still reports `goaway` for those pages, so a
caller can say "this is go-away, but not a PoW I can solve".

Authorized use only, as with every other tier here.

## Tests

```bash
python3 tests/test_goaway.py                    # vector, parser, detection
tests/run-goaway-gate.sh                        # local gate, defaults to :8930
GOAWAY_URL=http://127.0.0.1:8930 python3 tests/test_goaway.py
```

The gate script builds `cmd/go-away` from a checkout (`GOAWAY_SRC`, default
`../go-away`), starts a Python backend and a policy that challenges everything
with `js-pow-sha256` at difficulty 12.
