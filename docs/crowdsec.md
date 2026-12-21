# CrowdSec AppSec challenge mode

CrowdSec's WAF (`pkg/appsec/challenge`) can answer a suspicious request with a
proof-of-work landing page. This document is the protocol walk-through and the
map of the native support in this library.

## The protocol

The page carries five plain values in a classic script:

```html
<script>var _powD=20,_powP="<32 hex>",_powM="<64 hex>",_ts="<unixnano>",
_r="<32 hex>",_cjsT=500</script>
```

and one `<script type="module">` that concatenates the static challenge bundle
with the per-epoch key module.

1. **PoW.** Find a base36 nonce such that

   ```
   sha256(_powP || base36(nonce)) has _powD leading zero bits
   ```

   `_powD` is 18 (low), 20 (medium), 22 (high), 0 (disabled) or 256
   (impossible, and never accepted).

2. **Key.** The module calls `globalThis.__CSEC_CHALLENGE_HOOK_v1__({key, epoch})`.
   The key is `K_epoch`, 32 bytes as hex, derived from the deployment's master
   secret. It is obfuscated with javascript-obfuscator's high preset (RC4 string
   array, split strings, control-flow flattening, debug protection). It is not
   in the HTML, not in the module in plaintext, and not derivable from `_powM`
   (that is HMAC with `K_epoch` as the key).

3. **Submission.**

   ```
   s   = HMAC-SHA256(K_epoch, r)
   f   = base64( utf8(fp_json) XOR ascii(HMAC-SHA256(s, "fpenc" + r)) )
   sig = HMAC-SHA256(s, r || ts || nonce || f)
   ```

   POST those, plus `p`, `m`, `d`, `u`, to
   `/crowdsec-internal/challenge/submit`. On success the server sets the
   `__crowdsec_challenge` cookie, sealed with AES-GCM and pinned to the
   User-Agent.

## What the library implements

| C entry | job |
|---|---|
| `anubis_crowdsec_pow` | threaded SHA-256 search over base36 nonces; uses the Anubis card first when `/dev/anubis_pci` is bound |
| `anubis_crowdsec_verify` | re-check one nonce against the salt |
| `anubis_crowdsec_key` | run the module in QuickJS and capture `{key, epoch}` |
| `anubis_crowdsec_submit` | derive `s`, `f`, `sig` |
| `anubis_mikudom_fingerprint` | the fpscanner document for a modelled browser (see [mikudom.md](mikudom.md)) |
| `anubis_crowdsec_js_available` | 1 when the build has QuickJS |

Python mirrors them on `AnubisSolver` (`crowdsec_pow`, `crowdsec_verify`,
`crowdsec_key`, `crowdsec_submit`), plus `CrowdSecChallenge` /
`CrowdSecSolution` / `CrowdSecClient`.

HTTP is deliberately not in the `.so`. The client layer (Python `requests`, or
the C fetch layer if a caller wires it up) owns the cookies, the User-Agent and
the retry loop; the library only produces the proof.

## Coverage

Every challenge the runtime can actually issue is covered:

- `disabled`, `low`, `medium`, `high` (0/18/20/22 bits), and any per-request
  0–64 a rule sets;
- `impossible` (256 bits) is not solvable — the server MAC-authenticates the
  difficulty and then always rejects;
- the built-in page, and an operator page that includes
  `{{.CrowdsecChallenge}}`;
- fingerprint rules that read a complete, internally consistent document
  (MikuDOM profiles); a rule that requires a real canvas/WebGL rendering, or
  executes `custom.js`, is still outside what a synthetic client can prove;
- `SameSite=Lax` and `SameSite=None; Secure; Partitioned` cookies;
- epoch rotation, difficulty escalation, and the single-use `r`.

Not covered, because it is not the challenge protocol: a rule that denies
instead of challenging, a `on_challenge_submit` rule that demands a specific
real rendering or the effects of an operator's `custom.js`, and the rest of
CrowdSec (WAF rules, scenarios, LAPI, bouncers). A cryptographically valid
submission can still be denied by policy.

## The fingerprint: MikuDOM

The server does not verify the fingerprint cryptographically; it only
unmarshals `f`. It does, however, expose the decoded document to
`on_challenge_submit` and score rules. `crowdsec_fingerprint()` used to
return a minimal object with empty sections, which those rules can flag.

MikuDOM fixes that without a browser: fpscanner is a pure function of the
environment, so a fixed profile (UA, screen, CPU/memory, WebGL, canvas,
codecs, locale, iframe/worker contexts) is evaluated through the scanner's
own output function and `fsid` hash cascade in C. The result is the document
fpscanner would emit for that device, all detection rules clean.

```python
from anubis_solver import CrowdSecClient
CrowdSecClient(url, profile="chrome-linux").get("/")
```

See [mikudom.md](mikudom.md) for the profile list, the C entry point and the
node cross-check against the real fpscanner source.

## The QuickJS sandbox

`anubis_crowdsec_key` creates a fresh runtime per call:

- 128 MB heap cap, 512 KiB JS stack, 2.5 s default interrupt deadline;
- a prelude defines `__CSEC_CHALLENGE_HOOK_v1__` as a property with a **getter**
  that returns the capture function and a **setter** that swallows the static
  bundle's own assignment. That is what lets the whole module script run
  without splitting the bundle from the per-epoch module;
- stubs for `window`, `document`, `location`, `navigator`, timers, `console`,
  `fetch` (rejects) and `Worker` (throws). No I/O is bound into the context;
- the high preset's `debugProtection` recurses on purpose. The small stack limit
  turns that into a catchable `InternalError`, which its own `try/catch` eats,
  and the module continues to the hook.

A 59 KB obfuscated module extracts in roughly 0.1–0.4 s on a laptop; the key is
per epoch (5 minutes by default), so a client should cache it.

## Build

QuickJS is not vendored in this repository (the `3rd_party/` upstream checkouts
are local, like `3rd_party/curl_cffi`). Fetch it once:

```bash
git clone https://github.com/quickjs-ng/quickjs 3rd_party/quickjs
```

`QUICKJS=auto` (the default) uses it when present; without it the PoW and submit
helpers are still built and the key extractor is left out:

```bash
make                       # QuickJS in, key extraction available
make QUICKJS=0             # no QuickJS, PoW/submit only (~1 MB smaller)
make QUICKJS=1             # fail if 3rd_party/quickjs is missing
```

The QuickJS objects are compiled with `-fvisibility=hidden`, so none of its
`JS_*`, `lre_*` or `unicode_*` symbols join the public ABI.

## Tests

```bash
python3 tests/test_crowdsec.py                 # unit: PoW, key, submit, parse
# end-to-end against the real CrowdSec package:
tests/run-crowdsec-gate.sh                     # prints http://127.0.0.1:8925
CROWDSEC_URL=http://127.0.0.1:8925 python3 tests/test_crowdsec.py
```

`tests/crowdsec-gate/main.go` is a small harness that imports
`github.com/crowdsecurity/crowdsec/pkg/appsec/challenge`, serves
`GetChallengePage`, validates submissions with `ValidateChallengeResponse`,
and exposes `/protected` behind `ValidCookie`. It requires a CrowdSec checkout
and Go; no full CrowdSec deployment is needed.

## Caveats

- Authorized use only: this solves a mitigation an operator installed on
  purpose.
- The obfuscator or the hook-name contract can change; when the module stops
  calling the reserved hook, `anubis_crowdsec_key` returns `ANUBIS_ERR_ARG` and
  the caller needs a new fixture (see `tests/gen_crowdsec_fixture.py`).
- Executing operator-supplied JavaScript in-process is the price of embedded
  key recovery; the caps above are the sandbox, not a security boundary against
  a hostile module.
