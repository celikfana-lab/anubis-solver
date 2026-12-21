# MikuDOM: the fpscanner environment model

CrowdSec's AppSec challenge does not check your fingerprint cryptographically.
It verifies that the submission was signed with `K_epoch`, then JSON-unmarshals
the `f` field into `FingerprintData`. The fingerprint only matters when a
deployment's `on_challenge_submit` / score rules read it.

The browser value is produced by **fpscanner**
(`pkg/appsec/challenge/js/fpscanner`). It reads `navigator`, `screen`, canvas,
WebGL, `matchMedia`, media devices and the iframe/worker contexts, then hashes
the result into `fsid` with `generateFingerprintScannerId()`.

Running that JavaScript needs a browser. Producing the same document does not:
fpscanner is a pure function of the environment it measures. **MikuDOM** fixes
that environment as a profile and evaluates the scanner's output function over
it in C. No JS runtime, no DOM, no network. One call is a fixed set of string
formatting and one hash cascade; the `fsid` algorithm, including its 32-bit
hash and JavaScript's negative-hex/`padStart` quirks, is ported verbatim.

## C API

```c
/* "chrome-win,chrome-linux,firefox-linux,safari-mac" */
const char *anubis_mikudom_profiles(void);

int anubis_mikudom_fingerprint(const char *profile, const char *url,
                               const char *nonce, char *out_json,
                               size_t out_cap, char *errbuf, size_t errbuf_cap);
```

`profile` NULL/empty selects `chrome-win`; `url` is reported as `url`; `nonce`
NULL generates the scanner's 13-character base36 nonce. The result is the
document fpscanner would emit, suitable for `anubis_crowdsec_submit()`.
Typical size is 4.7–4.9 KB.

## Python

```python
from anubis_solver import AnubisSolver, mikudom_fingerprint

solver = AnubisSolver()
solver.mikudom_profiles()          # ['chrome-win', 'chrome-linux', ...]
fp = solver.mikudom_fingerprint("firefox-linux", "https://host/protected")

# CrowdSecClient uses it by default when no fingerprint is supplied:
#     CrowdSecClient(url, profile="chrome-linux")
```

`CrowdSecChallenge.solve(..., profile="safari-mac", url=page_url)` also routes
to it. A `.so` from before MikuDOM falls back to the old minimal template, so
the client keeps working.

## Profiles

| name | browser | notes |
|---|---|---|
| `chrome-win` | Chrome 131 / Windows 11 | default; RTX 3060 ANGLE, 1920×1080, 8 cores, 8 GB |
| `chrome-linux` | Chrome 131 / Linux x86_64 | Mesa Intel UHD 620, 1920×1080 |
| `firefox-linux` | Firefox 133 / Linux x86_64 | Gecko ETSL 37, no Chrome object |
| `safari-mac` | Safari 18.1 / macOS | Apple GPU, 1512×982 |

Every profile is internally consistent: UA ↔ `navigator.platform` ↔ UA-CH,
iframe and worker contexts mirror the main frame, worker WebGL matches the main
WebGL, `navigator.languages[0] == navigator.language`, timezone is not `UTC`,
and the screen is not headless 800×600. `fastBotDetection` is therefore `false`
and all 21 `fastBotDetectionDetails` entries are `false`.

## Validation

`tests/test_mikudom.py` feeds each generated document to the **real,
unobfuscated fpscanner** (run under node) and requires:

- `generateFingerprintScannerId()` to return the same `fsid` string;
- `runDetectionRules()` to return the same 21 entries, all `false`;
- the solve path to use the document and sign it.

```bash
python3 tests/test_mikudom.py
CROWDSEC_SRC=/path/to/crowdsec python3 tests/test_mikudom.py
```

## Limits

- This models a device; it does not measure one. Canvas, WebGL and codec
  values are profile constants, not rendered output. Rules that cross-check
  those against a real rendering cannot be satisfied by any synthetic client.
- `custom.js` hub detections are not executed. They mutate the fingerprint
  object, not the DOM, so a future extension can run them in the existing
  QuickJS sandbox without a browser.
- The HTTP stack is still yours: a profile UA that disagrees with the request
  `User-Agent`, or a TLS fingerprint that disagrees with both, is a stronger
  signal than anything in this document. To keep them aligned:

  ```python
  fp = json.loads(solver.mikudom_fingerprint(profile, url))
  client.session.headers["User-Agent"] = fp["signals"]["browser"]["userAgent"]
  ```
