# src/mikudom — the fpscanner environment model

CrowdSec's `fpscanner` is a pure function of the browser environment. This
directory evaluates that function over fixed profiles instead of running the
JavaScript: same document, same `fsid`, no browser, no JS runtime.

- `mikudom.c` — profiles, the scanner's `fsid` hash cascade, JSON emitter.
- Public entry points: `anubis_mikudom_fingerprint()`,
  `anubis_mikudom_profiles()` in `include/anubis-solver.h`.

The `fsid` port is checked against the real, unobfuscated upstream
`fpscanner.js` under node by `tests/test_mikudom.py`; see
`docs/mikudom.md`.
