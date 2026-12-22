# Python library

```python
import anubis_solver as a
```

The module finds `libanubis_solver.so` next to itself, builds it with `make`
if it is missing, or uses `ANUBIS_SOLVER_LIB` / an explicit `lib_path`.

## Challenges

```python
challenge = a.parse_challenge(html)      # AnubisChallenge | None
challenge = a.AnubisChallenge.from_payload(payload)   # from the JSON dict
```

`AnubisChallenge` fields:

| field | meaning |
|---|---|
| `id` | challenge id (the `id` query parameter) |
| `random_data` | the challenge string that is hashed |
| `algorithm` | `fast`, `slow`, `sha256`, `wasm-sha256`, `argon2id`, `hashx`, `meatrider`, `tensor`, `tensor-v`, `metarefresh`, `preact` |
| `difficulty` | leading zero nibbles (fast/slow) or bits (the rest) |
| `method` | HTTP method the site expects (`POST` by default) |
| `extensions` | challenge extensions to satisfy before `pass-challenge` (e.g. `css-load`) |
| `policy_rule_hash` | rule hash when the payload carries one |
| `raw` | the original payload |

## Solving

```python
solver = a.AnubisSolver()                 # threads = all physical cores
solver = a.AnubisSolver(threads=8, budget_ms=500)
solution = solver.solve(challenge)
```

`AnubisSolver(lib_path=None, threads=None, budget_ms=0.0)`.

`Solution` fields: `nonce`, `response` (hex string), `elapsed_ms`,
`algorithm`, `difficulty`, `wait_ms` (non-zero for `metarefresh`/`preact`,
which the HTTP client waits out before submitting).

`metarefresh` and `preact` are time-gated methods rather than searches.
`AnubisClient` waits `difficulty * 800 ms` (`metarefresh`, submitting
`challenge=`) or hashes and waits `difficulty * 100 ms` (`preact`, submitting
`result=`). It also performs the `css-load` preflight GET
`/.within.website/x/cmd/anubis/ext/css-load/<id>` when the challenge declares
that extension.

`decode_jwt_payload(token)` decodes an Anubis clearance JWT without verifying
its signature and returns the claims (`policyRule`, `method`, `action`, ...).

`budget_ms` is a soft time limit for the search; `0` means unlimited (the
solver keeps scanning until it finds a nonce or `max_nonce` is exhausted).

For a fixed `sha256` vector there is a direct entry point, no
`AnubisChallenge` object needed:

```python
nonce, digest, elapsed_ms = solver.solve_bits(challenge_hex, difficulty)
```

`challenge_hex` is the raw challenge as hex (the `sha256` tier hashes
`raw_challenge_bytes || uint32_nonce`). `difficulty` is leading zero bits.

Introspection:

```python
solver.version        # "1.0.0"
solver.gpu            # "CUDA: Tesla T4 x2" | "Vulkan: ..." | None
solver.affinity       # human-readable CPU affinity ("P-cores", "off", ...)
solver.batch_width    # SHA-256 lanes per batch (16/8/4/1)
solver.supported("argon2id")   # True
solver.verify(challenge, nonce)  # re-check a nonce
solver.sha256_hex(b"abc")        # native SHA-256
solver.easter()       # the sentence the chip answers with; None on a .so
                      # older than 2.0.2, which has no `easter` symbol
solver.backends()             # ["cpu", "vulkan", "opencl"] - usable right now
solver.backends_compiled()    # everything built into the .so
print(solver.backend_report())  # the table the CLI prints with --backends
solver.force_nvidia_boost_max()  # lock NVIDIA GPUs at max clock (root); 0 = ok
solver.nvidia_clock_mhz()        # current SM clock, -1 when there is no GPU
solver.nvidia_boost_info()       # why the last attempt succeeded or failed
```

`solver.supported()` accepts the names in `AnubisSolver.ALGORITHMS`
(`fast`, `slow`, `sha256`, `wasm-sha256`, `argon2id`, `hashx`, `meatrider`, `tensor`,
`tensor-v`).

### `tensor-v`

`tensor-v` is the sampled-proof tensor tier: the solver commits to the GEMM
with a Merkle root, the gate returns the blocks it wants opened, and the client
sends those blocks and their proofs to `audit-tensor`. The HTTP client runs
both steps for you, so `AnubisClient.get()` and `pass_challenge()` work without
extra code; the cookie is set by the second response.

The solver-level API exposes the two halves for callers that drive the
protocol themselves:

```python
solution = solver.solve_tensor_v(challenge)      # nonce 0, response = root
witness  = solver.tensor_v_witness(challenge, blocks, positions)
```

The sample (`blocks`, `positions`) comes from the gate's JSON response to the
first request; it cannot be computed without the gate's signing secret, which
is why this algorithm is the one exception to `solve()` returning something
self-contained.

## Errors

- `SolverError` — library missing/failed to load, invalid arguments.
- `ChallengeError` — malformed challenge payload.
- `UnsupportedAlgorithm` — the page uses an algorithm this build does not know.

Return codes from the C layer: `ANUBIS_OK` (0), `ANUBIS_ERR_ARG` (1),
`ANUBIS_ERR_UNSOLVED` (2), `ANUBIS_ERR_INTERNAL` (3).

## Sessions and the HTTP client

`make_session(impersonate=None, **kwargs)` returns a `requests.Session`, or a
`curl_cffi` session that impersonates a browser when `impersonate="chrome"`
(also `"firefox"`, `"safari"`, …). Use it for sites that check TLS/HTTP2
fingerprints.

`AnubisClient` wraps a session and does the whole flow for you:

```python
with a.AnubisClient("http://127.0.0.1:8923", solver=solver) as client:
    r = client.get("/dashboard")
    print(r.status_code)

    solution = client.pass_challenge("/dashboard")   # solve only, no fetch
```

`AnubisClient(base_url, solver=None, session=None, max_attempts=...)`; methods
`get(path="/", **kwargs)`, `pass_challenge(page_url="/")`, `close()`, and the
context-manager protocol.

### Opt-in policy-finding helpers

These are exploit/probe helpers for the findings in
[`anubis-challenge-policy-binding.md`](anubis-challenge-policy-binding.md),
[`anubis-additional-findings.md`](anubis-additional-findings.md),
[`anubis-additional-findings-2.md`](anubis-additional-findings-2.md) and
[`anubis-additional-findings-3.md`](anubis-additional-findings-3.md). They are
**disabled by default**, restricted to loopback/private targets unless the
corresponding `allow_remote_*` flag is set, and only for authorized testing.

```python
# Cross-policy downgrade (method/extension confusion in v1.29.x)
client = a.AnubisClient(base, use_downgrade=True)
result = client.try_transfer_downgrade("/meta", "/secure", target_difficulty=2)
print(result.accepted, result.policy_rule, result.method)

# Subrequest-mode probes (Findings A and E)
client = a.AnubisClient(base, use_probes=True)
client.probe_subrequest_spoof("/admin/secret", "/public/hello")
client.probe_subrequest_query("/protected?danger=1")

# Subrequest path fallback / missing original-URI header (Findings 2-1)
client.probe_subrequest_path_fallback("/admin/secret")
client.probe_subrequest_path_fallback("/admin/secret", send_uri_header=False)

# Attacker-sized challenge metadata (Finding 3-1)
client.probe_metadata_amplification("/", size=900 * 1024)

# --strip-base-prefix string-prefix confusion (Finding 2-2)
client.probe_strip_base_prefix("/app", "/admin")

# Duplicate User-Agent (Finding B), X-Real-IP (C), OG prefetch (D)
client.probe_duplicate_user_agent("/cel", "EvilBot")
client.probe_x_real_ip("/xri", "10.0.0.1")
client.probe_og_prefetch("/ogpage", forwarded_host="attacker.example")
```

Constructor options: `x_real_ip` (default `"127.0.0.1"`, `None` omits the
header), `use_downgrade`/`allow_remote_downgrade`,
`use_probes`/`allow_remote_probes`, and `check_path` (default
`/.within.website/x/cmd/anubis/api/check`). Each helper returns a
`TransferDowngradeResult` or `ProbeResult` dataclass with `.to_dict()`.

## Detecting the gate

```python
solver = AnubisSolver()
solver.detect_provider(html)        # "anubis", "crowdsec", "anubis+crowdsec", "unknown"
solver.detect_provider_mask(html)   # the same as ANUBIS_PROVIDER_* bits
```

The bitmask is the C `anubis_detect_provider()` result: a lab page carrying both
vendors reports both rather than picking one.

## go-away challenges

```python
from anubis_solver import GoAwayClient

with GoAwayClient("http://127.0.0.1:8930") as client:
    resp = client.get("/")          # challenge -> make-challenge -> verify -> GET
    print(resp.status_code, resp.text[:80])
```

`AnubisSolver` exposes `goaway_pow` / `goaway_verify`, and
`detect_provider(html)` reports `goaway` for any go-away page. Only the built-in
`js-pow-sha256` runtime is solved; see [goaway.md](goaway.md).

## CrowdSec AppSec challenges

```python
from anubis_solver import AnubisSolver, CrowdSecClient, parse_crowdsec_challenge

client = CrowdSecClient("https://protected.example", threads=8)
resp = client.get("/")                 # challenge -> solve -> submit -> GET
print(resp.status_code, resp.text[:200])
```

Or one challenge at a time:

```python
challenge = parse_crowdsec_challenge(html)     # CrowdSecChallenge | None
sol = challenge.solve(AnubisSolver())
print(sol.epoch, sol.nonce, sol.payload["sig"])
```

`AnubisSolver` exposes `crowdsec_pow`, `crowdsec_verify`, `crowdsec_key` and
`crowdsec_submit`; `solver.crowdsec_js` is False in a `QUICKJS=0` build. The key
rotates per epoch (5 minutes by default) — extract it once and reuse it.

Without an explicit `fingerprint`, the client uses **MikuDOM**
(`solver.mikudom_fingerprint(profile, url)`), which emits the document fpscanner
would produce for a modelled browser, including the real `fsid`:

```python
client = CrowdSecClient(url, profile="firefox-linux")
solver.mikudom_profiles()          # ['chrome-win', 'chrome-linux', ...]
fp = solver.mikudom_fingerprint("safari-mac", page_url)
```

See [mikudom.md](mikudom.md). A `.so` from before MikuDOM falls back to the
minimal template.

## mCaptcha

```python
from anubis_solver import MCaptchaClient, MCAPTCHA_TOKEN_FIELD

with MCaptchaClient("https://mcaptcha.example") as client:
    solution = client.solve(sitekey="pHy0AktWyOKuxZDzFfoaewncWecCHo23")
    print(solution.token)                    # the one-use token
    print(f"{MCAPTCHA_TOKEN_FIELD}={solution.token}")
```

One configuration at a time:

```python
from anubis_solver import AnubisSolver, MCaptchaChallenge

challenge = MCaptchaChallenge(salt, string, difficulty_factor, sitekey=key)
solution = challenge.solve(AnubisSolver(threads=8))
print(solution.nonce, solution.result, solution.elapsed_ms)

# post solution.payload(key) to /api/v1/pow/verify, then:
print(solution.token)
```

`AnubisSolver.mcaptcha_pow(salt, string, difficulty_factor)` returns
`(nonce, decimal_result, ms)`, and `mcaptcha_verify(...)` mirrors the server's
checks. The factor is a rate (`5000` is about 5000 hashes), not a bit count; see
[mcaptcha.md](mcaptcha.md).

## Examples

- [`examples/basic.py`](../examples/basic.py) — fetch a page.
- [`examples/solver.py`](../examples/solver.py) — solve offline from HTML.
- [`examples/gpu.py`](../examples/gpu.py) — show the detected GPU backend.
- [`examples/impersonate.py`](../examples/impersonate.py) — browser
  impersonation with `curl_cffi`.
