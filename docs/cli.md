# Command line

```bash
python3 anubis_solver.py URL [options]
```

It fetches `URL`, solves whatever Anubis challenge is served, and prints the
page. Exit code is `0` on success and `1` on a failed request.

## Options

| flag | meaning |
|---|---|
| `--threads N` | worker threads (default: all physical cores) |
| `--lib PATH` | use a specific `libanubis_solver.so` |
| `--timeout S` | HTTP timeout in seconds (default 30) |
| `--impersonate NAME` | `curl_cffi` browser profile, e.g. `chrome`, `chrome120`, `firefox` |
| `--cve` | try the CVE-2026-62314 fast path (loopback targets only) |
| `--allow-remote-cve` | allow that fast path for non-loopback targets |
| `--x-real-ip IP` | value for `X-Real-IP` (default `127.0.0.1`; `none` omits it) |
| `--transfer-downgrade SOURCE` | opt-in: issue a challenge at `SOURCE` and redeem it against `URL` (Anubis v1.29.x policy-rule downgrade) |
| `--target-difficulty N` | target rule difficulty used to size the `--transfer-downgrade` wait |
| `--wait-ms MS` | explicit wait for `--transfer-downgrade` |
| `--allow-remote-downgrade` | allow `--transfer-downgrade` against non-loopback targets |
| `--subrequest-spoof DECOY` | opt-in Finding A probe: `URL` is the real path, `DECOY` is sent as `X-Original-Uri` |
| `--subrequest-query` | opt-in Finding E probe: send `URL` (with query) as `X-Forwarded-Uri` to the check endpoint |
| `--dup-ua SECOND_UA` | opt-in Finding B probe: send two literal `User-Agent` lines |
| `--probe-og [HOST]` | opt-in Finding D probe: report whether OG metadata appears on the challenge page |
| `--probe-x-real-ip IP` | opt-in Finding C probe: request `URL` with a spoofed `X-Real-IP` |
| `--subrequest-fallback` | opt-in Finding 2-1 probe: send `URL` as both URI headers to the check endpoint and report path fallback |
| `--subrequest-missing-uri` | opt-in Finding 2-1 probe: request the check endpoint with no original-URI header |
| `--probe-metadata-amp` | opt-in Finding 3-1 probe: send a 900 KiB `User-Agent` and report challenge metadata amplification |
| `--probe-strip-base-prefix PREFIX` | opt-in Finding 2-2 probe: request `PREFIX../<URL path>` and its `%2e%2e` form |
| `--allow-remote-probes` | allow the opt-in probes against non-loopback targets |
| `--json` | print transfer/probe results as JSON |
| `--affinity SPEC` | `pcores` (default), `off`, or a mask like `0,2,4,6` |
| `--no-verify-gpu` | skip the CPU re-check of GPU hits (benchmarking only) |
| `--mcaptcha SITEKEY` | treat `URL` as an mCaptcha origin, solve one config, print the token |
| `--altcha FILE` | solve the Altcha challenge JSON in `FILE` (`-` reads stdin), print the payload and its base64 |

## Examples

```bash
# local test instance
python3 anubis_solver.py http://127.0.0.1:8923

# a site that checks TLS fingerprints
python3 anubis_solver.py https://example.com --impersonate chrome --threads 4

# pin to the P-cores and use a debug build
python3 anubis_solver.py https://example.com --lib ./libanubis_solver.so

# solve one mCaptcha configuration and print the form field
python3 anubis_solver.py https://mcaptcha.example \
    --mcaptcha pHy0AktWyOKuxZDzFfoaewncWecCHo23

# solve an Altcha challenge fetched by hand
curl -s https://site.example/api/challenge | python3 anubis_solver.py --altcha -

# opt-in policy-finding probes (loopback targets unless --allow-remote-*)
python3 anubis_solver.py http://127.0.0.1:8923/secure \
    --transfer-downgrade /meta --target-difficulty 2
python3 anubis_solver.py http://127.0.0.1:8923/admin/secret \
    --subrequest-spoof /public/hello
python3 anubis_solver.py http://127.0.0.1:8923/cel --dup-ua EvilBot
python3 anubis_solver.py http://127.0.0.1:8923/protected --probe-og
python3 anubis_solver.py http://127.0.0.1:8923/admin --subrequest-fallback
python3 anubis_solver.py http://127.0.0.1:8923/ --probe-metadata-amp
python3 anubis_solver.py http://127.0.0.1:8923/admin --probe-strip-base-prefix /app
```

GPU acceleration is controlled by environment variables, not flags:

```bash
ANUBIS_GPU_ARGON2=1 python3 anubis_solver.py https://example.com
ANUBIS_GPU_HASHX=1 python3 anubis_solver.py https://example.com
```

See [gpu.md](gpu.md).

## Scripts in `examples/`

| script | what it does |
|---|---|
| `basic.py URL` | fetch a protected page (same flow as the CLI) |
| `solver.py` | solve from a saved HTML file, print nonce/response |
| `gpu.py` | print the detected GPU backend and device |
| `impersonate.py` | browser impersonation with `curl_cffi` |
