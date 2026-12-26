# Anubis v1.29.1: Additional Findings 15 (`--preserve-referer-query-param` adds two amplified copies of a large `Referer` to `pass-challenge`, ~9× response)

Companion to:

* [anubis-additional-findings-3.md](anubis-additional-findings-3.md) (attacker-sized challenge metadata)
* [anubis-additional-findings-10.md](anubis-additional-findings-10.md) (`Referer` → `QueryEscape` → `original-referer` `Set-Cookie`)
* [anubis-additional-findings-11.md](anubis-additional-findings-11.md) (`constructRedirectURL` → `http.Redirect`)
* [anubis-additional-findings-13.md](anubis-additional-findings-13.md) (missing-cookie retry `redir` → `http.Redirect`)
* [anubis-additional-findings-14.md](anubis-additional-findings-14.md) (`metarefresh`/no-target `http.Redirect` amplification)
* [anubis-dependency-findings-13.md](anubis-dependency-findings-13.md) (challenge metadata escaping)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` with Go 1.27.5. The target
checkout at `/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left
untouched.

Audit tests added under `/tmp/opencode/anubis-audit/lib/`:

* `audit_withreferer_test.go` — end-to-end live HTTP pass-challenge with a 900 KB `Referer`.
* `audit_withreferer_cases_test.go` — flag off/on and empty-`Referer` comparison.
* `audit_withreferer_direct_test.go` — direct server call allocating only server-side work plus `httptest.ResponseRecorder`.
* `audit_withreferer_default_test.go` — end-to-end check against the shipped `data/botPolicies.yaml` (`X-Firefox-Ai` → `metarefresh`).

```sh
cd /tmp/opencode/anubis-audit
# build artifacts are gitignored and absent from the source checkout
printf '// audit stub\n' > lib/challenge/preact/static/app.js
mkdir -p web/static/wasm/simd128
for f in argon2id hashx sha256; do printf '\x00asm\x01\x00\x00\x00' > web/static/wasm/simd128/$f.wasm; done
go test ./lib -run 'TestAuditWithReferer' -v -count=1
```

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | With `--preserve-referer-query-param` enabled, `PassChallenge` passes the stored `Referer` through `withRefererAttributionQuery` and then `http.Redirect`. The function puts `refURL.Host` (attacker-controlled and only URL-parsed, not length-capped) into `utm_source`; `url.Values.Encode`/`url.QueryEscape` expands each apostrophe to `%27` (3×), and `http.Redirect` writes the resulting URL once in `Location` and again in its HTML body. A 900,015-byte `Referer` (`http://` + 900,000 `'` + `.example`) on `pass-challenge` returns `Location` **2,700,041 bytes**, body **2,700,068 bytes**, and the pre-existing `original-referer` `Set-Cookie` **2,700,116 bytes**: **8,100,225 response bytes (~9.00× the `Referer`)**. A direct server call measured **36.27 MB allocations / 85.2 ms** with the flag on versus **13.71 MB / 61.0 ms** with it off; the in-process HTTP client+server run measured **76.35 MB / 138–147 ms** with the flag on versus **31.5 MB / 62–80 ms** off. | Low–Medium (opt-in unauthenticated response/CPU/memory amplification; 9× response bytes, ~2.6× server allocations over the documented `Referer` cookie sink alone) | Deployment opts in to `--preserve-referer-query-param` (`PreserveRefererQueryParam: true`), a policy rule issues a challenge, the attacker supplies a large external `Referer` in Go's default ~1 MiB request-header budget, and the challenge is passed once. Verified with `testdata/zero_difficulty.yaml` and with the shipped `data/botPolicies.yaml` using `User-Agent: audit-client` plus `X-Firefox-Ai: 1` (weight 5 → `metarefresh` difficulty 1; wait 0.8 s and echo the challenge value). |

## Finding 1 (Low–Medium): attribution redirect turns a large `Referer` into ~5.4 MB of additional redirect output

### Root cause and vulnerable path

The flag defaults to `false` (`cmd/anubis/main.go:94`), so this finding
requires an operator to enable it:

```go
preserveRefererQueryParam = flag.Bool("preserve-referer-query-param", false, ...)
```

After a challenge has been validated, `Server.PassChallenge` already emits
the stored `Referer` through `url.QueryEscape` into the
`original-referer` cookie (Additional Findings 10), then immediately passes
the same stored value into the attribution helper and `http.Redirect`:

```go
// lib/anubis.go:784-799
if origReferer := chall.Metadata["Referer"]; origReferer != "" {
    s.SetCookie(w, CookieOpts{
        Path:   cookiePath,
        Host:   r.Host,
        Name:   anubis.OriginalRefererCookieName,
        Value:  url.QueryEscape(origReferer),
        Expiry: 1 * time.Minute,
    })
}
...
http.Redirect(w, r, s.withRefererAttributionQuery(redir, chall.Metadata["Referer"], r.Host), http.StatusFound)
```

`withRefererAttributionQuery` parses the `Referer`, checks only that it has
a host different from the current `Host`, and copies the host verbatim into
`utm_source`:

```go
// lib/anubis.go:856-892 (abridged)
func (s *Server) withRefererAttributionQuery(redir, origReferer, host string) string {
    if !s.opts.PreserveRefererQueryParam || origReferer == "" {
        return redir
    }
    refURL, err := url.Parse(origReferer)
    if err != nil || refURL.Host == "" || refURL.Host == host {
        return redir
    }
    ...
    source, medium := refURL.Host, "referral"
    if engine := searchEngineSource(refURL.Hostname()); engine != "" {
        source, medium = engine, "organic"
    }
    q.Set("utm_source", source)
    q.Set("utm_medium", medium)
    u.RawQuery = q.Encode()
    return u.String()
}
```

There is no size cap at any point:

* `q.Encode()` calls `url.QueryEscape` on the unspecified-size `Ref`/`Host`,
  expanding each `'` byte to `%27` (3 bytes).
* `http.Redirect` writes the resulting string to `Location` (1× the expanded
  form) and, for a GET request, to an HTML anchor body (another 1×; `%27`
  is not changed by `htmlEscape`).
* The existing `original-referer` cookie independently writes another
  `QueryEscape` copy (1× the expanded form).
* Thus the original `Referer` host bytes appear three times at 3× each:
  **~9× response bytes**, from one `Referer` header. `http.Redirect`'s body
  accounts for **two of those copies**, adding ~5.4 MB for a 900 KB
  `Referer` beyond Additional Findings 10.

Go's default HTTP server request-header budget is about 1 MiB (including the
request line and all headers). A 900,015-byte `Referer` plus ordinary
`Host`/`User-Agent`/cookies fits without special configuration.

### Measured results

The direct test calls `Server.PassChallenge` with a stored `fast`
difficulty-0 challenge and a 900,015-byte `Referer`, using
`httptest.NewRecorder` (no client-side HTTP parsing in the measurement):

```text
enabled=false status=302 dt=61.009ms   totalAlloc=13.71MB Location=1       body=24       origCookie=2700116 respTotal=2700141
enabled=true  status=302 dt=85.177ms   totalAlloc=36.27MB Location=2700041 body=2700068 origCookie=2700116 respTotal=8100225
```

The live HTTP tests gave consistent end-to-end numbers (in-process client and
server, using `http.Client` with redirect handling disabled):

```text
enabled=false refLen=0       status=302 Location=1    body=24       origCookie=0       setCookieHdrs=1 dt=1.28ms  totalAlloc=0.18MB
enabled=false refLen=900015  status=302 Location=1    body=24       origCookie=2700116 setCookieHdrs=2 dt=61.7-79.7ms totalAlloc=31.5-31.6MB
enabled=true  refLen=0       status=302 Location=1    body=24       origCookie=0       setCookieHdrs=1 dt=3.14ms  totalAlloc=0.17MB
enabled=true  refLen=900015  status=302 Location=2700041 body=2700068 origCookie=2700116 setCookieHdrs=2 dt=137.6-146.8ms totalAlloc=76.35-76.36MB
```

The shipped default policy test (`data/botPolicies.yaml`, `X-Firefox-Ai: 1`,
`User-Agent: audit-client`, `metarefresh` difficulty 1 after 0.9 s) returned
the same amplified response:

```text
make status=200 rules={"algorithm":"metarefresh","difficulty":1} challenge=...
default policy pass status=302 Location=2700041 body=2700068 origCookie=2700116
```

### Preconditions and distinctness

* `--preserve-referer-query-param` is opt-in (`false` by default). With the
  flag off, the response is still the Additional Findings 10 cookie
  amplification (~2.7 MB from a 900 KB Referer), but the two `http.Redirect`
  copies do not occur.
* The challenge must be passed once. The live verification used
  `testdata/zero_difficulty.yaml` for the simplest flow and verified the
  shipped default policy separately through the `X-Firefox-Ai` weight-5
  `metarefresh` rule; ordinary browser-like `User-Agent` values receive the
  default `fast` difficulty-2/4 challenges instead.
* The `Referer` must have an external host (`refURL.Host != r.Host`), and the
  chosen host characters must be accepted by `url.Parse`. Raw `'` is accepted
  and is expanded to `%27`; raw `"` is likewise accepted and expanded. The
  `redir` used in the PoC is `/` and contains none of the attribution query
  names, so `withRefererAttributionQuery` appends the parameters.
* This is distinct from [anubis-additional-findings-10.md](anubis-additional-findings-10.md):
  that finding covers only the `original-referer` cookie (3× response);
  here the new opt-in attribution branch adds `Location` plus HTML-body
  reflections through `http.Redirect` (two more copies, ~6× each), producing
  ~9× response bytes and ~2.6× server allocations.
* It is distinct from [anubis-additional-findings-9.md](anubis-additional-findings-9.md),
  [anubis-additional-findings-13.md](anubis-additional-findings-13.md), and
  [anubis-additional-findings-14.md](anubis-additional-findings-14.md), whose
  amplified inputs are the request URL/path or `redir` and whose queries do
  not depend on the `Referer` header or `--preserve-referer-query-param`.
  It is also distinct from [anubis-dependency-findings-13.md](anubis-dependency-findings-13.md),
  which covers challenge-page metadata JSON escaping rather than the
  post-validation redirect.
* The source `Referer` is also stored in challenge metadata, which is the
  existing separate metadata-store finding (Additional Findings 3).

### Remediation

1. **Bound the attribution source before using it.** In
   `withRefererAttributionQuery`, derive a small fixed source from the
   `Referer` host (for example, validate against known search engines or
   truncate/limit the host to a few hundred bytes) and never put the full raw
   `refURL.Host` into `utm_source` or `q.Encode()`.
2. **Cap `Referer` at ingestion.** During challenge issuance, truncate or
   reject `Referer` values beyond a small limit, or store only the parsed
   origin needed for attribution; this also reduces the existing metadata
   storage and `Set-Cookie` amplification findings.
3. **Bound redirect responses.** Enforce a maximum `Location`/redirect URL
   length before calling `http.Redirect`, and/or skip the HTML body for
   oversized redirects.
4. **Regression test.** Send a challenge request with a ~900 KB external
   `Referer`, pass the challenge with `PreserveRefererQueryParam: true`, and
   assert that `Location`, body, `Set-Cookie` headers, and total response
   bytes stay under a small fixed bound.
