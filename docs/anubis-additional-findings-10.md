# Anubis v1.29.1: Additional Findings 10 (post-challenge `Referer` echo through `url.QueryEscape` into an oversized `Set-Cookie`)

Companion to:

* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
* [anubis-additional-findings.md](anubis-additional-findings.md)
* [anubis-additional-findings-2.md](anubis-additional-findings-2.md)
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md)
* [anubis-additional-findings-4.md](anubis-additional-findings-4.md)
* [anubis-additional-findings-5.md](anubis-additional-findings-5.md)
* [anubis-additional-findings-6.md](anubis-additional-findings-6.md)
* [anubis-additional-findings-7.md](anubis-additional-findings-7.md)
* [anubis-additional-findings-8.md](anubis-additional-findings-8.md)
* [anubis-additional-findings-9.md](anubis-additional-findings-9.md)
* [anubis-dependency-findings-10.md](anubis-dependency-findings-10.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` with temporary Go tests
`lib/audit_referer_cookie_test.go`, `lib/audit_referer_cookie_raw_test.go` and
`lib/audit_referer_baseline_test.go`; the target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | After a challenge is validated, `PassChallenge` copies the original `Referer` header from the challenge metadata into the `Set-Cookie` value for `OriginalRefererCookieName` after `url.QueryEscape`, unconditionally and with no size check. `QueryEscape` expands every non-unreserved byte to `%XX`, up to 3×. A 900,019-byte `Referer` (`http://ref.example/` + 900,000 `!` characters) produces a 2,700,122-byte `Set-Cookie` value (2,700,542 bytes of `Set-Cookie` headers), a 2,700,746-byte response, ~10.6 MB of server allocations and ~45–53 ms CPU for a request whose body is 24 bytes. The same request also stores the 900 KB `Referer` in the challenge metadata (covered separately in [anubis-additional-findings-3.md](anubis-additional-findings-3.md)). | Low (unauthenticated response/CPU/memory amplification; up to ~3× response bytes and ~12× allocations relative to the request header, plus the existing metadata-store finding) | A policy rule issues a challenge (the shipped policy is enough; the challenge algorithm can be trivial `fast` with low/zero difficulty), the attacker supplies a large `Referer` header within Go's default ~1 MiB request-header budget, and the attacker solves the challenge and calls `pass-challenge`. No pre-existing account is needed. |

## Finding 1 (Low): `PassChallenge` reflects the full `Referer` through `QueryEscape` into an `original-referer` cookie

### Root cause and exposure

On challenge issuance, `Server.issueChallenge` stores the raw `Referer` header in
`Challenge.Metadata`:

```go
// lib/anubis.go:213-218
Metadata: map[string]string{
	"User-Agent": r.Header.Get("User-Agent"),
	"X-Real-IP":  r.Header.Get("X-Real-IP"),
	"Referer":    r.Header.Get("Referer"),
},
```

After a challenge has been validated and the auth JWT cookie is set,
`Server.PassChallenge` emits a second cookie whose value is the URL-escaped
copy of that stored `Referer`:

```go
// lib/anubis.go:785-792
if origReferer := chall.Metadata["Referer"]; origReferer != "" {
	s.SetCookie(w, CookieOpts{
		Path:   cookiePath,
		Host:   r.Host,
		Name:   anubis.OriginalRefererCookieName,
		Value:  url.QueryEscape(origReferer),
		Expiry: 1 * time.Minute,
	})
}
```

`Server.SetCookie` passes that string straight to `http.SetCookie` without a
length check:

```go
// lib/http.go:158-172
http.SetCookie(w, &http.Cookie{
	Name:        s.cookieName(name),
	Value:       cookieOpts.Value,
	MaxAge:      int(cookieOpts.Expiry.Seconds()),
	Expires:     time.Now().Add(cookieOpts.Expiry),
	// ...
})
```

This cookie emission is **not** gated by `PreserveRefererQueryParam`; it runs
for every successfully validated challenge whenever the original request had a
non-empty `Referer` header. `url.QueryEscape` leaves only `A-Z a-z 0-9 - _ . ~`
unencoded and turns bytes such as `!`, `/`, `:`, `?`, `&`, and `=` into three
bytes (`%21`, `%2F`, ...); bytes outside ASCII expand in the same 3-byte form.
Therefore a normal URL-shaped `Referer` consisting mostly of characters that
need escaping expands up to 3×. Go's HTTP server bounds request headers at
about 1 MiB (`MaxHeaderBytes` plus its small read slop), so a single
unauthenticated `Referer` can become a ~3 MiB `Set-Cookie` value.

The server-side cost is in `url.QueryEscape`, in constructing the `http.Cookie`
string, and in writing the multi-megabyte response header. The client-side
value is never validated for cookie size by the Go server, and a browser will
silently drop such a cookie, but the response is still generated and sent.

### Measured results

The test used the zero-difficulty `fast` policy
(`lib/testdata/zero_difficulty.yaml`) so the challenge can be passed with a
single SHA-256 evaluation. The flow is:

1. `GET /` with `User-Agent: Mozilla/5.0 audit` and
   `Referer: http://ref.example/` followed by `N` `!` bytes.
2. Read the verification cookie / challenge record, compute the zero-difficulty
   `fast` response, and send `GET .../pass-challenge?id=...&nonce=0&response=...&elapsedTime=420&redir=/`
   with the verification cookie.

The raw baseline test discards the response header without parsing it on the
client side, so the allocation and timing numbers are server-side:

```text
refererLen=0      passResponseBytes=610       dt=1.107ms  totalAlloc=0.3MB
refererLen=10019  passResponseBytes=30746     dt=1.491ms  totalAlloc=0.3MB
refererLen=900019 passResponseBytes=2700746   dt=44.574ms totalAlloc=10.6MB
```

A second raw run of the 900 KB case measured ~53.1 ms / ~10.6 MB server
allocations; the `Set-Cookie` for `techaro.lol-anubis-original-referer` was
2,700,122 bytes long and the total `Set-Cookie` header bytes were 2,700,542.
The response body was 24 bytes (a 302 redirect). Compared with a no-`Referer`
pass-challenge request (~1.1 ms, ~0.3 MB), the 900 KB `Referer` adds ~45 ms
CPU, ~10.3 MB allocations, and ~2.7 MB of response headers.

The separate end-to-end test through `http.Client` confirmed the browser-visible
effect: the `pass-challenge` response carries the ~2.7 MB
`Set-Cookie: techaro.lol-anubis-original-referer=...` header alongside the
auth cookie.

### Preconditions and distinctness

* The attacker needs a policy rule that issues a challenge. The shipped
  `data/botPolicies.yaml` has challenge rules; the PoC uses a `fast`
  difficulty-0 threshold. Even a moderate `fast` difficulty is cheap to solve.
* The initial request only needs an ordinary `GET` with a large `Referer`
  header that fits Go's default ~1 MiB header budget. The attacker controls
  its own `Referer`, so a normal browser is not required.
* The attacker must pass the challenge once per issued challenge (the
  challenge is marked spent). That requires one small `pass-challenge` request;
  no login, account, or valid auth cookie is required.
* This is distinct from [anubis-additional-findings-3.md](anubis-additional-findings-3.md),
  which covers the 1 MiB `Referer`/`User-Agent`/`X-Real-IP` values being stored
  in the 30-minute challenge record. Here the issue is the *post-validation
  reflection* of the stored `Referer` into a `Set-Cookie` response header after
  `url.QueryEscape` expands it up to 3×, with no size bound.
* It is distinct from [anubis-additional-findings-9.md](anubis-additional-findings-9.md),
  which covers the *pre-validation* `metarefresh` challenge page echoing the
  original request URL (`r.URL.String()` → `redir` → `QueryEscape` → HTML/`Refresh`
  header). Here the untrusted input is the `Referer` request header and the
  amplified sink is the `original-referer` `Set-Cookie` response header on
  `pass-challenge`.
* It is also distinct from [anubis-dependency-findings-9.md](anubis-dependency-findings-9.md)
  (invalid `X-Real-IP` → `makeCode` 500 page) and the OpenGraph findings.

### Remediation

1. **Do not echo the full `Referer` in a cookie.** Store only the derived
   attribution value (for example the external host or a fixed-size opaque
   token) and enforce a small length cap before calling `SetCookie`. For example,
   truncate/reject a `Referer` above a few KiB during challenge issuance, or
   never emit the `original-referer` cookie when its escaped value would exceed
   the cookie size limit.
2. **Avoid `QueryEscape` amplification on untrusted headers.** Parse the
   `Referer` into a URL, keep only the origin/host (or well-known search-engine
   classification) needed for attribution, and bound the result. Do not carry
   the full raw header through `url.QueryEscape`.
3. **Enforce a global header/body size policy.** Add a fixed maximum for the
   `Referer`, `User-Agent`, and other headers captured into challenge metadata;
   this also mitigates the related metadata-store finding.
4. **Regression test.** Add an end-to-end test that issues a challenge with a
   ~900 KB `Referer`, passes the challenge, and asserts that the
   `original-referer` `Set-Cookie` (and total response header bytes) stays below
   a small fixed bound.
