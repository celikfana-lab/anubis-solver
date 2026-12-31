# Anubis v1.29.1: Additional Findings 16 (unsigned `original-referer` cookie lets `pass-challenge` CSRF overwrite `Referer` and bypass upstream Referer-based CSRF checks)

Companion to:

* [anubis-additional-findings-3.md](anubis-additional-findings-3.md) (`pass-challenge` GET mutates cookies without CSRF binding; test cookie is presence-only; challenge metadata is unbounded)
* [anubis-additional-findings-10.md](anubis-additional-findings-10.md) (`Referer` → `QueryEscape` → oversized `original-referer` `Set-Cookie`)
* [anubis-additional-findings-15.md](anubis-additional-findings-15.md) (`--preserve-referer-query-param` amplification)
* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md) (challenge metadata is not bound to the redeeming request)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` with Go 1.27.5. The target
checkout at `/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left
untouched.

Audit test added under `/tmp/opencode/anubis-audit/lib/`:

* `audit_referer_spoof_test.go` — end-to-end challenge-page → victim
  `pass-challenge` → `/sensitive` flow, plus a direct-cookie request.

```sh
cd /tmp/opencode/anubis-audit
# build artifacts are gitignored and absent from the source checkout
printf '// audit stub\n' > lib/challenge/preact/static/app.js
mkdir -p web/static/wasm/simd128
for f in argon2id hashx sha256; do printf '\x00asm\x01\x00\x00\x00' > web/static/wasm/simd128/$f.wasm; done
go test ./lib -run TestAuditOriginalRefererCookieCSRFChain -v -count=1
```

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | `PassChallenge` stores the attacker-chosen challenge `Referer` in the unsigned `techaro.lol-anubis-original-referer-*` cookie. On the next authenticated request, `restoreOriginalReferer` trusts the cookie by name alone and executes `r.Header.Set("Referer", decodedValue)` before proxying upstream. An attacker can issue a challenge with `Referer: https://trusted.example/...`, leave it unspent with a known answer, then induce a victim browser that holds Anubis' test cookie to navigate top-level to `pass-challenge`: the victim receives the attacker's `Referer` cookie, is redirected 302 to a chosen local path, and the upstream receives the attacker's `Referer` instead of the browser's cross-site `Referer`. In the verified run the backend received `https://trusted.example/account/settings` on `/sensitive` even though the browser's `Referer` on both requests was `https://attacker.example/...`. A directly planted cookie also yielded `https://trusted.example/forged-directly`. | Medium/Low (upstream Referer-based CSRF/hotlink/origin defense bypass; requires a cookie-gated target rule and an upstream that trusts `Referer`) | A policy rule issues a CHALLENGE for the target path and the attacker can solve a challenge for that rule (default policy does this for browser UAs; verified with `lib/testdata/zero_difficulty.yaml`). The victim holds Anubis' test cookie for the target host/partition (30-minute lifetime after any challenge issuance) and can be made to navigate top-level to the crafted `pass-challenge` URL. The redirected target must be a cookie-gated CHALLENGE rule (ALLOW rules return before `restoreOriginalReferer`). For the direct-cookie variant, an actor able to plant a cookie for the target host (for example a sibling subdomain when `--cookie-domain` is shared, or a longer-path cookie) can spoof `Referer` on any authenticated cookie-gated request. |

## Finding 1 (Medium/Low): the one-shot `original-referer` cookie is neither signed nor bound, and overwrites `Referer` before proxying

### Root cause and vulnerable path

`PassChallenge` copies the original challenge request's `Referer` into the
challenge metadata, then after a successful pass writes that value into a
normal client-side cookie:

```go
// lib/anubis.go:784-792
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

The value is only URL-escaped, not signed or associated with the issued JWT,
the challenge ID, or the redirect destination. On the next request with a
valid auth JWT for the current rule, `maybeReverseProxy` calls
`restoreOriginalReferer`:

```go
// lib/anubis.go:425, 431-446
s.restoreOriginalReferer(w, r, cookiePath)

func (s *Server) restoreOriginalReferer(w http.ResponseWriter, r *http.Request, cookiePath string) {
    ckie, err := s.getCookie(r, anubis.OriginalRefererCookieName)
    if err != nil || ckie.Value == "" {
        return
    }

    s.ClearCookie(w, CookieOpts{Name: anubis.OriginalRefererCookieName, Path: cookiePath, Host: r.Host})

    if referer, err := url.QueryUnescape(ckie.Value); err == nil {
        r.Header.Set("Referer", referer)
    }
}
```

The comment at `lib/anubis.go:431-434` says the cookie "only survives the
single redirect from PassChallenge back to the original URL", but that is
only a convention about what the browser will send. The server does not
verify any binding to the redirect, and the browser will send the cookie on
any matching request. `getCookie` simply calls `r.Cookie(name)` after adding
the deterministic settings suffix (`lib/http.go:132-134`); the suffix is not
a secret (it is derivable from the cookie settings and can be observed from an
unauthenticated `Set-Cookie` on the challenge page).

`issueChallenge` records the `Referer` supplied on the challenge-issuing
request (`lib/anubis.go:207-220`, `Metadata` at 215-219), so the value written
by `PassChallenge` is attacker-controlled. Combined with the existing `pass-challenge` CSRF
behavior (Additional Findings 3 Finding 6), the attacker does not need to
plant a cookie directly:

1. The attacker requests the protected path with a chosen `Referer:
   https://trusted.example/account/settings`, parses the challenge page, and
   computes a valid solution without redeeming it. The challenge metadata now
   contains the trusted-looking `Referer`.
2. The victim's browser has Anubis' test cookie for the target host (for
   example because it recently visited a challenge-protected page). The
   attacker sends the victim to a top-level navigation of
   `/.within.website/x/cmd/anubis/api/pass-challenge?id=<attacker ID>&response=<solution>&nonce=0&elapsedTime=0&redir=/sensitive`.
3. `PassChallenge` checks only that the test cookie is present, validates the
   attacker's challenge, signs an auth JWT for the victim's current target
   rule, writes the attacker-controlled `Referer` into the
   `original-referer` cookie, and returns `302 Location: /sensitive`.
4. The victim follows the same-site redirect. `maybeReverseProxy` validates
   the auth JWT, then `restoreOriginalReferer` replaces the browser's
   cross-site `Referer` with the attacker-chosen value and forwards the
   request upstream.

### Verified proof of concept

The temporary Go test constructs a `Server` with the always-CHALLENGE
`lib/testdata/zero_difficulty.yaml` policy and a recording `Next` handler. It
uses two `http.Client`s with cookie jars over `httptest`:

* **Attacker client:** `GET /sensitive` with `User-Agent: Mozilla/5.0
  victim-compatible` and `Referer: https://trusted.example/account/settings`.
  The challenge page's `anubis_challenge` JSON reports `method=fast`,
  `rule=fast difficulty=0`; the test computes `response = sha256(randomData +
  "0")` and does not call `pass-challenge`.
* **Victim client:** first `GET /some-page` (simulating a recent visit that
  leaves Anubis' test cookie in the jar), then a top-level request to
  `pass-challenge` with the attacker's ID/response/nonce/`redir=/sensitive`
  and `Referer: https://attacker.example/csrf-page`. Finally the victim
  follows the `302` to `/sensitive`.

Observed output:

```text
attacker challenge id=01a2b8c1-f59d-7ca4-b95a-9e19ea8b4426 algorithm=fast difficulty=0
victim pre-visit status=200 cookies@server=[techaro.lol-anubis-cookie-verification-b9486bd5=...; Path=/; Max-Age=1800]
pass-challenge status=302 location="/sensitive"
pass-challenge Set-Cookie name=techaro.lol-anubis-original-referer-b9486bd5 valueLen=50 maxAge=60
sensitive status=200 body="backend-ok"
sensitive Set-Cookie name=techaro.lol-anubis-original-referer-b9486bd5 value="" maxAge=-1
backend saw path="/sensitive" Referer="https://trusted.example/account/settings"
```

The browser sent `Referer: https://attacker.example/csrf-page` on the
victim's requests, yet the upstream saw
`https://trusted.example/account/settings`. The test then planted the same
cookie name directly in the victim jar with value
`url.QueryEscape("https://trusted.example/forged-directly")` and repeated the
authenticated `GET /sensitive`:

```text
direct-cookie backend Referer="https://trusted.example/forged-directly" status=200
```

This confirms that the server trusts any client cookie with the expected name,
not just one emitted by `PassChallenge`.

### Impact

Any site or application behind Anubis that uses the `Referer` header for a
security decision is given the wrong value under attacker control:

* **Referer-only CSRF defenses:** legacy applications that accept a
  state-changing `GET` when `Referer` starts with the site origin (or with an
  allow-listed internal URL) can be made to see an attacker-chosen same-origin
  `Referer` instead of the attacker's cross-site origin. This defeats the
  browser-enforced part of a Referer check on those requests.
* **Hotlink / origin allow-listing:** endpoints that authorize image, file,
  or embed access based only on `Referer` accept the forged value.
* **Persistent spoofing with a directly planted cookie:** the cookie is not
  tied to a challenge or to the pass-challenge redirect. A browser cookie
  with a longer `Path` (for example `/sensitive`) is sent before Anubis'
  path-`/` cookie, and `ClearCookie` with the `/` path does not remove it. A
  sibling subdomain under a shared `--cookie-domain` can set such a cookie;
  the resulting `Referer` override then repeats for every authenticated
  request on that path rather than being one-shot.

The effect is limited to requests that reach `restoreOriginalReferer` after a
valid auth JWT and matching policy rule. Explicit `ALLOW` rules return from
`checkRules` before the helper runs, and `DENY` rules never reach the proxy.
Upstreams that validate `Origin`, CSRF tokens, or signed requests are not
affected by the misattribution itself.

### Preconditions and caveats

* **Victim test cookie:** the `pass-challenge` chain requires the victim to
  have Anubis' `*-cookie-verification-*` cookie. That cookie is set whenever a
  challenge is issued and lasts 30 minutes; a victim who recently visited a
  protected page has it. The endpoint checks only that the cookie is present,
  not that it matches the challenge ID, which is the existing presence-only
  issue in Additional Findings 3 and the companion documents.
* **Cookie partitioning:** the test sets `CookieSecure=false` and
  `CookiePartitioned=false` so that `httptest`'s HTTP client jar exercises the
  flow. Under the shipped defaults (`--cookie-secure=true`,
  `--cookie-partitioned=true`, `--cookie-same-site=None`), the browser flow
  still uses top-level navigations to the target host: the test cookie and
  the two cookies set by `pass-challenge` are in the target's top-level
  partition, and the same-site `302` to `/sensitive` sends them.
* **Rule compatibility:** the stored challenge was issued for the attacker's
  target request and the victim redeems it for the target path. Under the
  default policy without GeoIP, a browser-like User-Agent yields the same
  weight threshold rule for both clients. Deployments whose rule depends on
  client attributes (GeoIP, custom ASN headers, per-client rules) may require
  the attacker to produce a challenge for the rule that will be evaluated for
  the victim; the existing challenge-policy-binding finding describes how
  challenge methods can be transferred when rules differ.
* **State-changing method:** the `pass-challenge` redirect is a `302`, so the
  victim's follow-up request is a `GET`. The direct-cookie variant can affect
  other methods if the attacker can plant the cookie, but the no-subdomain
  chain is most relevant to GET actions that rely on `Referer`.
* **Distinct from Additional Findings 3 Finding 6:** that finding covers the
  `pass-challenge` GET clearing/replacing the auth cookie and installing a
  valid auth cookie in the victim browser. The additional consequence here is
  that the same unauthenticated endpoint writes a second, unsigned cookie
  whose value is later promoted to the proxied `Referer` header, defeating an
  upstream boundary that ordinary cross-site browser requests cannot cross.
* **Distinct from Additional Findings 10 and 15:** those cover response-size
  amplification of the same `Referer` value (`Set-Cookie`/attribution URL).
  This finding is a logic/integrity issue: the server trusts an unauthenticated
  cookie to rewrite a request header. The size-limit remediation from those
  findings does not fix the spoofing.

### Remediation

1. **Do not derive a security-sensitive request header from an unsigned
   client cookie.** The simplest fix is to stop restoring `Referer` from a
   client-supplied cookie. If analytics attribution must be preserved, pass
   the parsed origin through the existing opt-in attribution query parameter
   (with the size bounds from Additional Findings 15) rather than changing
   the upstream `Referer` header.
2. **If header restoration is required, authenticate and bind it.** Set a
   signed (HMAC or AEAD) one-shot value containing at least the challenge ID,
   redirect path, expiry, and `Referer`, or store the value server-side under
   a random opaque nonce and consume it atomically on the first authenticated
   request. Verify the signature/binding and the redirect destination before
   `r.Header.Set("Referer", ...)`; reject any unsigned or mismatched cookie.
3. **Use a host-only, one-shot cookie with a scoped path.** Do not honor a
   cookie whose name/path/domain does not match the server-issued state, and
   remove the server-side record when consumed. At minimum, reject cookies
   larger than a small bound and URL-parse the decoded value to an allowed
   `http`/`https` URL before forwarding it.
4. **Regression test.** Redeem a challenge issued with an attacker-chosen
   `Referer` from a victim session whose browser sent a different `Referer`;
   assert that the upstream does not receive the attacker-chosen value unless
   the request is the immediate, server-authenticated redirect with a signed
   one-shot cookie. Also send a directly planted `original-referer` cookie and
   assert that it is ignored.
