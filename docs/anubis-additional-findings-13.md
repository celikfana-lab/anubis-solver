# Anubis v1.29.1: Additional Findings 13 (`pass-challenge` missing-cookie retry amplifies a raw `redir` through `http.Redirect` to ~6× response and ~55× allocations)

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
* [anubis-additional-findings-10.md](anubis-additional-findings-10.md)
* [anubis-additional-findings-11.md](anubis-additional-findings-11.md)
* [anubis-additional-findings-12.md](anubis-additional-findings-12.md)
* [anubis-dependency-findings.md](anubis-dependency-findings.md)
* [anubis-dependency-findings-2.md](anubis-dependency-findings-2.md)
* [anubis-dependency-findings-3.md](anubis-dependency-findings-3.md)
* [anubis-dependency-findings-4.md](anubis-dependency-findings-4.md)
* [anubis-dependency-findings-5.md](anubis-dependency-findings-5.md)
* [anubis-dependency-findings-6.md](anubis-dependency-findings-6.md)
* [anubis-dependency-findings-7.md](anubis-dependency-findings-7.md)
* [anubis-dependency-findings-8.md](anubis-dependency-findings-8.md)
* [anubis-dependency-findings-9.md](anubis-dependency-findings-9.md)
* [anubis-dependency-findings-10.md](anubis-dependency-findings-10.md)
* [anubis-dependency-findings-11.md](anubis-dependency-findings-11.md)
* [anubis-dependency-findings-12.md](anubis-dependency-findings-12.md)
* [anubis-dependency-findings-13.md](anubis-dependency-findings-13.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` with temporary Go test
`lib/audit_retry_redirect_test.go`; the target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | The verification-cookie retry branch in `Server.PassChallenge` passes the unbounded, attacker-supplied `redir` form value directly to Go's `http.Redirect(w, r, redir, http.StatusFound)`. A relative `redir` beginning with `/` is accepted without a length cap, and raw `<` / `'` characters in the query value survive `validateRedirect`. For a GET request, `http.Redirect` emits `redir` once in `Location` (1×) and once in an HTML anchor body through `htmlEscape` (`'` becomes `&#39;`, 5×), producing up to a **6× response amplification**. In the shipped default policy, a 900,204-byte request with a 900,000-character `redir` path returns **5,400,025 bytes** (`Location` 900,001 + body 4,500,024), allocates **~49.45 MB**, and takes **~89–100 ms** while requiring no challenge solution and no `--public-url` or subrequest mode. | Low (unauthenticated default-configuration response/CPU/memory amplification; ~6× response bytes and ~55× allocations relative to the request, repeatable with one live challenge ID) | A policy rule returns CHALLENGE for the request to `/.within.website/x/cmd/anubis/api/pass-challenge` (the shipped default policy does for a browser-like `User-Agent`). The attacker obtains one live unspent challenge ID from a normal challenge page, omits the verification cookie, and keeps `redir` within Go's default ~1 MiB request-header limit. The retry record is keyed by IP and `User-Agent`; varying `User-Agent` while preserving any policy-matching token resets it, and `X-Real-IP` can also be varied when trusted. |

## Finding 1 (Low): raw `redir` reaches Go `http.Redirect` in the missing-test-cookie retry path

### Root cause and vulnerable code

`Server.PassChallenge` begins by parsing the form/query and validating the
attacker-controlled `redir` value:

```go
// lib/anubis.go:616-632 (abridged)
func (s *Server) PassChallenge(w http.ResponseWriter, r *http.Request) {
	if !prepareChallengeForm(w, r) {
		return
	}
	defer cleanupChallengeForm(r)
	...
	redir := r.FormValue("redir")
	redirURL, err := s.validateRedirect(redir)
	if err == nil && (redir == "" || (redirURL.Scheme == "" && !strings.HasPrefix(redir, "/"))) {
		err = ErrInvalidRedirect
	}
	if err != nil {
		s.rejectRedirect(w, r, err)
		return
	}
```

`prepareChallengeForm` limits only the **request body** to 64 KiB
(`http.MaxBytesReader(w, r.Body, 64<<10)`); a GET query value is bounded only
by the HTTP server's request-line/header budget, roughly 1 MiB by default.

`validateRedirect` rejects control characters, backslashes, opaque URLs, and
non-HTTP(S) absolute schemes, but it imposes no length limit and leaves
ordinary HTML-sensitive ASCII characters such as `'`, `<`, and `>` in a
relative path unchanged:

```go
// lib/http.go:65-97 (abridged)
func (s *Server) validateRedirect(redir string) (*url.URL, error) {
	if strings.HasPrefix(redir, " ") || strings.ContainsAny(redir, "\\") {
		return nil, ErrInvalidRedirect
	}
	for _, c := range redir {
		if c < 0x20 || c == 0x7f {
			return nil, ErrInvalidRedirect
		}
	}
	u, err := url.Parse(redir)
	...
	switch u.Scheme {
	case "":
		if u.Host != "" || strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.Path, "\\") {
			return nil, ErrInvalidRedirect
		}
	case "http", "https":
		if u.Hostname() == "" {
			return nil, ErrInvalidRedirect
		}
	default:
		return nil, ErrInvalidRedirect
	}
	...
	return u, nil
}
```

When the verification/test cookie is missing, `PassChallenge` enters the
new retry branch:

```go
// lib/anubis.go:640-654 (abridged)
if _, err := s.getCookie(r, anubis.TestCookieName); errors.Is(err, http.ErrNoCookie) {
	s.ClearCookie(w, CookieOpts{Path: cookiePath, Host: r.Host})
	s.ClearCookie(w, CookieOpts{Name: anubis.TestCookieName, Host: r.Host})
	if s.shouldRetryMissingTestCookie(r) {
		lg.DebugContext(r.Context(), "verification cookie missing, retrying with a fresh challenge")
		http.Redirect(w, r, redir, http.StatusFound)
		return
	}
	...
}
```

The retry gate requires only that `id` refers to a live, unspent challenge and
that a per-client retry marker has not yet been set:

```go
// lib/anubis.go:168-186 (abridged)
func (s *Server) shouldRetryMissingTestCookie(r *http.Request) bool {
	chall, err := s.getChallenge(r)
	if err != nil || chall.Spent {
		return false
	}

	key := "cookie-retry:" + internal.SHA256sum(r.Header.Get("X-Real-IP")+":"+r.Header.Get("User-Agent"))
	if _, err := s.store.Get(r.Context(), key); err == nil {
		return false
	}

	// Same lifetime as an issued challenge.
	return s.store.Set(r.Context(), key, []byte("1"), 30*time.Minute) == nil
}
```

Crucially, this branch runs **before** `s.check(r, lg)` and before challenge
validation, and the stored challenge is not bound to the `User-Agent` or IP
used when it was issued. One challenge ID obtained from a normal challenge
page therefore remains usable for every request that varies the retry-key
inputs (for example by appending a unique suffix while keeping the
policy-matching browser token). No proof of work or other challenge solution
is required.

Go's `http.Redirect` (Go 1.27.5 baseline, `net/http/server.go:2443-2510`)
serializes the same URL twice for a GET without a pre-set `Content-Type`:

```go
h.Set("Location", hexEscapeNonASCII(url))
...
if !hadCT && r.Method == "GET" {
	body := "<a href=\"" + htmlEscape(url) + "\">" + StatusText(code) + "</a>.\n"
	fmt.Fprintln(w, body)
}
```

`hexEscapeNonASCII` leaves ASCII bytes unchanged, so `Location` carries `redir`
at 1×. The HTML body runs `htmlEscape`, whose Go replacer maps `'` to `&#39;`
(5×), `"` to `&#34;` (5×), `&` to `&amp;` (5×), and `<`/`>` to `&lt;`/`&gt;`
(4×). A path of apostrophes therefore yields 1× in `Location` plus 5× in the
body: a 6× total response, with a similarly large allocation cost.

### Reproduction

In the isolated copy, the temporary test starts Anubis with the shipped
`data/botPolicies.yaml` policy (`difficulty=4`, otherwise default options) and
sends a raw HTTP/1.1 request over TCP so the request target can contain raw
apostrophes:

1. Issue one challenge with a browser-like `User-Agent`:

   ```http
   GET / HTTP/1.1
   Host: 127.0.0.1:<port>
   User-Agent: Mozilla/5.0 retry-audit
   ```

   Extract the `techaro.lol-anubis-cookie-verification` cookie value; it is the
   36-byte challenge ID. Do not send that cookie on the next request.

2. Send a GET to `pass-challenge` with no `Cookie` header, the live challenge
   `id`, and an unencoded `redir` path containing repeated apostrophes or
   `<` characters:

   ```http
   GET /.within.website/x/cmd/anubis/api/pass-challenge?redir=/''''...&id=<live-id> HTTP/1.1
   Host: 127.0.0.1:<port>
   User-Agent: Mozilla/5.0 audit-apos-900k-default
   Connection: close
   ```

   The shipped policy requires a usable client address; the test wraps the
   server with `internal.RemoteXRealIP(true, "tcp", srv)` so `X-Real-IP` is set,
   matching a normal proxy deployment or `--use-remote-address`.

   `validateRedirect` accepts `/` plus 900,000 apostrophes, the missing-cookie
   branch finds the live challenge and sets a fresh `cookie-retry:` key for the
   new `User-Agent`, and `http.Redirect` returns `302 Found`.

3. Reuse the same `id` with a different `User-Agent` suffix to issue another
   retry; sending the same `User-Agent` twice correctly stops retrying after
   the first request (`302` then `500` cookies-disabled error), but the
   attacker can vary the suffix or `X-Real-IP` for each request.

Measured over the raw TCP connection, with `runtime.MemStats.TotalAlloc`
delta around each request after `runtime.GC()`:

```text
# Shipped data/botPolicies.yaml, no --public-url, no subrequest mode
# request bytes = full request line + headers; body = HTML anchor body
lt-900k-default    status=302 req=900202 loc=900001 body=3600024 totalResp=4500025 ratio=5.00 dt=76.59ms  alloc=43.34MB
apos-900k-default  status=302 req=900204 loc=900001 body=4500024 totalResp=5400025 ratio=6.00 dt=88.56ms  alloc=49.45MB

# testdata/zero_difficulty.yaml
baseline (redir=/) status=302 req=176 loc=1 body=24 totalResp=25 dt=0.53ms alloc=0.10MB
lt-100k           status=302 req=100179 loc=100001 body=400024 totalResp=500025 ratio=4.99 dt=9.40ms  alloc=4.61MB
lt-900k           status=302 req=900179 loc=900001 body=3600024 totalResp=4500025 ratio=5.00 dt=76.11ms alloc=43.32MB
apos-900k         status=302 req=900181 loc=900001 body=4500024 totalResp=5400025 ratio=6.00 dt=99.88ms alloc=49.45MB

# Same id and same User-Agent twice with redir=/<<<... (1000 '<')
repeat1 status=302 loc=1001 body=4024 req=1178 dt=0.68ms
repeat2 status=500 loc=0    body=2391 req=1178 dt=0.73ms
```

For the 900,000-apostrophe case, `4,500,024 = 5 × 900,000 + 24` bytes of body
and `900,001` bytes of `Location`; total response is 5,400,025 bytes from a
900,204-byte request, exactly ~6×. Allocations are ~49.45 MB, about 55× the
request size, and the request consumes ~89–100 ms of wall/CPU time with a
single retry-gate record write.

### Preconditions and caveats

* The attacker needs a policy rule that returns CHALLENGE for `pass-challenge`
  (or at least for the challenge issuance path, since the live challenge is
  needed for `shouldRetryMissingTestCookie`). The shipped default policy
  returns a challenge for a browser-like `User-Agent` on `/`, and our default
  policy test obtained the ID with one `GET /`.
* No challenge solution is required: the missing-cookie retry returns before
  `s.check`, challenge hydration, algorithm validation, or spending. The
  challenge remains unspent, so the same ID can be reused.
* The one-retry-per-client marker is computed from
  `SHA256(X-Real-IP + ":" + User-Agent)`, not from the challenge ID. Varying
  `User-Agent` resets it while keeping the `Mozilla` token required by the
  default policy; deployments behind a proxy that sets `X-Real-IP` still allow
  User-Agent variation. An attacker can issue new challenge IDs as needed.
* `redir` is supplied in the query string, so the raw request target must stay
  within Go's default ~1 MiB request-line/header limit. A reverse proxy with a
  smaller URI/request-line limit reduces the achievable size; a proxy that
  rewrites or truncates long request targets also mitigates the maximum.
* `--public-url` and auth-subrequest mode are not required; this uses the
  ordinary challenge/pass-challenge flow in reverse-proxy mode. No attacker
  headers beyond the request line and normal `User-Agent`/Host are needed.
* The HTML body is generated by Go's `http.Redirect` only for GET/HEAD-style
  requests without a pre-existing `Content-Type`; the PoC uses GET and no
  request body.

### Distinctness from earlier findings

* [anubis-additional-findings-11.md](anubis-additional-findings-11.md) covers
  the auth-subrequest `/check` redirect in `constructRedirectURL`, which
  requires `--public-url` and amplifies client-controlled
  `X-Forwarded-Uri`/`X-Forwarded-Host` through `url.QueryEscape` before
  `http.Redirect`. This finding uses the ordinary `pass-challenge` endpoint,
  needs no `--public-url`, no `X-Forwarded-*` headers, and no subrequest mode;
  the attacker input is the `redir` query field and the expansion comes from
  Go `http.Redirect`'s HTML body escaping after `validateRedirect`. Both share
  the general `http.Redirect` double-serialization sink, but the reachable
  branch, inputs, and preconditions are different; a fix should address both
  callers (and ideally the shared unbounded URL handling).
* [anubis-additional-findings-10.md](anubis-additional-findings-10.md) reflects
  a stored `Referer` into the `original-referer` `Set-Cookie` only after a
  successful challenge solve. Here no challenge is solved and the response is a
  `302` from the new missing-test-cookie retry branch before validation.
* [anubis-dependency-findings-13.md](anubis-dependency-findings-13.md) covers
  `templ.JSONScript` expansion of challenge metadata inside the challenge HTML
  page. This finding is an HTTP redirect response from `pass-challenge` and
  reflects `redir`, not stored metadata.
* [anubis-dependency-findings-9.md](anubis-dependency-findings-9.md) covers
  `makeCode` expansion of an invalid `X-Real-IP` in a 500 error page. The sink
  here is `http.Redirect`'s `htmlEscape` body, and the response is a 302 with
  no error page or `makeCode`.
* [anubis-additional-findings-9.md](anubis-additional-findings-9.md) covers
  `metarefresh` double-encoding the request URL into a challenge page/`Refresh`
  header. This finding does not render a challenge page.
* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
  concerns cross-rule challenge method/extension confusion. This finding does
  not mint or redeem a clearance token and does not depend on rule binding; it
  abuses the pre-validation retry redirect and leaves the challenge unspent.

### Remediation

1. **Cap and normalize `redir` before any redirect.** Enforce a small maximum
   length (for example 2–8 KiB, or whatever the product’s legitimate post-login
   URLs require) in `validateRedirect` and/or before calling `http.Redirect`,
   and reject or clean characters that require large HTML escaping. Apply the
   same bounded helper to both `PassChallenge` and `constructRedirectURL`.
2. **Do not emit an HTML body for redirects driven by attacker-sized input.**
   Go’s `http.Redirect` skips the HTML anchor when a `Content-Type` header is
   already present; better, introduce a small redirect helper that writes only
   a bounded `Location` header and status (with no reflected body), or use
   `http.Redirect` only after the length cap so both `Location` and body are
   small.
3. **Avoid reflecting the raw `redir` value in the missing-cookie retry.** The
   retry path can redirect to a normalized URL or use a server-generated
   challenge URL instead of echoing the raw form value. If the original target
   must be preserved, store it server-side or bound it to a fixed-size opaque
   token rather than reflecting arbitrarily long caller input.
4. **Add regression coverage.** Test a `pass-challenge` request with a large
   `redir` containing `'` and `<`, with a live unspent ID and no verification
   cookie, and assert that the response remains bounded after the fix.
   Cover both the missing-cookie retry branch and `/check` redirect with the
   same oversized-URL test to prevent regressions in either caller.
