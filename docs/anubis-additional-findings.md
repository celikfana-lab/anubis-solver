# Anubis v1.29.1: Additional Findings

Companion to [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md).
Target: `TecharoHQ/anubis` `v1.29.1` (commit `1b50fc19`). All findings below
were reviewed against the local checkout and the policy-level proof-of-concepts
were executed with temporary Go tests (removed afterwards; working tree left
clean).

---

## Finding A (High): Subrequest-mode policy bypass by spoofing `X-Original-Uri`

### Summary

In subrequest authentication mode (the mode where `TARGET` is empty/space and
Anubis is used behind nginx `auth_request`, Caddy `forward_auth` or Traefik
`forwardAuth`), the protected request path is read from request headers, not
from `r.URL.Path` (which is the fixed auth-check endpoint
`/.within.website/x/cmd/anubis/api/check`).

The code trusts **`X-Original-Uri` before the proxy-set `X-Forwarded-Uri`** in
three places:

* `lib/policy/checker.go:119` (`PathChecker.Check`)
* `lib/policy/checker.go:195` (`ParsedConfig.ValidateRequestPath`)
* `lib/policy/celchecker.go:79` (CEL `path` variable)

```go
// lib/policy/checker.go:117
if pc.subRequestMode {
    originalUrl := r.Header.Get("X-Original-Uri")
    if originalUrl == "" {
        originalUrl = r.Header.Get("X-Forwarded-Uri")
    }
    if originalUrl != "" {
        ...
        if pc.regexp.MatchString(pathForPolicy(originalUrl)) {
            return true, nil
        }
    }
}
// then only checks r.URL.Path, which in subrequest mode is
// "/.within.website/x/cmd/anubis/api/check", not the protected path
```

`X-Original-Uri` is a client-supplied header in normal proxy configurations:
reverse proxies generally pass unknown request headers through to the auth
endpoint and set only their own `X-Forwarded-Uri`/`X-Forwarded-Method`
headers. Nothing in Anubis strips or rejects a client-supplied
`X-Original-Uri`, and nothing checks that both headers agree.

An attacker can therefore request a protected path such as `/admin/secret`
(which the proxy forwards in `X-Forwarded-Uri`, or which the upstream uses) while
sending `X-Original-Uri: /public/whatever`. Path-based `DENY` rules no longer
match, path-based `ALLOW` rules match, and CEL `path == ...` expressions see the
spoofed path.

### Verified Proof of Concept

Temporary test in `lib/policy` (`go test ./lib/policy -run TestExploitSpoofOriginalUri -v`):

```go
func TestExploitSpoofOriginalUri(t *testing.T) {
	pol, err := ParseConfig(t.Context(), strings.NewReader(`
bots:
- name: admin-deny
  action: DENY
  path_regex: ^/admin
- name: public-allow
  action: ALLOW
  path_regex: .*
`), "test.yaml", 4, "error", true) // subrequest mode = true
	if err != nil {
		t.Fatal(err)
	}

	// Proxy set X-Forwarded-Uri to the real target; client supplied X-Original-Uri.
	r := httptest.NewRequest("GET",
		"http://example.com/.within.website/x/cmd/anubis/api/check", nil)
	r.Header.Set("X-Real-IP", "192.0.2.1")
	r.Header.Set("X-Forwarded-Uri", "/admin/secret")
	r.Header.Set("X-Original-Uri", "/public/hello")

	if err := pol.ValidateRequestPath(r); err != nil {
		t.Fatalf("ValidateRequestPath rejected: %v", err)
	}
	for _, b := range pol.Bots {
		match, err := b.Rules.Check(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("bot=%s action=%s match=%v", b.Name, b.Action, match)
	}
	cel, err := NewCELChecker(
		&config.ExpressionOrList{Expression: `path == "/public/hello"`},
		newTestDNS(t), true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cel.Check(r)
	if err != nil || !got {
		t.Fatalf("CEL path=%v err=%v", got, err)
	}
}
```

Observed output:

```
bot=admin-deny action=DENY match=false
bot=public-allow action=ALLOW match=true
PASS
```

The `DENY` rule for `/admin` is bypassed, the catch-all `ALLOW` rule matches
instead, and CEL `path` evaluates to the attacker-chosen `/public/hello`.

### Impact

Any path-based `DENY` rule, IP/UA/weight rule that only applies to a path, or
path-based `ALLOW`/`CHALLENGE` rule in subrequest mode can be bypassed with a
single attacker-controlled header. This affects the documented nginx,
Caddy and Traefik subrequest-auth deployments whenever the proxy does not
explicitly strip `X-Original-Uri` (the documented Nginx example passes all
client headers through `proxy_pass`; Caddy `forward_auth` and Traefik
`forwardAuth` also forward request headers by default).

Because the fallback default rule is often `ALLOW` for weight `<= 0`
(`minimal-suspicion`), spoofing a harmless path can also let the attacker fall
through to the default allow rule and skip Anubis entirely for a protected path.

### Remediation

* Do not trust a client-supplied `X-Original-Uri`. Prefer a single proxy-owned
  header (for example `X-Forwarded-Uri`) and document that the proxy must
  overwrite/clear it; strip `X-Original-Uri` in the reverse-proxy
  configuration.
* Better: make the trusted header name configurable and require the deployment
  to set it unconditionally; validate that the proxy headers cannot be supplied
  by clients.
* If both `X-Original-Uri` and `X-Forwarded-Uri` are present and parse to
  different paths, reject the request instead of silently choosing one.
* Document `proxy_set_header X-Original-Uri "";` / header filtering for
  Traefik/Caddy, and add regression tests where both headers are present with
  conflicting values.

---

## Finding B (Medium): CEL `userAgent` reads only the first `User-Agent` header

### Summary

Anubis has two different ways to inspect headers in policy rules:

* `HeaderMatchesChecker` (used for `user_agent_regex`, `headers_regex`) matches
  **each** header value and also the comma-joined list.
* The CEL environment exposes `userAgent` via `r.UserAgent()`, which is
  `r.Header.Get("User-Agent")` and returns only the **first** `User-Agent`
  header value. The `headers` map, by contrast, joins all values with `,`.

An HTTP client can send multiple `User-Agent` (or other) header lines. A CEL
rule such as `userAgent.contains("EvilBot")` (or any rule using the `userAgent`
variable) only sees the first line. If the reverse proxy or upstream merges or
uses a different value than Go's first-value lookup, a client can hide or
misrepresent its user agent from Anubis's CEL check.

### Verified Proof of Concept

Temporary test in `lib/policy`:

```go
func TestExploitCELUserAgentFirstHeader(t *testing.T) {
	pol, err := ParseConfig(t.Context(), strings.NewReader(`
bots:
- name: deny-evil
  action: DENY
  expression: userAgent.contains("EvilBot")
`), "test.yaml", 4, "error", false)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://example.com/", nil)
	r.Header.Add("User-Agent", "Mozilla/5.0")
	r.Header.Add("User-Agent", "EvilBot")

	m, err := pol.Bots[0].Rules.Check(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("CEL deny matched=%v", m)
}
```

Observed output: `CEL deny matched=false`.

The same request is matched by `NewUserAgentChecker("EvilBot")` (which checks
all values), so the inconsistency is specific to the CEL `userAgent` variable
(and any custom CEL rule relying on it).

### Impact

Policy evasion against rules written with CEL `userAgent` when the upstream
(or another layer) interprets duplicate `User-Agent` headers differently from
Go's `Header.Get`. This is a header-smuggling class issue; its practical
impact depends on the upstream server/proxy's duplicate-header handling.
Rules using `headers["User-Agent"]` are not affected because that map joins
all values.

### Remediation

* Resolve `userAgent` consistently with `headers` (for example return the
  joined values or match all values), or reject requests with multiple
  `User-Agent` headers.
* Add a test for duplicate `User-Agent` headers across both `userAgent_regex`
  and CEL rules.

---

## Finding C (Configuration risk / Low): Trusted `X-Real-IP` by default

### Details

With the default `--use-remote-address=false`, Anubis trusts the
`X-Real-IP` request header as the client IP:

* `lib/anubis.go:902` (`Server.check`)
* `lib/policy/checker.go:45` (remote-address rules)
* `lib/policy/checker.go:119` / `lib/policy/celchecker.go:68`
* `lib/geoip/checker.go`
* `internal/headers.go:98` (`XForwardedForToXRealIP` only fills it if empty)

Middleware ordering in `cmd/anubis/main.go:531` runs `XForwardedForToXRealIP`
only when `X-Real-IP` is empty, and `RemoteXRealIP` only overwrites it when
`--use-remote-address` is set. If Anubis is reachable directly from clients,
or the fronting proxy does not unconditionally overwrite `X-Real-IP`, a client
can set `X-Real-IP` to a trusted/allowlisted address (or an address in a
low-weight country/ASN) and bypass IP-based rules and GeoIP/ASN rules. The
default `jwt-restriction-header` is `X-Real-IP`, so a client that controls this
header can also satisfy the JWT restriction consistently across requests.

This is deployment-dependent and likely documented as "your proxy must set
X-Real-IP", but it is worth hardening: when `--use-remote-address` is not set,
consider requiring an explicit trusted-proxy configuration or overwriting
`X-Real-IP` from `r.RemoteAddr` whenever the peer is not a configured proxy.

---

## Finding D (Low / hardening): Open Graph tag prefetch reaches protected paths before the challenge is solved

When `OpenGraph.Enabled` is set, `RenderIndex` calls
`OGTags.GetOGTags(r.Context(), r.URL, r.Host)` **before** returning the
challenge page (`lib/http.go:RenderingIndex`). The OG fetcher makes a real
`GET` to the configured target with the client-requested path and query
(`internal/ogtags/ogtags.go:getTarget`) and attacker-controlled
`X-Forwarded-Host` (from `r.Host`), even though the client has not passed the
challenge. Side-effecting GET endpoints behind a `CHALLENGE` rule can therefore
be triggered from Anubis's server context without solving the challenge (the
response body is only parsed for approved OG meta tags, but the request is
still sent). If `og_cache_consider_host` is disabled (default), the cache key
does not include the host either, so responses from one host can be served as
tags for another host with the same target path/query.

Mitigation: fetch OG tags only for safe/idempotent paths or after policy
approval, strip/hardcode forwarding headers on the internal fetch, and include
the host in the cache key when multiple hosts share a target.

---

---

## Finding E (Medium): CEL `query` ignores the original request in subrequest mode

### Summary

In subrequest authentication mode, Anubis already has special handling for the
protected request path: the CEL `path` variable and the path-based checkers
read the original request path from `X-Original-Uri` / `X-Forwarded-Uri`
(because `r.URL.Path` is the fixed auth-check endpoint
`/.within.website/x/cmd/anubis/api/check`).

The CEL `query` variable does **not** do this. It always reads the query of the
auth-check request itself:

```go
// lib/policy/celchecker.go:92
case "query":
	return expressions.URLValues{Values: cr.URL.Query()}, true
```

In nginx `auth_request`, Caddy `forward_auth` and Traefik `forwardAuth`
deployments, the subrequest is sent to the configured fixed check URL (for
example `http://anubis/.within.website/x/cmd/anubis/api/check`) with no query
string. The original request URL, including its query string, is carried in
`X-Forwarded-Uri` (and, problematically, the client-supplied `X-Original-Uri`
from Finding A). As a result, `query` is empty for every such subrequest,
regardless of the query actually sent by the client to the protected service.

### Verified Proof of Concept

Temporary test in `lib/policy`:

```go
func TestExploitSubrequestQueryIgnoresForwardedUri(t *testing.T) {
	checker, err := NewCELChecker(
		&config.ExpressionOrList{Expression: `query.exists(k, k == "danger" && query[k] == "1")`},
		newTestDNS(t), true)
	if err != nil {
		t.Fatal(err)
	}

	r, _ := http.NewRequest("GET",
		"http://example.com/.within.website/x/cmd/anubis/api/check", nil)
	r.Header.Set("X-Forwarded-Uri", "/protected?danger=1")

	got, err := checker.Check(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("subrequest mode query match => %v", got) // false

	r2, _ := http.NewRequest("GET", "http://example.com/protected?danger=1", nil)
	got2, err := checker.Check(r2)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("direct mode query match => %v", got2) // true
}
```

Observed output:

```
subrequest mode query match => false
direct mode query match => true
PASS
```

End-to-end policy test (subrequest mode enabled):

```go
func TestExploitSubrequestQueryPolicyBypass(t *testing.T) {
	pol, err := ParseConfig(t.Context(), strings.NewReader(`
bots:
- name: deny-danger-query
  action: DENY
  expression: >-
    query.exists(k, k == "danger" && query[k] == "1")
- name: allow-everything
  action: ALLOW
  path_regex: .*
`), "test.yaml", 4, "error", true)
	if err != nil {
		t.Fatal(err)
	}

	r := httptest.NewRequest("GET",
		"http://example.com/.within.website/x/cmd/anubis/api/check", nil)
	r.Header.Set("X-Real-IP", "192.0.2.1")
	r.Header.Set("X-Forwarded-Uri", "/protected?danger=1")

	for _, b := range pol.Bots {
		match, err := b.Rules.Check(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("bot=%s action=%s match=%v", b.Name, b.Action, match)
	}
}
```

Observed output:

```
bot=deny-danger-query action=DENY match=false
bot=allow-everything action=ALLOW match=true
PASS
```

The client's real request is `/protected?danger=1`, but the `DENY` rule keyed on
the query does not match and execution falls through to the catch-all `ALLOW`
rule.

### Impact

* Any `DENY` (or stricter `CHALLENGE`/weight) rule that inspects `query` can be
  bypassed in subrequest mode by moving the dangerous parameter into the
  original URL query; the rule sees an empty query.
* Conversely, an `ALLOW` rule that requires a query parameter will not match
  (`go-get` module proxy detection, for example, fails open into the normal
  challenge flow rather than being bypassed).
* Direct reverse-proxy mode is unaffected because the original query is present
  in `r.URL`.

### Remediation

Parse the same trusted original-URI source used for `path` (after fixing
Finding A so that only the proxy-owned header is trusted) and use its
`u.Query()` in subrequest mode:

```go
case "query":
	if cr.subRequestMode {
		if original := originalURI(cr.Request); original != "" {
			if u, err := url.ParseRequestURI(original); err == nil {
				return expressions.URLValues{Values: u.Query()}, true
			}
		}
	}
	return expressions.URLValues{Values: cr.URL.Query()}, true
```

Add regression tests covering `query` in subrequest mode with
`X-Forwarded-Uri` containing a query string.

Related hardening: `method` and `contentLength` are also read directly from the
auth-check request, so they reflect the proxy-generated subrequest (for example
`GET` with length 0) unless the deployment preserves the original values.
`host` depends on whether the proxy forwards the original `Host` header.
`query` is the clearest case because the original URI, including query, is
already carried by the proxy header used for `path`.

---

## Notes / Non-issues Verified

* `validateRedirect` handles scheme/userinfo/control characters/backslashes
  and `RedirectDomains` glob matching without an obvious bypass; the default
  empty `--redirect-domains` is documented as allowing any redirect target.
* Repeated-slash and dot-segment path normalization is handled by
  `ValidateRequestPath` / `pathForPolicy`; raw `%2e%2e` is rejected, but
  double-encoded traversal remains equivalent to upstream double-decoding and
  is not specific to Anubis.
* JWT verification without `WithValidMethods` does not permit HS/EdDSA key
  confusion in `golang-jwt/v5`; EdDSA public keys are a named `[]byte` type and
  fail the HMAC key type assertion.
* Challenge spend is locked per process; multi-replica deployments sharing a
  store can still double-spend a single challenge concurrently, which only
  mints duplicate cookies for the same client/policy rule and has no
  privilege-escalation impact.
