# Anubis v1.29.1: Additional Findings 3 (Metadata DoS, OG Target Path, Policy Matcher Differentials, CSRF)

Companion to:

* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
* [anubis-additional-findings.md](anubis-additional-findings.md)
* [anubis-additional-findings-2.md](anubis-additional-findings-2.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Everything below was checked against an isolated copy of the checkout (`/tmp/anubis-audit`) with temporary Go tests. The target tree was left untouched. Tests that construct `Server` directly do not require the unbuilt frontend placeholder; the policy tests use only `lib/policy` interfaces.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | Challenge metadata is attacker-sized: 1 MiB request headers become 1 MiB store values | High (DoS) | Default memory store; any rule that issues a challenge (the default policy does for a browser UA) |
| 2 | OpenGraph prefetch ignores the configured target URL path and query prefix | Medium (SSRF scope escape) | OpenGraph enabled; target URL has a non-root path/query |
| 3 | `headers_regex` rules that match the empty string also match a missing header | Medium (policy bypass) | Custom ALLOW/DENY rule using an empty-matching header regex such as `^.*$` |
| 4 | CEL `host` is the raw `Host` header, not a normalized hostname | Medium (policy bypass) | Host-based policy rule; upstream accepts alternate Host spellings |
| 5 | CEL `query` drops the entire query on semicolon pairs | Medium/Low (parser differential) | Query-based policy rule; upstream parser accepts `;` as a separator |
| 6 | `pass-challenge` GET clears or replaces the auth cookie without CSRF binding | Medium/Low (logout CSRF / forced clearance) | Victim has an auth cookie; attacker can make the victim navigate to the endpoint |
| 7 | Unix-socket deployments skip X-Forwarded-For sanitization and trust the leftmost public IP | Medium/Low (IP spoofing) | Unix bind; proxy forwards XFF without setting/overwriting X-Real-IP |
| 8 | Pre-minted tokens for ALLOW rules survive later policy tightening | Medium/Low (policy transition) | Admin later changes the same bot name/matcher to CHALLENGE; signing key is persistent |

Each finding below is either new or adds a distinct exploit consequence not described in the three companion documents. Those documents already cover challenge method/extension transfer, subrequest `X-Original-Uri` spoofing and path fallback, strip-base-prefix, CEL duplicate-value joining, one-arg `verifyFCrDNS`, threshold hashing races, CEL `userAgent` first-value behavior, X-Real-IP trust, pre-auth OG GET, CEL subrequest `query`, and the test-cookie presence-only issue.

---

## Finding 1 (High, DoS): Challenge metadata is attacker-sized and stored verbatim

`Server.issueChallenge` copies the complete `User-Agent`, `X-Real-IP`, and `Referer` headers into `challenge.Challenge.Metadata` and JSON-encodes the whole object into the store for 30 minutes:

```go
// lib/anubis.go:207-225
chall := challenge.Challenge{
    ID:             idStr,
    Method:         rule.Challenge.Algorithm,
    RandomData:     hex.EncodeToString(randomData),
    IssuedAt:       time.Now(),
    Difficulty:     rule.Challenge.Difficulty,
    PolicyRuleHash: rule.Hash(),
    Extensions:     slices.Clone(rule.Challenge.Extensions),
    Metadata: map[string]string{
        "User-Agent": r.Header.Get("User-Agent"),
        "X-Real-IP":  r.Header.Get("X-Real-IP"),
        "Referer":    r.Header.Get("Referer"),
    },
}

j := store.JSON[challenge.Challenge]{Underlying: s.store}
if err := j.Set(ctx, "challenge:"+idStr, chall, 30*time.Minute); err != nil {
    return nil, err
}
```

The default HTTP server does not lower Go's default `MaxHeaderBytes` (1 MiB):

```go
// internal/http_server.go:7-12
func NewHTTPServer(handler http.Handler) http.Server {
    return http.Server{
        Handler:           handler,
        ErrorLog:          GetFilteredHTTPLogger(),
        ReadHeaderTimeout: 10 * time.Second,
        IdleTimeout:       2 * time.Minute,
    }
}
```

The default memory store limits **entry count**, not value bytes:

```go
// lib/store/memory/memory.go:26
const maxEntries = 10000

// lib/store/memory/memory.go:56-71
func (i *impl) Set(_ context.Context, key string, value []byte, expiry time.Duration) error {
    i.lock.Lock()
    defer i.lock.Unlock()
    if _, exists := i.positions[key]; !exists {
        old := i.slots[i.next]
        ...
        i.next = (i.next + 1) % maxEntries
    }
    i.store.Set(key, value, expiry)
    return nil
}
```

The default policy's `generic-browser` rule adds weight 10 for any User-Agent containing `Mozilla`, which enters the `moderate-suspicion` threshold and issues a challenge. Thus no custom policy is needed to trigger challenge issuance.

### Verified proof of concept

A temporary test in `lib/` sent a request with a 900 KiB `User-Agent` containing `Mozilla`, used the default built-in policy, and read the stored challenge back:

```go
r.Header.Set("User-Agent", "Mozilla/5.0 "+strings.Repeat("A", 900*1024))
...
chall, err := srv.issueChallenge(r.Context(), r, lg, cr, rule)
raw, err := srv.store.Get(r.Context(), "challenge:"+chall.ID)
t.Logf("default policy large-UA challenge stored bytes=%d", len(raw))
```

Observed:

```text
default policy large-UA challenge stored bytes=922015
```

A separate `httptest` server accepted a 900 KiB `User-Agent` request under Go's default header limit:

```text
server UA len 921600
status 200 OK
```

With the default 10,000-entry memory store, 10,000 such challenges hold roughly **9 GiB** of raw JSON (plus map/string overhead), and even a few hundred requests are enough to exhaust a small container. A sustained rate of about 5.5 requests/second fills the 30-minute window to the 10,000-entry cap. The challenge page also embeds the same `Challenge` object into its JSON script, so large headers also amplify response generation and gzip work. Persistent stores are affected differently: bbolt is cleaned hourly, Valkey entries expire after 30 minutes, and S3 objects are only deleted when read after their stored expiry, so abandoned challenge objects can be written indefinitely.

### Remediation

* Bound the size of stored challenge metadata. Keep only fixed-size values (for example, a hash or truncation of `User-Agent`/`Referer`), or store the headers outside the challenge record in a bounded structure.
* Set `http.Server.MaxHeaderBytes` to a small value for a reverse proxy and reject oversized individual headers in middleware.
* Give the store a per-entry byte limit in addition to the entry count, and reject `Set` values above the limit.
* If large metadata is needed only for display/analytics, cap it at the display boundary and never persist the full attacker-controlled string.

### Live validation

A bounded live validation on a 64 GiB host confirmed that Anubis is OOM-killed
under 256 MB and 512 MB cgroup caps after 143 and 302 oversized-User-Agent
requests respectively, at roughly 1.7 MB RSS per challenge. With the default
10,000-entry memory store this extrapolates to roughly 17 GB, which is a
memory-exhaustion DoS but probably below the 64 GiB host's limit. Full numbers,
method, and caveats are in [metadata-dos.md](metadata-dos.md).

---

## Finding 2 (Medium, SSRF scope escape): OpenGraph prefetch ignores the target URL path prefix

`OGTagCache` receives the configured `--target` URL, but the non-Unix branch of `getTarget` builds the fetch URL from only the target **scheme and host**, the incoming request's escaped path, and the incoming raw query:

```go
// internal/ogtags/ogtags.go:137-168
func (c *OGTagCache) getTarget(u *url.URL) string {
    var escapedPath = u.EscapedPath()
    if c.targetURL.Scheme == "unix" {
        ...
    }

    var sb strings.Builder
    ...
    sb.WriteString(c.targetURL.Scheme)
    sb.WriteString("://")
    sb.WriteString(c.targetURL.Host)
    sb.WriteString(escapedPath)
    if u.RawQuery != "" {
        sb.WriteByte('?')
        sb.WriteString(u.RawQuery)
    }
    return sb.String()
}
```

`c.targetURL.Path` and `c.targetURL.RawQuery` (parsed from `--target`) are never used. In contrast, the normal reverse proxy uses `httputil.ProxyRequest.SetURL`, which preserves the target's base path/query when joining the inbound URL:

```go
// cmd/anubis/main.go:237-241
rp := &httputil.ReverseProxy{
    Transport: transport,
    Rewrite: func(r *httputil.ProxyRequest) {
        r.SetURL(targetUri)
        ...
```

`ProxyRequest.SetURL` delegates to `rewriteRequestURL`/`joinURLPath`, which preserves `target.Path` and target query. Therefore a request whose normal upstream destination would be `http://backend/tenantA/admin` is fetched by the OG subsystem as `http://backend/admin`.

### Verified proof of concept

Two temporary tests were used.

1. Target server records the path it receives. The OG cache is constructed with target `ts.URL + "/tenantA"`; the challenge request URL is `http://front.example/admin/secret`:

```go
c := NewOGTagCache(ts.URL+"/tenantA", config.OpenGraph{Enabled: true, TimeToLive: time.Minute}, memory.New(ctx), TargetOptions{})
u, _ := url.Parse("http://front.example/admin/secret")
tags, err := c.GetOGTags(ctx, u, "front.example")
```

Observed:

```text
OG fetch with target http://127.0.0.1:45013/tenantA and request path /admin/secret -> backend saw "/admin/secret" (tags=map[og:title:backend])
```

2. The normal reverse proxy with the same target and request path was verified to preserve the base path:

```text
reverse proxy with target http://127.0.0.1:36981/tenantA and request /admin -> upstream saw "/tenantA/admin"
```

### Impact

When Anubis is configured with a target URL that includes a path (a tenant base path, an API mount, a reverse proxy `/app` prefix), the OG prefetch is no longer confined to that path. It sends an unauthenticated `GET` to arbitrary paths on the configured backend **before the client solves a challenge**. It also preserves the attacker-controlled `Host`/`X-Forwarded-Host` headers unless `--target-host` overrides the Host, so the fetch can reach a different virtual host on the same backend. Only approved `og:*`, `twitter:*`, `fediverse:*`, `description`, `keywords`, and `author` metadata is reflected into the challenge page, but the request and its side effects are real.

This is distinct from the earlier "OpenGraph GET reaches protected paths before challenge" finding: the earlier issue is about the request being made before policy approval; this issue is that the **configured target path boundary is not honored at all**, so the fetch can leave the application that the target path was supposed to protect.

### Remediation

* Build the OG target by joining `targetURL.Path` with the incoming path using the same path-joining logic as the reverse proxy, and preserve `targetURL.RawQuery` as a base query.
* If the target URL path is a security boundary, explicitly reject requests whose canonical path would escape it; do not rely on string concatenation.
* Prefer not to perform pre-auth fetches at all, or restrict them to explicitly safe paths.

---

## Finding 3 (Medium, policy bypass): `headers_regex` matching the empty string matches absent headers

`HeaderMatchesChecker.Check` first tests each present header value, then **always** tests the comma-joined values, even when there are no values:

```go
// lib/policy/checker.go:85-96
func (hmc *HeaderMatchesChecker) Check(r *http.Request) (bool, error) {
    values := r.Header.Values(hmc.header)
    for _, value := range values {
        if hmc.regexp.MatchString(value) {
            return true, nil
        }
    }
    if hmc.regexp.MatchString(strings.Join(values, ",")) {
        return true, nil
    }

    return false, nil
}
```

For a missing header, `values` is empty and `strings.Join(values, ",")` is `""`. Any regex that matches the empty string therefore matches a request that did not send the header. Examples include `^.*$`, `.*?`, `(.*)`, `a*`, and `foo|`.

The `.*` spelling happens to be handled by a special case in `NewHeadersChecker` that uses `headerExistsChecker` instead, which requires a non-empty value:

```go
// lib/policy/checker.go:170-174
for key, rexStr := range headermap {
    if rexStr == ".*" {
        result = append(result, headerExistsChecker{strings.TrimSpace(key)})
        continue
    }
    ...
}
```

That makes the semantics inconsistent: `headers_regex: {X-Allow: .*}` needs a non-empty header, while `headers_regex: {X-Allow: ^.*$}` matches even with no `X-Allow` header.

### Verified proof of concept

Temporary policy tests in `lib/` compared the two spellings. With no `X-Allow` header:

```text
no X-Allow header with headers_regex ^.*$ => rule=bot/allow-if-header-any-value action=ALLOW
no X-Allow header with headers_regex .* => rule=bot/challenge-rest action=CHALLENGE
```

The first policy was:

```yaml
bots:
  - name: allow-if-header-any-value
    action: ALLOW
    headers_regex:
      X-Allow: "^.*$"
  - name: challenge-rest
    action: CHALLENGE
    path_regex: .*
    challenge:
      algorithm: fast
      difficulty: 4
```

### Impact

An `ALLOW` rule intended to admit only requests that carry a particular header (with any value) also admits requests that omit the header entirely, because the missing-header join is empty and the regex matches it. A policy author reasonably writes `^.*$` to express "header exists and has any value"; the engine instead treats absence as an empty value. The same behavior can make `DENY`/`CHALLENGE` rules fire on requests that have no such header, producing false positives and, for `WEIGH` rules, unintended weight adjustments. `user_agent_regex` uses the same `HeaderMatchesChecker`, so an ALLOW rule using `user_agent_regex: ^.*$` is similarly satisfied by requests with no User-Agent (unless a preceding `spec-violations`-style rule denies them).

### Remediation

* Only test the joined value when `len(values) > 0`; a missing header should not be indistinguishable from an empty-valued header for regex matching.
* Decide and document distinct semantics for "header exists" and "header has a value"; remove the `.*` special case or replace it with an explicit presence check.
* Add tests for absent header, empty-value header, and multiple values for both `headers_regex` and `user_agent_regex`.

---

## Finding 4 (Medium, policy bypass): CEL `host` is not normalized

The CEL bot environment returns `r.Host` verbatim:

```go
// lib/policy/celchecker.go:71-72
case "host":
    return cr.Host, true
```

`r.Host` preserves the client's spelling: it can be uppercase, include an explicit port (including the default port), or have a trailing dot. HTTP hostnames are case-insensitive, default ports are equivalent, and many servers accept the trailing-dot FQDN form for the same virtual host.

### Verified proof of concept

Policy:

```yaml
bots:
  - name: deny-exact-host
    action: DENY
    expression: 'host == "app.example.com"'
  - name: allow-rest
    action: ALLOW
    path_regex: .*
```

Observed with different `Host` values:

```text
Host="app.example.com" => rule=bot/deny-exact-host action=DENY
Host="APP.EXAMPLE.COM" => rule=bot/allow-rest action=ALLOW
Host="app.example.com:80" => rule=bot/allow-rest action=ALLOW
Host="app.example.com." => rule=bot/allow-rest action=ALLOW
```

### Impact

A `DENY` or `CHALLENGE` rule scoped to an exact hostname can be bypassed with a case variant, an explicit port, or a trailing dot while the upstream/proxy routes the request to the same virtual host. This is most relevant to policies that use `host` for tenant/administration separation or for host-specific challenge rules. The built-in `domain-fronting` rule compares `headers["X-Tls-Sni-Name"] != host`; a Host with `:443` can also produce spurious mismatches and deny legitimate traffic.

### Remediation

* Normalize `host` before exposing it to CEL: lowercase, strip a valid port (and treat default ports as equivalent), strip a trailing dot, and consider IDNA normalization.
* Keep a separate raw variable if the raw value is needed for diagnostics.
* Add regression tests for uppercase Host, port-qualified Host, and trailing-dot Host.

---

## Finding 5 (Medium/Low, parser differential): CEL `query` discards the entire query on semicolon pairs

The CEL `query` variable is built with `r.URL.Query()`:

```go
// lib/policy/celchecker.go:92-93
case "query":
    return expressions.URLValues{Values: cr.URL.Query()}, true
```

In Go, `URL.Query()` calls `url.ParseQuery` and silently discards its error. Go treats a bare semicolon in a query pair as invalid; if a pair contains `;`, that pair is dropped. When the only pair contains `;`, the query map is empty:

```text
/protected?debug=1            -> query["debug"] = "1"
/protected?debug=1;x=2        -> query map is empty
/protected?x=2;debug=1        -> query map is empty
/protected?debug=1&x=2        -> query["debug"] = "1"
```

Temporary policy test:

```yaml
bots:
  - name: deny-debug-query
    action: DENY
    expression: '"debug" in query'
  - name: allow-rest
    action: ALLOW
    path_regex: .*
```

Observed:

```text
/protected?debug=1 => rule=bot/deny-debug-query action=DENY
/protected?debug=1;x=2 => rule=bot/allow-rest action=ALLOW
/protected?x=2;debug=1 => rule=bot/allow-rest action=ALLOW
/protected?debug=1&x=2 => rule=bot/deny-debug-query action=DENY
```

### Impact

A query-based `DENY`/`CHALLENGE` rule can be bypassed if an upstream parser accepts `;` as a query separator (some older framework/configuration combinations do) or reads the raw query. The reverse direction also exists: an `ALLOW` rule requiring a query parameter sees no parameter for the semicolon form and fails closed to a challenge. This is separate from the earlier duplicate-query finding (where both values are joined with `,`) and from the subrequest query finding (where the original URI is not consulted at all).

### Remediation

* Parse with `url.ParseQuery` and handle the error explicitly rather than using `URL.Query()`; decide whether to reject or preserve semicolon-containing queries.
* Document that policy query parsing follows Go's `&`-only rules, or canonicalize the query before both policy evaluation and forwarding.
* Add regression tests for semicolons, invalid percent escapes, and raw query handling.

---

## Finding 6 (Medium/Low, CSRF): `pass-challenge` GET clears or replaces the auth cookie without CSRF binding

`PassChallenge` is registered as a GET endpoint (`lib/config.go:213`) and mutates cookies as a side effect of a challenge attempt. It does not check a CSRF token, and it does not require the auth cookie to belong to the challenge being redeemed.

The missing-test-cookie branch clears the auth cookie unconditionally:

```go
// lib/anubis.go:640-650
if _, err := s.getCookie(r, anubis.TestCookieName); errors.Is(err, http.ErrNoCookie) {
    s.ClearCookie(w, CookieOpts{Path: cookiePath, Host: r.Host})
    s.ClearCookie(w, CookieOpts{Name: anubis.TestCookieName, Host: r.Host})
    ...
}
```

The validation and extension failure paths also clear the auth cookie:

```go
// lib/anubis.go:699-703
if err := impl.Validate(r, lg, in); err != nil {
    ...
    s.ClearCookie(w, CookieOpts{Path: cookiePath, Host: r.Host})
    ...
}

// lib/anubis.go:723-727
for _, name := range chall.Extensions {
    if err := s.validateExtension(name, r, lg, in); err != nil {
        ...
        s.ClearCookie(w, CookieOpts{Path: cookiePath, Host: r.Host})
        ...
    }
}
```

On success, it sets the auth cookie for the re-evaluated target rule (`lib/anubis.go:782`). The test cookie is checked only for presence, not equality with the `id` form value (`lib/anubis.go:640`, the test-cookie presence-only issue in the companion documents), and the stored challenge metadata is not bound to the redeeming request (the existing challenge-binding finding). Therefore a victim's browser can be made to execute a state-changing GET in the Anubis origin.

### Verified proof of concept

A temporary test sent a request to `/.within.website/x/cmd/anubis/api/pass-challenge?redir=/&id=bogus` with a valid-looking auth cookie and no test cookie:

```text
response Set-Cookie name=techaro.lol-anubis-auth value="" maxage=-1
response Set-Cookie name=techaro.lol-anubis-cookie-verification value="" maxage=-1
```

### Impact

* **Logout / forced re-challenge CSRF:** A top-level link or navigation to the pass-challenge endpoint clears the victim's auth cookie. If the victim has a test cookie, an attacker can instead use any fresh unspent challenge ID of their own with a malformed response to reach the validation-error path and clear the cookie. The victim does not need to send the auth cookie to the endpoint for the response to clear it.
* **Forced clearance chain:** If the attacker has a solved challenge for the target rule, the same endpoint can install an auth cookie in the victim's browser for the victim's IP/rule and redirect the victim to a chosen target path. This is an extension of the existing "test cookie presence-only + challenge metadata not bound" issues rather than a new secret-binding flaw: the attacker cannot read the resulting JWT or use it from a different IP.
* The endpoint is a GET, so simple cross-site navigations (and potentially cross-site `<img>`/prefetch requests, depending on cookie handling) reach it without any custom request shape.

### Remediation

* Do not clear an existing auth cookie when the challenge being redeemed is absent, invalid, or not bound to the request; leave unrelated sessions alone.
* Move `pass-challenge` to POST with a CSRF token or a per-challenge nonce, and bind the test cookie value to the challenge ID.
* Validate that the challenge's metadata matches the redeeming request (IP/UA binding) before changing credentials.
* If a logout action is desired, provide an explicit, CSRF-protected logout endpoint instead of making challenge failure clear sessions.

---

## Finding 7 (Medium/Low, IP spoofing): Unix-socket deployments skip XFF sanitization

`XForwardedForUpdate` returns without touching `X-Forwarded-For` when the peer is a Unix socket:

```go
// internal/headers.go:130-134
if remoteAddr == "@" {
    // remote is a unix socket
    // do not touch chain
    return
}
```

For Unix-socket peers that are not exactly `"@"`, `computeXFFHeader` also fails on `net.SplitHostPort` (no port) and the error branch returns without rewriting the chain (`internal/headers.go:136-140`, `155-163`). Then the inner `XForwardedForToXRealIP` middleware takes over:

```go
// internal/headers.go:98-107
func XForwardedForToXRealIP(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        if xffHeader := r.Header.Get("X-Forwarded-For"); r.Header.Get("X-Real-IP") == "" && xffHeader != "" {
            ip := xff.Parse(xffHeader)
            ...
            r.Header.Set("X-Real-IP", ip)
```

`github.com/sebest/xff.Parse` returns the **first public IP from left to right**. A front proxy that uses the common `X-Forwarded-For $proxy_add_x_forwarded_for` pattern produces a chain of `client-supplied, real-client`, so `xff.Parse` selects the attacker-supplied leftmost public IP. On TCP, the same chain is flattened right-to-left by `computeXFFHeader` (default `Flatten`), selecting the rightmost public address.

### Verified proof of concept

Temporary test in `internal/` exercised the production middleware order (`XForwardedForUpdate` outer, `XForwardedForToXRealIP` inner):

```text
RemoteAddr="@" X-Real-IP="203.0.113.9" XFF="203.0.113.9, 198.51.100.10"
RemoteAddr="198.51.100.10:12345" X-Real-IP="198.51.100.10" XFF="198.51.100.10"
```

The Unix request had `X-Forwarded-For: 203.0.113.9, 198.51.100.10` and no `X-Real-IP`; the TCP request used the same chain and remote address `198.51.100.10:12345`.

### Impact

In a Unix-socket deployment where the fronting proxy does not overwrite `X-Real-IP`, an attacker can choose the `X-Real-IP` value used by all Anubis policy and JWT-restriction logic: IP allow/deny rules, GeoIP/ASN weighting, DNSBL checks, the default `X-Real-IP` JWT restriction, honeypot network accounting, and logging. The documentation requires proxies to set `X-Real-IP`, but the XFF fallback is documented and is explicitly supposed to flatten client-supplied chains; Unix sockets bypass that protection. The same issue affects non-`"@"` Unix peer addresses because `computeXFFHeader` cannot parse them.

### Remediation

* For Unix sockets, either require a proxy-owned `X-Real-IP` and ignore/reject client XFF, or perform XFF sanitization using a configured trusted peer identity instead of `net.SplitHostPort`.
* Never select the leftmost public IP from a client-visible chain; use the rightmost trusted/proxy-appended address or a configured trusted-proxy chain.
* Add tests where `RemoteAddr` is a Unix address and the XFF chain contains both attacker and real client addresses.

---

## Finding 8 (Medium/Low, policy transition): Tokens minted for ALLOW targets survive later tightening

Two independent facts combine:

1. `PassChallenge` does not require the re-evaluated target rule to be `CHALLENGE`; it validates the stored challenge and mints a JWT with `policyRule: rule.Hash()` and `action: cr.Rule` (`lib/anubis.go:656-682`, `754-759`). A challenge obtained from any CHALLENGE rule can therefore be redeemed against an ALLOW/DENY/BENCHMARK target.
2. `Bot.Hash` includes only the bot name and its matcher hash, not `Action` or `Challenge` settings:

```go
// lib/policy/bot.go:23-31
func (b Bot) Hash() string {
    if b.hash != "" {
        return b.hash
    }
    var rulesHash string
    if b.Rules != nil {
        rulesHash = b.Rules.Hash()
    }
    return internal.FastHash(b.Name + "::" + rulesHash)
}
```

`maybeReverseProxy` accepts a JWT whenever `claims["policyRule"] == rule.Hash()` (`lib/anubis.go:403-415`), and does not require the token's `action` or challenge settings to match. Thus a token minted for an ALLOW bot remains valid if that same bot name/matcher is later changed to CHALLENGE, including when the new challenge requires a different algorithm, higher difficulty, or additional extensions.

### Verified proof of concept

A temporary test minted a token while `/allow` matched an ALLOW bot, then constructed a second server with the same signing key and the same bot name/path now changed to:

```yaml
- name: target
  path_regex: ^/allow$
  action: CHALLENGE
  challenge:
    algorithm: fast
    difficulty: 20
    extensions:
      - css-load
```

Observed:

```text
token minted while target was ALLOW; after target became CHALLENGE (fast/difficulty20 + css-load), forwarded=true
```

The token's `policyRule` hash was identical before and after because the bot name and `path_regex` were unchanged.

### Impact

An attacker can pre-mint tokens for ALLOW bots while those rules are publicly open by obtaining any valid challenge (for example, from a browser-triggered default challenge) and redeeming it against the ALLOW path. After an administrator tightens that rule to a hard CHALLENGE — a common response to abuse — the pre-minted tokens remain accepted until their normal expiration (7 days by default), skipping the newly configured proof-of-work and extensions. The same issue lets a token for a DENY/DEBUG_BENCHMARK target become useful if the rule is later changed to an action that reaches the JWT check. It requires a policy change and a persistent signing key, but no secret compromise.

### Remediation

* Require `cr.Rule == config.RuleChallenge` before `PassChallenge` mints a JWT (the guard removed in commit `30a361ca`).
* Include the action and challenge configuration in the policy-rule identity, or bind tokens to a policy version/config digest and invalidate them on policy reload.
* At minimum, include the action in `Bot.Hash` and do not accept tokens for an ALLOW/DENY/BENCHMARK rule.
* Add a test that a token minted for an ALLOW rule is rejected after that rule becomes CHALLENGE.

---

## Lower-severity candidates and notes

### S3 store key normalization creates collisions

`lib/store/s3api/s3api.go` replaces every `:` with `/` before every S3 operation (`Delete` line 22, `Get` line 34, `Set` line 59). The mapping is not injective: an OG cache key for request path `/a:b` and one for `/a/b` both normalize to the same S3 object key. With the `s3api` backend, an attacker who can influence upstream HTML for `/a:b` can poison the cache entry served for `/a/b` (and vice versa), for the OG TTL. Other colon-bearing keys (for example IPv6 reverse-DNS keys or attacker-supplied challenge IDs containing a colon) are also normalized. This was verified by inspection only; no live S3 backend was used. A safer encoding preserves distinctness (for example URL-escape `:` or use a hash of the logical key).

### Configuration validation can silently drop rules or start with none

* `fileConfig.Valid` checks `len(c.Bots)` **before** imports are expanded (`lib/config/config.go:326-328`), and `ImportStatement.load` accepts an empty document (`lib/config/import.go:112-150`). A policy whose only bot entry is an import of an empty YAML file loads successfully with zero bots; with the default `weight > 0` threshold, requests fall through to `default/allow`. `Impressum`/`Honeypot` are also only copied inside the per-bot loop (`lib/policy/policy.go:255-256`), so they can remain nil when no bot is processed.
* When a bot has `asns` but no ASN database, or has `geoip` but no country database, `ParseConfig` logs a warning and executes `continue` (`lib/policy/policy.go:217-233`). That skips the entire bot, including its other checks, and skips the later `Impressum`/`Honeypot` assignment. A custom DENY/CHALLENGE rule that combines a missing-database check with a UA/path condition therefore disappears instead of failing closed. This behavior is intentionally tested for the default GeoIP-less configuration, but it is a silent fail-open for custom rules.

### `StatusCodes.Valid` has an impossible range check

`lib/config/config.go:290-299` checks:

```go
if sc.Challenge == 0 || (sc.Challenge < 100 && sc.Challenge >= 599) {
```

The second conjunction can never be true. Any nonzero value passes validation, including values below 100 (for example `99`) and above 999 (for example `1000`); values in 600–999 are also accepted even though they are nonstandard. `net/http` rejects codes below 100 or above 999 and panics when `WriteHeader` is called with them (the server recovers per connection, but requests fail). This is an admin configuration bug rather than an unauthenticated exploit.

### `makeCode` includes the expected response for preact/metarefresh

`preact.Validate` and `metarefresh.Validate` include the expected response in their `PrivateReason`, and `PassChallenge` returns `makeCode(err)` (gzip + ROT13 + base64) in the public error page (`lib/anubis.go:699-716`, `lib/challenge/preact/preact.go:81-84`, `lib/challenge/metarefresh/metarefresh.go:68-69`). For both methods the expected value is derivable from `Challenge.RandomData`, which is already delivered in the challenge page's `anubis_challenge` JSON, so this is not counted as a secret-disclosure bypass. It does echo attacker input into the error page and can enlarge the response; `proofofwork` and `wasm` do not include the expected digest. Removing the expected value from private error strings is still good hygiene.

### `headers["Host"]` and `Content-Length` are not in `r.Header`

Go stores the request `Host` in `r.Host` and `Content-Length` in `r.ContentLength`, not in `r.Header`. Policies using `headers["Host"]` or `headers["Content-Length"]` will either produce a CEL missing-key error (500) or fail to match; the dedicated CEL variables `host` and `contentLength` are required. This is a policy-authoring footgun rather than a new bypass.

---

## Reproduction notes

The temporary tests used these commands in `/tmp/anubis-audit`:

```bash
go test ./lib -run 'TestAudit(Semicolon|HostValue|HeaderRegex|PassChallengeClears|ChallengeMetadata|DefaultPolicyLargeUA|AllowToken)' -v
go test ./internal/ogtags -run TestAuditOGTargetPathPrefixIgnored -v
go test ./internal -run TestAuditUnixSocketSkipsXFFSanitization -v
go test ./cmd/anubis -run TestAuditReverseProxyPreservesTargetPathPrefix -v
```

The target checkout `/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was not modified. Test files were left only in the isolated `/tmp/anubis-audit` copy.
