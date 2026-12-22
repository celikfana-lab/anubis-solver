# Anubis v1.29.1: Additional Findings (Subrequest Paths, Base Prefix, Policy Values, DNS)

Companion to [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
and [anubis-additional-findings.md](anubis-additional-findings.md).

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Everything below was verified
against an isolated copy of the checkout (`/tmp/anubis-audit`) with temporary Go
tests; the target tree was left untouched. `go test ./lib/...` needs the
checked-in-but-unbuilt `lib/challenge/preact/static/app.js` placeholder in a
source checkout, so the tests below construct `Server` directly or use only the
policy package.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | Subrequest path checks evaluate the internal auth-check path (and the shipped Nginx config supplies no original-URI header) | High/Medium | Subrequest mode; a path rule that matches the auth endpoint, or a path-based rule with the documented Nginx config |
| 2 | `--strip-base-prefix` strips on a string prefix, not a path-segment boundary | Medium | `--strip-base-prefix` + non-root `--base-prefix`; upstream normalizes dot segments |
| 3 | CEL `headers`/`query` join duplicate values with `,`, defeating exact-match/regex rules | Medium/Low | Policy uses CEL equality/match on a multi-valued header or query parameter |
| 4 | One-argument `verifyFCrDNS(addr)` returns `true` when there is no PTR record (NXDOMAIN) | Medium/Low | Policy uses the one-argument overload as an allow/anti-spoof condition |
| 5 | Data race in threshold identity hashing (`ExpressionOrList.MarshalJSON`) | Low (DoS/race) | Policy has a threshold with a single-element `all`/`any` list |

---

## Finding 1 (High/Medium): Subrequest path matching can evaluate the fixed auth-check endpoint instead of the protected path

### Root cause A: the fallback after checking the forwarded URI

In subrequest mode (`TARGET` empty/whitespace), `PathChecker.Check` reads the
protected path from `X-Original-Uri` or `X-Forwarded-Uri`, then **unconditionally
also tests `r.URL.Path`**:

```go
// lib/policy/checker.go:117
func (pc *PathChecker) Check(r *http.Request) (bool, error) {
    if pc.subRequestMode {
        originalUrl := r.Header.Get("X-Original-Uri")
        if originalUrl == "" {
            originalUrl = r.Header.Get("X-Forwarded-Uri")
        }
        if originalUrl != "" {
            if parsed, err := url.ParseRequestURI(originalUrl); err == nil {
                originalUrl = parsed.Path
            }
            if pc.regexp.MatchString(pathForPolicy(originalUrl)) {
                return true, nil
            }
        }
    }

    if pc.regexp.MatchString(pathForPolicy(r.URL.Path)) {
        return true, nil
    }
    return false, nil
}
```

For an auth subrequest `r.URL.Path` is the fixed endpoint
`/.within.website/x/cmd/anubis/api/check` (or `BASE_PREFIX` + that). Therefore a
policy rule whose `path_regex` matches the auth endpoint matches **every**
protected request whose forwarded path did not already match an earlier rule.
Because `Server.check` returns the first matching bot rule, an ALLOW (or cheap
CHALLENGE) rule matching the endpoint and placed before a stricter rule shadows
that stricter rule for all paths.

This is independent of Finding A in the first companion document: it needs no
spoofed `X-Original-Uri` and works with a correctly set `X-Forwarded-Uri`.

Verified PoC (`subrequestMode=true`):

```yaml
bots:
  - name: allow-anubis-ui
    action: ALLOW
    path_regex: ^/\.within\.website/.*
  - name: deny-admin
    action: DENY
    path_regex: ^/admin
  - name: allow-everything-else
    action: CHALLENGE
    path_regex: .*
    challenge:
      algorithm: fast
      difficulty: 4
```

Request: `GET /.within.website/x/cmd/anubis/api/check`,
`X-Real-IP: 192.0.2.1`, `X-Forwarded-Uri: /admin/secret`.

Observed: the request is forwarded upstream (`ALLOW`) instead of hitting the
`deny-admin` rule:

```text
bypass confirmed: X-Forwarded-Uri=/admin/secret was forwarded upstream (status=200)
```

The relevant tests in `lib/policy/checker_test.go` even assert this fallback
(`subrequest mode falls back to URL.Path when X-Original-URI does not match`),
so the behavior is currently intentional and needs a security-motivated change.

### Root cause B: the shipped Nginx configuration never sends the original URI

The documented Nginx configuration in
`docs/docs/admin/configuration/subrequest-auth.mdx:75-100` (and the smoke-test
configuration in `test/nginx-external-auth/conf.d/default.conf:6-20`) sets
`X-Real-IP` and `X-Forwarded-For`, but **neither `X-Original-Uri` nor
`X-Forwarded-Uri`** on the `auth_request` subrequest. The auth location proxies
to Anubis with the fixed check URI as `r.URL.Path`, and `PathChecker` falls
back to it.

As a result, any `path_regex` rule in that documented deployment is evaluated
against `/.within.website/x/cmd/anubis/api/check`, not the client's path. A
path-based DENY rule can be bypassed silently. Verified with a policy containing
`deny-admin` (`^/admin`) and a threshold `weight <= 0 -> ALLOW`, an auth
subrequest with no URI header, `User-Agent: python-requests/2.31.0`:

```text
no URI header: /admin path rule did not match the check endpoint; request allowed
```

(With the default policy, a non-`Mozilla|Opera` UA has weight 0 and reaches
`minimal-suspicion` ALLOW; an attacker only needs to avoid the browser
User-Agent. The same missing header also breaks path-based CHALLENGE/ALLOW
rules for normal clients.)

The earlier commit `276b5377` says the example Nginx config passes the path via
`X-Original-URI`, but the current documentation/test config does not; that makes
this a live deployment/security gap, not just a policy-authoring issue.

### Remediation

* In subrequest mode, if an original-URI header is present, evaluate **only**
  that path. Do not match `r.URL.Path` as a fallback; return `false` when the
  header path does not match. Keep the URL-path fallback only for non-subrequest
  mode (or when no header is expected at all).
* If neither header is present in subrequest mode, fail closed (or at least do
  not treat the auth endpoint as the protected path). Returning a 500/config
  error is preferable to silently evaluating a different path.
* Add `proxy_set_header X-Forwarded-Uri $request_uri;` (or `X-Original-Uri`) to
  every Nginx example and to `test/nginx-external-auth/conf.d/default.conf`,
  and add a regression test asserting that `/admin` with `X-Forwarded-Uri:
  /admin` is denied in subrequest mode.
* Change the existing "falls back to URL.Path" test to reflect the fail-closed
  subrequest behavior.

---

## Finding 2 (Medium): `--strip-base-prefix` strips on a string prefix, not a path-segment boundary

`lib/http.go:484` implements prefix stripping as:

```go
if !strings.HasPrefix(path, basePrefix) {
    return r
}
trimmedPath := strings.TrimPrefix(path, basePrefix)
```

For `--base-prefix /app`, a request for `/app../admin` (or the percent-encoded
`/app%2e%2e/admin`) passes `ValidateRequestPath` because its segments are
`app..` and `admin` (no literal `.` or `..` segment). It also does not match a
path rule for `^/app/admin`, so the attacker can fall into an ALLOW rule or the
default allow threshold. `ServeHTTPNext` then strips the `/app` prefix and
forwards `../admin`; joining with the target path yields `/../admin` upstream.

Verified with a request to `/app../admin` through a `Server` configured with
`BasePrefix: "/app"` and `StripBasePrefix: true`:

```text
request path "/app../admin" passed policy and was forwarded upstream as Path="../admin"
request path "/app%2e%2e/admin" passed policy and was forwarded upstream as Path="../admin"
```

And through `makeReverseProxy` to an `httptest` upstream:

```text
raw input "/app../admin"      -> upstream Path="/../admin" RawPath="" RequestURI="/../admin"
raw input "/app%2e%2e/admin"  -> upstream Path="/../admin" RawPath="" RequestURI="/../admin"
```

A standard upstream such as Go's `http.ServeMux` normalizes `/../admin` with a
301 redirect to `/admin`, which a browser follows; Nginx and other servers also
reduce dot segments. The attacker therefore reaches `/admin` while Anubis
evaluated policy for `/app../admin`.

### Remediation

Require a segment boundary before stripping:

```go
if path != basePrefix && !strings.HasPrefix(path, basePrefix+"/") {
    return r
}
```

Also reject or re-validate any stripped path that contains `.`/`..` segments or
does not start with `/`; write regression tests for `/app../admin` and
`/app%2e%2e/admin`.

Related hardening (same class of Anubis/upstream path disagreement):
`ValidateRequestPath` rejects dot segments but does not reject backslashes,
NUL/control characters, or matrix parameters (`..;`) in paths, even though
`validateRedirect` deliberately rejects backslash and control characters. An
upstream that normalizes those (e.g. IIS backslashes, C-string NUL truncation,
some servlet containers) can interpret a different path than Anubis checked.

---

## Finding 3 (Medium/Low): CEL `headers` and `query` join duplicate values, allowing DENY rule bypass by adding a second value

`HTTPHeaders.Find` and `URLValues.Find` collapse every occurrence of a key into
one comma-joined string:

```go
// lib/policy/expressions/http_headers.go:43
return types.String(strings.Join(h.Values(string(k)), ",")), true

// lib/policy/expressions/url_values.go:43
return types.String(strings.Join(u.Values[string(k)], ",")), true
```

A CEL expression that compares a header/query value with `==` or an anchored
`matches(...)` sees `"evil,benign"` instead of `"evil"` when the attacker adds a
second value. The upstream (Go's `Header.Get`, `URL.Query().Get`, and many
frameworks) commonly uses the first value. This works in direct mode too, and
is separate from Finding B (which is about `userAgent` reading only the first
duplicate): here the map contains all values, but joining defeats equality.

Verified policy:

```yaml
bots:
  - name: deny-danger
    action: DENY
    expression: 'query.exists(k, k == "danger" && query[k] == "1")'
  - name: allow-rest
    action: ALLOW
    path_regex: .*
```

Observed:

```text
/protected?danger=1                => rule=bot/deny-danger action=DENY
/protected?danger=1&danger=0       => rule=bot/allow-rest  action=ALLOW
```

The same for headers with `expression: 'headers["X-Bad"] == "evil"'`:

```text
X-Bad=["evil"]           => rule=bot/deny-evil-header action=DENY
X-Bad=["evil" "benign"]  => rule=bot/allow-rest       action=ALLOW
X-Bad=["benign" "evil"]  => rule=bot/allow-rest       action=ALLOW
```

By contrast `headers_regex: {X-Bad: ^evil$}` still denies the duplicate
(`HeaderMatchesChecker` tests every value), illustrating the inconsistent
semantics between the CEL map and the regex checkers.

The reverse direction also exists for regex ALLOW rules: `HeaderMatchesChecker`
returns true if **any** duplicate value matches, so an attacker can satisfy a
UA/header ALLOW rule with a benign second line while the upstream uses the
first. `userAgent` in CEL uses the first value, so the three interfaces
(`userAgent`, `headers[...]`, `headers_regex`) disagree on multi-valued input.

### Remediation

Expose multi-valued semantics explicitly rather than joining: e.g. a CEL
`headerValues(name)` / `queryValues(name)` list plus `header(name)` with a
documented single-value rule (or reject duplicate values for security-relevant
headers). At minimum document that `==`/`matches` on joined maps can be evaded
by duplicate values and make the regex checkers and CEL map agree on one model.
Add regression tests with duplicate headers and duplicate query parameters.

---

## Finding 4 (Medium/Low): One-argument `verifyFCrDNS(addr)` fails open when there is no PTR record

`Dns.VerifyFCrDNS` has a no-pattern overload that is documented as verifying
that the remote side has PTR records pointing at the address, but on NXDOMAIN /
no PTR it returns success:

```go
// internal/dns/dns.go:108
names, err := d.ReverseDNS(addr)
if err != nil { return false }
if len(names) == 0 {
    return pattern == nil // <- true for the 1-argument overload
}
```

The existing test `internal/dns/dns_test.go` codifies this:
`{"not found no pattern", "9.9.9.9", nil, true}`.

A policy rule using the one-argument overload as a positive "verified rDNS"
condition therefore allows any IP with no PTR record, including attacker IPs:

```yaml
bots:
  - name: verified-bot-allow
    action: ALLOW
    expression: 'verifyFCrDNS(remoteAddress)'
  - name: challenge-rest
    action: CHALLENGE
    path_regex: .*
    challenge: { algorithm: fast, difficulty: 4 }
```

With `DNSLookupAddr` mocked to return `net.DNSError{IsNotFound:true}` and
`remoteAddress=192.0.2.123`, `check` returned:

```text
no-PTR IP => rule=bot/verified-bot-allow action=ALLOW
```

The default data rules use the two-argument overload with a regex
(`verifyFCrDNS(remoteAddress, "...")`) and are not affected; only policies
using the one-argument form as a security gate are.

### Remediation

Return `false` when `len(names) == 0` regardless of whether a pattern was
supplied (and update the test expectation accordingly). If the intended
semantics were "no PTR means no evidence of forgery", that should be a
separate explicitly named function, not the positive `verifyFCrDNS` gate.

---

## Finding 5 (Low / DoS): Data race in threshold identity hashing

`lib/config/expressionorlist.go:83` mutates the shared policy object inside
`MarshalJSON`:

```go
func (eol *ExpressionOrList) MarshalJSON() ([]byte, error) {
    switch {
    case len(eol.All) == 1 && len(eol.Any) == 0:
        eol.Expression = eol.All[0]
        eol.All = nil
    case len(eol.Any) == 1 && len(eol.All) == 0:
        eol.Expression = eol.Any[0]
        eol.Any = nil
    }
    ...
}
```

`Server.check` calls `json.Marshal(t.Threshold)` on every matched threshold
(`lib/anubis.go:959`) to derive the threshold identity hash. Concurrent requests
matching a threshold configured with a single-element `all:` or `any:` race on
the shared `Expression`/`All`/`Any` fields. Verified with `go test -race` on a
64-goroutine test: `WARNING: DATA RACE` at `ExpressionOrList.MarshalJSON`
called from `Server.check` -> `json.Marshal`.

A torn string/slice header can produce a corrupted identity or panic, turning
this into a crash/DoS on the first concurrent burst for such policies. The
default thresholds use either a plain string or two-element `all` lists, so
the default policy does not trigger it.

### Remediation

Do not mutate the receiver in `MarshalJSON`. Compute the normalized JSON from
local values, or compute each threshold's identity hash once at parse time and
store it on `policy.Threshold` (and use it in the returned bot name) instead of
re-marshalling on every request.

---

## Notes / Lower-severity hardening

* **`MakeChallenge` (devel only) accepts non-CHALLENGE rules.** `lib/anubis.go:526`
  only logs `cr.Rule != RuleChallenge` and still issues a challenge. The route
  is gated on `anubis.Version == "devel"` (`lib/config.go:239`). A build from a
  VCS-tagged checkout reports `v1.29.1`, but a source tarball build without VCS
  metadata/ldflags reports `devel` and exposes the endpoint; it can then issue
  challenges for ALLOW/other rules, which combines with the challenge-binding
  issue. Restore an explicit `return`/403 for non-CHALLENGE rules and consider
  building the endpoint behind an explicit debug flag instead of the version
  string.
* **JA4H presence heuristic.** `configReferencesJA4H` only looks for the literal
  header name in `headers_regex` keys and CEL source text. An expression that
  constructs `headers[...]` dynamically (or a `headers_regex` key with
  surrounding whitespace using the `.*` shortcut, which trims at runtime but not
  in the check) skips adding the JA4H middleware, so a client-supplied
  `X-Http-Fingerprint-Ja4h` is accepted. Detect the header reference
  conservatively (or always enable JA4H when any expression/header rule exists).
