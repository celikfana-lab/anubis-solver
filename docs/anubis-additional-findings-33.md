# Anubis v1.29.1: Additional Findings 33 (`Host` is absent from `r.Header`, so `headers_regex: Host` never matches and documented `headers["Host"]` expressions return HTTP 500)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Host-policy bypass / request-header map mismatch (and documented-expression availability failure)  
**Severity:** Medium (host-scoped `DENY`/`CHALLENGE` rules using `headers_regex: Host` never fire; `headers["Host"]` in CEL fails every request with HTTP 500; deployments using CEL `host` are unaffected, and the shipped default policy has no host-header rule)

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/policy/checker.go` (`HeaderMatchesChecker.Check` lines 85-95, `headerExistsChecker.Check` lines 152-160, `NewHeadersChecker` lines 166-185), `lib/policy/celchecker.go` (`ResolveName` lines 65-97, `headers` branch), `lib/policy/expressions/http_headers.go` (`HTTPHeaders.Find`/`Get` lines 43-67), `lib/policy/expressions/environment.go` (`missingHeader` lines 46-56), `docs/docs/admin/configuration/expressions.mdx` (lines 104 and 319-323) |
| Root cause | Go's `net/http` server promotes the HTTP `Host` request header into `r.Host` and removes it from `r.Header`. Anubis evaluates `headers_regex` and the CEL `headers` map only against `r.Header`, without consulting `r.Host`. Consequently a rule keyed on the standard `Host` header can never match, and indexing `headers["Host"]` returns a CEL "no such key: Host" error that aborts policy evaluation with HTTP 500. |
| Prerequisite | A policy uses `headers_regex: {Host: ...}` (or `headers["Host"]`/`missingHeader(headers, "Host")` in an expression) to scope a `DENY`/`CHALLENGE` rule to a hostname. CEL's dedicated `host` variable works correctly; the shipped default policy does not use `headers_regex: Host`. |
| Verified effect | With `headers_regex: {Host: '^admin\.example\.com$'}`, action `DENY`, followed by a catch-all `ALLOW`: a request with `Host: admin.example.com` to `/secret` matched `bot/catchall-allow` (`ALLOW`), returned `200`, and reached the upstream as `admin.example.com/secret`; the `DENY` rule never fired. An HTTP-path rule with `headers_regex: {Host: '.*'}` (compiled to `headerExistsChecker`) likewise never matches. For CEL, `expression: 'host == "admin.example.com"'` correctly returned `DENY`, while the exact documented `expression: '"104.16.0.0" in lookupHost(headers["Host"])'` failed with `can't run check ...: no such key: Host` and an HTTP `500`. |
| Impact | Any host-scoped `DENY`/`CHALLENGE` rule written with `headers_regex: Host` silently fails open (a host-specific denial can be bypassed simply by requesting that host; a catch-all `ALLOW` or default allow then reaches the origin). `missingHeader(headers, "Host")` is always true, so rules gated on it are inverted. The documentation's own `lookupHost(headers["Host"])` rule breaks every request to that rule with HTTP 500 (availability failure, also usable as an error-triggering request). Host-scoped `ALLOW` rules fail closed instead (they never match and fall through to later rules). |

## Root cause

Go's HTTP server treats `Host` specially. After parsing a request line such as `GET /secret HTTP/1.1` with `Host: admin.example.com`, the server sets `r.Host = "admin.example.com"` and does **not** leave `Host` in `r.Header`:

```text
parsed request Host="admin.example.com" Header.Values(Host)=[] Header.Get(Host)="" Header.Values(X-Forwarded-Host)=[]
```

Anubis's header-based policy checks read only `r.Header`:

```go
// lib/policy/checker.go:85-95
func (hmc *HeaderMatchesChecker) Check(r *http.Request) (bool, error) {
	values := r.Header.Values(hmc.header)
	...
}

// lib/policy/checker.go:152-160
func (hec headerExistsChecker) Check(r *http.Request) (bool, error) {
	for _, value := range r.Header.Values(hec.header) {
		if value != "" {
			return true, nil
		}
	}
	return false, nil
}
```

`HeaderMatchesChecker` and `headerExistsChecker` never check `r.Host`, so a `headers_regex` entry for `Host` sees an empty slice and returns `false` without error. The rule's other predicates (or the next rule) decide the outcome, and with a catch-all `ALLOW` the request proceeds.

The CEL `headers` value is the same `r.Header` map wrapped by `HTTPHeaders` (`lib/policy/celchecker.go`):

```go
case "headers":
	return expressions.HTTPHeaders{Header: cr.Header}, true
```

`HTTPHeaders.Find`/`Get` (`lib/policy/expressions/http_headers.go:43-67`) canonicalize the key and look it up in `h.Header`; because `Host` is absent, `Get` returns `types.ValOrErr(..., "no such key: %v", key)`. `CELChecker.Check` propagates the evaluation error, `checker.List.Check` propagates it, and `Server.check` returns `fmt.Errorf("can't run check %s: %w", b.Name, err)`, which becomes an HTTP 500. `missingHeader` in `lib/policy/expressions/environment.go:46-56` uses the same map lookup and therefore always reports that `Host` is missing.

The documentation explicitly describes `headers` as "The headers of the request being processed" (`docs/docs/admin/configuration/expressions.mdx:104`) and ships a `Host` rule using it:

```yaml
# docs/docs/admin/configuration/expressions.mdx:319-323
- name: cloudflare-ip-in-host-header
  action: DENY
  expression: '"104.16.0.0" in lookupHost(headers["Host"])'
```

That rule cannot evaluate `headers["Host"]` and fails with HTTP 500 before `lookupHost` is called. CEL's separate `host` variable (`lib/policy/celchecker.go:71-72`, returning `cr.Host`) is correct and was verified to work.

## Proof of concept

Temporary audit test `lib/audit_hostheader_test.go` (removed after verification; target checkout left clean). Policy:

```yaml
bots:
  - name: deny-admin-host
    headers_regex:
      Host: '^admin\.example\.com$'
    action: DENY
  - name: catchall-allow
    path_regex: .*
    action: ALLOW
status_codes:
  DENY: 403
```

The test starts an Anubis `lib.Server` (`httptest.NewServer`) with an upstream `next` handler, sends `GET /secret` with `req.Host = "admin.example.com"` and `User-Agent: curl/8`, and also runs direct `srv.check` calls for a CEL `host` rule and for the documented `headers["Host"]` expression.

Run:

```shell
cd /tmp/opencode/anubis-audit
go test ./lib -run TestAuditHostHeaderPolicy -v -count=1
```

Observed output (body excerpt omitted):

```text
Host=admin.example.com GET /secret -> status=200 upstreamHits=[admin.example.com/secret]
parsed request Host="admin.example.com" Header.Values(Host)=[] Header.Get(Host)="" Header.Values(X-Forwarded-Host)=[]
policy decision host rule: bot/catchall-allow action=ALLOW
CEL host == admin -> bot/cel-host-deny action=DENY
ERROR check failed host=admin.example.com method=GET path=/secret ... err="can't run check cel-headers-host-deny: no such key: Host"
CEL headers["Host"] -> status=500 body="<!doctype html>...Oh noes!..."
```

Controls confirm the differential:

- With the same request, CEL `host == "admin.example.com"` (`action: DENY`) matched and denied (`bot/cel-host-deny`), proving `r.Host` itself is correct and only the `headers` view is missing it.
- A `headers_regex` rule on an ordinary header (for example `User-Agent` or `X-Forwarded-Host`) works normally because those remain in `r.Header`. The failure is specific to `Host`, which `net/http` removes from `r.Header` in both direct and subrequest modes (even when a front proxy sends `Host` to Anubis, Go still moves it to `r.Host`).

## Distinctness from earlier findings

- [Additional findings 27](anubis-additional-findings-27.md) is about the CEL `host` variable receiving Nginx's internal default `Host: localhost:8923` in a documented `auth_request` configuration. Here `host` is correct; the defect is that `r.Header` lacks `Host` entirely, so `headers_regex: Host` and CEL `headers["Host"]` cannot see a Host that Go did deliver in `r.Host`.
- [Additional findings 19](anubis-additional-findings-19.md), [22](anubis-additional-findings-22.md), and [24](anubis-additional-findings-24.md) cover subrequest-mode `method`, `contentLength`, and `path` sourcing from the internal check request. Those are request-mode value substitutions; this finding applies in ordinary reverse-proxy mode as well and is caused by Go's special handling of the `Host` header.
- [Additional findings 21](anubis-additional-findings-21.md) covers the default-policy Docker `headers_regex`/User-Agent bypass. This finding is about a missing pseudo-header in the map consulted by all `headers_regex` and CEL `headers` rules, not about a specific shipped rule or header-spoofing combination.
- Findings 1-31 do not document `Host` absence from `r.Header` or the `headers_regex: Host` / `headers["Host"]` differential.

## Remediation

1. Make the header views synthesize `Host` from `r.Host`: in `HeaderMatchesChecker.Check` and `headerExistsChecker.Check`, special-case a requested header equal (case-insensitively) to `Host` and test `r.Host` when `r.Header.Values` is empty; in `HTTPHeaders.Find`/`Get`/`Contains`, return `r.Host` for key `Host` (for example carry the request's `r.Host` into `HTTPHeaders` and fall back to it on a missing `Host` map entry).
2. Alternatively, reject `headers_regex` keys equal to `Host` at configuration parse time with a clear validation error and document that host checks must use CEL `host` (or a supported front-proxy header such as `X-Forwarded-Host` only when explicitly trusted). Silently compiling a rule that can never match is the unsafe option.
3. Fix the documentation example at `docs/docs/admin/configuration/expressions.mdx:319-323` to use the `host` variable (`lookupHost(host)`) or another supported input, and clarify in the `headers` table that `Host` is exposed through `host` unless remediation 1 is applied.
4. Add regression tests that send a real HTTP/1.1 request with a custom `Host` header through `httptest.NewServer`, covering: `headers_regex: {Host: ...}` matching/denying, `headers_regex: {Host: ".*"}` matching, CEL `headers["Host"]`, and `missingHeader(headers, "Host")`.
