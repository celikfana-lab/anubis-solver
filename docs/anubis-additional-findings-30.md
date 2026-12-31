# Anubis v1.29.1: Additional Findings 30 (`STRIP_BASE_PREFIX` evaluates path policies against the prefixed external path while forwarding the stripped upstream path)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Path-policy / upstream path confusion (`STRIP_BASE_PREFIX`)  
**Severity:** Low–Medium (path-scoped `DENY`, `CHALLENGE`, or CEL `path` rules written for the upstream application's paths silently fail open for every request under `BASE_PREFIX` when `STRIP_BASE_PREFIX=true`)

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/anubis.go` (`maybeReverseProxy` calls `s.check` at `lib/anubis.go:329`, before forwarding), `lib/http.go` (`stripBasePrefixFromRequest` at `lib/http.go:484`, called only from `ServeHTTPNext` at `lib/http.go:536`), `lib/policy/checker.go` (`PathChecker.Check` lines 117-137), `lib/policy/celchecker.go` (`path` variable lines 72-91) |
| Root cause | Policy evaluation always sees `r.URL.Path` **with** `BASE_PREFIX` still attached. The prefix is stripped only later, inside `ServeHTTPNext`, immediately before the request is handed to the upstream handler. With `BASE_PREFIX=/myapp` and `STRIP_BASE_PREFIX=true`, the upstream target receives `/admin`, but every path rule is matched against `/myapp/admin`. |
| Prerequisite | Anubis is deployed with a documented non-root `BASE_PREFIX` and `STRIP_BASE_PREFIX=true` (for example `BASE_PREFIX=/myapp`, `STRIP_BASE_PREFIX=true`) and the policy uses path rules written for the target application's routes (for example `path_regex: ^/admin` or CEL `path == "/admin"`). The attacker only needs to request the normal external URL, such as `/myapp/admin`. |
| Verified effect | With a policy containing `deny-admin` (`path_regex: ^/admin`, `action: DENY`) followed by an `ALLOW` fallback: direct `/admin` matched `bot/deny-admin` (DENY), while `/myapp/admin` matched `bot/allow-rest` (ALLOW) and was then stripped and forwarded upstream as `/admin`. No malformed path, encoding trick, or spoofed header is needed. |
| Impact | A path-scoped `DENY`, `CHALLENGE`, or CEL `path` rule intended to protect an application route never fires when the admin writes the rule against the upstream path, even though the upstream actually serves that route. Conversely, path-scoped `ALLOW` rules for upstream paths fail closed. The shipped `data/common/keep-internet-working.yaml` rules (`^/\.well-known/.*$`, `^/favicon.*$`, `^/robots\.txt$`, `^/sitemap\.xml$`) show the same mismatch: under `BASE_PREFIX=/myapp` they no longer match the external `/myapp/...` paths. |

## Root cause

`maybeReverseProxy` evaluates the policy before any prefix stripping:

```go
// lib/anubis.go:329-338
func (s *Server) maybeReverseProxy(w http.ResponseWriter, r *http.Request, httpStatusOnly bool) {
	lg, r := s.getRequestLogger(r)

	// Adjust cookie path if base prefix is not empty
	cookiePath := "/"
	if anubis.BasePrefix != "" {
		cookiePath = strings.TrimSuffix(anubis.BasePrefix, "/") + "/"
	}

	cr, rule, err := s.check(r, lg)
```

`check` evaluates `PathChecker` / CEL `path` against the unchanged `r.URL.Path`. Only after the request has been allowed (or passed its challenge check) does `ServeHTTPNext` remove the prefix:

```go
// lib/http.go:513-538
func (s *Server) ServeHTTPNext(w http.ResponseWriter, r *http.Request) {
	...
	} else {
		...
		r = s.stripBasePrefixFromRequest(r)
		s.next.ServeHTTP(w, r)
	}
}

func (s *Server) stripBasePrefixFromRequest(r *http.Request) *http.Request {
	if !s.opts.StripBasePrefix || s.opts.BasePrefix == "" {
		return r
	}
	basePrefix := strings.TrimSuffix(s.opts.BasePrefix, "/")
	path := r.URL.Path
	if !strings.HasPrefix(path, basePrefix) {
		return r
	}
	trimmedPath := strings.TrimPrefix(path, basePrefix)
	...
	urlCopy.Path = trimmedPath
```

The documentation presents `STRIP_BASE_PREFIX=true` as forwarding `/myapp/api/users` to the target as `/api/users`, and all policy examples in the policy documentation use unprefixed application paths (`^/\.well-known/.*$`, `^/favicon.ico$`, `^/robots.txt$`). It does not state that policy paths must include `BASE_PREFIX` when stripping is enabled.

## Proof of concept

Temporary audit test (`/tmp/opencode/anubis-audit/lib/audit_baseprefix_policy_test.go`, removed after verification; target checkout untouched):

```yaml
bots:
  - name: deny-admin
    action: DENY
    path_regex: ^/admin
  - name: allow-rest
    action: ALLOW
    path_regex: .*
```

The test parsed this policy with `policy.ParseConfig`, constructed a `lib.Server` with `BasePrefix: "/myapp"` and `StripBasePrefix: true`, and ran `s.check` followed by `s.stripBasePrefixFromRequest` on three requests:

```text
request="/myapp/admin" policy_rule="bot/allow-rest" action=ALLOW upstream_path="/admin"
request="/admin"       policy_rule="bot/deny-admin" action=DENY  upstream_path="/admin"
request="/myapp/public" policy_rule="bot/allow-rest" action=ALLOW upstream_path="/public"
```

`/myapp/admin` is the normal external URL for the protected upstream route `/admin`. The deny rule never sees the stripped path; the request is allowed and the upstream receives `/admin`. The control request without the prefix (`/admin`) is denied, demonstrating that the rule itself is valid and anchored as intended.

Run:

```shell
cd /tmp/opencode/anubis-audit
go test ./lib -run TestAuditBasePrefixPolicyMismatch -v -count=1
```

Observed output:

```text
=== RUN   TestAuditBasePrefixPolicyMismatch
    audit_baseprefix_policy_test.go:56: request="/myapp/admin" policy_rule="bot/allow-rest" action=ALLOW upstream_path="/admin"
    audit_baseprefix_policy_test.go:56: request="/admin" policy_rule="bot/deny-admin" action=DENY upstream_path="/admin"
    audit_baseprefix_policy_test.go:56: request="/myapp/public" policy_rule="bot/allow-rest" action=ALLOW upstream_path="/public"
--- PASS: TestAuditBasePrefixPolicyMismatch (0.00s)
PASS
```

The same mismatch applies to CEL expressions (`path == "/admin"`, `path.startsWith("/admin")`) because `CELRequest.ResolveName("path")` also reads `cr.URL.Path` directly (`lib/policy/celchecker.go:72-91`).

## Distinctness from earlier findings

- [Additional findings 2](anubis-additional-findings-2.md) Finding 2 covers `strings.HasPrefix` lacking a path-segment boundary: `/app../admin` becomes `../admin` and an upstream dot-segment normalization redirects to `/admin`. This finding needs no malformed path or upstream normalization: the ordinary `/myapp/admin` request is policy-checked as `/myapp/admin` and forwarded as `/admin`, so a normal anchored `^/admin` policy rule never matches.
- [Additional findings 2](anubis-additional-findings-2.md) Finding 1, [23](anubis-additional-findings-23.md), and [24](anubis-additional-findings-24.md) concern subrequest-authentication mode (`TARGET=" "`), where the path being evaluated is the internal `/.within.website/x/cmd/anubis/api/check` route or a proxy-supplied original-URI header. This finding is direct reverse-proxy mode with a normal upstream target: the checked path is the real external request path, and the disagreement is caused solely by `STRIP_BASE_PREFIX` changing the path after policy evaluation and before forwarding.
- [Additional findings 19](anubis-additional-findings-19.md), [22](anubis-additional-findings-22.md), [25](anubis-additional-findings-25.md), [26](anubis-additional-findings-26.md), and [27](anubis-additional-findings-27.md) cover method, content length, query/challenge redirect, and Host binding in subrequest/front-proxy deployments. None describe the `BASE_PREFIX`/`STRIP_BASE_PREFIX` path-rewrite boundary in direct mode.
- This is not the challenge-rule binding issue in [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md): no challenge is required or redeemed; the policy rule that should protect the route is never selected in the first place.

## Remediation

1. Define one canonical path for policy evaluation and forwarding. When `STRIP_BASE_PREFIX` is enabled, evaluate path checkers and CEL `path` against the stripped upstream path (after validating and stripping the base prefix exactly once, with a segment-boundary check), or document and enforce that policy paths must be written with the base prefix and validate that at startup.
2. Do not strip only in `ServeHTTPNext` while policy checks in `maybeReverseProxy` and `PassChallenge` see a different path. Compute the normalized policy path before `s.check` and carry it through challenge issuance/redemption so the same path is used consistently.
3. Fix the segment-boundary check from Additional Findings 2 at the same time (`path != basePrefix && !strings.HasPrefix(path, basePrefix+"/")`), and reject stripped paths that do not start with `/`.
4. Add regression tests for `BASE_PREFIX=/myapp` plus `STRIP_BASE_PREFIX=true` with anchored `path_regex: ^/admin` and CEL `path == "/admin"` rules: both `/myapp/admin` and the control `/admin` should be denied, and the upstream should receive `/admin`.
