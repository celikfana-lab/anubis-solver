# Anubis v1.29.1: Additional Findings 23 (Subrequest `path_regex` rules also match the internal `/api/check` URL, allowing an earlier API allow-rule to shadow the real protected path)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Policy enforcement bypass / incorrect request-attribute evaluation in subrequest-authentication mode  
**Severity:** High in subrequest-auth deployments that have an ALLOW `path_regex` rule which matches the internal auth-check path; Medium overall because the shipped default policy has no such rule.

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/policy/checker.go` (`PathChecker.Check`), subrequest-authentication mode (`TARGET=" "`) |
| Root cause | `PathChecker.Check` evaluates the proxy-supplied original URI and then unconditionally evaluates `r.URL.Path`, which in subrequest mode is Anubis's own `/.within.website/x/cmd/anubis/api/check` route |
| Prerequisite policy | An earlier `ALLOW` rule using `path_regex` that matches the internal check path (for example unanchored `/api/`) before a later real-path `DENY` or `CHALLENGE` rule |
| Verified effect | Auth subrequest for protected `/admin/secret` with trusted proxy `X-Forwarded-Uri` returned `200` ALLOW (`You are not a bot!`); the same path requested directly returned `403` DENY |

## Summary

In subrequest-authentication mode (`TARGET=" "`), `PathChecker.Check` first evaluates the protected URI from `X-Original-Uri` / `X-Forwarded-Uri`. It then **falls through and evaluates `r.URL.Path` as well**. For every auth subrequest, `r.URL.Path` is not the protected path; it is Anubis's fixed internal route `/.within.website/x/cmd/anubis/api/check` (optionally under a base prefix).

Therefore a `path_regex` rule can match the internal auth-check path. Because `path_regex` uses Go's unanchored `regexp.MatchString`, a common unanchored API allow rule such as:

```yaml
- name: allow-api-path-regex
  action: ALLOW
  path_regex: /api/
```

matches the substring `/api/check` inside `/.within.website/x/cmd/anubis/api/check`. In subrequest mode it matches **every** auth subrequest, even when the proxy-supplied original URI is `/admin/secret` and the client sends no `X-Original-Uri`. Since bot rules are first-match-wins, this earlier `ALLOW` shadows a later `DENY` or `CHALLENGE` rule for the real path, and the front proxy admits the protected request.

Unlike Base Finding A (spoofing `X-Original-Uri`), this bypass does not require the client to supply any original-URI header: it works with the trusted header set by the documented Nginx/Caddy/Traefik subrequest configuration.

## Root cause

`lib/policy/checker.go:117-137` checks the original header, but then always also checks `r.URL.Path`:

```go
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

In subrequest mode `r.URL.Path` is the internal `/api/check` endpoint, not the protected URI. `regexp.MatchString` is unanchored, so any `path_regex` that matches a substring of `/.within.website/x/cmd/anubis/api/check` (such as `/api/`, `api/check`, or `check`) matches every protected request.

Bot rules are evaluated in order and the first non-WEIGH match returns immediately (`lib/anubis.go:915-934`). A matching ALLOW rule therefore prevents a later real-path DENY/CHALLENGE rule from ever being evaluated.

By contrast, CEL `path` special-cases subrequest mode and returns only the header-derived path (`lib/policy/celchecker.go:77-91`), so the equivalent CEL expression `path.startsWith("/api/")` does not have this internal-path match behavior.

## Proof of concept

A temporary test was added to the isolated audit copy at `/tmp/opencode/anubis-contentlength-audit/lib/audit_subrequest_internal_path_test.go` and run with:

```sh
cd /tmp/opencode/anubis-contentlength-audit
GOTOOLCHAIN=go1.27.5 GOMODCACHE=/home/miku6/go/pkg/mod \
  go test ./lib -run TestAuditSubrequestInternalPathRegexBypass -v -count=1
```

The policy evaluated in subrequest mode is:

```yaml
bots:
  - name: allow-api-path-regex
    action: ALLOW
    path_regex: /api/
  - name: deny-admin
    action: DENY
    path_regex: ^/admin
thresholds:
  - name: allow-all
    expression: "true"
    action: ALLOW
status_codes:
  CHALLENGE: 401
  DENY: 403
```

The test sends a normal auth subrequest with the proxy-supplied original path and **no** client `X-Original-Uri`:

```text
GET /.within.website/x/cmd/anubis/api/check HTTP/1.1
Host: anubis.example.com
X-Real-IP: 203.0.113.8
User-Agent: curl/8.5.0
X-Forwarded-Proto: https
X-Forwarded-Host: example.com
X-Forwarded-Uri: /admin/secret
X-Forwarded-Method: GET
```

Observed result:

```text
subrequest to protected /admin/secret: status=200 body-prefix="<!doctype html><html lang=\"en\"><head><title>You are not a bot!</title>..."
```

The earlier `allow-api-path-regex` rule matched the internal `.../api/check` path and returned ALLOW, so the later `deny-admin` rule was never reached.

As a control, requesting `/admin/secret` directly (so `r.URL.Path` is the protected path, not the internal auth endpoint) hits the DENY rule:

```text
control direct /admin/secret: status=403 body-prefix="<!doctype html><html lang=\"en\"><head><title>Oh noes!</title>..."
INFO explicit deny ... path=/admin/secret ... check_result.name=bot/deny-admin check_result.rule=DENY
```

## Exploit preconditions

1. Anubis is operated in subrequest-authentication mode (`TARGET=" "`), as in the documented Nginx, Caddy, or Traefik configurations.
2. The policy contains an ALLOW rule using `path_regex` that matches the internal auth-check path and appears before a DENY/CHALLENGE rule that should apply to the protected request. An unanchored API allow rule such as `path_regex: /api/` is enough because the internal path ends in `/api/check`.
3. The front proxy supplies the real protected path via `X-Forwarded-Uri` (normal for Caddy/Traefik and the documented Nginx setup). This exploit does **not** depend on `X-Original-Uri` at all; the test omits it entirely.
4. The client requests a path that would be denied or challenged under the real URL if the earlier ALLOW rule did not match.

The shipped default policy contains no rule that matches the internal auth-check path, so a stock installation is not directly affected. Any subrequest-mode deployment with an unanchored (or otherwise internal-path-matching) `path_regex` ALLOW rule is affected.

## Impact

- **Unconditional subrequest policy bypass:** Every protected request is evaluated against the internal check path for any matching `path_regex` rule. An earlier API allow rule admits all paths, including paths covered by later path-scoped DENY or CHALLENGE rules.
- **Rule shadowing:** Because evaluation is first-match-wins, the real protected path is never examined for the shadowing rule; the front proxy receives ALLOW and forwards the request to the origin.
- **Interaction with Base Finding A:** Even a deployment that correctly strips client-supplied `X-Original-Uri` and relies only on proxy-set `X-Forwarded-Uri` remains vulnerable to this internal-path matching behavior.

## Distinctness from earlier findings

- **Base Additional Findings Finding A** covers client-spoofed `X-Original-Uri` taking precedence over the real proxy header. This finding does not spoof any header: the trusted `X-Forwarded-Uri: /admin/secret` is honored and the bypass occurs because the subsequent fallback check matches the fixed internal `/api/check` path. A fix for Finding A (removing/trusting only `X-Forwarded-Uri` or stripping `X-Original-Uri`) would not fix this fallback match.
- **Base Additional Findings CEL `query` finding** covers query parameters ignoring `X-Forwarded-Uri`; this is the `path_regex` checker evaluating `r.URL.Path`, not `query`.
- **Additional Findings 19** covers the CEL `method` variable; **Additional Findings 22** covers the CEL `contentLength` variable. Both are different attributes and different code paths; this finding is `PathChecker.Check`'s double-evaluation of the original header plus the internal URL path.
- **Additional Findings 21** is an optional OCI-registry import ALLOW rule in normal reverse-proxy mode; it does not involve subrequest mode or the internal auth endpoint.

## Remediation

1. In subrequest mode, evaluate only the trusted original-URI header when it is present; do not fall through to `r.URL.Path` for auth subrequests. Only use `r.URL.Path` when no original-URI header is available (for example direct `/api/check` probes).
2. Prefer a single final path value computed once in a helper shared by `PathChecker.Check`, `ValidateRequestPath`, and CEL `path`, so all policy checkers evaluate exactly the same protected path.
3. Require/anchor the original URI header handling and reject conflicting `X-Original-Uri` / `X-Forwarded-Uri` values if both are present, as recommended in Finding A.
4. Add a regression test with a `path_regex: /api/` ALLOW rule followed by `path_regex: ^/admin` DENY, in subrequest mode with `X-Forwarded-Uri: /admin/secret` and no `X-Original-Uri`, verifying that the internal `/api/check` path cannot satisfy any policy rule.
