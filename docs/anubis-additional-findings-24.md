# Anubis v1.29.1: Additional Findings 24 (Documented Nginx `auth_request` configuration forwards no original URI, so path-scoped rules evaluate the internal `/api/check` path)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Policy enforcement bypass / incomplete subrequest-authentication integration  
**Severity:** High in documented Nginx subrequest-auth deployments that rely on path-scoped `DENY`/`CHALLENGE` rules or CEL `path` rules; Medium overall because the shipped default policy has no security-critical path-scoped rule.

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `docs/docs/admin/configuration/subrequest-auth.mdx` (Nginx examples), `lib/policy/checker.go` (`PathChecker.Check`), `lib/policy/celchecker.go` (`CELRequest.ResolveName`) |
| Root cause | The documented Nginx `auth_request` configuration never sets `X-Forwarded-Uri` or `X-Original-Uri`, and Nginx's `auth_request` module does not add one automatically. In subrequest mode both `PathChecker` and CEL `path` fall back to `r.URL.Path`, which is Anubis's internal `/.within.website/x/cmd/anubis/api/check` endpoint rather than the protected request path. |
| Prerequisite policy | A path-scoped `DENY` or `CHALLENGE` rule (`path_regex` or CEL `path`) protecting a real path, followed by an allowing threshold/fallback for the client |
| Verified effect | An exact Nginx-shaped auth subrequest (no `X-Forwarded-Uri` or `X-Original-Uri`) for protected `/admin/secret` returned `200` ALLOW for both a `path_regex: ^/admin` DENY rule and a CEL `path == "/admin/secret"` DENY rule. Adding a proxy-supplied `X-Forwarded-Uri: /admin/secret` returned `403` DENY. |

## Summary

Anubis's subrequest-authentication mode expects the front proxy to pass the original request path in `X-Original-Uri` or `X-Forwarded-Uri`. Caddy's `forward_auth` and Traefik's `forwardAuth` provide such headers, but the **documented Nginx configuration does not**:

* `docs/docs/admin/configuration/subrequest-auth.mdx:74-104` configures:
  * `proxy_set_header X-Real-IP $remote_addr;`
  * `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`
  * `proxy_set_header Host $http_host;`
  * `proxy_pass_request_body off;`
  * `proxy_set_header content-length "";`
  * `auth_request /.within.website/x/cmd/anubis/api/check;`
* It never sets `X-Forwarded-Uri` or `X-Original-Uri`.
* The complete Nginx example at `docs/docs/admin/configuration/subrequest-auth.mdx:124-156` has the same omission (it only inherits the server-level `X-Real-IP` and `X-Forwarded-For` headers).
* Nginx's `auth_request` module creates an internal subrequest but does not fabricate either header. Nginx's own `auth_request` documentation example explicitly adds `proxy_set_header X-Original-URI $request_uri;` for this reason; Anubis's Nginx example does not.

When neither header is present, Anubis evaluates the path of the **auth subrequest itself**:

* `PathChecker.Check` (`lib/policy/checker.go:117-137`) uses `r.Header.Get("X-Original-Uri")`, then `X-Forwarded-Uri`, and if both are empty evaluates `r.URL.Path`.
* CEL `path` (`lib/policy/celchecker.go:77-91`) performs the same header lookup and falls back to `cr.URL.Path`.
* The `/api/check` route is registered at `lib/config.go:214`, so every auth subrequest arrives with `r.URL.Path` equal to the fixed internal route `/.within.website/x/cmd/anubis/api/check` (or `BasePrefix + ...`).

Consequently, path-scoped rules never see the protected path in a standard documented Nginx deployment. A `DENY` or `CHALLENGE` rule with `path_regex: ^/admin` or `expression: 'path == "/admin/secret"'` does not match, evaluation proceeds to the later threshold/fallback, and an otherwise-allowed client is admitted to `/admin/secret`. This is the failure mode Nginx's official example prevents by explicitly forwarding `$request_uri`.

Unlike Additional Finding 23, this does **not** require any `path_regex` rule that happens to match the internal `/api/check` string, and it affects exact/anchored path rules and CEL `path` rules as well. Unlike Base Finding A, the client does not need to spoof `X-Original-Uri`: an ordinary client sends neither header, and the documented Nginx configuration supplies neither.

## Root cause

### 1. Documented Nginx config omits the original-URI header

`docs/docs/admin/configuration/subrequest-auth.mdx:74-104`:

```nginx
location /.within.website/ {
    proxy_pass http://127.0.0.1:8923;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header Host $http_host;
    proxy_pass_request_body off;
    proxy_set_header content-length "";
    auth_request off;
}

location @redirectToAnubis {
    return 307 /.within.website/?redir=$scheme://$host$request_uri;
    auth_request off;
}
...
location / {
    auth_request /.within.website/x/cmd/anubis/api/check;
    error_page 401 = @redirectToAnubis;
}
```

There is no `proxy_set_header X-Forwarded-Uri $request_uri;` or `proxy_set_header X-Original-Uri $request_uri;`. The complete example at lines 124-156 also does not add one. The Nginx `auth_request` subrequest inherits incoming client headers, but a normal client does not send either header; the subrequest path itself is `/.within.website/x/cmd/anubis/api/check`.

### 2. Anubis falls back to the internal subrequest URL

`lib/policy/checker.go:117-137`:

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

`lib/policy/celchecker.go:77-91` has the same fallback for CEL `path`:

```go
case "path":
    if cr.subRequestMode {
        original := cr.Header.Get("X-Original-Uri")
        if original == "" {
            original = cr.Header.Get("X-Forwarded-Uri")
        }
        if original != "" {
            u, err := url.ParseRequestURI(original)
            if err != nil {
                return nil, false
            }
            return pathForPolicy(u.Path), true
        }
    }
    return pathForPolicy(cr.URL.Path), true
```

`lib/config.go:214` registers the handler at the fixed internal check route:

```go
registerWithPrefix(anubis.APIPrefix+"check", internal.NoStoreCache(http.HandlerFunc(result.maybeReverseProxyHttpStatusOnly)), "")
```

### 3. Missing path match falls through to an allow result

Bot rules are evaluated in order and the first non-`WEIGH` match returns (`lib/anubis.go:915-935`). When the path-scoped rule fails to match the internal path, evaluation continues to the policy thresholds (`lib/anubis.go:937-970`) and, if no threshold matches, to the default allow result (`lib/anubis.go:972-980`). With an allowing threshold for the client's weight (for example, a non-Mozilla client under the default policy's weight-0 threshold, or an explicit allow-all threshold), the auth subrequest returns `200`, which Nginx treats as successful authentication.

## Verified proof of concept

Temporary test added to the isolated audit copy at `/tmp/opencode/anubis-contentlength-audit/lib/audit_nginx_missing_forwarded_uri_test.go`:

```sh
cd /tmp/opencode/anubis-contentlength-audit
GOTOOLCHAIN=go1.27.5 GOMODCACHE=/home/miku6/go/pkg/mod \
  go test ./lib -run 'TestAuditNginxMissingForwardedURI' -v -count=1
```

### Test 1: `path_regex` and CEL path rules, no original-URI header

Policy:

```yaml
bots:
  - name: deny-admin-path-regex
    action: DENY
    path_regex: ^/admin
  - name: deny-admin-cel-path
    action: DENY
    expression: 'path == "/admin/secret"'
thresholds:
  - name: allow-all
    expression: "true"
    action: ALLOW
status_codes:
  CHALLENGE: 401
  DENY: 403
```

The request matches the headers produced by the documented Nginx setup: `Host: example.com`, `X-Real-IP: 203.0.113.8`, `X-Forwarded-For: 203.0.113.8`, `User-Agent: curl/8.5.0`, path `/.within.website/x/cmd/anubis/api/check`, and **no** `X-Forwarded-Uri` or `X-Original-Uri`. No client header spoofing is performed.

Observed:

```text
documented Nginx subrequest, no original-URI header: status=200 body-prefix="<!doctype html><html lang=\"en\"><head><title>You are not a bot!</title>..."
control with proxy-supplied X-Forwarded-Uri: status=403 body-prefix="<!doctype html><html lang=\"en\"><head><title>Oh noes!</title>..."
control direct /admin/secret: status=403 body-prefix="<!doctype html><html lang=\"en\"><head><title>Oh noes!</title>..."
```

The log for the control with `X-Forwarded-Uri: /admin/secret` confirms the rule that should have applied to the protected request:

```text
INFO explicit deny ... path=/admin/secret ... check_result.name=bot/deny-admin-path-regex check_result.rule=DENY
```

### Test 2: CEL `path` alone

The same test binary also runs `TestAuditNginxMissingForwardedURICELPathBypass` with a policy containing only:

```yaml
bots:
  - name: deny-admin-cel-path
    action: DENY
    expression: 'path == "/admin/secret"'
thresholds:
  - name: allow-all
    expression: "true"
    action: ALLOW
```

Observed:

```text
CEL path rule, documented Nginx subrequest without original-URI header: status=200 body-prefix="<!doctype html><html lang=\"en\"><head><title>You are not a bot!</title>..."
CEL path rule control with X-Forwarded-Uri /admin/secret: status=403 body-prefix="<!doctype html><html lang=\"en\"><head><title>Oh noes!</title>..."
```

The control logs show the CEL DENY rule matching only when `X-Forwarded-Uri` is supplied:

```text
INFO explicit deny ... path=/admin/secret ... check_result.name=bot/deny-admin-cel-path check_result.rule=DENY
```

## Exploit preconditions

1. Anubis is operated in subrequest-authentication mode (`TARGET=" "`) with the documented Nginx `auth_request` configuration, including the minimal location blocks or the complete example, without an operator-added `X-Forwarded-Uri` / `X-Original-Uri` forwarding directive.
2. The policy relies on path-scoped `path_regex` or CEL `path` rules for a security decision (for example `DENY`/`CHALLENGE` for `/admin` or an exact protected path).
3. Requests that should be denied/challenged otherwise do not match an earlier rule (UA/weight), and an allowing threshold/fallback applies. Under the shipped default policy, non-Mozilla/unknown clients have weight 0 and are allowed; operators commonly also add allow thresholds.
4. The protected route is reachable through the Nginx `location /` block using `auth_request` and Nginx interprets the `200` subrequest response as authentication success. (The documented policy note already requires changing `DENY`/`CHALLENGE` status codes from `200` to `401`/`403` so Nginx does not treat a denial as success.)

No forged header is required. Sending a normal request to the protected path is sufficient in the documented Nginx topology.

## Impact

- **Path-based access controls are bypassed in the documented Nginx setup:** `DENY` and `CHALLENGE` rules keyed on the real path never fire because the evaluated path is always the internal `/api/check` URI. This applies to anchored/exact `path_regex` rules as well as CEL `path` expressions.
- **Broken allowlisting and availability:** Path-scoped `ALLOW` rules (for example the shipped `keep-internet-working` rules and imported API/Docker client rules) also fail to match, causing legitimate requests to be challenged or denied. If a path allow rule was meant to protect access ordering, the failure can instead fall through to a later permissive threshold.
- **No header spoofing needed:** The failure occurs for ordinary clients in the exact configuration published by Anubis's Nginx subrequest-auth documentation. The official Nginx documentation includes the missing `X-Original-URI` header, indicating this is a required integration step that Anubis's example omits.

## Distinctness from earlier findings

- **Base Additional Findings Finding A** (`X-Original-Uri` spoofing) requires a client to send a forged `X-Original-Uri` header that overrides the proxy's real path header. This finding sends neither header: the documented Nginx configuration supplies no original path at all, and a normal client simply omits both headers. Fixing Finding A by stripping client `X-Original-Uri` would not fix this omission.
- **Additional Findings 23** requires the proxy to supply the real path via `X-Forwarded-Uri`, and an earlier `path_regex` ALLOW rule that happens to match the internal `/api/check` path (for example unanchored `/api/`). Here no `X-Forwarded-Uri` is present in the documented Nginx configuration, and a `path_regex: ^/admin` DENY and an exact CEL `path == "/admin/secret"` DENY both fail to match. A fix for Finding 23 that suppresses the internal-path fallback *when a real header is present* would still leave this case broken; the missing-header case must be rejected or fixed by forwarding the original path.
- **Base Additional Findings Finding E** concerns CEL `query` ignoring the original query in subrequest mode. This finding concerns the missing original **path** header and the `PathChecker`/CEL `path` fallback, though both are symptoms of incomplete Nginx subrequest forwarding.
- **Additional Findings 19 (`method`) and 22 (`contentLength`)** concern different CEL variables on the internal auth subrequest; this finding concerns the path attribute used by both `path_regex` and CEL `path` in an Nginx integration that does not forward the relevant header.
- **Additional Findings 21** is an optional OCI-registry import shadowing issue in normal reverse-proxy mode; it does not involve Nginx `auth_request` or path forwarding.

## Remediation

1. **Fix the documented Nginx configuration** in both the minimal blocks (`docs/docs/admin/configuration/subrequest-auth.mdx:74-104`) and complete example (`:124-156`) by forwarding and sanitizing the original URI, for example:
   ```nginx
   proxy_set_header X-Original-Uri "";
   proxy_set_header X-Forwarded-Uri $request_uri;
   ```
   Clearing client-supplied `X-Original-Uri` is important because Anubis currently gives that client-controllable header precedence (Base Finding A). The same change should be applied to the integration fixture at `test/nginx-external-auth/conf.d/default.conf`.
2. **Fail closed when the original URI is absent in subrequest mode.** Rather than silently evaluating `r.URL.Path` (which is Anubis's own `/api/check` route), `PathChecker` and CEL `path` should treat a missing original-URI header in subrequest mode as a configuration/integration error or an explicit denied check. A direct-check compatibility path can be limited to non-subrequest mode or to requests explicitly marked as trusted internal calls.
3. **Prefer one path-resolution helper** shared by `PathChecker`, CEL `path`, and `ValidateRequestPath`, and add an integration test that runs the documented Nginx headers against a `path_regex: ^/admin` DENY and a CEL `path == "/admin/secret"` DENY, verifying either DENY or a clear integration error when the original-URI header is missing.
4. **Clarify proxy responsibilities in docs:** state that every subrequest-auth proxy must forward the original path in a trusted header, sanitize client-supplied path headers, and that Caddy/Traefik do this automatically while Nginx requires explicit `proxy_set_header` directives.
