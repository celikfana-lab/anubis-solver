# Anubis v1.29.1: Additional Findings 19 (Subrequest authentication evaluates the proxy's `GET` method, bypassing method-scoped policy rules)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Policy enforcement bypass / incorrect request-attribute evaluation in subrequest-authentication mode  
**Severity:** High in deployments that use `method` in a bot rule or expression; Medium overall because the shipped default policy has no method-scoped bot rule.

## Summary

In subrequest-authentication mode (`TARGET=" "`), Anubis evaluates the CEL `method` variable from `r.Method` of the internal `/api/check` request. All three documented subrequest fronting modes rewrite that internal request to `GET`; Caddy and Traefik also forward the real method in `X-Forwarded-Method`, but Anubis never reads it.

As a result, every method-scoped policy rule sees `method == "GET"` for every original request, including original `POST`, `PUT`, `DELETE`, and `PATCH` requests. A rule such as the documented `require-fcrdns-for-post` example:

```yaml
- name: require-fcrdns-for-post
  action: DENY
  expression:
    all:
      - method == "POST"
      - "!verifyFCrDNS(remoteAddress)"
```

never matches in subrequest mode. A client that would be denied (or challenged) when Anubis sees its real `POST` method is instead evaluated as `GET`; if no other rule matches, the default threshold (`weight <= 0` -> `ALLOW`) admits the request, and the front proxy lets the original `POST` through.

## Root cause

`lib/policy/celchecker.go` resolves `method` directly from the `http.Request` passed to the policy engine:

```go
case "method":
    return cr.Method, true
```

Subrequest mode special-cases only `path` (by reading `X-Original-Uri` / `X-Forwarded-Uri`), not `method`:

```go
case "path":
    if cr.subRequestMode {
        original := cr.Header.Get("X-Original-Uri")
        if original == "" {
            original = cr.Header.Get("X-Forwarded-Uri")
        }
        ...
    }
```

There is no read of `X-Forwarded-Method` anywhere in the Anubis Go sources.

The documented front proxies behave as follows:

- **Nginx `auth_request`:** `ngx_http_subrequest()` sets every subrequest to `GET` (`sr->method = NGX_HTTP_GET; sr->method_name = ngx_http_core_get_method`). The Anubis Nginx example in `docs/docs/admin/configuration/subrequest-auth.mdx` does not add a method header.
- **Caddy `forward_auth`:** always rewrites the auth request to `GET` and sets `X-Forwarded-Method` to the original method (`forwardauth/caddyfile.go`: `Method: "GET"` and `X-Forwarded-Method: {http.request.method}`).
- **Traefik `forwardAuth`:** defaults to `GET` (`forwardReqMethod := http.MethodGet`; only `preserveRequestMethod` changes it) and sets `X-Forwarded-Method` to the original method (`forward.go`).

Thus the original method is available in the subrequest (or was deliberately rewritten by the proxy), but Anubis evaluates the rewritten `GET`.

## Proof of concept

A temporary test was added to the isolated audit copy at `lib/audit_subrequest_method_test.go` and run with:

```sh
go test ./lib -run TestAuditSubrequestMethodBypass -v -count=1
```

It loads this policy in subrequest mode:

```yaml
bots:
  - name: deny-post
    action: DENY
    expression: 'method == "POST"'
thresholds:
  - name: allow-all
    expression: "true"
    action: ALLOW
status_codes:
  CHALLENGE: 401
  DENY: 403
```

It then sends the request shape produced by Caddy/Traefik (and, minus the `X-Forwarded-Method` header, by Nginx's `auth_request`):

```text
GET /.within.website/x/cmd/anubis/api/check HTTP/1.1
Host: anubis.example.com
X-Real-IP: 203.0.113.7
User-Agent: curl/8.5.0
X-Forwarded-Proto: https
X-Forwarded-Host: example.com
X-Forwarded-Uri: /protected
X-Forwarded-Method: POST
```

Observed result:

```text
simulated auth subrequest (GET + X-Forwarded-Method: POST): status=200 body-prefix="<!doctype html><html lang=\"en\"><head><title>You are not a bot!</title>..."
control (POST /api/check): status=403 body-prefix="<!doctype html><html lang=\"en\"><head><title>Oh noes!</title>..."
```

The GET subrequest carrying the original method is treated as `GET` and returns `200` (the `ALLOW` path), bypassing the `DENY` rule. As a control, sending `POST` directly to `/api/check` causes Anubis to see `POST` and return `403` from the same rule.

## Exploit preconditions

1. Anubis is operated in subrequest-authentication mode (`TARGET=" "`), as in the documented Nginx, Caddy, or Traefik configurations.
2. A policy rule uses the CEL `method` variable for a `DENY` or `CHALLENGE` decision (for example, the documented `require-fcrdns-for-post` rule, or a rule that protects state-changing `POST` endpoints). This is a documented policy feature and appears in shipped examples such as `data/common/allow-api-like.yaml`, `data/apps/allow-api-routes.yaml`, and `data/apps/bookstack-saml.yaml`.
3. The attacker sends an original request whose method is not `GET` (typically `POST`) and has a policy outcome that would differ if the real method were evaluated (for example, a non-browser client with weight 0 that would otherwise be admitted only after the method-specific rule is missed).

The shipped default policy does not contain a method-scoped bot rule, so a stock installation is not directly affected. Any installation relying on method-scoped rules under the documented subrequest setup is affected.

## Impact

- **DENY/CHALLENGE bypass:** Method-specific `DENY` and `CHALLENGE` rules do not fire for the original non-GET request. The front proxy receives the subrequest's `ALLOW` decision (or a different threshold decision) and forwards the original unsafe method to the origin, bypassing the intended bot/access policy.
- **ALLOW misclassification:** Conversely, a method-specific `ALLOW` rule intended for `GET` (for example, a read-only route) also matches `POST`/`DELETE` requests to the same path, because the internal method is always `GET`. If the rule was intended to keep mutating methods behind Anubis, they are admitted as `GET` instead.
- The same stale method is used by `PassChallenge`: the `/api/pass-challenge` endpoint is registered only for `GET`, and policy rules are re-evaluated for the redirect target using that GET request. A challenge issued for an original `POST` cannot be bound to the method-specific rule that would have applied to the original request.

## Remediation

Preserve the original request method in subrequest mode, mirroring the existing handling for paths:

1. When the request is a subrequest (`SubrequestMode` or `/api/check`), use a trusted original-method header (for example `X-Forwarded-Method` or `X-Original-Method`) instead of `r.Method` in `CELRequest.ResolveName("method")` and in any other method checks.
2. Prefer a header supplied only by the front proxy; for Nginx `auth_request`, configure it explicitly (for example `proxy_set_header X-Original-Method $request_method` in the `/.within.website/` location). Caddy and Traefik already set `X-Forwarded-Method` by default.
3. Normalize and validate the forwarded method against a safe token grammar before use, and fall back to `r.Method` if it is absent so direct requests continue to work.
4. Add a regression test that sends `GET /api/check` with `X-Forwarded-Method: POST` and verifies that a method-scoped `DENY` or `CHALLENGE` rule matches.
