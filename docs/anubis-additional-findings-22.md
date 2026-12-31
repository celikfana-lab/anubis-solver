# Anubis v1.29.1: Additional Findings 22 (Subrequest authentication evaluates the stripped auth subrequest's `contentLength`, bypassing body-size policy rules)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Policy enforcement bypass / incorrect request-attribute evaluation in subrequest-authentication mode  
**Severity:** High in deployments that use `contentLength` in a bot rule or expression; Medium overall because the shipped default policy has no `contentLength`-scoped bot rule.

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/policy/celchecker.go` (`contentLength` variable), subrequest-authentication mode (`TARGET=" "`) |
| Root cause | `CELRequest.ResolveName` returns `cr.ContentLength` from the bodyless `/api/check` auth subrequest instead of the protected request's body size |
| Prerequisite policy | A rule using `contentLength` (for example a `DENY`/`CHALLENGE` with `contentLength > 1048576`) |
| Verified effect | Simulated auth subrequest for a 2 MiB `POST /upload` returned `200` ALLOW with `contentLength=0`; direct control returned `403` DENY with `contentLength=2097152` |

## Summary

In subrequest-authentication mode (`TARGET=" "`), Anubis evaluates the CEL `contentLength` variable from `r.ContentLength` of the internal `/api/check` auth subrequest. The documented Nginx `auth_request` configuration explicitly strips the request body and clears `Content-Length` before sending the subrequest (`proxy_pass_request_body off;` and `proxy_set_header content-length "";`). Caddy `forward_auth` and Traefik `forwardAuth` likewise perform an auth subrequest without the original request body, so the auth request arrives as a bodyless `GET` with `ContentLength == 0`.

As a result, every `contentLength`-based policy rule sees `0` (or, for a chunked auth request, `-1`), regardless of the size of the protected client request. A rule such as:

```yaml
- name: deny-large-upload
  action: DENY
  expression: 'contentLength > 1048576'
```

never matches in subrequest mode. A client that should be denied (or challenged) for uploading a 2 MiB body is evaluated as an empty request; if no other rule matches, the default threshold (`weight <= 0` -> `ALLOW`) admits it, and the front proxy lets the original large request through to the origin.

## Root cause

`lib/policy/celchecker.go` resolves `contentLength` directly from the auth-subrequest `http.Request` passed to the policy engine:

```go
case "contentLength":
    return cr.ContentLength, true
```

Only `path` is special-cased in subrequest mode by reading `X-Original-Uri` / `X-Forwarded-Uri`:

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

There is no read of an original body-size header anywhere in the Anubis Go sources, and `lib/policy/checker.go` has no alternative `Content-Length` checker.

The documented subrequest configuration in `docs/docs/admin/configuration/subrequest-auth.mdx:82-83` deliberately removes the body and length from the auth subrequest:

```nginx
proxy_pass_request_body off;
proxy_set_header content-length "";
```

The same documentation lists `contentLength` as the request's `Content-Length` value without noting that in subrequest mode it is the auth subrequest's value, not the protected request's (`docs/docs/admin/configuration/expressions.mdx:106`).

## Proof of concept

A temporary test was added to the isolated audit copy at `/tmp/opencode/anubis-contentlength-audit/lib/audit_subrequest_contentlength_test.go` and run with:

```sh
cd /tmp/opencode/anubis-contentlength-audit
GOTOOLCHAIN=go1.27.5 GOMODCACHE=/home/miku6/go/pkg/mod \
  go test ./lib -run TestAuditSubrequestContentLengthBypass -v -count=1
```

It loads this policy in subrequest mode:

```yaml
bots:
  - name: deny-large-upload
    action: DENY
    expression: 'contentLength > 1048576'
thresholds:
  - name: allow-all
    expression: "true"
    action: ALLOW
status_codes:
  CHALLENGE: 401
  DENY: 403
```

It then sends the request shape produced by the documented Nginx/Caddy auth subrequest:

```text
GET /.within.website/x/cmd/anubis/api/check HTTP/1.1
Host: anubis.example.com
X-Real-IP: 203.0.113.7
User-Agent: curl/8.5.0
X-Forwarded-Proto: https
X-Forwarded-Host: example.com
X-Forwarded-Uri: /upload
X-Forwarded-Method: POST
X-Forwarded-For: 203.0.113.7
```

Observed result:

```text
subrequest: status=200 contentLength=0 body-prefix="<!doctype html><html lang=\"en\"><head><title>You are not a bot!</title><link rel=\"stylesheet\" href=\"/"
```

The auth subrequest is allowed with `contentLength == 0`, even though it represents an original `POST /upload` with a 2,097,152-byte body.

As a control, the same body and method sent directly to `/api/check` make Anubis see the real length and hit the `DENY` rule:

```text
control: status=403 contentLength=2097152 body-prefix="<!doctype html><html lang=\"en\"><head><title>Oh noes!</title><link rel=\"stylesheet\" href=\"/.within.we"
```

## Exploit preconditions

1. Anubis is operated in subrequest-authentication mode (`TARGET=" "`), as in the documented Nginx, Caddy, or Traefik configurations.
2. A policy rule uses the documented CEL `contentLength` variable for a `DENY` or `CHALLENGE` decision, or uses it in an `ALLOW` rule intended to restrict empty-body requests. No shipped default-policy rule uses `contentLength`, so a stock installation is not directly affected.
3. The front proxy does not forward the original body to Anubis, which is the documented and normal subrequest behavior. Nginx explicitly clears `Content-Length`; the auth subrequest therefore has `ContentLength == 0`.
4. The attacker sends an original request whose body size would change the policy outcome (for example, a large upload that should hit a size-based `DENY`/`CHALLENGE` rule) and whose other attributes otherwise reach an `ALLOW` decision.

## Impact

- **DENY/CHALLENGE bypass:** Size-based or body-presence-based bot rules never fire for protected requests, because Anubis evaluates the bodyless auth subrequest's `contentLength` (`0`). The front proxy receives an `ALLOW` decision and forwards the original large request to the origin.
- **ALLOW misclassification:** An `ALLOW` rule such as `contentLength == 0` intended to admit only empty/read-only requests also matches arbitrary large `POST`/`PUT` bodies in subrequest mode, because the auth request always appears empty.
- The failure also affects challenge redemption: `PassChallenge` re-evaluates policy for the redirect target using the `/api/pass-challenge` GET request, whose `contentLength` is likewise unrelated to the original protected request.

## Distinctness from earlier findings

- **Additional Findings 19** covers the CEL `method` variable in subrequest mode, where the auth request is rewritten to `GET` while Caddy/Traefik provide `X-Forwarded-Method`. This finding is a separate variable (`contentLength`) and a separate resolution branch at `lib/policy/celchecker.go:69-70`. Even if `method` were preserved or `X-Forwarded-Method` were consulted, `contentLength` would remain `0` because the auth subrequest has no body; fixing one does not fix the other.
- **Base Additional Findings A / subrequest path findings** cover `path`/`X-Original-Uri` handling only. **Base Additional Findings B/CEL query finding** covers `query` ignoring `X-Forwarded-Uri` only. Neither covers `contentLength`.
- **Additional Findings 21** is an official optional-import ALLOW-shadowing issue for OCI registry deployments and is unrelated to subrequest attribute evaluation.
- **Additional Findings 17** and **7** concern honeypot `/24` weight poisoning via `internal.RealIP`; they do not involve request body size or subrequest mode.

## Remediation

Preserve the original request body size in subrequest mode, with a value supplied by the front proxy rather than the stripped auth request:

1. When running as an auth subrequest, resolve `contentLength` in `CELRequest.ResolveName` from a trusted original-length header (for example `X-Original-Content-Length`) instead of `r.ContentLength`. Parse the header as a non-negative base-10 integer; reject or treat it as unknown when malformed rather than silently succeeding.
2. Update the documented Nginx configuration to capture the original value before clearing it, for example `proxy_set_header X-Original-Content-Length $http_content_length;` alongside `proxy_pass_request_body off;` and `proxy_set_header content-length "";`. Document equivalent front-proxy configuration for Caddy and Traefik. If an original request uses chunked transfer encoding and has no length header, the policy must define the unknown-length behavior explicitly.
3. As an immediate hardening measure, either disallow `contentLength` in subrequest-mode policies or document that it is not available there, and make policy evaluation fail closed when a rule references `contentLength` without a valid original-length attribute.
4. Add a regression test that sends the documented bodyless auth subrequest carrying an original-length header and verifies that a `contentLength`-scoped `DENY` or `CHALLENGE` rule still matches the protected request's size.
