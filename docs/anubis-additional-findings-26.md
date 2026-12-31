# Anubis v1.29.1: Additional Findings 26 (Caddy `forward_auth` query passthrough turns no-target `ServeHTTPNext` into an open redirect on allowed paths)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Open redirect in the documented Caddy subrequest-authentication deployment  
**Severity:** Medium (phishing / trusted-origin redirect; also usable on any authenticated path with a valid cookie; mitigated only when `--redirect-domains` is explicitly configured)

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/http.go` (`Server.ServeHTTPNext`), documented Caddy `forward_auth` configuration in `docs/docs/admin/configuration/subrequest-auth.mdx` |
| Root cause | In subrequest mode (`TARGET=" "`), `s.next` is `nil`, so an `ALLOW` rule reaches `ServeHTTPNext`'s no-target happy-page branch. That branch reads the client-controlled `redir` query parameter and returns `302 Location: <redir>`. Caddy's `forward_auth` rewrites only the path to `/api/check` and deliberately retains the original query string, so a request to any allowed URL with `?redir=https://evil.example/` causes `/api/check?redir=...` to return a redirect. Caddy copies every non-2xx auth response back to the client. |
| Prerequisite | Documented Caddy subrequest configuration (`TARGET=" "`, `forward_auth ... { uri /.within.website/x/cmd/anubis/api/check }`); default `--redirect-domains` (empty) |
| Verified effect | A Caddy-shaped auth subrequest for `/favicon.ico?redir=https://evil.example/` to `/api/check?redir=https://evil.example/` returns `302` with `Location: https://evil.example/` and body `<a href="https://evil.example/">Found</a>.`; without `redir` the same request returns the normal `200` happy page, and a protected path with a browser UA/no cookie returns `401` |
| Impact | Links on the legitimate application origin (`https://app.example/favicon.ico?redir=https://evil.example/`, `/robots.txt?...`, `/sitemap.xml?...`, or any custom `ALLOW` path; and any protected path for a user who already has an Anubis cookie) immediately redirect the victim to an attacker-controlled site through Caddy. The response comes from the trusted application domain, making it useful for phishing and reputation abuse. |

## Background: the documented Caddy setup

`docs/docs/admin/configuration/subrequest-auth.mdx:207-220` documents:

```caddy
route {
    reverse_proxy /.within.website/* 127.0.0.1:8923
    forward_auth 127.0.0.1:8923 {
        uri /.within.website/x/cmd/anubis/api/check
        trusted_proxies private_ranges
        @unauthorized status 401
        handle_response @unauthorized {
            redir * /.within.website/?redir={uri} 307
        }
    }
}
```

Caddy's `forward_auth` documentation states:

- `uri` is "the URI (path and query) to set on the request sent to the upstream".
- If the upstream returns `2xx`, access is granted; **"if the upstream responds with any other status code, then the upstream's response is copied back to the client."**

Caddy's `uri` rewrite preserves the original request's query string unless the configured URI ends with `?`. This is intentional upstream behavior, documented in Caddy issue [#6795](https://github.com/caddyserver/caddy/issues/6795): with `uri /api/authz/forward-auth`, Caddy sends `GET /api/authz/forward-auth?<original query>`, and the reporter's workaround is `uri /api/authz/forward-auth?`. The Anubis Caddy example uses the form without the trailing `?`.

## Root cause in Anubis

In subrequest mode, `TARGET` is a space, so `cmd/anubis/main.go:351-358` leaves `rp`/`Next` nil. When an `ALLOW` rule matches, `lib/anubis.go:458-462` calls `ServeHTTPNext`:

```go
case config.RuleAllow:
    lg.DebugContext(r.Context(), "allowing traffic to origin (explicit)")
    setDownstreamRiskHeaders(r.Header, cr, "")
    s.ServeHTTPNext(w, r)
    return true
```

`ServeHTTPNext` (`lib/http.go:510-532`) has a branch for `s.next == nil`:

```go
if s.next == nil {
    w.Header().Set("Cache-Control", "no-store")
    if !prepareChallengeForm(w, r) {
        return
    }
    defer cleanupChallengeForm(r)
    localizer := localization.GetLocalizer(r)

    redir := r.FormValue("redir")
    if _, err := s.validateRedirect(redir); err != nil {
        s.rejectRedirect(w, r, err)
        return
    }

    if redir != "" {
        http.Redirect(w, r, redir, http.StatusFound)
        return
    }

    templ.Handler(... ...).ServeHTTP(w, r)
}
```

This branch is intended for the no-target "happy page" flow, but in a Caddy auth subrequest it receives the original request's query string because `forward_auth` only rewrites the path. An external `https://` value passes `validateRedirect` (`lib/http.go:65-97`) whenever `RedirectDomains` is empty, which is the default (`cmd/anubis/main.go:68`: "Leaving this unset allows any domain"; the subrequest guide never sets `--redirect-domains`).

The default policy includes several public `ALLOW` path rules, for example `data/common/keep-internet-working.yaml:5-13`:

```yaml
- name: favicon
  path_regex: ^/favicon\.(?:ico|png|gif|jpg|jpeg|svg)$
  action: ALLOW
- name: robots-txt
  path_regex: ^/robots\.txt$
  action: ALLOW
- name: sitemap
  path_regex: ^/sitemap\.xml$
  action: ALLOW
```

A Caddy auth subrequest for `/favicon.ico?redir=https://evil.example/` carries `X-Forwarded-Uri: /favicon.ico?redir=https://evil.example/`, whose parsed path is `/favicon.ico`; the `favicon` rule matches, `RuleAllow` calls `ServeHTTPNext`, and the `redir` value is taken from the auth request query string (`/api/check?redir=...`). Caddy then copies the resulting `302` to the client.

The same happens for any path that matches an `ALLOW` rule after a user has solved a challenge (the `PASS` path also reaches `ServeHTTPNext` once a valid cookie is presented), and for custom `ALLOW` rules (e.g. `/health`, public assets, API prefixes). In a real browser request to a protected path with no cookie, the subrequest returns `401` instead, so the victim needs either an allowed path or an existing Anubis cookie.

## Proof of concept

The isolated test is in `/tmp/opencode/anubis-contentlength-audit/lib/audit_subrequest_caddy_test.go`:

```go
func TestAuditCaddyQueryRedirOpenRedirect(t *testing.T) {
    pol, err := LoadPoliciesOrDefault(t.Context(), "", 4, "error", true)
    if err != nil {
        t.Fatalf("LoadPoliciesOrDefault: %v", err)
    }
    s, err := New(Options{Policy: pol, Target: " "})
    if err != nil {
        t.Fatalf("New: %v", err)
    }

    // Caddy forward_auth: GET /api/check?redir=https://evil.example/
    req := httptest.NewRequest(http.MethodGet,
        "http://127.0.0.1:8923/.within.website/x/cmd/anubis/api/check?redir=https://evil.example/", nil)
    req.Host = "app.example"
    req.Header.Set("X-Real-IP", "203.0.113.8")
    req.Header.Set("X-Forwarded-For", "203.0.113.8")
    req.Header.Set("X-Forwarded-Host", "app.example")
    req.Header.Set("X-Forwarded-Proto", "https")
    req.Header.Set("X-Forwarded-Uri", "/favicon.ico?redir=https://evil.example/")
    req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0")

    w := httptest.NewRecorder()
    s.ServeHTTP(w, req)
    // w.Code == 302, w.Header().Get("Location") == "https://evil.example/"
}
```

Command:

```shell
cd /tmp/opencode/anubis-contentlength-audit
go test ./lib -run 'TestAuditCaddyQueryRedirOpenRedirect' -v -count=1
```

Observed output:

```text
=== RUN   TestAuditCaddyQueryRedirOpenRedirect
    audit_subrequest_caddy_test.go:106: Caddy-shaped ALLOW subrequest with redir query: status=302 location="https://evil.example/" body-prefix="<a href=\"https://evil.example/\">Found</a>.\n\n"
    audit_subrequest_caddy_test.go:113: control ALLOW subrequest without redir query: status=200 location=""
    audit_subrequest_caddy_test.go:119: control protected path with redir query, no cookie: status=401 location=""
--- PASS: TestAuditCaddyQueryRedirOpenRedirect (0.04s)
```

A second test in the same file (`TestAuditSubrequestHostIsInternalUpstreamHost`) is unrelated to this finding and is not relied on here.

## End-to-end behavior in Caddy

1. Victim opens `https://app.example/favicon.ico?redir=https://evil.example/`.
2. Caddy's `forward_auth` creates the auth request `GET /api/check?redir=https://evil.example/` (original query retained because the configured `uri` has no trailing `?`) and sets `X-Forwarded-Uri: /favicon.ico?redir=https://evil.example/`.
3. Anubis's path checker evaluates `X-Forwarded-Uri` as `/favicon.ico`, the default `favicon` `ALLOW` rule matches, and `ServeHTTPNext` reads `redir` from `r.FormValue("redir")` (`https://evil.example/`).
4. `validateRedirect` accepts the absolute HTTPS URL because `RedirectDomains` is empty. Anubis responds `302 Location: https://evil.example/`.
5. Caddy treats the non-2xx auth response as the final response and copies the `302` to the victim.

## Remediation

- In Anubis, do not honor `redir` from the auth-subrequest query in subrequest mode. `ServeHTTPNext`'s `s.next == nil` redirect flow should be disabled when `s.policy.SubrequestMode` is true (the happy page is only an auth-approval signal; Caddy/Nginx must not redirect from an auth check). Alternatively, strip/ignore `redir` for the internal `/api/check` path.
- In the documented Caddy configuration, change the URI to include the trailing `?`:

  ```caddy
  uri /.within.website/x/cmd/anubis/api/check?
  ```

  This strips the original query string from the auth request URI while preserving it in `X-Forwarded-Uri` (per Caddy issue #6795). Operators can also add `header_up X-Forwarded-Uri {path}` if they do not need query-based policy rules.
- Set `--redirect-domains` to the legitimate application domains where redirects are expected. This blocks the cross-origin redirect at `validateRedirect`, though it does not fix the misleading happy-page redirect semantics.
- Do not expose the internal `/.within.website/x/cmd/anubis/api/check` endpoint directly to untrusted clients without the proxy's request protections; clients can call it directly with chosen query strings and path headers.
