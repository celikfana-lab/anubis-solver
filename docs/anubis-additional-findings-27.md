# Anubis v1.29.1: Additional Findings 27 (Documented Nginx complete `auth_request` example omits `Host $http_host`, so CEL `host` evaluates the internal Anubis upstream address)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Policy enforcement bypass / incomplete subrequest-authentication integration  
**Severity:** Medium (host-scoped `DENY`/`CHALLENGE` policy bypass; the recommended minimal Nginx snippet is not affected, only the documented "Complete example")

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `docs/docs/admin/configuration/subrequest-auth.mdx` (Nginx "Complete example", lines 124-156), `lib/policy/celchecker.go` (`CELRequest.ResolveName` case `"host"`, lines 71-72), `data/common/domain-fronting.yaml` (built-in `domain-fronting` rule) |
| Root cause | The documented complete Nginx `auth_request` example sets only `X-Real-IP` and `X-Forwarded-For` at server level and does not set `proxy_set_header Host` in the `/.within.website/` location. Nginx therefore sends its `proxy_pass` default Host header, `$proxy_host` (`localhost:8923`), on the internal `/api/check` subrequest. Anubis's CEL `host` variable reads `r.Host` directly, so every host sensitive expression evaluates against `localhost:8923` instead of the protected site's Host. The example also forwards no `X-Forwarded-Host`, so the original host is not recoverable from another header. |
| Prerequisite | Nginx subrequest-auth deployment copied from the "Complete example" in `docs/docs/admin/configuration/subrequest-auth.mdx` (not the minimal snippet, which does set `Host $http_host` inside `location /.within.website/`), and a policy rule/expression that tests `host` |
| Verified effect | A request whose protected host is `admin.example.com` but whose Nginx-shaped auth subrequest has `Host: localhost:8923` does not match `expression: 'host == "admin.example.com"'` (`DENY`): Anubis returns `200` with the ALLOW happy page instead of `403`. The same request with `Host: admin.example.com` returns `403`. With the exact shipped `domain-fronting` rule expression, `Host: admin.example.com` + `X-Tls-Sni-Name: other.example.com` returns `403`, while the internal-host subrequest with `X-Tls-Sni-Name: localhost:8923` returns `200`. |
| Impact | Host-scoped `DENY` or `CHALLENGE` rules for admin/tenant/virtual-host separation never fire on requests passing through the documented complete Nginx example, allowing those requests to reach the default threshold/challenge path (or an `ALLOW` path) unchecked. The built-in `domain-fronting` rule is also evaluated against the internal host rather than the requested host; in the complete example Nginx does not overwrite `X-Tls-Sni-Name`, so a client-supplied value matching `localhost:8923` defeats that comparison. |

## Background: two Nginx examples, only one preserves Host

The recommended Nginx snippet in `docs/docs/admin/configuration/subrequest-auth.mdx:74-85` does preserve Host inside the location that handles both challenge pages and the `auth_request` subrequest:

```nginx
location /.within.website/ {
    # Assumption: Anubis is running in the same network namespace as
    # nginx on localhost TCP port 8923
    proxy_pass http://127.0.0.1:8923;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header Host $http_host;
    proxy_pass_request_body off;
    proxy_set_header content-length "";
    auth_request off;
}
```

The "Complete example" later in the same document (`subrequest-auth.mdx:124-156`) drops `proxy_set_header Host $http_host;`:

```nginx
server {
  listen 443 ssl;
  listen [::]:443 ssl;
  server_name         nginx.local.cetacean.club;
  ssl_certificate     /etc/techaro/pki/nginx.local.cetacean.club/tls.crt;
  ssl_certificate_key /etc/techaro/pki/nginx.local.cetacean.club/tls.key;
  ssl_protocols       TLSv1.2 TLSv1.3;
  ssl_ciphers         HIGH:!aNULL:!MD5;

  proxy_set_header X-Real-IP $remote_addr;
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

  location /.within.website/ {
    proxy_pass http://localhost:8923;
    auth_request off;
  }

  location @redirectToAnubis {
    return 307 /.within.website/?redir=$scheme://$host$request_uri;
    auth_request off;
  }

  location / {
    auth_request /.within.website/x/cmd/anubis/api/check;
    error_page 401 = @redirectToAnubis;
    root /usr/share/nginx/html;
    index index.html index.htm;
  }
}
```

Nginx's default for proxied requests is `proxy_set_header Host $proxy_host;`. Because `proxy_pass` is `http://localhost:8923`, the subrequest created by `auth_request /.within.website/x/cmd/anubis/api/check` arrives at Anubis with:

```http
GET /.within.website/x/cmd/anubis/api/check HTTP/1.0
Host: localhost:8923
X-Real-IP: <client>
X-Forwarded-For: <proxy chain>
```

The original request's Host (`admin.example.com`) is not sent anywhere in that subrequest. Setting `X-Forwarded-Host` is also absent from the complete example.

## Root cause in Anubis

CEL programs evaluate request variables through `CELRequest.ResolveName` (`lib/policy/celchecker.go:65-104`). Unlike `path`, `method`, and `contentLength`, which have subrequest-mode handling, `host` is returned verbatim from `r.Host`:

```go
case "host":
    return cr.Host, true
```

In subrequest mode `r.Host` is whatever the authenticating front proxy sent as the HTTP `Host` header on the `/api/check` subrequest. The minimal Nginx snippet makes that the original `$http_host`; the complete example leaves Nginx's default `$proxy_host`, `localhost:8923`.

This affects every place a policy uses `host`, including:

```yaml
bots:
  - name: deny-admin-host
    action: DENY
    expression: 'host == "admin.example.com"'
```

and the shipped `domain-fronting` rule (`data/common/domain-fronting.yaml`):

```yaml
- name: domain-fronting
  action: DENY
  expression:
    all:
      - '"X-Tls-Sni-Name" in headers'
      - 'headers["X-Tls-Sni-Name"] != ""'
      - 'headers["X-Tls-Sni-Name"] != host'
```

With Nginx's complete example, `host` is `localhost:8923` for every request, so the host-scoped rule above can never match `admin.example.com`. For the built-in domain-fronting rule, the complete example does not add an `X-TLS-SNI-Name` proxy header, so a client can send `X-Tls-Sni-Name: localhost:8923`; the headers are copied to the auth subrequest, `headers["X-Tls-Sni-Name"] != host` is false, and the `DENY` rule does not fire. If an operator adds the usual `proxy_set_header X-TLS-SNI-Name $ssl_server_name;` to the complete example without also restoring Host, legitimate requests carry the real SNI against `host == localhost:8923`, producing spurious `DENY` responses instead.

## Proof of concept

The isolated regression test is `/tmp/opencode/anubis-contentlength-audit/lib/audit_nginx_complete_missing_host_test.go`.

```go
const auditNginxCompleteMissingHostPolicy = `bots:
  - name: deny-admin-host
    action: DENY
    expression: 'host == "admin.example.com"'
thresholds:
  - name: allow-all
    expression: "true"
    action: ALLOW
status_codes:
  CHALLENGE: 401
  DENY: 403
`

func TestAuditNginxCompleteMissingHostBypass(t *testing.T) {
    pol, err := policy.ParseConfig(t.Context(),
        strings.NewReader(auditNginxCompleteMissingHostPolicy),
        "audit-nginx-complete-host.yaml", 4, "error", true)
    if err != nil {
        t.Fatalf("ParseConfig: %v", err)
    }
    s, err := New(Options{
        Policy:    pol,
        Target:    " ",
        PublicUrl: "https://anubis.example.com",
    })
    if err != nil {
        t.Fatalf("New: %v", err)
    }

    doCheck := func(name, host string) int {
        req := httptest.NewRequest(http.MethodGet,
            "http://localhost:8923/.within.website/x/cmd/anubis/api/check", nil)
        req.Host = host
        req.Header.Set("X-Real-IP", "203.0.113.8")
        req.Header.Set("X-Forwarded-For", "203.0.113.8")
        req.Header.Set("User-Agent", "curl/8.5.0")
        w := httptest.NewRecorder()
        s.ServeHTTP(w, req)
        resp := w.Result()
        defer resp.Body.Close()
        body := new(bytes.Buffer)
        _, _ = body.ReadFrom(resp.Body)
        t.Logf("%s: status=%d body-prefix=%q", name, resp.StatusCode, truncateForAudit(body.String(), 100))
        return resp.StatusCode
    }

    // Complete example: proxy_pass to http://localhost:8923 without a Host override.
    if st := doCheck("Nginx complete example Host=localhost:8923 (original admin.example.com)", "localhost:8923"); st != http.StatusOK {
        t.Fatalf("expected host-scoped DENY to be bypassed (status 200), got %d", st)
    }
    if st := doCheck("control Host=admin.example.com", "admin.example.com"); st != http.StatusForbidden {
        t.Fatalf("control expected 403 DENY, got %d", st)
    }
}
```

The same file also reproduces the built-in `domain-fronting` expression (`TestAuditNginxCompleteHostDefaultDomainFronting`). Run it with:

```shell
cd /tmp/opencode/anubis-contentlength-audit
go test ./lib -run 'TestAuditNginxComplete(MissingHostBypass|HostDefaultDomainFronting)' -v -count=1
```

Observed output:

```text
=== RUN   TestAuditNginxCompleteMissingHostBypass
    audit_nginx_complete_missing_host_test.go:59: Nginx complete example Host=localhost:8923 (original admin.example.com): status=200 body-prefix="<!doctype html><html lang=\"en\"><head><title>You are not a bot!</title><link rel=\"stylesheet\" href=\"/"
    audit_nginx_complete_missing_host_test.go:62: control Host=admin.example.com: status=403 body-prefix="<!doctype html><html lang=\"en\"><head><title>Oh noes!</title><link rel=\"stylesheet\" href=\"/.within.we"
--- PASS: TestAuditNginxCompleteMissingHostBypass (0.03s)
=== RUN   TestAuditNginxCompleteHostDefaultDomainFronting
    audit_nginx_complete_missing_host_test.go:117: Host=admin.example.com SNI=other.example.com: status=403 body-prefix="<!doctype html><html lang=\"en\"><head><title>Oh noes!</title><link rel=\"stylesheet\" href=\"/.within.we"
    audit_nginx_complete_missing_host_test.go:122: Nginx complete example Host=localhost:8923 SNI=localhost:8923: status=200 body-prefix="<!doctype html><html lang=\"en\"><head><title>You are not a bot!</title><link rel=\"stylesheet\" href=\"/"
--- PASS: TestAuditNginxCompleteHostDefaultDomainFronting (0.01s)
PASS
ok  	github.com/TecharoHQ/anubis/lib	0.057s
```

## Relationship to earlier findings

- [Finding 24](anubis-additional-findings-24.md) documents the same Nginx examples omitting `X-Forwarded-Uri`/`X-Original-Uri`, so `path` falls back to `/api/check`. Finding 27 is a distinct request attribute (`host`) and a distinct missing directive in the complete example only. Adding URI headers to fix Finding 24 does not pass the original host; adding `proxy_set_header Host $http_host` fixes Finding 27 but not Finding 24.
- [Finding 3 row 4](anubis-additional-findings-3.md) documents non-normalized CEL `host` comparisons (case/port/trailing dot) when the real Host is forwarded. Here the real Host is replaced entirely by `localhost:8923`, so normalization cannot help.
- [Finding 19](anubis-additional-findings-19.md) (method) and [Finding 22](anubis-additional-findings-22.md) (contentLength) cover subrequest-mode evaluation of other request attributes; this is the remaining proxy-dependent scalar request attribute in the documented Nginx complete example.

## Remediation

- In `docs/docs/admin/configuration/subrequest-auth.mdx`, add the same Host directive used by the minimal snippet to the complete example's `location /.within.website/` block:

  ```nginx
  proxy_set_header Host $http_host;
  ```

  (`$http_host` preserves the client-visible Host including an explicit port; `$host` is the normalized alternative.) Optionally also set `proxy_set_header X-Forwarded-Host $host;` if a policy or logging path uses the forwarded-host header.
- Operators using the complete Nginx example should not rely on host-scoped policy rules until the Host header is restored and should verify the rule in the Anubis request log (`host=...`) shows the public host rather than `localhost:8923`.
- As defense in depth, Anubis can reject or warn in subrequest mode when `r.Host` is an obvious internal address (`localhost`, loopback, or an address matching the configured `--target`/bind host) or derive `host` only from a documented, trusted original-host header; however, the proxy must still preserve the original host for host-based policy to work correctly.
