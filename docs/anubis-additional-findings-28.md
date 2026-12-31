# Anubis v1.29.1: Additional Findings 28 (Documented HAProxy advanced config validates only the JWT signature/expiry/restriction and ignores the `policyRule` claim, bypassing `DENY` and rule-specific challenges)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Policy enforcement bypass / incomplete reverse-proxy integration  
**Severity:** Medium (any client holding a JWT minted for one CHALLENGE rule is routed directly to the application on every HAProxy-protected host/path, bypassing Anubis `DENY`, `ALLOW`, and higher-difficulty/extension CHALLENGE rules)

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `docs/docs/admin/environments/haproxy/advanced-haproxy.cfg` (lines 27-44), `docs/docs/admin/environments/haproxy.mdx` (advanced variant, lines 48-101), `lib/anubis.go` (`policyRule` claim issuance at line 757 and verification at lines 403-416) |
| Root cause | The documented "advanced" HAProxy config decodes the `techaro.lol-anubis-auth` JWT and checks only algorithm (`HS512`), expiry, the `restriction` claim hash, and signature (`jwt_verify`). If those pass, HAProxy routes the request straight to `BE-app1`/`BE-app2` without consulting Anubis. It never reads or compares the JWT `policyRule` (or `action`) claim against the rule that Anubis policy selects for the requested host/path. Anubis itself rejects a token whose `policyRule` does not equal the current rule's `rule.Hash()` (`lib/anubis.go:411-416`), but that check is skipped whenever HAProxy bypasses Anubis. |
| Prerequisite | Deployment copied from the documented HAProxy "advanced" config, with a policy containing more than one rule that can select different actions/challenge requirements for the protected app1/app2 hosts (for example a `CHALLENGE` rule for some paths and a `DENY` rule for `/admin`, or different challenge algorithms/difficulties per path). The shipped `advanced-config-policy.yml` has only one catch-all `CHALLENGE` rule, so the bypass is not visible with that single-rule example alone. |
| Verified effect | With real HAProxy 3.0.12 running the documented ACL/JWT rules between the client and Anubis, and an Anubis policy with `/public` → `CHALLENGE` (metarefresh, difficulty 0) and `/admin` → `DENY`: (1) no cookie to `/admin` returns `403 DENY`; (2) solving `/public` yields a legitimate JWT whose `policyRule` is the public rule's hash, `action=CHALLENGE`, `method=metarefresh`; (3) presenting that JWT to `/admin` through HAProxy returns `200` from the app backend because HAProxy routes directly to `BE-app1`, while (4) presenting the same JWT directly to Anubis for `/admin` returns `403 DENY`. |
| Impact | Any visitor who can solve any CHALLENGE rule (for example a low-difficulty public rule) receives a JWT that HAProxy accepts for every Anubis-protected host and path. Explicit `DENY` rules (admin paths, denied bots/headers, etc.), rules requiring higher difficulty/other algorithms/extensions, and `ALLOW` rules are never evaluated for requests carrying that cookie. The `policyRule` claim exists specifically to bind a JWT to the rule that issued it; the documented HAProxy config discards that binding. |

## Background: Anubis binds the JWT to the policy rule, HAProxy does not

When Anubis mints a clearance cookie, the JWT includes the hash of the winning rule (`lib/anubis.go:754-759`):

```go
claims := jwt.MapClaims{
	"challenge":  chall.ID,
	"method":     rule.Challenge.Algorithm,
	"policyRule": rule.Hash(),
	"action":     string(cr.Rule),
}
```

On the normal Anubis path, `maybeReverseProxy` re-evaluates the policy for the incoming request and refuses a token minted for another rule (`lib/anubis.go:403-416`):

```go
policyRule, ok := claims["policyRule"].(string)
...
if policyRule != rule.Hash() {
	lg.DebugContext(r.Context(), "user originally passed with a different rule, issuing new challenge", "old", policyRule, "new", rule.Name)
	s.ClearCookie(w, r, CookieOpts{Path: cookiePath, Host: r.Host})
	s.RenderIndex(w, r, cr, rule, httpStatusOnly)
	return
}
```

The documented HAProxy advanced config (`docs/docs/admin/environments/haproxy/advanced-haproxy.cfg:27-44`) instead does this:

```haproxy
# use Anubis if auth cookie not found
use_backend BE-anubis if acl_anubis_required !acl_anubis_ignore !{ req.cook(techaro.lol-anubis-auth) -m found }

# get payload of the JWT such as algorithm, expire time, restrictions
http-request set-var(txn.anubis_jwt_alg) req.cook(techaro.lol-anubis-auth),jwt_header_query('$.alg') if acl_anubis_required !acl_anubis_ignore
http-request set-var(txn.anubis_jwt_exp) cook(techaro.lol-anubis-auth),jwt_payload_query('$.exp','int') if acl_anubis_required !acl_anubis_ignore
http-request set-var(txn.anubis_jwt_res) cook(techaro.lol-anubis-auth),jwt_payload_query('$.restriction') if acl_anubis_required !acl_anubis_ignore
http-request set-var(txn.srcip) req.fhdr(X-Real-IP) if acl_anubis_required !acl_anubis_ignore
http-request set-var(txn.now) date() if acl_anubis_required !acl_anubis_ignore

# use Anubis if JWT has wrong algorithm, is expired, restrictions don't match or isn't signed with the correct key
use_backend BE-anubis if acl_anubis_required !acl_anubis_ignore !{ var(txn.anubis_jwt_alg) -m str HS512 }
use_backend BE-anubis if acl_anubis_required !acl_anubis_ignore { var(txn.anubis_jwt_exp),sub(txn.now) -m int lt 0 }
use_backend BE-anubis if acl_anubis_required !acl_anubis_ignore !{ var(txn.srcip),digest(sha256),hex,lower,strcmp(txn.anubis_jwt_res) eq 0 }
use_backend BE-anubis if acl_anubis_required !acl_anubis_ignore !{ cook(techaro.lol-anubis-auth),jwt_verify(txn.anubis_jwt_alg,"<SECRET-HERE>") -m int 1 }

# everything below this line is for good traffic only
use_backend BE-app1 if { hdr(host) -i "app1.example.com" }
use_backend BE-app2 if { hdr(host) -i "app2.example.com" }
use_backend BE-app3 if { hdr(host) -i "app3.example.com" }
```

The config extracts `alg`, `exp`, and `restriction`, but never `policyRule` (nor `action`). Once a token passes those four checks, every protected request goes to the app backend.

The HAProxy page does warn that rule *whitelisting* is delegated to HAProxy (`haproxy.mdx:52`: "rule logic to allow Git HTTP and other legit bot traffic to bypass is delegated from Anubis to HAProxy then ... implement any whitelisting in HAProxy using `acl_anubis_ignore` yourself"). That warning covers static exemptions. It does not cover per-path/per-host `DENY` or differently-scoped `CHALLENGE` rules that remain enabled in the Anubis policy: for a request without a cookie those rules are still evaluated by Anubis (as the control below shows), but for any request with a cookie HAProxy never lets Anubis see the request, so those policy rules silently stop being enforced.

## Proof of concept (real HAProxy 3.0.12 + Anubis)

Test file: `/tmp/opencode/anubis-contentlength-audit/lib/audit_haproxy_policyrule_test.go` corresponds to the Anubis checkout. HAProxy 3.0.12 was unpacked from Ubuntu's `haproxy` package at `/tmp/opencode/haproxy-root/usr/sbin/haproxy`.

Policy used by the test:

```yaml
bots:
  - name: public-challenge
    path_regex: ^/public$
    action: CHALLENGE
    challenge:
      algorithm: metarefresh
      difficulty: 0
  - name: admin-deny
    path_regex: ^/admin$
    action: DENY
status_codes:
  CHALLENGE: 401
  DENY: 403
```

The test starts:

1. a fake app backend returning `200` with `X-Audit-Backend: app1`;
2. an in-process Anubis `Server` with `HS512Secret = strings.Repeat("A", 128)`, `JWTRestrictionHeader = "X-Real-IP"`, `DynamicCookieSuffix = false`, and the policy above (with the cookie names `cmd/anubis` sets from `--cookie-prefix`, i.e. `techaro.lol-anubis-auth`, `techaro.lol-anubis-cookie-verification`);
3. a real HAProxy 3.0.12 process using the core ACL/set-var/`use_backend` block from `advanced-haproxy.cfg` (only the bind port, backend addresses, secret, and TLS-only listen/redirect lines changed for the local test).

It then performs the full flow through HAProxy:

- `GET /admin` with no cookie → HAProxy routes to `BE-anubis` → Anubis returns `403 DENY`.
- `POST /.within.website/x/cmd/anubis/api/make-challenge?redir=%2Fpublic` through HAProxy → Anubis issues a metarefresh challenge for the `public-challenge` rule.
- `GET .../api/pass-challenge?redir=%2Fpublic&id=...&challenge=...` through HAProxy with the verification cookie → Anubis returns `302` and sets the auth cookie.
- The minted JWT claims are:

  ```text
  policyRule=3aff31d1198ba515 action=CHALLENGE method=metarefresh
  restriction=12ca17b49af2289436f303e0166030a21e525d266e209267433801a8fd4071a0
  ```

- `GET /admin` through HAProxy with that cookie → HAProxy accepts alg/exp/restriction/signature and routes directly to `BE-app1` → `200` with `X-Audit-Backend: app1`.
- Control: the same cookie sent directly to the Anubis HTTP listener for `GET /admin` → `403 DENY`.

Run:

```shell
cd /tmp/opencode/anubis-contentlength-audit
go test ./lib -run TestAuditHAProxyAdvancedConfigPolicyRuleBypass -v -count=1
```

Observed output:

```text
=== RUN   TestAuditHAProxyAdvancedConfigPolicyRuleBypass
    ... control no-cookie via HAProxy GET /admin: status=403 x-audit-backend="" ...
    ... pass-challenge via HAProxy GET /public: status=302 location="/public" ...
    ... minted JWT claims: policyRule=3aff31d1198ba515 action=CHALLENGE method=metarefresh restriction=12ca17b49af2289436f303e0166030a21e525d266e209267433801a8fd4071a0 exp=1.798559956e+09
    ... with public-rule JWT via HAProxy GET /admin: status=200 x-audit-backend="app1" body="upstream app reached: /admin"
    ... control with public-rule JWT direct to Anubis GET /admin: status=403 body-prefix="<!doctype html>..."
--- PASS: TestAuditHAProxyAdvancedConfigPolicyRuleBypass (0.08s)
PASS
ok  	github.com/TecharoHQ/anubis/lib	0.102s
```

## Relationship to earlier findings

- [Finding 3](anubis-additional-findings-3.md) and [challenge-policy-binding.md](anubis-challenge-policy-binding.md) cover the JWT `policyRule` check *inside* Anubis (and the cross-rule challenge redemption that mints a JWT with a different target rule hash). This finding is in the documented HAProxy deployment, where `policyRule` is never checked at all because HAProxy routes authenticated requests around Anubis.
- Finding 27 (`anubis-additional-findings-27.md`) and Findings 19-25 cover documented reverse-proxy integrations where a request attribute is wrong (`host`, `path`, `method`, `contentLength`). Here the request is never sent to Anubis at all once a syntactically valid cookie exists, so no Anubis policy evaluation (including `DENY` and its `policyRule` check) occurs.
- The other reverse-proxy configs (Nginx, Caddy, Traefik, simple HAProxy) keep cookie-authenticated requests flowing through Anubis, so they still evaluate `policyRule` and `DENY`/`CHALLENGE` rules before proxying.

## Remediation

- In the HAProxy advanced documentation, state explicitly that the JWT-only routing path is only safe when the Anubis policy consists of the single catch-all `CHALLENGE` rule shown in `advanced-config-policy.yml` and all rule logic is intentionally represented in HAProxy ACLs. If operators keep any per-path/per-host `DENY`, `ALLOW`, or differently-configured `CHALLENGE` rules in Anubis, they must use the simple HAProxy variant (or otherwise send cookie-authenticated requests through Anubis) so Anubis re-evaluates policy and checks `policyRule`.
- If the advanced variant is retained for multi-rule policies, it needs a per-host/path `policyRule` comparison (extract `jwt_payload_query('$.policyRule')` into a transaction variable and compare it with the expected rule-hash ACL for each route/host) and must route `DENY`-scoped paths to `BE-anubis` rather than directly to the app. Because rule hashes change whenever rule names/expressions change, hardcoding them in HAProxy is fragile; delegating to Anubis is safer.
- Add a warning/log or startup validation in Anubis when configured with `TARGET` pointing nowhere/fixed and `DYNAMIC_COOKIE_SUFFIX=false`? That is not sufficient to detect HAProxy bypass; documentation and a test of the documented HAProxy config with a two-rule policy are the direct fixes.
