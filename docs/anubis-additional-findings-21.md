# Anubis v1.29.1: Additional Findings 21 (OCI Client Import Grants Global, Header-Triggered ALLOW)

Companion to:

* [anubis-additional-findings.md](anubis-additional-findings.md)
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md)
* [anubis-additional-findings-18.md](anubis-additional-findings-18.md)
* [anubis-additional-findings-20.md](anubis-additional-findings-20.md)

**Target:** `TecharoHQ/anubis` v1.29.1 (`1b50fc19`, 2026-12-20)
**Class:** Policy configuration / authentication bypass (missing path guard in shipped OCI client allowlist)
**Severity:** Medium–High — following the official OCI-registry guide makes a single spoofed header or User-Agent substring bypass the default-policy challenge and any later `DENY`/`CHALLENGE` rules on every path

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | The shipped `(data)/clients/docker-client.yaml` file — recommended by the OCI registry documentation — contains two globally scoped `ALLOW` rules. `allow-docker-distribution-api-client` allows any request whose User-Agent does not contain the literal `Mozilla` and that carries the client-controlled `Docker-Distribution-Api-Version` header, with no `/v2/` path check and no IP or challenge requirement. That header alone bypasses the default moderate-suspicion challenge for an `Opera` User-Agent and shadows later operator `DENY` rules. `allow-crane-client` similarly lacks a `/v2/` path guard and allows any UA containing `crane/` and `go-containerregistry/`, including a `Mozilla` browser UA that would otherwise be challenged. | Medium–High (unauthenticated challenge and policy bypass on the documented OCI-registry setup; all paths, not just `/v2/`) | Operator imported `(data)/clients/docker-client.yaml` as instructed by `docs/docs/admin/roles/oci-registry.mdx`; default policy is otherwise in use. No cookie, solved challenge, authenticated registry client, or special header from a trusted proxy is required. |

## Summary

Anubis ships a set of opt-in OCI registry client exceptions in
`data/clients/docker-client.yaml`. The OCI registry documentation tells
operators to import this file so that registry clients, which usually cannot
solve browser challenges, can download images:

````markdown
# docs/docs/admin/roles/oci-registry.mdx:3-9
If you are serving an OCI registry behind Anubis, you will need to import the
`(data)/clients/docker-client.yaml` file in order to make sure that OCI registry
clients can download images:

```yaml
bots:
  - import: (data)/meta/default-config.yaml
  - import: (data)/clients/docker-client.yaml
# ... the rest of your config
```
````

Five of the seven rules in that file explicitly restrict the exemption to the
Registry HTTP API v2 path, `path.startsWith("/v2/")`:

```yaml
# data/clients/docker-client.yaml:1-11 (first of five path-scoped rules)
- name: allow-docker-client
  action: ALLOW
  expression:
    all:
      - path.startsWith("/v2/")
      - userAgent.contains("docker/")
      ...
```

Two rules omit that guard entirely:

```yaml
# data/clients/docker-client.yaml:13-25
- name: allow-crane-client
  action: ALLOW
  expression:
    all:
      - userAgent.contains("crane/")
      - userAgent.contains("go-containerregistry/")

- name: allow-docker-distribution-api-client
  action: ALLOW
  expression:
    all:
      - '"Docker-Distribution-Api-Version" in headers'
      - '!(userAgent.contains("Mozilla"))'
```

The second rule is the most severe. Its only request-content condition is:

1. the request has a `Docker-Distribution-Api-Version` header containing any
   value (the presence check is performed by `"..." in headers`); and
2. the literal substring `Mozilla` is absent from the User-Agent.

Both values are completely attacker-controlled. There is no path condition, no
method condition, no client-IP condition, and no challenge or signature. The
same is true of `allow-crane-client`, whose two substring checks can be placed
in any User-Agent.

These are not weight-adjustment rules. Anubis evaluates bot rules in order and
returns immediately on the first matching `ALLOW`, `DENY`, `CHALLENGE`, or
`BENCHMARK` rule:

```go
// lib/anubis.go:915-927
for i := range s.policy.Bots {
    b := &s.policy.Bots[i]
    match, err := b.Rules.Check(r)
    ...
    if match {
        switch b.Action {
        case config.RuleDeny, config.RuleAllow, config.RuleBenchmark, config.RuleChallenge:
            bot := *b
            return cr("bot/"+b.Name, b.Action, weight), &bot, nil
```

The documentation explains that rules are matched top to bottom and that an
early rule shadows a later one (`docs/docs/admin/configuration/import.mdx:105`).
The documented OCI snippet places the import near the top and says
`# ... the rest of your config`, so operator-written `DENY`/`CHALLENGE` rules
after it are shadowed by the globally scoped `ALLOW` rules.

This bypasses the shipped default policy as well. The default policy's
`generic-browser` rule matches both `Mozilla` and `Opera` and adds weight 10
(`data/botPolicies.yaml:103-109`), selecting the `moderate-suspicion` `fast`
challenge threshold (`data/botPolicies.yaml:268-277`). An ordinary request with
`User-Agent: Opera/9.80` is therefore challenged. Adding
`Docker-Distribution-Api-Version: registry/2.0` makes
`allow-docker-distribution-api-client` match before the thresholds and sends
the request straight to the origin. A normal `Mozilla/5.0` User-Agent plus the
two crane substrings similarly matches `allow-crane-client` before the
threshold and bypasses the challenge.

## Verified proof of concept

The proof was run against an isolated copy of the checkout at
`/tmp/opencode/anubis-oci-audit`; the target checkout was not modified.

The temporary policy file `oci-docs-policy.yaml` starts from the shipped
`data/botPolicies.yaml`, inserts the documented OCI import after the default
bot rules, and adds a later operator rule that should deny `/admin`:

```yaml
bots:
  # ... shipped default rules, including generic-browser ...
  - import: (data)/clients/docker-client.yaml
  - name: deny-admin
    action: DENY
    path_regex: ^/admin$
```

A temporary test (`lib/audit_oci_allow_test.go`) loads that policy with
`LoadPoliciesOrDefault`, starts a real `lib.Server` with an upstream that
returns `204 No Content`, wraps it with `internal.RemoteXRealIP(true, "tcp", ...)`
to model direct exposure, and sends the following unauthenticated requests:

```sh
cd /tmp/opencode/anubis-oci-audit
GOTOOLCHAIN=go1.27.5 GOMODCACHE=/home/miku6/go/pkg/mod \
  go test ./lib -run TestAuditOCIDockerClientAllowBypass -v -count=1
```

Observed results (the upstream counter increments only when Anubis forwards the
request):

```text
baseline Opera browser gets challenge            status=200 upstream=0 bytes=7048 body_prefix="<!doctype html>...Making sure you're not a bot!"
docker header bypasses default challenge         status=204 upstream=1 lastRule="bot/allow-docker-distribution-api-client"
docker header bypasses later DENY /admin         status=204 upstream=2 lastRule="bot/allow-docker-distribution-api-client"
baseline /admin is DENY                          status=200 upstream=2 bytes=2277 body_prefix="<!doctype html>...Oh noes!"
curl + docker header bypasses later DENY /admin  status=204 upstream=3 lastRule="bot/allow-docker-distribution-api-client"
crane spoof bypasses default challenge           status=204 upstream=4 lastRule="bot/allow-crane-client"   (UA: "Mozilla/5.0 crane/v0.20.0 go-containerregistry/v0.20.0")
baseline Mozilla gets challenge                  status=200 upstream=4 bytes=7049 body_prefix="<!doctype html>...Making sure you're not a bot!"
```

The exact bypass requests require no prior request and no cookie:

```http
GET /protected HTTP/1.1
Host: anubis.example
User-Agent: Opera/9.80
Docker-Distribution-Api-Version: registry/2.0

HTTP/1.1 204 No Content          # forwarded; matched bot/allow-docker-distribution-api-client
```

Without the header the same request returns the 7 KB `fast` challenge page and
never reaches the upstream. Likewise, for the operator's `/admin` deny rule,
`curl/8.12.1` is denied normally but receives `204` from the upstream when the
header is present. The `Opera` value is not special beyond selecting the
default browser-weight path; any non-`Mozilla` User-Agent works for shadowing a
later operator rule.

## Preconditions and impact

* The operator must import `(data)/clients/docker-client.yaml`, which is the
  documented requirement for serving an OCI registry behind Anubis and is also
  called out as required in `docs/docs/CHANGELOG.md:461-469`.
* The request must reach Anubis. The attacker supplies only an ordinary request
  header or User-Agent substrings; no trusted proxy behavior is needed.
* On the documented default-policy-plus-import configuration, an attacker can
  replace the normal `Opera` challenge with direct origin access on any path.
* Any later custom `DENY` or `CHALLENGE` rule (including `/admin`, account,
  upload, or write endpoints) is shadowed by the earlier `ALLOW` for every
  request that carries the header / spoofed UA, because `Server.check` stops at
  the first matching bot rule.
* If an operator places custom strict rules before the import, those can
  preempt it, but the published OCI snippet places the import near the top and
  puts the rest of the configuration after it; the two missing path guards also
  mean the intended `/v2/`-only exemption is not enforced at all.

## Distinctness from earlier findings

* This is not the default-policy unknown-User-Agent allowance or the intended
  `/.well-known/`, `favicon.ico`, `robots.txt`, and `sitemap.xml` ALLOW rules:
  those do not match arbitrary paths, and the default browser challenge is
  bypassed here by a spoofed header or UA on the same request that would
  otherwise be challenged.
* It is not the spoofability of `allow-git-clients` or `allow-crane-client` as
  a general client allowlist note in isolation. The primary new issue is the
  `allow-docker-distribution-api-client` rule in the shipped and officially
  recommended OCI import: a single arbitrary request header, with no path
  restriction, grants an unconditional `ALLOW` for any non-`Mozilla` UA. The
  file itself demonstrates the intended scoping — five sibling OCI rules all
  require `path.startsWith("/v2/")` — making the omission in these two rules a
  concrete configuration defect rather than an accepted consequence of
  matching a client name. It also shadows operator `DENY` rules placed after
  the recommended import.
* This does not rely on the absolute-form redirect issue (Additional Findings
  5/18), challenge policy binding, JWT/cookie flaws, header spoofing to
  upstream, or any of the log/response amplification findings. It is a direct
  policy-evaluation bypass caused by the shipped OCI import.

## Remediation

1. **Add the `/v2/` path guard to both unscoped OCI rules.** In
   `data/clients/docker-client.yaml`, require
   `path.startsWith("/v2/")` in `allow-crane-client` and
   `allow-docker-distribution-api-client`, matching the other five rules in
   the file.
2. **Do not make a spoofable header sufficient for `ALLOW` on non-registry
   paths.** Even with the `/v2/` guard, the distribution-client rule can be
   satisfied by any HTTP client that sets the header, so it should be treated
   as a compatibility exception for the Registry v2 API only, never as
   authentication for the rest of the site. Operators who need Anubis
   enforcement on `/v2/` itself should rely on registry authentication and/or
   explicit path/method policy rather than this rule.
3. **Document and enforce rule ordering.** Update the OCI-registry and import
   documentation to tell operators that imported `ALLOW` exceptions must be
   placed after their own `DENY`/`CHALLENGE` rules (or use a path-scoped rule
   that cannot shadow them).
4. **Add regression tests** that load `(data)/meta/default-config.yaml` plus
   `(data)/clients/docker-client.yaml`, send `Opera` and `Mozilla` requests with
   and without the `Docker-Distribution-Api-Version` header to a protected
   non-`/v2/` path, and assert that no `ALLOW` rule matches outside `/v2/`.
