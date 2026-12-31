# Anubis v1.29.1: Additional Findings 31 (Absolute-form request target with no path evaluates policy as `""` while the upstream receives `/`)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Path-policy / request-target normalization bypass  
**Severity:** Low (policy-dependent; bypasses a root-specific `DENY` or `CHALLENGE` rule whenever a broader `ALLOW` fallback exists, and forwards the request to the upstream as `/`)

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/policy/checker.go` (`PathChecker.Check` lines 117-138, `pathForPolicy` lines 219-232), `lib/policy/celchecker.go` (`path` resolution lines 72-91), `lib/anubis.go` (`check` lines 898-927), `cmd/anubis/main.go` (`makeReverseProxy` `Rewrite`/`SetURL` lines 237-271) |
| Root cause | Go's HTTP/1.1 server accepts an absolute-form request target with no path component (`GET http://allowed.example HTTP/1.1`) and parses it with `r.URL.Path == ""` (not `/`). Anubis evaluates path policy against that empty string, so an anchored root rule such as `path_regex: ^/$` or CEL `path == "/"` does not match. The reverse proxy then leaves the outbound `URL.Path` empty, and `net/http` serializes it as the origin-form request target `GET / HTTP/1.1`, so the upstream sees `/`. |
| Prerequisite | Anubis is reachable through an HTTP/1.1 hop that preserves absolute-form request targets (direct connection, forward proxy, or front end configured to pass the target through; a standard rewriting reverse proxy hides the issue). The policy has a root-specific restrictive rule (`path_regex: ^/$` or CEL `path == "/"`, action `DENY` or `CHALLENGE`) followed by a broader `ALLOW` fallback (for example `path_regex: .*`). |
| Verified effect | With policy `deny-root` (`path_regex: ^/$`, `DENY`) followed by `allow-rest` (`path_regex: .*`, `ALLOW`): `GET /` and `GET http://allowed.example/` both returned `403 DENY` with no upstream hit, while `GET http://allowed.example` (no path) matched `bot/allow-rest` (`ALLOW`), returned `200` from the upstream, and the upstream observed wire request target `/`. Raw request parsing showed `r.URL.Path == ""`, `r.RequestURI == "http://allowed.example"`. The same bypass occurred with a CEL policy using `path == "/"`. |
| Impact | A root-scoped `DENY` or `CHALLENGE` (including a stricter root challenge rule) can be skipped, and the upstream still handles the request as `/`. Rules for non-root paths such as `^/admin` are not bypassed by this request because the upstream also receives `/`; the bypass is specifically the empty-path-to-root normalization differential. |

## Root cause

Go's `net/http` server parses an HTTP/1.1 absolute-form request target without a path as an empty `URL.Path`:

```text
GET http://allowed.example HTTP/1.1
Host: allowed.example
```

produces `r.URL.Scheme == "http"`, `r.URL.Host == "allowed.example"`, `r.URL.Path == ""`, and `r.RequestURI == "http://allowed.example"`.

`PathChecker.Check` passes `r.URL.Path` straight to the regular expression:

```go
// lib/policy/checker.go:133
if pc.regexp.MatchString(pathForPolicy(r.URL.Path)) {
    return true, nil
}
```

`pathForPolicy("")` returns `""`, so an anchored root pattern (`^/$`) does not match. CEL's `path` variable does the same (`lib/policy/celchecker.go:84-91`). The policy engine therefore selects the next rule (`allow-rest`) instead of the root rule.

Anubis's reverse proxy then forwards the request using `ProxyRequest.SetURL` (`cmd/anubis/main.go:239-240`). The target base path and inbound `URL.Path` are both empty; the outbound `URL.Path` stays empty, but Go's `URL.RequestURI()` emits `/` when the escaped path is empty. The upstream consequently receives `GET / HTTP/1.1`.

By contrast, the explicit-slash absolute-form request `GET http://allowed.example/ HTTP/1.1` has `r.URL.Path == "/"`, matches the root rule, and is denied.

## Proof of concept

Temporary audit test `/tmp/opencode/anubis-audit/lib/audit_empty_path_test.go` (the target checkout was left untouched). Policy:

```yaml
bots:
  - name: deny-root
    path_regex: ^/$
    action: DENY
  - name: allow-rest
    path_regex: .*
    action: ALLOW
status_codes:
  CHALLENGE: 401
  DENY: 403
```

The test constructs an Anubis `lib.Server` with a reverse proxy configured like `cmd/anubis`'s `makeReverseProxy` (same `SetURL` plus original `Host`), sends raw HTTP/1.1 requests over TCP, and observes both the Anubis response and the upstream request line.

Run:

```shell
cd /tmp/opencode/anubis-audit
go test ./lib -run TestAuditEmptyPathAbsoluteFormPolicyBypass -v -count=1
```

Observed output (body excerpts omitted):

```text
control GET / -> status=403 ... upstream=[]
control GET http://allowed.example/ -> status=403 ... upstream=[]
bypass GET http://allowed.example -> status=200 body="UPSTREAM-OK" upstream=[wire="/" path="/" raw="" host="allowed.example"]
parsed URL.Path="" RequestURI="http://allowed.example" policy result=bot/allow-rest action=ALLOW
CEL path rule on absolute-form empty path: result=bot/allow-rest action=ALLOW
```

A `CHALLENGE` root rule shows the same bypass in place of `DENY` (the empty path skips the root challenge and reaches the `ALLOW` fallback).

## Distinctness from earlier findings

- [Additional findings 5](anubis-additional-findings-5.md) covers a different consequence of absolute-form targets: `metarefresh`/`preact` build the challenge-page redirect with `r.URL.Parse(...)`, inheriting the attacker-chosen authority for an open redirect. Here no challenge URL or redirect is involved; the defect is that policy path matching sees `r.URL.Path == ""` while the upstream receives `/`, causing the wrong policy rule to be selected. Finding 5's broad recommendation to reject absolute-form targets at the HTTP boundary would also close this case, but the vulnerable behavior and exploit path are distinct.
- [Additional findings 18](anubis-additional-findings-18.md) covers an absolute-form `javascript:` target inherited into `preact_info.redir` (challenge-page XSS), again not the empty-path policy differential.
- [Additional findings 30](anubis-additional-findings-30.md) covers `STRIP_BASE_PREFIX` changing the path after policy evaluation. Here no base prefix is involved; the mismatch is between Go's empty `URL.Path` for a no-path absolute-form target and the proxy/transport's `/` normalization.
- [Additional findings 2](anubis-additional-findings-2.md), [23](anubis-additional-findings-23.md), [24](anubis-additional-findings-24.md), and [27](anubis-additional-findings-27.md) cover malformed/backslash paths, subrequest path fallback, and subrequest Host handling. None concern omitted-path absolute-form targets in normal reverse-proxy mode.

## Remediation

1. Reject or normalize absolute-form request targets before policy evaluation, consistent with the remediation for Additional Findings 5. For example, in the top-level handler reject `r.URL.IsAbs()` with `400`, or strip `Scheme`/`Host` and canonicalize an empty path to `/` before any rule is evaluated.
2. Make path canonicalization shared by policy evaluation and forwarding: define the effective request path once (`if r.URL.Path == "" { path = "/" }`) and use it for `PathChecker`, CEL `path`, logging, and the outbound request so both sides agree.
3. Add a raw HTTP/1.1 regression test that sends `GET http://allowed.example HTTP/1.1` (and the query-only variant `GET http://allowed.example?x=1 HTTP/1.1`) to a policy with `path_regex: ^/$` `DENY` and a catch-all `ALLOW`, asserting the root rule fires and the upstream is not reached.
