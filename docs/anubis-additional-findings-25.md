# Anubis v1.29.1: Additional Findings 25 (CEL `contentLength` is `-1` for chunked/unknown-length requests, bypassing body-size rules in normal reverse-proxy mode)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Policy enforcement bypass / incorrect request-attribute representation  
**Severity:** High in deployments that rely on `contentLength` to reject or gate large request bodies; Medium overall because the shipped default policy has no `contentLength`-scoped rule.

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/policy/celchecker.go` (`CELRequest.ResolveName`, `contentLength` variable); normal reverse-proxy mode |
| Root cause | `contentLength` returns Go's `r.ContentLength`, which `net/http` sets to `-1` for a chunked (`Transfer-Encoding: chunked`) request body or any HTTP/2 request without a `Content-Length` header, instead of the actual body size or a fail-closed value |
| Prerequisite policy | A rule using `contentLength` with ordinary positive comparisons, for example `contentLength > 1048576` in a `DENY`/`CHALLENGE` rule or `contentLength <= 1048576` in an `ALLOW` rule |
| Verified effect | A real 2 MiB `POST /upload` sent with `Transfer-Encoding: chunked` reached the upstream with all 2,097,152 body bytes and returned `200`; the identical request with `Content-Length: 2097152` returned `403` from the `contentLength > 1048576` DENY rule |

## Summary

Anubis exposes a CEL variable `contentLength` to policy expressions. The documentation describes it as "The numerical value of the `Content-Length` header"
(`docs/docs/admin/configuration/expressions.mdx:106`). The implementation returns
Go's `http.Request.ContentLength` verbatim:

```go
// lib/policy/celchecker.go:68-70
case "contentLength":
    return cr.ContentLength, true
```

In Go's `net/http`, `Request.ContentLength` is not the length of the body when the
request uses chunked transfer encoding: it is `-1` ("unknown"). The same is true
for an HTTP/2 request body sent without a `content-length` header. As a result,
every ordinary size-based expression evaluates as if the body were negative:

* `contentLength > 1048576` is **false** for a 2 MiB chunked upload, so a
  `DENY`/`CHALLENGE` guard does not fire.
* `contentLength <= 1048576` is **true**, so an `ALLOW` rule intended to admit
  only small bodies admits arbitrarily large chunked bodies.
* `contentLength == 0` is false, so rules distinguishing "empty" requests also
  behave unexpectedly.

This is independent of the subrequest-authentication finding in
[anubis-additional-findings-22.md](anubis-additional-findings-22.md). Here Anubis
runs in ordinary reverse-proxy mode, forwards the entire request body to the
upstream, and the policy still sees a negative size.

## Verified proof of concept

A temporary test, `lib/audit_chunked_contentlength_test.go`, was added to the
isolated audit copy at `/tmp/opencode/anubis-contentlength-audit`. It uses this
policy:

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

`lib.New` is configured with the same policy, a real upstream `http.Handler`
that drains the request body and records its byte count, and no target URL
(normal reverse-proxy mode via `Options.Next`). A `httptest.NewServer` adds the
`X-Real-IP` and `User-Agent` headers a front proxy would supply.

The chunked case opens a raw TCP connection and writes a real HTTP/1.1 request
with `Transfer-Encoding: chunked` and a 2 MiB body; the `net/http` server parses
it as chunked and sets `r.ContentLength = -1`. The control case sends the same
2 MiB body through Go's HTTP client, which adds `Content-Length: 2097152`.

Observed output:

```text
=== RUN   TestAuditChunkedContentLengthBypass
=== RUN   TestAuditChunkedContentLengthBypass/chunked
    audit_chunked_contentlength_test.go:81: chunked 2 MiB body: status=200 body="upstream ok" upstreamBytes=2097152
=== RUN   TestAuditChunkedContentLengthBypass/content-length
    audit_chunked_contentlength_test.go:105: content-length 2 MiB body: status=403 body="<!doctype html>..." upstreamBytes=0
--- PASS: TestAuditChunkedContentLengthBypass (0.53s)
PASS
ok  	github.com/TecharoHQ/anubis/lib	0.555s
```

The chunked request was forwarded with the complete 2,097,152-byte body and
received `200`, while the identical `Content-Length` request was denied `403`
and never reached the upstream.

## Exploit flow

1. A deployment has a policy rule that uses `contentLength` to bound request
   bodies, for example:
   ```yaml
   - name: deny-large-upload
     action: DENY
     expression: 'contentLength > 1048576'
   ```
   or the inverse allowlist form `expression: 'contentLength <= 1048576'` in an
   `ALLOW` rule.
2. The attacker sends the request with `Transfer-Encoding: chunked` (HTTP/1.1)
   or over HTTP/2 without a `content-length` header.
3. Anubis's policy evaluation sees `contentLength == -1`; the large-body
   `DENY`/`CHALLENGE` rule does not match (or the small-body `ALLOW` rule does).
4. The request body is still streamed to the upstream in full, so the origin
   receives and processes the oversized upload.

## Preconditions and caveats

* A policy rule must actually reference `contentLength`. The shipped default
  `data/botPolicies.yaml` does not, so default-policy deployments are not
  affected.
* Normal reverse-proxy mode (`Options.Next` or a configured target). In
  subrequest mode the existing
  [anubis-additional-findings-22.md](anubis-additional-findings-22.md) finding
  already covers the bodyless auth subrequest (`contentLength == 0`).
* The attacker must be able to send a chunked or unknown-length body through
  every proxy in front of Anubis. Some front proxies (for example Nginx with
  default `proxy_request_buffering on`) buffer the body and re-send it with a
  computed `Content-Length`; in that topology the rule sees the real length.
  Direct Go access, proxies that stream request bodies (for example Caddy by
  default), and HTTP/2 clients without a `content-length` are affected.
* The issue is representation, not missing enforcement: a rule written as
  `contentLength < 0 || contentLength > 1048576` happens to fail closed today,
  but that workaround is not documented and does not distinguish "unknown
  length" from an actually negative value.

## Distinctness from earlier findings

* **Additional Findings 22** (`contentLength` in subrequest mode): the auth
  subrequest has no body and is evaluated as `0`; the finding is about the
  proxy stripping the body and Anubis evaluating the wrong request.
* **Additional Findings 19** (`method` in subrequest mode) and **24** (missing
  original URI): other request attributes lost in subrequest mode.
* This finding is in **normal reverse-proxy mode**, with the body fully present
  at Anubis and forwarded to the origin; the root cause is Go's sentinel
  `ContentLength = -1` for chunked/unknown-length bodies being exposed to policy
  expressions as an ordinary integer.

## Remediation

* Normalize `contentLength` in `CELRequest.ResolveName` (or at request
  ingestion): when `r.ContentLength < 0`, either read/count the body up to a
  configured cap and expose the real size, or fail closed by treating unknown
  length as an error/top-of-range value so size guards fire. Do not expose the
  `-1` sentinel as a usable number.
* For `ALLOW` rules that depend on a maximum body size, require a positive
  known `Content-Length` (for example `contentLength >= 0 && contentLength <= N`)
  or enforce the limit by wrapping the body in `http.MaxBytesReader`.
* Add a regression test that sends a chunked request through a real
  `net/http` server and asserts that a `contentLength > N` rule denies a body
  larger than `N`.
* Update `docs/docs/admin/configuration/expressions.mdx` to document that
  `contentLength` can be unknown and to show a safe pattern.

## Reproduction

From the isolated audit copy:

```bash
cd /tmp/opencode/anubis-contentlength-audit
go test ./lib -run TestAuditChunkedContentLengthBypass -v -count=1
```

The target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was not modified.
