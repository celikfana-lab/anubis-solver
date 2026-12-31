# Anubis v1.29.1: Additional Finding 36 (`Transfer-Encoding` and `Trailer` are absent from `r.Header`, so header-based policy rules cannot detect chunked or trailer-bearing requests)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Header-policy bypass / request-header map mismatch (related to, but distinct from, the `Host` header finding 33)  
**Severity:** Medium when a policy uses `headers_regex` or CEL `headers` on these headers (a `DENY`/`CHALLENGE` rule never fires; an `ALLOW` rule fails closed). The shipped default policy does not use `Transfer-Encoding` or `Trailer` header rules, so default installations are unaffected.

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/policy/checker.go` (`HeaderMatchesChecker.Check` lines 85-97, `headerExistsChecker.Check` lines 152-160, `NewHeadersChecker` lines 166-190), `lib/policy/celchecker.go` (`CELRequest.ResolveName`, `headers` branch lines 94-95), `lib/policy/expressions/http_headers.go` (`HTTPHeaders.Find`/`Get`/`Contains` lines 43-67) |
| Root cause | Go's `net/http` server consumes the HTTP/1.1 `Transfer-Encoding` and `Trailer` headers into `r.TransferEncoding` and `r.Trailer` and removes both from `r.Header`, just as it moves `Host` into `r.Host`. Anubis's `headers_regex` and CEL `headers` views read only `r.Header`, so those two request headers are invisible to policy expressions even though the upstream receives the chunked encoding and trailers. |
| Prerequisite | A policy uses a `headers_regex` entry or `headers[...]`/`"..." in headers` expression keyed on `Transfer-Encoding` or `Trailer`, for example to deny chunked uploads, require a fixed `Content-Length`, or block requests with trailers. |
| Verified effect | A raw HTTP/1.1 `POST /secret` with `Transfer-Encoding: chunked`, `Trailer: X-Sum`, a chunked body, and trailer `X-Sum: q` bypassed four `DENY` rules (`headers_regex` on `Transfer-Encoding`, `headers_regex` on `Trailer`, CEL `"Transfer-Encoding" in headers`, and CEL `"Trailer" in headers`) and returned `200` from the upstream with body `UPSTREAM`. The upstream saw `TransferEncoding=[chunked]`, `Trailer=map[X-Sum:[q]]`, and body `abc`. A control request adding the ordinary header `X-Test: 1` was denied with `403 Forbidden`, confirming that rule evaluation and `DENY` handling were otherwise active. |

## Root cause

Go's HTTP/1.1 request parser handles framing headers specially. For a request such as:

```http
POST /secret HTTP/1.1
Host: example.test
Transfer-Encoding: chunked
Trailer: X-Sum
Connection: close

3
abc
0
X-Sum: q

```

the handler receives an `*http.Request` whose `TransferEncoding` slice is `["chunked"]` and whose `Trailer` map contains `X-Sum`, but whose `Header` map contains neither `Transfer-Encoding` nor `Trailer`:

```text
upstream saw: method=POST TE=[chunked] Trailer=map[X-Sum:[q]] X-Sum="q" body="abc"
```

Anubis's header-based policy evaluators only inspect `r.Header`:

```go
// lib/policy/checker.go:85-97
func (hmc *HeaderMatchesChecker) Check(r *http.Request) (bool, error) {
	values := r.Header.Values(hmc.header)
	for _, value := range values {
		if hmc.regexp.MatchString(value) {
			return true, nil
		}
	}
	if hmc.regexp.MatchString(strings.Join(values, ",")) {
		return true, nil
	}

	return false, nil
}
```

```go
// lib/policy/checker.go:152-160
func (hec headerExistsChecker) Check(r *http.Request) (bool, error) {
	for _, value := range r.Header.Values(hec.header) {
		if value != "" {
			return true, nil
		}
	}

	return false, nil
}
```

`NewHeadersChecker` maps `headers_regex: {Transfer-Encoding: ".*"}` (and any other regex accepted by the map) to these checkers. The CEL `headers` variable wraps the same map:

```go
// lib/policy/celchecker.go:94-95
case "headers":
	return expressions.HTTPHeaders{Header: cr.Header}, true
```

`HTTPHeaders.Find` returns no value for a key absent from `Header`:

```go
// lib/policy/expressions/http_headers.go:43-54
func (h HTTPHeaders) Find(key ref.Val) (ref.Val, bool) {
	k, ok := key.(types.String)
	if !ok {
		return nil, false
	}

	if _, ok := h.Header[http.CanonicalHeaderKey(string(k))]; !ok {
		return nil, false
	}

	return types.String(strings.Join(h.Values(string(k)), ",")), true
}
```

Therefore:

- A value-matching `headers_regex` entry for `Transfer-Encoding` cannot see `chunked`; the `.*` shorthand becomes `headerExistsChecker` and returns `false`. (A regex that matches the empty string, such as `^$`, instead matches the absent-header join `""`, per [Additional findings 3](anubis-additional-findings-3.md); that is not detection of the actual framing header.)
- A value-matching `headers_regex` entry for `Trailer` never sees the announced trailer header.
- CEL `"Transfer-Encoding" in headers` and `"Trailer" in headers` evaluate to `false`; CEL `headers["Transfer-Encoding"]` fails with `no such key` rather than returning the encoding.
- An `ALLOW` rule that intentionally requires one of these headers fails closed (the request falls through to later rules), but a `DENY` or `CHALLENGE` rule intended to restrict chunked/trailer-bearing traffic silently fails open.

## Proof of concept

Temporary audit test `lib/te_header_audit_test.go` (removed after verification; target checkout left clean). It constructs an Anubis `lib.Server` with an upstream `next` handler and a policy containing all four `DENY` rules plus a catch-all `ALLOW`:

```yaml
bots:
  - name: deny-transfer-encoding
    headers_regex:
      Transfer-Encoding: ".*"
    action: DENY
  - name: deny-trailer
    headers_regex:
      Trailer: ".*"
    action: DENY
  - name: deny-te-cel
    expression: '"Transfer-Encoding" in headers'
    action: DENY
  - name: deny-trailer-cel
    expression: '"Trailer" in headers'
    action: DENY
  - name: control-deny-x-test
    headers_regex:
      X-Test: ".*"
    action: DENY
  - name: allow-all
    path_regex: .*
    action: ALLOW
status_codes:
  DENY: 403
```

The test opens a raw TCP connection and sends a real chunked request with a trailer. It then sends a second request with the same chunked framing plus `X-Test: 1` as a control.

Run:

```shell
cd /tmp/opencode/anubis-audit
GOTOOLCHAIN=go1.27.5 go test ./lib \
  -run TestAuditTransferEncodingHeaderHiddenFromPolicy -v -count=1
```

Observed output (trimmed; full control body omitted):

```text
=== RUN   TestAuditTransferEncodingHeaderHiddenFromPolicy
    response: 200 OK body="UPSTREAM"
    upstream saw: method=POST TE=[chunked] Trailer=map[X-Sum:[q]] X-Sum="q" body="abc"
INFO explicit deny subsystem=anubis host=example.test method=POST path=/secret ... x-real-ip=203.0.113.5 check_result.name=bot/control-deny-x-test check_result.rule=DENY ...
    control X-Test response: 403 Forbidden body="<!doctype html>...Access Denied..."
--- PASS: TestAuditTransferEncodingHeaderHiddenFromPolicy (0.03s)
```

The first request reached the upstream with the chunked body and trailer intact while every `DENY` rule was evaluated as non-matching. The control rule matching an ordinary header (`X-Test`) denied with `403`, confirming that the policy list, checker evaluation, and configured `DENY` status were functioning. (The test harness creates minimal 8-byte valid WASM placeholder modules under `web/static/wasm/simd128/` so `lib.New` can initialize the built-in challenge methods in this source-only checkout; placeholders were removed afterward.)

## Impact

- A policy rule intended to enforce "no chunked request bodies" or "no request trailers" using a non-empty-matching `headers_regex` or CEL header-membership/value check cannot detect the framing headers. The request is forwarded with `Transfer-Encoding: chunked` and trailers intact, and Anubis applies whatever later `ALLOW` or default rule matches.
- In auth-subrequest deployments, the same omission occurs in the internal `/api/check` request if the protected request or proxy preserves chunked framing/trailers; the header view is empty there as well.
- The reverse direction is fail-closed only: an `ALLOW` rule that requires one of these headers never matches on legitimate requests carrying it, so deployments relying on such an allowlist will challenge/deny instead of allowing.
- This is distinct from the `contentLength == -1` behavior in [Additional findings 25](anubis-additional-findings-25.md): that finding concerns the CEL `contentLength` numeric variable under chunked framing. This finding concerns the `Transfer-Encoding` and `Trailer` entries themselves being absent from the header map used by `headers_regex` and CEL `headers`, and also covers the `Trailer` header independently of body length or `contentLength`.

## Distinctness from earlier findings

- [Additional findings 33](anubis-additional-findings-33.md) documents that `Host` is absent from `r.Header` because Go moves it to `r.Host`. This finding covers two different net/http framing headers consumed into `r.TransferEncoding` and `r.Trailer`; it does not re-report `Host`, CEL `host`, or `headers_regex: Host`.
- [Additional findings 25](anubis-additional-findings-25.md) covers CEL `contentLength` returning `-1` for chunked/HTTP/2 requests. It does not note that `Transfer-Encoding` and `Trailer` are missing from the `headers` map or that `headers_regex` rules for them never match.
- Earlier findings about `headers_regex` map-order hash instability (finding 32), regexes matching missing headers (finding 3) and label/header DoS amplification do not concern Go's removal of framing headers from `r.Header`.

## Remediation

1. Make the header views expose framing headers from the `*http.Request` fields:
   - For a `Transfer-Encoding` lookup, return `strings.Join(r.TransferEncoding, ", ")` (or `"identity"` when `len(r.TransferEncoding) == 0`) instead of only consulting `r.Header`.
   - For a `Trailer` lookup, return the trailer keys from `r.Trailer` (or the raw header if present) rather than only `r.Header`.
   Implement this in `HeaderMatchesChecker.Check`, `headerExistsChecker.Check`, and `HTTPHeaders.Find`/`Contains`/`Get` (which needs access to the full request or the two fields).
2. Alternatively, reject `Transfer-Encoding` and `Trailer` keys in `headers_regex`/CEL header configuration at parse time with a clear error explaining that those values live in `r.TransferEncoding`/`r.Trailer`, rather than compiling rules that can never match. At minimum, document the limitation prominently and direct policies that reject chunked bodies to use `contentLength` and a server-side request-body limit (as in finding 25's remediation).
3. Add regression tests using a raw TCP HTTP/1.1 request with `Transfer-Encoding: chunked` and `Trailer: X-Sum` that assert: a `headers_regex` `DENY` rule for either header fires, CEL `"Transfer-Encoding" in headers` is true, and an ordinary-header control still denies.
