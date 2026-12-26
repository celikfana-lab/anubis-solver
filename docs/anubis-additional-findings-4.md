# Anubis v1.29.1: Additional Findings 4 (Client-Controlled Forwarding Headers Passed to Upstream)

Companion to:

* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
* [anubis-additional-findings.md](anubis-additional-findings.md)
* [anubis-additional-findings-2.md](anubis-additional-findings-2.md)
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified in the isolated
copy `/tmp/opencode/anubis-audit` with a temporary Go test; the target checkout
was left untouched and the temporary test files were removed afterward.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | Reverse-proxy `Rewrite` restores client-supplied `Forwarded`, `X-Forwarded-Host`, and `X-Forwarded-Proto` headers verbatim | Medium (proxy header spoofing / sanitization bypass) | Default reverse-proxy mode; upstream trusts forwarding headers from Anubis, directly or because Anubis is its trusted proxy |

This is distinct from the previously reported `X-Real-IP` trust issue
(`anubis-additional-findings.md`, Finding C). That finding concerns Anubis's
own policy/JWT decisions reading `X-Real-IP`. This finding concerns headers
that Anubis forwards **to the protected upstream**, including the RFC 7239
`Forwarded` header that Anubis never sanitizes at all.

The `css-load` direct-fetch behavior and the subrequest `method` /
`contentLength` values were not re-reported: the former is already described as
expected solver behavior in `docs/c-api.md`, `docs/python.md`, and
`docs/anubis-browser-extensions.md`, and the latter is already noted in
`anubis-additional-findings.md`.

---

## Finding 1 (Medium): Client-controlled `Forwarded`, `X-Forwarded-Host`, and `X-Forwarded-Proto` reach the upstream unchanged

### Root cause

Go's `httputil.ReverseProxy` in `Rewrite` mode deliberately deletes client
forwarding headers before invoking the rewrite callback:

```go
// Go net/http/httputil/reverseproxy.go:421-424
outreq.Header.Del("Forwarded")
outreq.Header.Del("X-Forwarded-For")
outreq.Header.Del("X-Forwarded-Host")
outreq.Header.Del("X-Forwarded-Proto")
```

The callback is supposed to reconstruct authoritative values, for example with
`ProxyRequest.SetXForwarded()`. Anubis instead copies all four headers back from
the inbound request:

```go
// cmd/anubis/main.go:257-264
// Rewrite mode strips forwarding headers before this runs. Anubis
// sets these upstream (see internal/headers.go XForwardedForUpdate),
// so copy them through unchanged so the target still sees them.
for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
	if v, ok := r.In.Header[h]; ok {
		r.Out.Header[h] = v
	}
}
```

That comment is only true for `X-Forwarded-For`. The outer middleware
`XForwardedForUpdate` sanitizes and flattens `X-Forwarded-For`
(`internal/headers.go:115-146`), but nothing in Anubis rewrites, normalizes, or
removes `Forwarded`, `X-Forwarded-Host`, or `X-Forwarded-Proto`.

Consequently:

* `X-Forwarded-For` is flattened to the rightmost accepted address before the
  reverse proxy runs;
* `Forwarded` (the standardized RFC 7239 replacement) is left attacker-chosen,
  including `for=`, `proto=`, and `host=`;
* `X-Forwarded-Host` and `X-Forwarded-Proto` are left attacker-chosen.

This happens even when Anubis is behind a fronting proxy that overwrites
`X-Forwarded-For` and `X-Real-IP`: Nginx and similar proxies pass a
client-supplied `Forwarded` header through unless explicitly stripped, and
`X-Forwarded-Host` / `X-Forwarded-Proto` are only overwritten if configured.

### Verified proof of concept

A temporary test in `cmd/anubis` built the production reverse proxy with
`makeReverseProxy`, wrapped it in `internal.XForwardedForUpdate(true, rp)` as
`cmd/anubis/main.go` does, and sent a request with remote address
`198.51.100.10:54321`:

```go
req.Host = "app.example"
req.RemoteAddr = "198.51.100.10:54321"
req.Header.Set("X-Forwarded-For", "203.0.113.7, 198.51.100.10")
req.Header.Set("Forwarded", "for=203.0.113.7;proto=https;host=attacker.example")
req.Header.Set("X-Forwarded-Host", "attacker.example")
req.Header.Set("X-Forwarded-Proto", "https")
```

The upstream handler recorded:

```text
upstream Host="app.example"
upstream X-Forwarded-For="198.51.100.10"
upstream Forwarded="for=203.0.113.7;proto=https;host=attacker.example"
upstream X-Forwarded-Host="attacker.example"
upstream X-Forwarded-Proto="https"
```

`X-Forwarded-For` was sanitized as intended, while the other three headers
reached the upstream verbatim with the attacker's values.

### Impact

An upstream that treats Anubis as its trusted reverse proxy — the normal
deployment — may consume any of these headers:

* **Spoofed upstream client IP via `Forwarded: for=...`.** Anubis carefully
  flattens `X-Forwarded-For`, but any backend or framework supporting RFC 7239
  `Forwarded` sees the attacker's original IP. This can bypass upstream
  IP-based allowlists, rate limits, geo restrictions, audit logging, and
  anti-abuse controls.
* **Spoofed host via `X-Forwarded-Host` / `Forwarded: host=...`.** Common in
  password-reset link generation, absolute redirects, canonical URL generation,
  virtual-host selection, and host-keyed caching. This enables host-header
  poisoning even when Anubis itself is configured with `--target-host` (that
  option changes `Host`, not `X-Forwarded-Host`).
* **Spoofed scheme/port via `X-Forwarded-Proto` / `Forwarded: proto=...`.**
  Applications can emit `https://` URLs or set `Secure` cookies and redirects
  based on a forged protocol value, and some reverse proxies route or cache on
  this header.

The severity depends on the upstream's forwarding-header trust, but passing
unsanitized client headers through a security proxy breaks Anubis's own
`X-Forwarded-For` sanitization guarantee and violates standard reverse-proxy
hardening.

### Remediation

* Do not copy client-supplied `Forwarded`, `X-Forwarded-Host`, and
  `X-Forwarded-Proto` verbatim in `Rewrite`. Use
  `r.SetXForwarded()` (after preserving any sanitized chain/setting the
  outbound host as needed), or explicitly construct:
  * `X-Forwarded-Host` from the authoritative inbound host;
  * `X-Forwarded-Proto` from the actual connection scheme or a trusted,
    proxy-overwritten value;
  * `Forwarded` from those same sanitized values, or drop it entirely;
  * `X-Forwarded-For` from the sanitized address.
* At the Anubis edge, strip or overwrite untrusted forwarding headers before
  policy and proxying. If a fronting proxy is expected to supply
  `X-Forwarded-Proto` or `X-Forwarded-Host`, document that it must overwrite
  them unconditionally and reject/ignore client-supplied values otherwise.
* Add regression tests with forged `Forwarded`, `X-Forwarded-Host`, and
  `X-Forwarded-Proto` headers asserting that the upstream receives only
  canonical values, while the sanitized `X-Forwarded-For` behavior is retained.

---

## Reproduction notes

The temporary test used:

```bash
cd /tmp/opencode/anubis-audit
go test ./cmd/anubis -run TestAuditSpoofedForwardingHeadersReachUpstream -v
```

Observed output is quoted in the proof of concept above. The temporary test
files were removed after verification; the target tree
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was not modified.
