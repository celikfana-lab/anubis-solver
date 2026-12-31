# Anubis v1.29.1: Additional Findings 17 (`custom-real-ip-header` leaves `internal.RealIP` stale, so 25 honeypot hits through a public front proxy penalize every client behind it)

Companion to:

* [anubis-additional-findings-7.md](anubis-additional-findings-7.md) (25 unauthenticated honeypot GETs poison a shared `/24` or `/48` policy weight)
* [anubis-additional-findings.md](anubis-additional-findings.md) (`X-Real-IP`/`X-Forwarded-For` trust and proxy-header handling)
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md) (`X-Real-IP`/XFF middleware and challenge metadata)
* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md) (challenge metadata and rule-binding context)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` with Go 1.27.5. The target
checkout at `/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left
untouched.

Audit test added under `/tmp/opencode/anubis-audit/lib/`:

* `audit_custom_realip_honeypot_test.go` — runs the shipped default policy and
  the exact middleware stack from `cmd/anubis/main.go` with
  `--custom-real-ip-header=CF-Connecting-IP`, then sends 25 honeypot GETs and
  compares challenge difficulty for unrelated real client networks behind the
  same public proxy IP.

```sh
cd /tmp/opencode/anubis-audit
# build artifacts are gitignored and absent from the source checkout
printf '// audit stub\n' > lib/challenge/preact/static/app.js
mkdir -p web/static/wasm/simd128
for f in argon2id hashx sha256; do printf '\x00asm\x01\x00\x00\x00' > web/static/wasm/simd128/$f.wasm; done
go test ./lib -run TestAuditCustomRealIPHoneypotContextMismatch -v -count=1
```

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | `internal.CustomRealIPHeader` only overwrites the `X-Real-IP` header; it does not update the `internal.RealIP` value derived earlier from XFF/remote-address middleware. In the documented `--custom-real-ip-header` deployment behind a public-IP front proxy/CDN (for example a Cloudflare edge), `XForwardedForUpdate` appends the public proxy IP and flattens XFF to that proxy IP, `XForwardedForToXRealIP` stores the proxy IP in the request context, and `CustomRealIPHeader` then replaces only the header with the real client IP. Policy checks and the JWT restriction use the correct client IP header, but the honeypot's `ServeHTTP`, `incrementNetwork`, and `CheckNetwork` prefer the stale context value. Twenty-five unauthenticated GETs to the honeypot endpoint by any attacker through the proxy increment the proxy's `/24` (or `/48`) counter to 25, adding `+30` weight to **every** client whose request arrives through that proxy IP, even clients whose real networks have a counter of zero. Under the shipped default policy, the victim browser challenge rises from weight 10 / `fast` difficulty 2 to weight 40 / `fast` difficulty 6 for one hour per hit. The optional honeypot IP log also records the proxy IP instead of the client IP. | Medium (unauthenticated global availability degradation / shared-policy-state poisoning for all users behind a public front proxy; requires `--custom-real-ip-header` and default honeypot) | Default policy (`honeypot.enabled: true` with `naive` implementation and weight-30/40 thresholds); `--custom-real-ip-header` configured as documented for proxies/CDNs that do not set `X-Real-IP`; the immediate TCP peer is kept by `XForwardedForUpdate` because it is public (Cloudflare/public reverse proxy), or private with `--xff-strip-private=false`, or `--use-remote-address` is also set. Attacker can issue 25 unauthenticated GETs to `/.within.website/x/cmd/anubis/api/honeypot/<id>/init`; no victim interaction or forged XFF is required. Deployments where the immediate proxy is private/loopback, default XFF stripping is on, and the proxy overwrites XFF with the real client are not affected by this particular misattribution. |

## Finding 1 (Medium): custom real-IP header is ignored by the honeypot's context lookup

### Root cause and vulnerable path

The main server wraps the handler in this order (`cmd/anubis/main.go:531-537`),
so requests execute `XForwardedForUpdate` first and `CustomRealIPHeader` last:

```go
var h http.Handler
h = s
h = internal.CustomRealIPHeader(*customRealIPHeader, h)
h = internal.RemoteXRealIP(*useRemoteAddress, *bindNetwork, h)
h = internal.XForwardedForToXRealIP(h)
h = internal.XForwardedForUpdate(*xffStripPrivate, h)
```

`XForwardedForUpdate` appends the TCP peer to the incoming XFF chain, strips
private/loopback/CGNAT/link-local entries, and flattens to the rightmost kept
entry (`internal/headers.go:115-159`, `computeXFFHeader`). For a public front
proxy such as a Cloudflare edge, the TCP peer is public, so it is kept and
becomes the flattened `X-Forwarded-For` value even when the incoming chain
contains the real client. `XForwardedForToXRealIP` then parses that flattened
value, sets `X-Real-IP`, and stores the parsed address in the request context
under `realIPKey` (`internal/headers.go:98-110`).

`CustomRealIPHeader` runs after both and changes only the header:

```go
// internal/headers.go:54-64
return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    r.Header.Set("X-Real-IP", r.Header.Get(customRealIPHeaderValue))
    next.ServeHTTP(w, r)
})
```

It does not replace the `realIPKey` context value. The two sources now
disagree: policy checkers and JWT restrictions read the `X-Real-IP` header and
see the real client, while the honeypot reads `internal.RealIP(r)` first and
falls back to the header only if no context address exists:

```go
// internal/honeypot/naive/naive.go:218-245
realIP, _ := internal.RealIP(r)
if !realIP.IsValid() {
    realIP, _ = netip.ParseAddr(r.Header.Get("X-Real-IP"))
}

if i.foutBundler != nil {
    rip := realIP.String()
    _ = i.foutBundler.Add(rip, len(rip)+1) // for the newline
}

network, ok := internal.ClampIP(realIP)
...
networkCount := i.incrementNetwork(r.Context(), network.String())
```

`CheckNetwork` has the same preference order (`naive.go:167-185`). Thus the
honeypot increments/checks the stale proxy-derived network, while the optional
IP log records that proxy address too.

The documented workaround for proxy/CDN deployments explicitly says:

> If you do not control the web server upstream of Anubis, the
> `custom-real-ip-header` command line flag accepts a header value that Anubis
> will read the real client IP address from. Anubis will set the `X-Real-IP`
> header to the IP address found in the custom header.

That workaround fixes policy evaluation and JWT restriction but not the
`internal.RealIP` context used by the honeypot.

### Verified proof of concept

The temporary test loads the actual shipped built-in policy with
`LoadPoliciesOrDefault(ctx, "", 4, "info", false)` and creates a `Server`
with `lib.New`, which registers the public honeypot route and appends the
`honeypot/network` `WEIGH +30` rule. It wraps the server with the exact
middleware stack above using `CustomRealIPHeader("CF-Connecting-IP", ...)`,
`RemoteXRealIP(false, "tcp", ...)`, `XForwardedForToXRealIP`, and
`XForwardedForUpdate(true, ...)`.

All requests are recorded directly through that handler with a public proxy
TCP peer `198.51.100.5:443` and a browser User-Agent. The real client is
provided both in `X-Forwarded-For` and in `CF-Connecting-IP`:

* Baseline victim: real client `192.0.2.88` behind the proxy.
* Attack: 25 GETs to
  `/.within.website/x/cmd/anubis/api/honeypot/audit-*/init` by real client
  `203.0.113.7` (a different `/24`) behind the same proxy.
* Victim after the attack: real client `192.0.2.44` behind a different proxy
  IP `198.51.101.5`.

Observed output:

```text
before poisoning: victim=192.0.2.88 status=200 algorithm=fast difficulty=2 bodyLen=7068
counter network=198.51.100.0/24 raw="25" err=<nil>
counter network=203.0.113.0/24 raw="" err=store: key not found: ...
counter network=192.0.2.0/24 raw="" err=store: key not found: ...
after 25 honeypot hits by attacker=203.0.113.7 through proxy=198.51.100.5:443: victim=192.0.2.88 status=200 algorithm=fast difficulty=6 bodyLen=7070
different proxy network victim status=200 algorithm=fast difficulty=2
```

The server's own request log confirms the header/context split:

```text
x-forwarded-for="198.51.100.5" x-real-ip="192.0.2.88" ... weight=10
x-forwarded-for="198.51.100.5" x-real-ip="192.0.2.88" ... weight=40
```

The victim's real `/24` (`192.0.2.0/24`) and the attacker's real `/24`
(`203.0.113.0/24`) both have no counter at all. Only the proxy's
`198.51.100.0/24` counter was incremented, and it penalized every request
through that proxy IP regardless of the `X-Real-IP` header.

### Impact

* **Shared-proxy/CDN-wide challenge escalation:** an attacker can send 25
  honeypot GETs from any single connection through the front proxy and add
  `+30` policy weight to every browser using that proxy IP/prefix for an hour.
  Under the default policy, legitimate users go from `fast` proof of work at
  difficulty 2 to difficulty 6 (64× the expected work). A client that would
  otherwise be allowed without a browser User-Agent (weight 0) is also pushed
  over the weight-30 threshold and forced to solve a challenge if it shares the
  poisoned proxy network.
* **No victim required for the attack:** finding 7 needs a victim browser in
  the targeted network (or the attacker to be in that network) to issue the
  honeypot requests. Here the attacker's own 25 requests, from an unrelated
  real network, poison the proxy network that serves all users behind the
  CDN/public reverse proxy. Repeating the 25 hits refreshes the one-hour TTL
  and keeps the global penalty in place.
* **IP-log/fail2ban collateral:** with `honeypot.ip_log_file` enabled, the
  same stale `realIP` is passed to the IP-log bundler (`naive.go:227-234`).
  An attacker who triggers the honeypot can make the operator's log-processing
  pipeline record the reverse proxy/CDN IP; a fail2ban-style rule that bans
  logged honeypot addresses would then block the entire front proxy instead of
  the abusive client.
* **Configuration scope:** the bug is specific to using
  `--custom-real-ip-header` when the earlier XFF/remote context is not the
  real client (public proxy peer, `--xff-strip-private=false`, or
  `--use-remote-address` combined with the custom header). A private/loopback
  proxy with default private stripping and an overwritten XFF containing only
  the client IP produces the same client address in both the header and the
  context, so it does not exhibit this mismatch.

### Distinctness

* **Distinct from Additional Findings 7:** that finding is the public
  honeypot endpoint mutating a shared `/24`/`/48` weight; it assumes the
  attacker can make a request from (or induce a victim in) the target network.
  This finding is the middleware/context inconsistency that causes the
  documented custom-header deployment to attribute the attacker's hits to the
  **front proxy's** network and therefore penalize unrelated clients in every
  real network behind that proxy without any victim request or spoofed XFF.
* **Distinct from the earlier X-Real-IP/XFF trust findings:** those concern a
  client-controlled IP being trusted for policy checks. Here the client IP
  header is correctly replaced with the custom header and policy uses the
  real client IP; the bug is that the honeypot bypasses that corrected value
  by preferring stale request context.
* **Distinct from Additional Findings 3's X-Real-IP finding:** that report
  covers Unix-socket deployments not overwriting `X-Real-IP`; this report
  covers the opposite documented setup where `X-Real-IP` is overwritten from
  a custom header but `internal.RealIP` remains stale.

### Remediation

1. **Make `CustomRealIPHeader` authoritative for the context as well as the
   header.** Parse the custom header with `netip.ParseAddr` and replace the
   `realIPKey` context value with that parsed address (or clear it when
   invalid). This makes `internal.RealIP` agree with `X-Real-IP` for the
   honeypot and any future consumer.
2. **Prefer the authoritative header in the honeypot fallback.** At minimum,
   have `naive` read the same resolved client IP source as policy evaluation;
   if the header is non-empty and configured, do not silently prefer an older
   context value. Add a regression test with the exact middleware order and a
   public proxy TCP peer verifying that 25 hits from client A increment A's
   network, not the proxy's network.
3. **Separate proxy addresses from client attribution.** For public front
   proxies, ensure XFF flattening does not make the proxy peer the effective
   client when a custom real-IP header is configured, and keep the honeypot IP
   log aligned with the same resolved client IP so fail2ban cannot ban the CDN.
4. **Limit the honeypot's global effect.** The size/rate concerns in finding 7
   still apply: scope the weight to the actual client or require a signed
   per-page token, so a handful of unauthenticated requests cannot change
   policy for an entire front-proxy network.
