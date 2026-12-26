# Anubis v1.29.1: Dependency Findings 3 (`golang-jwt` unverified-claims DoS, Prometheus host-label retention, XFF header parsing)

Companion to:

* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
* [anubis-additional-findings.md](anubis-additional-findings.md)
* [anubis-additional-findings-2.md](anubis-additional-findings-2.md)
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md)
* [anubis-dependency-findings.md](anubis-dependency-findings.md)
* [anubis-dependency-findings-2.md](anubis-dependency-findings-2.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the isolated
copy at `/tmp/opencode/anubis-audit` using the dependency versions from
`anubis-dep/`. The target checkout at `/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis`
was left untouched. In the isolated copy only, a temporary test hook skipped
opening generated `static/wasm/*.wasm` files that are absent from the source
checkout; the default challenge path exercised here does not use WASM.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | `golang-jwt/jwt/v5` base64-decodes and JSON-unmarshals the complete, **unverified** claim set before checking the token signature. An unauthenticated request can send a ~1 MiB auth-cookie value whose claim JSON is a large array of empty objects, forcing ~45 MiB of allocations and ~200 ms of CPU before returning `signature is invalid`. The same request through the Anubis HTTP handler took ~186 ms versus ~15 ms baseline. | Medium (unauthenticated CPU/memory DoS; independent of the `Accept-Language` finding and remains when `FORCED_LANGUAGE` is set) | Policy returns `CHALLENGE` after `checkRules` and the request carries a cookie with the current dynamic-suffix auth-cookie name; suffix is revealed in a normal challenge response's `Set-Cookie` header or predictable from default configuration; deployment permits near-1 MiB headers |
| 2 | The Prometheus `requestsProxied` counter stores the raw `Host` value in a process-global map of up to 64 hosts and as a Prometheus label value. Up to 64 unique ~1 MiB `Host` headers are retained indefinitely: measured ~61.5 MiB live heap after `runtime.GC()`. `/metrics` also exposes up to ~64 MB of label text. | Low–Medium (bounded persistent memory retention and metrics-exporter amplification; can OOM small containers) | Proxying enabled (`next != nil`), request reaches an allowed/proxied path (default policy permits non-browser `User-Agent`s), and a host slot is available among the 64 entries |
| 3 | Every default request passes through `XForwardedForUpdate`; a ~1 MiB `X-Forwarded-For` header of comma-separated public IPs makes `computeXFFHeader` parse every entry even though `Flatten` only needs one. | Low (unauthenticated per-request CPU/allocation amplification; much weaker than findings above) | Default middleware stack; proxy permits near-1 MiB request headers |

## Finding 1 (Medium, DoS): `golang-jwt` parses attacker-sized unverified claims before signature verification

### Root cause

`maybeReverseProxy` calls `jwt.ParseWithClaims` on the auth cookie before it has
any indication that the token is authentic:

```go
// lib/anubis.go:362-386
ckie, err := s.getCookie(r, anubis.CookieName)
...
if err := ckie.Valid(); err != nil { ... }
...
token, err := jwt.ParseWithClaims(ckie.Value, jwt.MapClaims{}, s.getTokenKeyfunc(), jwt.WithExpirationRequired(), jwt.WithStrictDecoding())
```

`golang-jwt/jwt/v5@v5.3.1` calls `ParseUnverified` first. That function decodes
the header and claim segments and runs `json.Unmarshal(claimBytes, &c)` into
`jwt.MapClaims` **before** looking up the signing method, calling the key
function, or verifying the signature:

```go
// golang-jwt/jwt/v5@v5.3.1/parser.go:57-61
func (p *Parser) ParseWithClaims(tokenString string, claims Claims, keyFunc Keyfunc) (*Token, error) {
    token, parts, err := p.ParseUnverified(tokenString, claims)
    if err != nil {
        return token, err
    }
    ... // method checks, keyFunc, signature verification follow
```

```go
// parser.go:154-184 (inside ParseUnverified)
claimBytes, err := p.DecodeSegment(parts[1])
...
if c, ok := token.Claims.(MapClaims); ok {
    err = json.Unmarshal(claimBytes, &c)
}
```

No maximum cookie or claim size is imposed before this decode. A 1,000,050-byte
JWT fits inside Go's default header budget (the complete HTTP request was
1,000,150 bytes). Using the default
Ed25519 verification key function, the claims are fully decoded and then the
request ends with `token signature is invalid: ed25519: verification error`.

### Amplification payload

The payload is a syntactically valid `MapClaims` object containing one key whose
value is an array of 250,000 tiny empty objects:

```go
claims := `{"x":[` + strings.Repeat("{},", 249999) + `{}]}` // 750,007 bytes
header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT"}`))
payload := base64.RawURLEncoding.EncodeToString([]byte(claims))
token := header + "." + payload + ".AA" // 1,000,050 bytes
```

`encoding/json` allocates a Go map object for every `{}` in the array and boxes
each as an `any`. The result is a large allocation factor from an attacker-sized
cookie value that has not been authenticated.

### Measured results

Direct handler simulation using the actual `r.Cookie`, `Cookie.Valid`, default
Ed25519 `jwt.ParseWithClaims`, a real TCP `net/http` server with default header
limits, and one request (full request header 1,000,150 bytes):

```text
claims=750007 token=1000050 request_bytes=1000150 cookie_name=techaro.lol-anubis-auth-01234567
response status=200 OK wall=211.5ms
handler cookieLen=1000050 validErr=<nil>
jwtErr=token signature is invalid: ed25519: verification error
handler_dt=197.8ms alloc=45MB
```

End-to-end against `spawnAnubis` with `DynamicCookieSuffix: true` and the
default challenge policy:

```text
baseline status=200 dt=15.0ms bodyPrefix="<!doctype html><html lang=\"en\"><"
revealed test cookie=techaro.lol-anubis-cookie-verification-b9486bd5
configured auth cookie=techaro.lol-anubis-b9486bd5
attack status=200 dt=186.4ms slowdown=12.4x bodyPrefix="<!doctype html><html lang=\"en\"><"
```

The auth cookie name is not a secret. With the default
`--dynamic-cookie-suffix=true`, any ordinary challenge response includes a
`Set-Cookie` for `...-cookie-verification-<8hex>`. The auth cookie uses the same
8-hex suffix (`s.cookieName(anubis.CookieName)` at `lib/http.go:129-140`). With
dynamic suffixing disabled, the configured cookie name is directly known.
After the oversized cookie is rejected, Anubis renders the challenge page as
usual.

Concurrency multiplies both CPU and memory. Because the JSON decode occurs
before signature verification, an attacker needs neither a valid JWT nor a
solved challenge. The baseline request also triggers a challenge, so this is
not comparing authenticated traffic against the challenge path.

### Distinct from existing findings

* The `Accept-Language`/`go-i18n` finding is in localization; this finding is
  in the JWT auth-cookie parser and works even when `FORCED_LANGUAGE` is set.
* The challenge-metadata finding stores large attacker headers in temporary
  store entries. This finding allocates during request parsing and does not
  require a challenge to be stored; each request can allocate ~45 MB with only
  a single large cookie.
* The JA4H Cookie-reparse finding needs policy JA4H fingerprinting and scales
  with the number of cookie pairs; this finding works with one cookie and the
  default policy, and its cost comes from the JWT dependency's JSON parse of a
  single large value.

### Remediation notes

* Before calling `jwt.ParseWithClaims`, reject auth-cookie values above a small
  hard cap (for example, 4–8 KiB; legitimate Anubis auth tokens are small).
* Optionally add a JWT library or local verification path that verifies the
  signature over the encoded header/payload before decoding claims. Capping the
  cookie at the Anubis boundary is simpler and sufficient.
* Lower request-header limits at Anubis and the front proxy where compatible.
  Smaller header limits reduce the per-request amplification proportionally.

## Finding 2 (Low–Medium): Prometheus host label retains up to 64 attacker-sized Host strings forever

`lib/http.go` labels the `requestsProxied` Prometheus `CounterVec` with
`r.Host` through `proxiedHostLabels.label` (`lib/http.go:535`). That helper caps
cardinality at 64 entries, but stores the full raw host string as the map key:

```go
// lib/metric_host.go:12-25
func (h *metricHostLabels) label(host string) string {
    h.mu.Lock()
    defer h.mu.Unlock()
    if _, ok := h.hosts[host]; ok {
        return host
    }
    if len(h.hosts) >= 64 {
        return "_other"
    }
    if h.hosts == nil {
        h.hosts = make(map[string]struct{}, 64)
    }
    h.hosts[host] = struct{}{}
    return host
}
```

Both the map key and the Prometheus `CounterVec` label value retain that full
host string. Go's default `net/http` server accepts a valid `Host` header of
about 1 MiB (`n=1000000 status=200 OK hostlen=1000008` in a raw TCP check).
Sending 64 unique such `Host` headers leaves the strings reachable from the
process-global `proxiedHostLabels.hosts` map and the global Prometheus metric.
They are never evicted until restart.

Benchmarking the real `proxiedHostLabels` and `requestsProxied` objects with 64
unique 1,000,000-byte hosts, followed by `runtime.GC()`:

```text
retained_hosts=64 heapDelta=61.5MB totalAllocDelta=123MB
```

The request path to reach `ServeHTTPNext` is ordinary allowed traffic. In the
default policy, a client with a non-browser `User-Agent` (for example `curl`)
has weight 0 and matches the `minimal-suspicion` `ALLOW` rule, so it reaches
the proxying branch without solving a challenge. The built-in metrics server
then renders those retained host strings as `host="..."` label values, making
each scrape expose up to about 64 MB of label text and forcing compression and
framing work proportional to the retained strings. On a small container,
~62 MiB of permanently pinned heap from 64 requests can contribute to an OOM;
if legitimate hostnames already filled all 64 slots, the attacker can only use
remaining slots.

### Remediation notes

* Key the cardinality table by a fixed-size hash of the host (or keep a short
  truncated/ID label) while logging the full host separately if needed.
* Enforce a small `Host` length limit at the proxy/Anubis boundary.
* Do not use raw attacker-controlled `Host` values as unbounded-length
  Prometheus label values.

## Finding 3 (Low, DoS): `XForwardedForUpdate` parses every entry of an oversized `X-Forwarded-For` header

`XForwardedForUpdate` is installed unconditionally in the default middleware
stack (`cmd/anubis/main.go:538`). For every request it calls
`computeXFFHeader`, which splits the `X-Forwarded-For` header on commas and
iterates backwards over every entry, calling `netip.ParseAddr`,
`segmentIP.String()`, and appending each accepted entry to a slice
(`internal/headers.go:186-212`). Even when `Flatten` is enabled, it continues
parsing the entire attacker-controlled chain before selecting only the last
element at lines 218-220.

A header of `1.1.1.1,` repeated 130,000 times (1,040,007 bytes) measured:

| Entries | Header bytes | `computeXFFHeader` time | Allocated |
|---:|---:|---:|---:|
| 10,000 | 80,007 | 2.14 ms | <1 MB |
| 130,000 | 1,040,007 | 32.4 ms | ~7 MB |

The middleware runs before policy selection, so no challenge, cookie, or
allow rule is needed. The amplification is modest compared with Findings 1 and
2 (about 7x allocations and ~32 ms CPU per request at a 1 MiB header), but a
burst of concurrent requests adds significant GC pressure and CPU cost. A
front proxy with a small header limit removes most of the impact.

### Remediation notes

* Stop scanning once flattening has selected the rightmost accepted address;
  the current loop only needs to continue while looking for that address.
* Enforce a maximum XFF length and a maximum entry count before splitting and
  parsing; reject or discard over-limit chains.
* Apply the same conservative header-size limits at the front proxy.
