# Anubis v1.29.1: Dependency Findings (`go-ja4h` panics/collisions/CPU, `x/net` advisory reachability)

Companion to:

* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
* [anubis-additional-findings.md](anubis-additional-findings.md)
* [anubis-additional-findings-2.md](anubis-additional-findings-2.md)
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`).

Everything below was checked against an isolated copy of the checkout
(`/tmp/opencode/anubis-audit`) and the dependency sources under
`anubis-dep/`. The target `anubis` checkout was left untouched. Dependency
advisories were enumerated with an OSV.dev batch query over `go.sum`,
`package-lock.json`, the Rust workspace `Cargo.lock`, and the benchmark
`Cargo.lock`.

## Coverage and limitations

This document is **not** a line-by-line manual audit of every third-party
library in the tree.

* **Known-advisory coverage:** OSV.dev batch queries covered `go.sum`, the npm
  `package-lock.json`, the Rust workspace `Cargo.lock`, and the benchmark
  `Cargo.lock`. The production `./cmd/anubis` module graph contains 66 Go
  modules; only `golang.org/x/net@v0.62.0` had an advisory hit reachable in
  that graph.
* **Manual/runtime review completed:** `go-ja4h`, `sebest/xff` and internal XFF
  handling, `cel-go` string/extensions (fuzzed), `x/text`/`go-i18n`
  localization paths, `templ` output sinks and frontend templates, wazero/WASM
  challenge validation, the memory/bbolt/S3/Valkey store backends,
  `gaissmai/bart` IP lookups, `spintax` honeypot usage, and `x/net`
  public-suffix/IDNA reachability.
* **Not yet manually audited line-by-line:** the remaining production modules
  and crates, including large transitive surfaces such as the AWS SDK v2
  (S3 store), `go-redis`, `jwt/v5`, `google/uuid`, `maxminddb`/`geoipupdate`,
  `prometheus/client_golang`, `gopsutil`, `templ`, `grpc`/`protobuf`, `yaml`,
  and the rest of `cel-go` beyond the fuzzed string functions. The three
  production npm packages (`preact`, `@aws-crypto/sha256-js`,
  `wasm-feature-detect`) also had no OSV hits but were not exhaustively
  code-reviewed. Nested per-crate `Cargo.lock` files under `anubis-dep/cargo*`
  were not individually queried; the relevant Anubis workspace and benchmark
  roots were.

The advisory scan catches published vulnerabilities; it does not prove the
absence of logic bugs in the remaining libraries.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | `go-ja4h` panics on a 1-byte HTTP method (`strings.ToLower(method)[:2]`) | Medium (request abort + log/CPU amplification) | JA4H middleware enabled by policy (`NeedJA4H`) |
| 2 | `go-ja4h` `JA4H_d` ignores cookie values and is identical to `JA4H_c` | Low/Medium (fingerprint-policy bypass) | Policy rule references `X-Http-Fingerprint-Ja4h` and expects cookie-value distinction |
| 3 | `go-ja4h` `JA4H_b` joins sorted header names without a delimiter, allowing distinct header sets to collide | Low (fingerprint-policy bypass) | Policy rule references `X-Http-Fingerprint-Ja4h` and relies on the header-name hash |
| 4 | `go-ja4h` reparses the Cookie header ~7 times per request | Medium (CPU/allocation DoS) | JA4H middleware enabled by policy; attacker controls `Cookie` |
| 5 | `golang.org/x/net@v0.62.0` `GO-2026-7051` / `GO-2026-7052` hits | Informational / hygiene (not exploitable in the supported build) | Only if built with a vulnerable toolchain or an actual call path into `x/net/http2`/`x/net/idna` |
| 6 | `go-ja4h` `JA4H_c`/`JA4H_d` join sorted cookie names without a delimiter, allowing distinct cookie-name sets to collide | Low (fingerprint-policy bypass) | Policy rule references `X-Http-Fingerprint-Ja4h` and relies on the cookie-name hash |

Findings 1–4 and 6 are dependency-rooted and reachable only when the policy
needs the JA4H fingerprint. `NeedJA4H` is true only if a bot rule has a
`headers_regex` key equal to `X-Http-Fingerprint-Ja4h` or a CEL expression
containing that name (`lib/policy/policy.go:296,307-323`). When true,
`cmd/anubis/main.go:537-539` wraps the handler with `internal.JA4H`, which
sets that header to `ja4h.JA4H(r)` before calling downstream
(`internal/ja4h.go:15-19`).

Finding 5 is an advisory-database hit on `golang.org/x/net`; its exploitability
in the official v1.29.1 build is analysed separately below.

---

## Finding 1 (Medium): JA4H panics on a 1-character HTTP method

### Summary

`internal.JA4H` unconditionally computes the JA4H fingerprint for every
request whenever JA4H is enabled. `JA4H_a` calls `http_method`, which slices
the lowercased method to its first two bytes without checking its length:

```go
// github.com/lum8rjack/go-ja4h@v0.0.0-20250828030157-fa5266d50650/ja4h.go:23-25
func http_method(method string) string {
	return strings.ToLower(method)[:2]
}
```

Go's HTTP/1.1 parser accepts any valid HTTP token as the request method,
including one-character tokens such as `A` or `X`. Such a request reaches the
handler, and `string[:2]` on a length-1 string panics with
`slice bounds out of range [:2] with length 1`.

`net/http` recovers the panic per connection, so this is not a process-wide
crash by default. The connection is closed without a response and the server
logs a full stack trace. An attacker can therefore trigger a panic and a
stack-trace write for every request, with a tiny raw HTTP request, whenever
JA4H is enabled.

### Verification

Temporary program (`cmd/audit_ja4h`) invoked `internal.JA4H` directly and also
served it through `httptest.NewServer`. The raw request was:

```http
A / HTTP/1.1\r\n
Host: example.com\r\n
Connection: close\r\n
\r\n
```

Observed output:

```text
middleware panic: runtime error: slice bounds out of range [:2] with length 1
2026/12/23 10:52:27 http: panic serving 127.0.0.1:39378: runtime error: slice bounds out of range [:2] with length 1
goroutine 18 [running]:
net/http.(*conn).serve.func1()
...
github.com/lum8rjack/go-ja4h.http_method(...)
	.../go-ja4h@.../ja4h.go:24
github.com/lum8rjack/go-ja4h.JA4H_a(...)
	.../go-ja4h@.../ja4h.go:86
github.com/lum8rjack/go-ja4h.JA4H(...)
	.../go-ja4h@.../ja4h.go:151
github.com/TecharoHQ/anubis/internal.JA4H.func1(...)
	.../internal/ja4h.go:17
...
raw server response: "" err=EOF
```

Minimal trigger:

```go
r := httptest.NewRequest("A", "http://example.com/", nil)
ja4h.JA4H(r) // panic: slice bounds out of range [:2] with length 1
```

### Impact

Under a policy that references the JA4H fingerprint, any client able to reach
Anubis directly (or through a proxy that passes arbitrary methods) can force a
handler panic and stack-trace log entry on every request. This is a cheap
availability/log-amplification vector; the server survives because `net/http`
recovers connection panics.

### Recommendation

* Upgrade `go-ja4h` to a release that guards `http_method` against methods
  shorter than two bytes (for example, return a fixed placeholder or pad the
  method before slicing).
* If no fixed release is available, vendor/patch the dependency, or reject
  methods shorter than two bytes before the JA4H middleware runs.
* Add a regression test covering a one-byte method through `internal.JA4H`.

---

## Finding 2 (Low/Medium): `JA4H_d` ignores cookie values and reproduces `JA4H_c`

### Summary

The dependency documents `JA4H_d` as the cookie-name-and-value hash, but its
implementation hashes only `c.Name`:

```go
// ja4h.go:113-129 (JA4H_c)
func JA4H_c(req *http.Request) string {
	if len(req.Cookies()) == 0 { ... }
	ordered_cookies := make([]string, 0, len(req.Cookies()))
	for _, c := range req.Cookies() {
		ordered_cookies = append(ordered_cookies, c.Name)
	}
	sort.Strings(ordered_cookies)
	allcookies := strings.Join(ordered_cookies, "")
	...
}

// ja4h.go:131-147 (JA4H_d)
// Truncated SHA256 hash of Cookie Fields + Values, sorted
func JA4H_d(req *http.Request) string {
	if len(req.Cookies()) == 0 { ... }
	ordered_cookies := make([]string, 0, len(req.Cookies()))
	for _, c := range req.Cookies() {
		ordered_cookies = append(ordered_cookies, c.Name)
	}
	sort.Strings(ordered_cookies)
	allcookies := strings.Join(ordered_cookies, "")
	...
}
```

The two functions are textually identical. Cookie values never enter the
hash, so two requests with the same sorted cookie names but completely
different values produce the same JA4H fingerprint.

### Verification

Temporary program (`cmd/audit_ja4h_dos`) constructed two requests:

```go
a.Header.Set("Cookie", "session=alpha; theme=dark")
b.Header.Set("Cookie", "session=completely-different; theme=light")
```

Observed output:

```text
same names, different values:
  a: ge11cn000000_45823eaac0c8_c0d4946f3fff_c0d4946f3fff
  b: ge11cn000000_45823eaac0c8_c0d4946f3fff_c0d4946f3fff
  equal=true
  a JA4H_c=c0d4946f3fff JA4H_d=c0d4946f3fff equal=true
```

### Impact

An ALLOW/DENY rule that references `X-Http-Fingerprint-Ja4h` cannot rely on
`JA4H_d` to distinguish cookie values. An attacker who knows a permitted
fingerprint can reuse the same cookie *names* with arbitrary values and still
match, or conversely a rule intended to block a specific value-bearing
fingerprint will not match. The full JA4H string is affected as well because
it embeds both the `c` and `d` fields.

### Recommendation

* Patch `JA4H_d` to include cookie values (and avoid duplicate parsing; see
  Finding 4 below).
* Until then, do not use JA4H as the only discriminator for policies that
  depend on cookie values; inspect specific cookies through CEL/header rules.

---

## Finding 3 (Low): JA4H_b concatenates header names without delimiters, allowing collisions

### Summary

`JA4H_b` collects the header map keys, sorts them, joins them with an empty
separator, and hashes the result:

```go
// ja4h.go:95-110
ordered_headers := make([]string, 0, len(req.Header))
for h := range req.Header {
	ordered_headers = append(ordered_headers, h)
}
sort.Strings(ordered_headers)
allheaders := strings.Join(ordered_headers, "")

hash := sha256.New()
hash.Write([]byte(allheaders))
...
```

Because there is no separator or length framing between names, two different
sets of header names can produce the same concatenated byte string and thus
the same `JA4H_b` value (and the same full JA4H string when the other fields
match).

### Verification

Two HTTP/1.0 requests were sent to a real `httptest.NewServer` wrapped with
`internal.JA4H`; the handler returned the computed `X-Http-Fingerprint-Ja4h`
value.

Request A headers: `A-: v0`, `Bc-D: v1`  
Request B headers: `A-Bc-: v0`, `D: v1`

Both sorted header-name lists concatenate to `A-Bc-D`, and the server returned
the same fingerprint for both:

```text
status=200 OK body="ge11nn020000_6347d50ac30a_000000000000_000000000000"
status=200 OK body="ge11nn020000_6347d50ac30a_000000000000_000000000000"
```

The same collision was reproduced directly with `ja4h.JA4H` and with
`req.Header` keys `["A-", "Bc-D"]` versus `["A-Bc-", "D"]`.

Note: `JA4H_b` hashing header *names* only (rather than values) matches the
current JA4H definition and is not counted as a bug here. The collision above
is due to the ambiguous empty-string concatenation, not the omission of
values.

### Impact

A policy that references `X-Http-Fingerprint-Ja4h` cannot reliably treat the
header-name hash as an unambiguous identifier for the set of header names.
An attacker can vary the header set while preserving the fingerprint when the
other fields are unchanged. As with Finding 2, this requires a policy that
actually references the JA4H header.

### Recommendation

Patch `JA4H_b` to use an unambiguous encoding such as a comma/newline/NUL
delimiter or length-prefixed names before hashing (preferably matching the
reference JA4H implementation's delimiter), or upgrade to a maintained JA4H
implementation with tests covering delimiter collisions.

---

## Finding 4 (Medium, DoS): JA4H reparses the Cookie header about seven times per request

### Summary

`JA4H` evaluates `hasCookie` once, `JA4H_c` three times, and `JA4H_d` three
times, and each evaluation calls `req.Cookies()`:

```go
// ja4h.go:38-43
func hasCookie(req *http.Request) string {
	if len(req.Cookies()) > 0 { return "c" }
	return "n"
}

// JA4H_c: lines 115, 118, 119 call req.Cookies()
// JA4H_d: lines 133, 136, 137 call req.Cookies()
// JA4H:   lines 151-154 call JA4H_a, JA4H_b, JA4H_c, JA4H_d
```

`req.Cookies()` invokes `net/http`'s Cookie header parser on every call,
allocating a new `[]*http.Cookie` and parsing every pair. The names are then
sorted twice. Thus a single request costs roughly seven full parses of the
same `Cookie` header. The default server header limit is 1 MiB and Go's
`readCookies` processes up to 3,000 cookie pairs, so an attacker can maximize
the work with a legal request.

### Verification and measurements

The temporary benchmark constructed Cookie headers with the requested number
of `cookieNNNNNN=value;` pairs and measured one `ja4h.JA4H` call with
`runtime.MemStats`:

| Cookie pairs | Cookie header bytes | Time per `JA4H` | Allocated bytes | Allocations |
|---:|---:|---:|---:|---:|
| 539 | 10,241 | 1.14 ms | 806,464 | 3,810 |
| 2,999 | 56,981 | 7.16 ms | 4,475,968 | 21,044 |
| 3,000 | 57,000 | 56.6 µs | 2,992 | 23 |

At 3,000 pairs, Go's Cookie parser returns no cookies (the parser's default
limit is 3,000), which is why that row drops back to near-zero work. The peak
within the parser's accepted range is at 2,999 pairs: a 57 KB request header
turns into about 4.48 MB of transient allocations and roughly 7 ms of CPU per
`JA4H` call. Parallel requests amplify this linearly into GC pressure and CPU
exhaustion.

### Preconditions and impact

JA4H policy must be enabled (`NeedJA4H`). The attacker controls the `Cookie`
header on any request that reaches Anubis. This is a request-amplification DoS
distinct from the challenge-metadata storage issue in the companion documents:
it does not need a challenge to be issued and does not require a store.

### Recommendation

* Patch/fork `go-ja4h` so `JA4H` parses `req.Cookies()` once and passes the
  parsed slice to `hasCookie`, `JA4H_c`, and `JA4H_d`; also avoid sorting in
  both c and d if the same sorted list can be reused.
* Apply a conservative Cookie header size/count limit at the proxy or before
  the JA4H middleware, and rate-limit requests with unusually large headers.

---

## Finding 5 (Informational / dependency hygiene): `golang.org/x/net@v0.62.0` advisories

### Scanner output

`go.mod` requires Go 1.27.5 and `golang.org/x/net v0.62.0`:

```text
go.mod:3:go 1.27.5
go.mod:35:	golang.org/x/net v0.62.0
```

Running `govulncheck ./cmd/anubis` reports two findings against
`golang.org/x/net@v0.62.0`, both fixed in `v0.64.0`:

```text
Vulnerability #1: GO-2026-7051
    Excessive CPU consumption in IDNA processing in net/http
  Module: golang.org/x/net
    Found in: golang.org/x/net@v0.62.0
    Fixed in: golang.org/x/net@v0.64.0
    Example traces found:
      #1: lib/http.go:229:30: lib.UnixRoundTripper.RoundTrip calls http.Transport.RoundTrip, which eventually calls idna.Profile.ToASCII

Vulnerability #1: GO-2026-7052
    Excessive CPU usage in ReverseProxy when forwarding many trailers in net/http/httputil
  Module: golang.org/x/net
    Found in: golang.org/x/net@v0.62.0
    Fixed in: golang.org/x/net@v0.64.0
```

`go list -deps ./cmd/anubis` shows 66 modules in the production binary graph;
`golang.org/x/net` is the only module with an OSV advisory hit. The other Go
OSV hits in `go.sum` (see the inventory below) are not in the production
dependency graph.

### Reachability analysis

* **GO-2026-7051 (IDNA CPU).** The scanner trace reaches
  `lib.UnixRoundTripper.RoundTrip` (`lib/http.go:222-230`), which sets
  `req.URL.Host = req.Host` from the inbound `Host` header and re-enters
  `http.Transport.RoundTrip`. That is a real attacker-controlled hostname path
  in Unix-socket TARGET deployments, but Anubis v1.29.1 requires and is built
  with Go 1.27.5. Go 1.27.5's vendored `golang.org/x/net/idna` contains the
  length bound (`maxPunycodeLen = 256`) that is missing from the vulnerable
  module cache copy `x/net@v0.62.0`, so the standard-library IDNA path is
  patched. The trace through the module's `x/net/http2` transport is a static
  interface-dispatch over-approximation: Anubis links
  `google.golang.org/grpc/health` for in-process health registration but does
  not start a gRPC server or dialer that uses `x/net/http2.Transport`.
  Nevertheless, building this code with an older Go toolchain or an actual
  `x/net/http2`/`x/net/idna` call path would expose the vulnerable parser.
* **GO-2026-7052 (ReverseProxy trailers).** The `httputil.ReverseProxy` code
  used by Anubis comes from the Go 1.27.5 standard library, which contains the
  trailer-related fix. The module-level hit again comes from the linked
  `x/net` packages rather than a production call to `x/net/http2`. The
  underlying ReverseProxy issue also requires an upstream response with
  attacker-chosen many trailers.

### Recommendation

Upgrade the module even though the default toolchain build is not exploitable:

```sh
go get golang.org/x/net@v0.64.0
go mod tidy
```

Keep the build toolchain at Go 1.27.5 or newer, and add a CI `govulncheck`
step for `./cmd/anubis`. If Unix-socket TARGET mode is used, also normalize or
validate the inbound `Host` header before `UnixRoundTripper.RoundTrip`.

---

## Finding 6 (Low): `JA4H_c` / `JA4H_d` concatenate sorted cookie names without delimiters

### Summary

`JA4H_c` and `JA4H_d` collect cookie names into a slice, sort them, join them
with an empty separator, and hash the concatenated byte string:

```go
// ja4h.go:131-147 (JA4H_d); JA4H_c at lines 113-129 is identical
ordered_cookies := make([]string, 0, len(req.Cookies()))
for _, c := range req.Cookies() {
	ordered_cookies = append(ordered_cookies, c.Name)
}
sort.Strings(ordered_cookies)
allcookies := strings.Join(ordered_cookies, "")
```

This has the same delimiter-ambiguity problem as Finding 3, but on cookie
names rather than header names. Two distinct cookie-name sets can concatenate
to the same string and therefore produce identical `JA4H_c`, `JA4H_d`, and full
`JA4H` fingerprints.

This is distinct from Finding 2 (`JA4H_d` ignores cookie values) and Finding 3
(`JA4H_b` header-name concatenation): it occurs even when cookie names are not
supposed to collide and even if `JA4H_d` were fixed to include values.

### Verification

A temporary test in `internal/` sent two requests with the same headers except
for the Cookie header:

```go
a.Header.Set("Accept-Language", "en-US")
a.Header.Set("Cookie", "a=1; bc=2")

b.Header.Set("Accept-Language", "en-US")
b.Header.Set("Cookie", "ab=1; c=2")
```

The sorted name lists are `["a", "bc"]` and `["ab", "c"]`; both join to
`"abc"`. Observed:

```text
A: ge11cn01enus_fab33050c907_ba7816bf8f01_ba7816bf8f01
B: ge11cn01enus_fab33050c907_ba7816bf8f01_ba7816bf8f01
A c=ba7816bf8f01 d=ba7816bf8f01
B c=ba7816bf8f01 d=ba7816bf8f01
```

`ba7816bf8f01` is the first 12 hex characters of `SHA-256("abc")`. The full
JA4H fingerprint is identical for the two different Cookie headers.

### Impact

A policy that distinguishes cookies by their names through
`X-Http-Fingerprint-Ja4h` cannot rely on `JA4H_c`/`JA4H_d` being an unambiguous
encoding of the cookie-name set. An attacker can preserve the fingerprint while
changing which cookie names are present, for example to satisfy or evade a
JA4H-based ALLOW/DENY rule. As with Findings 2 and 3, this matters only for
policies that reference the JA4H header.

### Recommendation

* Encode cookie names with a delimiter or length prefix before hashing instead
  of `strings.Join(..., "")`, and do the same for header names in `JA4H_b`.
* Parse `req.Cookies()` once per request and pass the parsed cookies through
  the fingerprint components (also addressing Finding 4).
* Add regression tests covering delimiter collisions in both header-name and
  cookie-name sets.

---

## Dependency advisory inventory (not currently counted as exploits)

A batch OSV scan of the Go, npm, and Rust lockfiles produced 28 lockfile hit
entries covering 26 distinct package coordinates and 90 vulnerability
references in total (duplicate advisory IDs occur across the Go/Cargo/npm
ecosystems and repeated lockfile entries). Only the JA4H dependency findings
and the `x/net` module reachability above were confirmed as relevant to the
production server.

### Go modules outside the production graph

The following `go.sum` hits are not present in `go list -deps ./cmd/anubis`
and therefore are test/tooling/optional build dependencies, not runtime code
of the shipped binary:

| Module | Vulnerability IDs (examples) |
|---|---|
| `github.com/andybalholm/brotli v1.2.6` | `GO-2026-6888` |
| `github.com/blakesmith/ar` | `GHSA-8r27-mm5g-38ww`, `GO-2026-6905` |
| `github.com/go-git/go-billy/v5 v5.7.0` | `GO-2026-5490`, `GO-2026-5597`, GHSAs |
| `github.com/go-git/go-git/v5 v5.16.5` | 18 IDs including `GO-2026-4909`, `GO-2026-6213` |
| `github.com/klauspost/compress v1.19.1` | `GO-2026-6865` |
| `github.com/moby/go-archive v0.2.0` | `GO-2026-6253` |
| `github.com/moby/sys/user v0.4.0` | `GO-2026-6686` |
| `go.opentelemetry.io/otel v1.44.0` | `GO-2026-6975` |
| `go.opentelemetry.io/otel/sdk v1.44.0` | `GO-2026-6505`, `GO-2026-6974` |
| `go.opentelemetry.io/otel/trace v1.44.0` | `GO-2026-6974` |
| `golang.org/x/crypto v0.58.0` | `GO-2026-5932` |

These still matter for supply-chain hygiene when running developer tooling or
tests, but are not remotely reachable through the Anubis server binary.

### npm dev/build dependencies

The npm lockfile (`anubis-dep/npm/package-lock.json`) has OSV hits only in
`dev: true` build/test tooling:

| Package | Version | Advisory IDs |
|---|---|---|
| `semver` | 7.8.5, 6.3.1 | `GHSA-rfgr-cjwv-66j6` |
| `brace-expansion` | 1.1.15 | 6 GHSAs (`GHSA-3jxr-9vmj-r5cp`, ...) |
| `css-what` | 7.0.0 | 3 GHSAs |
| `domutils` | 3.2.2 | 6 GHSAs |
| `es-toolkit` | 1.52.0 | `GHSA-mc5p-3gj7-h877` |
| `fast-uri` | 3.1.8 | 4 GHSAs |
| `lodash.trim` | 4.5.1 | `GHSA-29mw-wpgm-hmr9` |
| `source-map-js` | 1.2.1 | `GHSA-68fv-2mgg-jv7q` |

The production npm dependencies (`@aws-crypto/sha256-js`, `preact`,
`wasm-feature-detect`) had no OSV hits. The vulnerable dev packages affect
build-time processing (for example CSS/HTML transforms), not the embedded
frontend assets shipped by Anubis, unless a downstream build feeds untrusted
markup into those tools. Upgrade them in a normal dependency-maintenance
cycle.

### Rust workspace and benchmark crates

In the workspace `Cargo.lock`:

* `wee_alloc 0.4.5` (`GHSA-rc23-xxgq-x27g`, `RUSTSEC-2022-0054`) is the
  unmaintained allocator used by the `wasm/anubis` challenge module. It is a
  maintenance advisory, not a demonstrated remote vulnerability; the module is
  executed server-side in wazero with bounded challenge input.
* `memmap2 0.9.10` (`RUSTSEC-2026-0186`) and `proc-macro-error2 2.0.1`
  (`RUSTSEC-2026-0173`) are pulled in via `dynasmrt`/`dynasm` build-time
  assembly generation for the WASM modules, not as network-facing code.

The separate benchmark lockfile (`wasm/benchmarks/sha256/Cargo.lock`) contains
`wasmtime 51.0.0` (15 `RUSTSEC-2026-*` advisories) and `serde_json 1.0.154`
(3 advisories). These are used only by the criterion benchmark harness, not
by the Go server or the deployed challenge WASM modules.

---

## Follow-up checks (not findings yet)

The following areas were reviewed or fuzzed without producing an additional
high-confidence exploit:

* **CEL / cel-go string operations.** Fuzzed `ext.Strings` and standard CEL
  string functions with empty, ASCII, invalid-UTF-8, surrogate, NUL, emoji,
  1 MiB, and extreme-integer-index inputs; no panics or unbounded work found.
* **Localization / `Accept-Language`.** `x/text` `ParseAcceptLanguage` limits
  list length and returns errors quickly; `go-i18n` `Localizer`/`T` calls on
  long/malformed tags were not exploitable. Server-side template `innerHTML`
  sinks receive only embedded translation strings and hard-coded values.
  **Correction:** this was wrong for long *comma-separated valid* tag lists;
  see [anubis-dependency-findings-2.md](anubis-dependency-findings-2.md).
* **WASM challenge execution.** Wazero sandboxes the modules; inputs are bound
  by challenge/response length checks. No server-side module escape found.
* **Store backends.** Memory, bbolt, S3 API, and Valkey key/value handling
  showed no obvious attacker-controlled key injection beyond expected key
  lookups. The memory store's entry-count cap does not bound value size; that
  is the already-reported challenge-metadata finding.
* **`sebest/xff` and internal XFF handling.** `sebest/xff`'s `privateMasks`
  omit CGNAT `100.64.0.0/10` and `Parse` returns the raw first-public-IP
  spelling, but Anubis's `computeXFFHeader` explicitly strips CGNAT separately
  when `StripCGNAT` is enabled (hard-coded `true` at `internal/headers.go:122`)
  and defaults to `--xff-strip-private=true`. IPv4-mapped and zoned forms are
  still being checked for parser differentials against `RemoteAddressesURLChecker`
  and policy IP matching; no distinct bypass is confirmed yet.
