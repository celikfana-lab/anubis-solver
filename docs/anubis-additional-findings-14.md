# Anubis v1.29.1: Additional Findings 14 (default-policy `metarefresh` 5× response, validator error echoes, `/check` proto log, no-target redirect)

Companion to:

* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
* [anubis-additional-findings.md](anubis-additional-findings.md)
* [anubis-additional-findings-2.md](anubis-additional-findings-2.md)
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md)
* [anubis-additional-findings-4.md](anubis-additional-findings-4.md)
* [anubis-additional-findings-5.md](anubis-additional-findings-5.md)
* [anubis-additional-findings-6.md](anubis-additional-findings-6.md)
* [anubis-additional-findings-7.md](anubis-additional-findings-7.md)
* [anubis-additional-findings-8.md](anubis-additional-findings-8.md)
* [anubis-additional-findings-9.md](anubis-additional-findings-9.md)
* [anubis-additional-findings-10.md](anubis-additional-findings-10.md)
* [anubis-additional-findings-11.md](anubis-additional-findings-11.md)
* [anubis-additional-findings-12.md](anubis-additional-findings-12.md)
* [anubis-additional-findings-13.md](anubis-additional-findings-13.md)
* [anubis-dependency-findings.md](anubis-dependency-findings.md)
* [anubis-dependency-findings-2.md](anubis-dependency-findings-2.md)
* [anubis-dependency-findings-3.md](anubis-dependency-findings-3.md)
* [anubis-dependency-findings-4.md](anubis-dependency-findings-4.md)
* [anubis-dependency-findings-5.md](anubis-dependency-findings-5.md)
* [anubis-dependency-findings-6.md](anubis-dependency-findings-6.md)
* [anubis-dependency-findings-7.md](anubis-dependency-findings-7.md)
* [anubis-dependency-findings-8.md](anubis-dependency-findings-8.md)
* [anubis-dependency-findings-9.md](anubis-dependency-findings-9.md)
* [anubis-dependency-findings-10.md](anubis-dependency-findings-10.md)
* [anubis-dependency-findings-11.md](anubis-dependency-findings-11.md)
* [anubis-dependency-findings-12.md](anubis-dependency-findings-12.md)
* [anubis-dependency-findings-13.md](anubis-dependency-findings-13.md)
* [anubis-dependency-findings-14.md](anubis-dependency-findings-14.md)
* [anubis-dependency-findings-15.md](anubis-dependency-findings-15.md)
* [anubis-dependency-findings-16.md](anubis-dependency-findings-16.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the isolated
copy at `/tmp/opencode/anubis-audit` with Go 1.27.5. The target checkout
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

Audit test added under `/tmp/opencode/anubis-audit/lib/`:

* `audit_challenge_echo_test.go` — `TestAuditMetarefreshRedirAmp`,
  `TestAuditMetarefreshChallengeEcho`, `TestAuditPreactChallengeEcho`,
  `TestAuditServeHTTPNextRedirAmp`, `TestAuditConstructRedirectProtoLog`.

```sh
cd /tmp/opencode/anubis-audit
# build artifacts are gitignored and absent from the source checkout
printf '// audit stub\n' > lib/challenge/preact/static/app.js
mkdir -p web/static/wasm/simd128
for f in argon2id hashx sha256; do printf '\x00asm\x01\x00\x00\x00' > web/static/wasm/simd128/$f.wasm; done
go test ./lib -run 'TestAuditMetarefreshRedirAmp|TestAuditMetarefreshChallengeEcho|TestAuditPreactChallengeEcho|TestAuditServeHTTPNextRedirAmp|TestAuditConstructRedirectProtoLog' -v -count=1
```

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | The `metarefresh` challenge builder puts the full request URL into `redir` and encodes it again with `url.Values.Encode()`. A raw `<` (or raw `0xff`) in the request path becomes `%3C` at `URL.EscapedPath()` and then `%253C` at `QueryEscape`: **5× expansion**. On the shipped default policy, a 900,096-byte request with a 900,000-byte `<` or `0xff` path returns **4,503,523/4,503,524 bytes (5.00×)** without solving anything. The default-policy `mild-suspicion` `metarefresh` challenge is reachable with the header `X-Firefox-Ai: 1` (`data/clients/x-firefox-ai.yaml`, weight +5, threshold `0 < weight < 10`). With raw `0xff`, the same request also writes a **2,700,446-byte INFO log line** via the request `path` field (`Dependency Findings 16`), for ~7.2 MB combined output, ~111 MB allocated, and ~125 ms per request. | Medium (unauthenticated default-configuration response/log amplification and CPU/memory DoS; extends Additional Findings 9's `$` payload from 3× to 5×) | Shipped default policy, default `INFO` JSON logger, raw `<`/obs-text bytes allowed in the request target (direct Go server or a proxy that passes them; `%3C` on the wire reduces the response ratio to ~1.67×), and the `X-Firefox-Ai` header to select `mild-suspicion`. `metarefresh` is also selectable directly in custom policies. |
| 2 | `metarefresh.Validate` and `preact.Validate` embed the attacker-supplied wrong value (`challenge` / `result`) into an `ErrFailed` error with `%s`. `PassChallenge` logs that error at `ERROR` through the default JSON logger and feeds it into `makeCode`. A 900,000-byte raw `0xff` value produces a **2,700,809-byte ERROR log line (3.00×)**, ~40 MB allocated and ~69–76 ms per request; `"` yields 2×. For `metarefresh` this is reachable in the default policy (mild-suspicion challenge, after the 0.8 s difficulty timer); `preact` requires a policy rule using the `preact` algorithm. | Low–Medium (unauthenticated ERROR-log amplification, per-request CPU/memory DoS) | Default policy for `metarefresh` (mild-suspicion reached via `X-Firefox-Ai: 1`; one live unspent challenge and its verification cookie; wait `difficulty * 800 ms`, ~0.8 s for difficulty 1), or a custom policy using `preact` (difficulty 0 needs no wait). Raw obs-text/quote bytes acceptable to the server/query parser. |
| 3 | `constructRedirectURL` logs a rejected `X-Forwarded-Proto` at `WARN` with the complete attacker header value (`"proto", proto`). A 900,000-byte `0xff` value produces a **2,700,399-byte log line (3.00×)**; `"` produces 2×. | Low (synchronous log amplification in auth-subrequest mode) | Auth-subrequest `/check` mode with `--public-url` set (the same deployment mode as Additional Findings 11), missing/invalid clearance cookie so `RenderIndex` reaches `constructRedirectURL`, and attacker-influenced `X-Forwarded-Proto` (direct header or a proxy that does not overwrite it). Invalid protocol still returns a bounded 400. |
| 4 | In `ServeHTTPNext` when `s.next == nil` (Anubis started without an upstream target, `--target` empty), any allowed request with a non-empty `redir` query value is passed unbounded to Go's `http.Redirect`. On a default-policy ALLOW route such as `/favicon.ico`, a 900,110-byte request with `redir=/` plus 900,000 apostrophes returns **5,400,223 bytes (6.00× response, 4,500,039-byte body)**, ~45 MB allocated and ~87 ms; `<` yields 5×. No challenge or live ID is required. | Low–Medium (unauthenticated default-policy response/CPU/memory amplification; 6× response, no challenge solve needed) | Deployment with no upstream target (`--target ""`, so `opts.Next`/`rp` is nil), a default-policy ALLOW path (for example `/favicon.ico`, `/robots.txt`, `/.well-known/*`), and raw apostrophes/quotes permitted in the query string. Same `http.Redirect` sink as Additional Findings 13, but a different branch with weaker preconditions. |

## Finding 1 (Medium): default-policy `metarefresh` `redir` escapes raw `<`/obs-text path bytes to 5×

### Root cause

`metarefresh.Issue` builds the pass-challenge URL from the request URL and
stores it as `redir`:

```go
// lib/challenge/metarefresh/metarefresh.go:39-47
u, err := r.URL.Parse(anubis.BasePrefix + "/.within.website/x/cmd/anubis/api/pass-challenge")
...
q := u.Query()
q.Set("redir", r.URL.String())
q.Set("challenge", in.Challenge.RandomData)
q.Set("id", in.Challenge.ID)
u.RawQuery = q.Encode()
showMeta := in.Challenge.RandomData[0]%2 == 0
if !showMeta {
    w.Header().Add("Refresh", fmt.Sprintf("%d; url=%s", in.Rule.Challenge.Difficulty+1, u.String()))
}
...
result := page(u.String(), in.Rule.Challenge.Difficulty, showMeta, loc)
```

`r.URL.String()` percent-encodes path bytes that are not valid URL path
characters: raw `<` becomes `%3C` (3 bytes), raw `0xff` becomes `%FF` (3
bytes). `q.Encode()` (`QueryEscape`) then encodes every `%` as `%25`, producing
`%253C` / `%25FF` (5 bytes per original byte). The resulting URL is emitted
either in the HTML `<meta http-equiv="refresh" content="...">` body (when
`showMeta` is true) or in the `Refresh` response header (when false); either
way the response is 5× the path input.

The earlier [Additional Findings 9](anubis-additional-findings-9.md) measured
900,000 `$` characters. `$` stays literal in `EscapedPath`, so only the
`QueryEscape` layer applies (`$` → `%24`, 3×). Characters that
`EscapedPath` itself percent-encodes get the second 3/5-layer expansion and
reach 5×.

### Reachability under the shipped default policy

`data/botPolicies.yaml` imports `data/clients/x-firefox-ai.yaml`:

```yaml
- name: x-firefox-ai
  action: WEIGH
  expression: '"X-Firefox-Ai" in headers'
  weight:
    adjust: 5
```

A request with `X-Firefox-Ai: 1` and a User-Agent that does not match the
default `generic-browser` rule (`Mozilla|Opera`) gets weight 5. The shipped
thresholds select `mild-suspicion` (`0 < weight < 10`) with:

```yaml
algorithm: metarefresh
difficulty: 1
```

No special configuration, cookie, or challenge solve is needed.

### Reproduction and measurements

Raw HTTP/1.1 against `httptest.Server{Handler: internal.RemoteXRealIP(true,
"tcp", srv)}` with the shipped default policy (`LoadPoliciesOrDefault(ctx, "",
4, "info", false)`) and a default JSON logger at `INFO`. Request line:
`GET /<payload> HTTP/1.1` with headers
`Host: 127.0.0.1`, `User-Agent: audit-probe`, `X-Firefox-Ai: 1`.

| Path payload (900,000 bytes) | Status | Request bytes | Response bytes | Body bytes | Ratio | Log bytes | Time | TotalAlloc |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `$` | 200 | 900,096 | 2,703,562 | 2,703,244 | 3.00× | 900,447 | 58.8 ms | 42.97 MB |
| `<` | 200 | 900,096 | **4,503,523** | 2,950 | **5.00×** | 900,447 | 100.8 ms | 70.57 MB |
| `%` raw | 400 | 900,096 | 103 | 15 | 0.00× | 0 | 3.7 ms | 6.83 MB |
| raw `0xff` | 200 | 900,096 | **4,503,524** | 2,951 | **5.00×** | **2,700,446** | 125.0 ms | **102.90 MB** |

When `showMeta` is false the 4.5 MB URL is written into the `Refresh` response
header (body stays ~3 KB); when true the same URL is in the meta-refresh body
(the random challenge data chooses per challenge; the total response is ~4.5 MB
either way). The `0xff` row additionally emits a 2.7 MB `new challenge issued`
log line carrying the request `path` (see
[Dependency Findings 16](anubis-dependency-findings-16.md)), so one ~0.9 MB
request produces ~7.2 MB of output and ~103 MB of allocations.

### Distinctness and remediation

* This is the same double-encoding code path as
  [Additional Findings 9](anubis-additional-findings-9.md), but that report
  measured `$` (3×) and did not identify the 5× `<`/obs-text payload, the
  default-policy `X-Firefox-Ai` weight-5 reachability, or the combined
  2.7 MB request-log amplification.
* Unlike [Additional Findings 11](anubis-additional-findings-11.md) (auth
  subrequest `/check`, requires `--public-url`) and
  [Additional Findings 13](anubis-additional-findings-13.md) (`pass-challenge`
  retry with a live challenge), this uses only a normal challenge-page GET on
  the default policy and needs no `--public-url`, subrequest mode, redirect
  parameter, or verification cookie.
* **Fix:** do not build the redirect from the raw request URL. Validate/normalize
  the target path and bound its length (for example 2–8 KiB), reject raw
  obs-text/HTML-sensitive bytes, and avoid double-encoding (encode the target
  once, or store it server-side keyed by the challenge ID). Apply the same cap
  to the `Refresh` header/meta tag and to `preact`/`metarefresh` page output.

## Finding 2 (Low–Medium): `metarefresh`/`preact` validation errors echo the wrong response into `ERROR` logs

### Root cause

Both validators include the attacker-controlled wrong value verbatim in an
`ErrFailed` error:

```go
// lib/challenge/metarefresh/metarefresh.go:61-67
gotChallenge := r.FormValue("challenge")
if subtle.ConstantTimeCompare([]byte(in.Challenge.RandomData), []byte(gotChallenge)) != 1 {
    return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: wanted response %s but got %s", challenge.ErrFailed, in.Challenge.RandomData, gotChallenge))
}
```

```go
// lib/challenge/preact/preact.go:76-84
got := r.FormValue("result")
want := internal.SHA256sum(in.Challenge.RandomData)
if subtle.ConstantTimeCompare([]byte(want), []byte(got)) != 1 {
    return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: wanted response %s but got %s", challenge.ErrFailed, want, got))
}
```

`PassChallenge` takes the `challenge.ErrFailed` branch and logs the complete
error at `ERROR`, then passes it to `makeCode`:

```go
// lib/anubis.go:709-714
case errors.Is(err, challenge.ErrFailed):
    lg.ErrorContext(r.Context(), "challenge failed", "err", err)
    s.respondWithStatus(w, r, cerr.PublicReason, makeCode(err), cerr.StatusCode)
    return
```

`challenge.Error.Error()` includes `PrivateReason`, which contains the raw
attacker string. As with Dependency Findings 16, the default JSON logger maps
each invalid UTF-8 byte to 3 bytes (U+FFFD), while `"` and `\` expand to 2
bytes; `makeCode` additionally runs ROT13 over runes, gzip, and base64 over the
full error string.

### Reproduction and measurements

**Default-policy `metarefresh`** (`audit_challenge_echo_test.go`):
1. `GET /` with `User-Agent: audit-probe` and `X-Firefox-Ai: 1` returns the
   `mild-suspicion` challenge and a `techaro.lol-anubis-cookie-verification`
   cookie whose value is the challenge ID (Refresh header shown in the test
   log confirms `metarefresh` difficulty 1).
2. Wait 1.1 s (> `difficulty * 800 ms`).
3. Send `GET /.within.website/x/cmd/anubis/api/pass-challenge?redir=/&id=<id>&challenge=<payload>`
   with the verification cookie, `User-Agent: audit-probe`, `X-Firefox-Ai: 1`.

| `challenge` payload (900,000 bytes) | Status | Request bytes | Response bytes | ERROR log bytes | Log / request | Time | TotalAlloc |
|---|---:|---:|---:|---:|---:|---:|---:|
| `A` | 403 | 900,287 | 5,312 | 900,810 | 1.00× | 48.9 ms | 21.86 MB |
| `"` | 403 | 900,287 | 5,307 | **1,800,810** | **2.00×** | 54.4 ms | 31.94 MB |
| raw `0xff` | 403 | 900,287 | 10,365 | **2,700,809** | **3.00×** | 69.2 ms | 39.81 MB |

**Custom-policy `preact`** with a rule `path_regex: ^/`, `action: CHALLENGE`,
`algorithm: preact`, `difficulty: 0`: a `result` payload of 900,000 raw `0xff`
bytes returns 403 with a **2,700,751-byte ERROR log (3.00×)**, 10,250-byte
response, ~75.9 ms and ~38.82 MB allocated. `preact` has no wait check at
difficulty 0.

The response body stays small because gzip compresses the echoed bytes after
ROT13/base64; the dominant cost is the synchronous `ERROR` line and the
`[]rune`/gzip/base64 work over the full error string.

### Distinctness and remediation

* [Dependency Findings 15](anubis-dependency-findings-15.md) covers the `nonce`
  field failing `strconv.Atoi` (with `strconv.Quote`, reaching 5×), which is
  the `fast`/`slow`/WASM path. This finding is a different validator branch:
  `metarefresh`'s `challenge` and `preact`'s `result`, plain `%s` echo, reached
  via the `ErrFailed` wrong-response comparison after a live challenge.
* [Dependency Findings 14](anubis-dependency-findings-14.md) is the missing-ID
  store-key error. [Additional Findings 12](anubis-additional-findings-12.md)
  is `argon2id` validation work, not error echo.
* **Fix:** return fixed errors from challenge validators (for example
  `fmt.Errorf("%w: invalid response", challenge.ErrFailed)`) and never include
  the client response in the error value. Bound any error string before
  `lg.ErrorContext`/`makeCode` as suggested in Findings 9/14/15.

## Finding 3 (Low): invalid `X-Forwarded-Proto` logs the full attacker header at `WARN`

### Root cause

```go
// lib/http.go:414-421
switch proto {
case "http", "https":
    // allowed
default:
    lg, _ := s.getRequestLogger(r)
    lg.WarnContext(r.Context(), "invalid protocol in X-Forwarded-Proto", "proto", proto)
    return "", errors.New(localizer.T("invalid_redirect"))
}
```

`constructRedirectURL` is reached from `RenderIndex` in auth-subrequest
(`/check`) mode when `--public-url` is configured. The error response is small,
but the `WARN` event includes the unbounded `proto` header in the same JSON
logger context (with `AddSource`, request fields, and the protocol value).

### Reproduction and measurements

`TestAuditConstructRedirectProtoLog` builds a `Server` with
`PublicUrl: "https://anubis.example.com"`, `RedirectDomains:
[]string{"example.com"}`, and a JSON logger at `INFO`, then calls
`constructRedirectURL` with `X-Forwarded-Host: example.com`,
`X-Forwarded-Uri: /foo`, and an oversized `X-Forwarded-Proto`:

| `X-Forwarded-Proto` (900,000 bytes) | Result | Response | WARN log bytes | Ratio |
|---|---:|---:|---:|---:|
| `"` repeated | Invalid redirect | 400/small | 1,800,399 | 2.00× |
| raw `0xff` repeated | Invalid redirect | 400/small | **2,700,399** | **3.00×** |

The normal request logger fields are also present in the same event, so a
request with oversized `User-Agent`/`path`/`X-Forwarded-For` fields adds to
the same line. Requiring a valid `http`/`https` protocol before logging, or
logging only a bounded/truncated representation, removes the expansion.

## Finding 4 (Low–Medium): no-target `ServeHTTPNext` passes unbounded `redir` to `http.Redirect` (6× response)

### Root cause

When Anubis runs without an upstream target (`--target ""`), `cmd/anubis/main.go`
leaves `rp` nil, so `s.next` is nil and `ServeHTTPNext` takes this branch:

```go
// lib/http.go:510-532
func (s *Server) ServeHTTPNext(w http.ResponseWriter, r *http.Request) {
    if s.next == nil {
        w.Header().Set("Cache-Control", "no-store")
        if !prepareChallengeForm(w, r) {
            return
        }
        defer cleanupChallengeForm(r)
        localizer := localization.GetLocalizer(r)

        redir := r.FormValue("redir")
        if _, err := s.validateRedirect(redir); err != nil {
            s.rejectRedirect(w, r, err)
            return
        }

        if redir != "" {
            http.Redirect(w, r, redir, http.StatusFound)
            return
        }
        ...
```

`validateRedirect` has no length cap and accepts raw `'`/`<`/`>` in a
relative path. Go's `http.Redirect` emits the target once in `Location` (1×)
and once in an HTML anchor body with `htmlEscape` (`'` → `&#39;`, 5×), for a
6× total response. Unlike Additional Findings 13, this branch runs on a
default-policy `ALLOW` route before any challenge issuance/validation and
needs no verification cookie, live challenge ID, or retry marker.

### Reproduction and measurements

Default policy, `s.next = nil`, raw HTTP/1.1 to
`GET /favicon.ico?redir=/<payload>` with `User-Agent: Mozilla/5.0
audit-redir`. `/favicon.ico` matches the shipped `keep-internet-working`
`favicon` ALLOW rule, so the request reaches `ServeHTTPNext` immediately.

| `redir` payload (900,000 bytes) | Status | Request bytes | Response bytes | Body bytes | Ratio | Time | TotalAlloc |
|---|---:|---:|---:|---:|---:|---:|---:|
| `A` | 302 | 900,110 | 1,800,222 | 900,038 | 2.00× | 29.7 ms | 12.91 MB |
| `<` | 302 | 900,110 | 4,500,223 | 3,600,039 | 5.00× | 74.7 ms | 40.88 MB |
| `'` | 302 | 900,110 | **5,400,223** | **4,500,039** | **6.00×** | 86.9 ms | **45.19 MB** |

### Distinctness and remediation

* [Additional Findings 13](anubis-additional-findings-13.md) covers the
  `pass-challenge` missing-verification-cookie retry branch, which requires a
  live challenge, missing cookie, and per-client retry key. This branch is
  `ServeHTTPNext` with `s.next == nil` (no upstream target), reachable on any
  ALLOW route with a single GET and no challenge state.
* [Additional Findings 11](anubis-additional-findings-11.md) covers
  `constructRedirectURL` in `/check` subrequest mode. This is the standalone
  fallback page redirect.
* **Fix:** cap `redir` length in `validateRedirect`/all redirect callers (2–8
  KiB), reject or normalize HTML-sensitive characters, and avoid
  `http.Redirect`'s reflected HTML body by writing only a `Location` header and
  status (or setting `Content-Type` before calling `http.Redirect`). Add the
  same bounded helper to `PassChallenge`, `ServeHTTPNext`, and
  `constructRedirectURL`.
