# Anubis v1.29.1: Additional Findings 11 (`/check` subrequest redirect amplifies `X-Forwarded-Uri`/`X-Forwarded-Host` through `url.QueryEscape` into a multi-megabyte `Location` and body)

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

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` with temporary Go test
`lib/audit_checkredir_test.go`; the target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | In auth-subrequest (`/check`) mode with `--public-url` configured, `constructRedirectURL` concatenates the client-supplied `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-Uri` headers and passes the result through `url.QueryEscape` with no size limit. `QueryEscape` expands each `!` to `%21` (3×), and the URL is emitted twice: in the `Location` header and in Go `http.Redirect`'s HTML body. A 900,001-byte `X-Forwarded-Uri` produces a 2,700,074-byte `Location` value, a 5,400,395-byte response (6× the request header), ~33.87 MB of server allocations and ~66 ms CPU for a request with no body and no challenge required. | Low (unauthenticated response/CPU/memory amplification; 6× response bytes and ~38× allocations relative to the request header) | `--public-url` is set (standard for reverse-proxy/auth-request deployments); a policy rule returns CHALLENGE for the request to `/.within.website/x/cmd/anubis/api/check`; the request reaches Anubis with attacker-controlled `X-Forwarded-Uri` (or `X-Forwarded-Host`). A front proxy that overwrites these headers with a short value, or `--public-url` left empty (which returns 401 instead of redirecting), hides the issue. |

## Finding 1 (Low): `constructRedirectURL` reflects `X-Forwarded-*` headers through `url.QueryEscape` into `Location` and the redirect body

### Root cause and vulnerable code

When the request arrives on the auth-subrequest endpoint
`/.within.website/x/cmd/anubis/api/check`, `maybeReverseProxyHttpStatusOnly`
calls `maybeReverseProxy(..., httpStatusOnly=true)`. For a CHALLENGE result,
`RenderIndex` takes the status-only branch and, when `--public-url` is
configured, calls `constructRedirectURL`:

```go
// lib/http.go:404-433
func (s *Server) constructRedirectURL(r *http.Request) (string, error) {
    proto := r.Header.Get("X-Forwarded-Proto")
    host := r.Header.Get("X-Forwarded-Host")
    uri := r.Header.Get("X-Forwarded-Uri")
    ...
    redir := proto + "://" + host + uri
    escapedURL := url.QueryEscape(redir)
    return fmt.Sprintf("%s/.within.website/?redir=%s", s.opts.PublicUrl, escapedURL), nil
}
```

`RenderIndex` passes that string directly to `http.Redirect`:

```go
// lib/http.go:291-303
if returnHTTPStatusOnly {
    if s.opts.PublicUrl == "" {
        ...
    } else {
        redirectURL, err := s.constructRedirectURL(r)
        ...
        http.Redirect(w, r, redirectURL, http.StatusTemporaryRedirect)
    }
    return
}
```

There is no length check on the three forwarded headers, and `url.QueryEscape`
leaves only `A-Z a-z 0-9 - _ . ~` unescaped. Any other byte, such as `!`, is
encoded as `%XX`. Because the input contains `https://` and `://`, every
attacker-chosen non-unreserved byte in `X-Forwarded-Host`/`X-Forwarded-Uri` is
expanded 3×.

The redirect value is then serialized twice by Go's `http.Redirect`: once as
the `Location` response header, and once as the escaped HTML anchor body
(`<a href="...">Temporary Redirect</a>`). Consequently a request header of
length `N` can produce a `Location` of ~`3N` and a total response of ~`6N`.

### Measured results

The isolated Go test starts an Anubis server with
`PublicUrl: "https://anubis.example"` and the always-CHALLENGE
`testdata/zero_difficulty.yaml` policy, wraps it with
`internal.RemoteXRealIP(true, "tcp", srv)`, and sends a raw HTTP/1.1 request to
`/.within.website/x/cmd/anubis/api/check` with:

```http
GET /.within.website/x/cmd/anubis/api/check HTTP/1.1
Host: anubis.example
Connection: close
User-Agent: Mozilla/5.0 audit
X-Forwarded-Proto: https
X-Forwarded-Host: example.com
X-Forwarded-Uri: /!!!!... (N '!' characters)
```

The logger is set to `ERROR`. `total`/`header`/`body` are bytes read from the
raw TCP connection; `alloc` is the `runtime.MemStats.TotalAlloc` delta around
one request after `runtime.GC()`.

```text
uriLen=1       status="HTTP/1.1 307 Temporary Redirect" total=373      header=263      body=110      locationLen=74       dt=16.95ms  alloc=3.43MB
uriLen=1,001   status="HTTP/1.1 307 Temporary Redirect" total=6,392    header=3,270    body=3,122    locationLen=3,074    dt=1.12ms   alloc=0.19MB
uriLen=100,001 status="HTTP/1.1 307 Temporary Redirect" total=600,394  header=300,270  body=300,124  locationLen=300,074  dt=13.09ms  alloc=3.88MB
uriLen=500,001 status="HTTP/1.1 307 Temporary Redirect" total=3,000,395 header=1,500,270 body=1,500,125 locationLen=1,500,074 dt=39.33ms alloc=19.21MB
uriLen=900,001 status="HTTP/1.1 307 Temporary Redirect" total=5,400,395 header=2,700,270 body=2,700,125 locationLen=2,700,074 dt=66.07ms alloc=33.87MB
```

The first row is dominated by server setup/dial overhead (16.95 ms, 3.43 MB);
the incremental cost from 1,001 bytes to 900,001 bytes is linear: ~2.7 MB
`Location`, ~5.4 MB response, ~34 MB allocated, and ~66 ms wall/CPU per
request. `X-Forwarded-Host` is concatenated the same way and provides the same
amplification (a 900 KB host gives the same ~3× `Location` and ~6× response);
no character validation is done on the host beyond the non-empty check.

### Preconditions and caveats

* `--public-url` must be configured; with an empty `PublicUrl` the endpoint
  returns `401 Authorization required` and does not call `constructRedirectURL`.
* The request must reach `RenderIndex` with `returnHTTPStatusOnly=true` and a
  CHALLENGE rule decision. The `/check` endpoint invokes this path directly;
  the shipped policy yields CHALLENGE for browser-like user agents when the
  threshold is configured as in `lib/testdata/zero_difficulty.yaml`, and
  `lib/testdata/test_config.yaml` always challenges.
* The attacker must control `X-Forwarded-Uri` and/or `X-Forwarded-Host` as seen
  by Anubis. Direct requests to the `/check` path (or a front proxy that passes
  client headers through, as in [anubis-additional-findings-4.md](anubis-additional-findings-4.md))
  satisfy this. A front proxy that always overwrites these headers with the
  bounded request URI still forwards a long URI if the proxy's own request-line
  limit permits it (nginx's default 8 KiB limit caps this to ~48 KiB response).
* Go's default ~1 MiB request-header limit (`MaxHeaderBytes`) caps a single
  request at roughly the measured 5.4 MB response. Concurrency multiplies
  allocations and response bytes.
* The 2.7 MB `Location` header may exceed a client's or intermediary's maximum
  response header size, causing the client to abort; Anubis has already spent
  the CPU and allocated the response bytes by then.

### Distinctness from earlier findings

* [anubis-additional-findings-10.md](anubis-additional-findings-10.md) covers
  `pass-challenge` reflecting the stored `Referer` through `url.QueryEscape`
  into a `Set-Cookie` after solving a challenge. Here the input is the
  `X-Forwarded-*` request headers on the unauthenticated auth-subrequest
  `/check` endpoint, the sink is the 307 `Location` header plus
  `http.Redirect`'s HTML body, and no challenge/cookie is needed.
* [anubis-additional-findings-9.md](anubis-additional-findings-9.md) covers the
  `metarefresh` challenge-page `Refresh` header/meta and `QueryEscape` of the
  request URL during challenge rendering. This finding does not render a
  challenge page and uses `constructRedirectURL`'s `X-Forwarded-*` redirect.
* [anubis-additional-findings-5.md](anubis-additional-findings-5.md) covers
  absolute-form request targets poisoning the `metarefresh`/`preact` challenge
  URL (an open redirect). It does not measure `constructRedirectURL`.
* [anubis-additional-findings-4.md](anubis-additional-findings-4.md) covers
  proxying client-controlled `Forwarded`/`X-Forwarded-*` headers upstream. This
  finding uses those headers locally in the `/check` redirect sink for
  response/CPU amplification.
* The dependency findings on oversized headers (`X-Real-IP` `%q`/`makeCode`,
  `Referer` cookie, OG cache keys, `Accept`/`Accept-Language`, etc.) use
  different parsers and sinks; none cover `constructRedirectURL` or the
  `/check` 307 response.

### Remediation

1. **Bound the forwarded headers before concatenation.** Reject or truncate
   `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-Uri` to small
   limits (for example 16 B, 255 B, and 8 KiB) in `constructRedirectURL`;
   return a 400/414 instead of redirecting on oversized values.
2. **Validate the host and URI grammar.** Parse `X-Forwarded-Host` as a
   hostname/host:port and `X-Forwarded-Uri` as an origin-form path+query;
   reject characters that force `QueryEscape` expansion or control bytes.
3. **Do not emit the redirect target twice.** Call `w.Header().Set("Location",
   redirectURL)` and `w.WriteHeader(http.StatusTemporaryRedirect)` without
   `http.Redirect`'s HTML body, so a subrequest check response stays a
   header-only redirect.
4. **Consider not echoing the full original URI in the redirect URL.** If the
   flow only needs the path/query to resume after the challenge, cap the
   echoed value (for example to the origin's maximum supported request target)
   and/or let the client resume from its own original URL when possible.
5. **Regression test.** Add a test sending a 900 KB `X-Forwarded-Uri` to
   `/check` and asserting a bounded `Location` and response size (or a 4xx
   rejection), without allocating the full escaped value twice.
