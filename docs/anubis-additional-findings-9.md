# Anubis v1.29.1: Additional Findings 9 (`metarefresh` challenge URL double-encoding response amplification)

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
* [anubis-dependency-findings-10.md](anubis-dependency-findings-10.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` with temporary Go test
`lib/audit_metarefresh_echo_test.go` and config
`lib/testdata/audit_metarefresh_config.yaml`; the target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | `metarefresh` builds the pass-challenge URL by putting the full original request URL into the `redir` query parameter and calling `url.Values.Encode()` (`QueryEscape`). A request path of 900,000 `$` characters is accepted inside Go's ~1 MiB request-line/header budget; `$` stays raw in `r.URL.String()` but is percent-encoded to `%24` by `q.Encode()`, so the generated challenge URL is ~2.7 MB. The page then embeds that string in `<meta http-equiv="refresh" content="...">` (or the `Refresh` response header), producing a ~2.70 MB response and ~35–45 MB allocated per ordinary unauthenticated request (~3× request bytes). The same request also stores/renders the full challenge JSON, so the response is attacker-sized. | Low–Medium (unauthenticated response/CPU/memory amplification; 3× bandwidth on the challenge path, plus the existing challenge-metadata amplification) | A policy rule selects the `metarefresh` challenge (the shipped default policy uses `metarefresh` for the `mild-suspicion` threshold, and custom configs may use it for other thresholds); no cookie, challenge ID, or solved challenge is required; the request path is within Go's default ~1 MiB header/request-line budget. |

## Finding 1 (Low–Medium): `metarefresh` expands the original URL through `QueryEscape` and embeds it in the challenge page/header

### Root cause and exposure

`metarefresh.Issue` constructs the pass-challenge URL like this:

```go
// lib/challenge/metarefresh/metarefresh.go:31-46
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

loc := localization.GetLocalizer(r)
result := page(u.String(), in.Rule.Challenge.Difficulty, showMeta, loc)
```

Two transformations stack:

1. `r.URL.String()` preserves many characters that are valid in a URL path
   (for example `$`) unescaped.
2. `q.Encode()` percent-encodes the whole `redir` value using
   `url.QueryEscape`; `$`, `/`, `?`, `&`, `=` and similar characters become
   three bytes (`%24`, `%2F`, ...).

`u.String()` is then passed to `templ` and written twice into the page's
template (once into the HTML-escaped `<meta ... content="...">` attribute when
`showMeta` is true) or directly into the `Refresh` response header when
`showMeta` is false. The server does not cap the incoming request path or the
generated `redir` parameter before this expansion.

The path length is bounded only by Go's default 1 MiB request-header/request-line
limit, since the request line is counted in the header budget. A 900,000-byte
path plus minimal headers is accepted.

### Measured results

The isolated test used a `metarefresh` challenge rule and a raw HTTP/1.1
request with `Accept-Encoding: identity` (so the challenge page is not gzipped):

```text
GET /0-$$$$...$$$$ HTTP/1.1
Host: ...
User-Agent: Mozilla/5.0 audit
Accept-Encoding: identity
Connection: close
```

The path was `"/" + rep + "-" + strings.Repeat("$", N)`. `showMeta` is chosen
from random challenge bytes, so repeated runs exercised both delivery paths:

```text
pathLen=100000 rep=0 reqBytes=100120 status=200 dt=25.768ms bodyLen=303237 refreshHdrLen=0 alloc=7.8MB
pathLen=900000 rep=0 reqBytes=900120 status=200 dt=68.954ms bodyLen=2703237 refreshHdrLen=0 alloc=34.8MB
pathLen=900000 rep=1 reqBytes=900120 status=200 dt=88.304ms bodyLen=2945 refreshHdrLen=2700246 alloc=44.9MB
pathLen=900000 rep=2 reqBytes=900120 status=200 dt=74.019ms bodyLen=2945 refreshHdrLen=2700246 alloc=44.9MB
pathLen=900000 rep=3 reqBytes=900120 status=200 dt=68.734ms bodyLen=2703237 refreshHdrLen=0 alloc=34.8MB
pathLen=900000 rep=4 reqBytes=900120 status=200 dt=64.894ms bodyLen=2703237 refreshHdrLen=0 alloc=34.8MB
pathLen=900000 rep=5 reqBytes=900120 status=200 dt=56.620ms bodyLen=2703237 refreshHdrLen=0 alloc=34.8MB
```

The challenge was issued on every request with no cookie or prior challenge ID.
The ~3× response expansion is independent of the random `showMeta` branch: one
branch sends it in the body (2,703,237 bytes) and the other in the `Refresh`
header (2,700,246 bytes). If the client advertises `gzip`, the response is
compressed, but the attacker controls its own `Accept-Encoding` and can force
the raw response; server CPU for encoding/rendering is still spent.

### Preconditions and distinctness

* A rule must select the `metarefresh` challenge. The shipped
  `data/botPolicies.yaml` selects `metarefresh` for `mild-suspicion`; the PoC
  uses a config with a `metarefresh` threshold for all challenge-eligible
  requests.
* No authentication, cookie, or valid challenge ID is required; the client
  only needs to reach `RenderIndex`.
* The request line must fit in Go's default ~1 MiB header budget (observed
  900,000-byte path works).
* This is distinct from [anubis-additional-findings-5.md](anubis-additional-findings-5.md),
  which covers **absolute-form request targets** that change the origin of the
  generated challenge redirect (open redirect). Here the request target is
  ordinary origin-form; the issue is the *size* of the generated `redir`
  parameter after `QueryEscape` plus templ rendering.
* It is also distinct from
  [anubis-dependency-findings-9.md](anubis-dependency-findings-9.md)
  (`X-Real-IP`/`makeCode` error-page amplification) and
  [anubis-dependency-findings-10.md](anubis-dependency-findings-10.md)
  (OpenGraph `Content-Type` parser amplification).

### Remediation

1. **Bound the original URL before embedding it.** Cap the request
   path/query length used for challenge generation (for example a few KiB) or
   reject oversized request targets with a fixed 414/431 before policy/challenge
   rendering.
2. **Use a server-side redirect token.** Instead of echoing the full original
   URL in `redir`, store it client-side in a signed cookie or server-side
   lookup keyed by a short random token, and pass only the token to
   `pass-challenge`.
3. **Limit the generated challenge URL.** In `metarefresh`/`preact`, truncate
   or reject a `pass-challenge` URL above a small limit; for `metarefresh`,
   avoid `q.Encode()` on an unbounded original URL when building the page.
4. **Regression test.** Add an end-to-end test sending a ~900 KB path to a
   `metarefresh` rule and assert the response body, `Refresh` header, and
   generated challenge URL are all below a fixed cap.
