# Anubis v1.29.1: Dependency Findings 13 (`templ.JSONScript`/`encoding/json` expands attacker-sized challenge metadata up to ~6× in the challenge page)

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

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit` using the dependency versions
from `anubis-dep/` (`github.com/a-h/templ v0.3.1070`, Go 1.27.5). The target
checkout at `/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left
untouched.

Audit test: `/tmp/opencode/anubis-audit/lib/audit_jsonchallenge_test.go`.
Run with the Go 1.27.5 toolchain:

```sh
cd /tmp/opencode/anubis-audit
go test ./lib -run TestAuditChallengeJSONScriptRefererExpansion -v -count=1
```

## Summary

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | Every challenge page embeds the full challenge record through `templ.JSONScript("anubis_challenge", challenge)`. `templ.JSONScript` writes the data with `encoding/json`'s default HTML-safe encoding, which expands each `<`, `>`, or `&` in attacker-controlled challenge metadata (`Referer`, `User-Agent`, `X-Real-IP`) to the 6-byte escape `\u003c`/`\u003e`/`\u0026`. A single unauthenticated request with a 900,000-byte `Referer` of `<` returns a **5,407,030-byte challenge page (~6.01× amplification)**, allocates **~60.0 MiB** transiently, and takes **~81–103 ms** (baseline: 7,054-byte body, 3.6 MiB, 15 ms). No cookie, challenge solution, or non-default flag is required. | Medium (unauthenticated response-bandwidth amplification and per-request CPU/memory DoS) | Default policy (a browser `User-Agent` such as `Mozilla/5.0` reaches a challenge rule); server or front proxy permits near-1 MiB request headers (Go's default `MaxHeaderBytes` is ~1 MiB) |

## Finding 1 (Medium): `templ.JSONScript` expands attacker-sized challenge metadata ~6× via `encoding/json` HTML escaping

### Root cause and exposure

When a challenge is issued, `Server.issueChallenge` copies attacker-controlled
headers verbatim into the challenge metadata:

```go
// lib/anubis.go:207-223
chall := challenge.Challenge{
    ID:             idStr,
    Method:         rule.Challenge.Algorithm,
    RandomData:     hex.EncodeToString(randomData),
    IssuedAt:       time.Now(),
    Difficulty:     rule.Challenge.Difficulty,
    PolicyRuleHash: rule.Hash(),
    Extensions:     slices.Clone(rule.Challenge.Extensions),
    Metadata: map[string]string{
        "User-Agent": r.Header.Get("User-Agent"),
        "X-Real-IP":  r.Header.Get("X-Real-IP"),
        "Referer":    r.Header.Get("Referer"),
    },
}

j := store.JSON[challenge.Challenge]{Underlying: s.store}
if err := j.Set(ctx, "challenge:"+idStr, chall, 30*time.Minute); err != nil {
    return nil, err
}
```

`RenderIndex` passes the same `chall` object into the base page:

```go
// lib/http.go:389-398
page := web.BaseWithChallengeAndOGTags(
    localizer.T("making_sure_not_bot"),
    component,
    s.policy.Impressum,
    s.policy.Honeypot,
    chall,
    in.Rule.Challenge,
    in.OGTags,
    localizer,
)

handler := internal.GzipMiddleware(1, internal.NoStoreCache(templ.Handler(
    page,
    templ.WithStatus(s.opts.Policy.StatusCodes.Challenge),
)))
```

The base template serializes the entire challenge object into the page:

```templ
// web/index.templ:61-64
@templ.JSONScript("anubis_version", anubis.Version)
@templ.JSONScript("anubis_challenge", challenge)
@templ.JSONScript("anubis_base_prefix", anubis.BasePrefix)
@templ.JSONScript("anubis_public_url", anubis.PublicUrl)
```

`templ.JSONScript` renders the object with `encoding/json`'s default encoder:

```go
// github.com/a-h/templ@v0.3.1070/jsonscript.go:69-83
if _, err = io.WriteString(w, ">"); err != nil {
    return err
}
if err = json.NewEncoder(w).Encode(j.Data); err != nil {
    return err
}
if _, err = io.WriteString(w, "</script>"); err != nil {
    return err
}
```

`json.Encoder` defaults to `SetEscapeHTML(true)`. In Go's `encoding/json`,
each `<`, `>`, or `&` in a string is emitted as the six-byte escape sequence
`\u003c`, `\u003e`, or `\u0026` (and invalid UTF-8 bytes are each replaced
with the six-byte `\ufffd`). `templ.JSONScript` does not cap or escape the
data itself beyond this encoder.

Go's HTTP server accepts header values containing `<`, `>`, and `&`, and the
default `http.Server` leaves `MaxHeaderBytes` at ~1 MiB. The `Referer` header
is not evaluated by the default policy's `user_agent_regex` rules, so an
attacker can attach a near-1 MiB `Referer` to an ordinary browser-style request
and reach `RenderIndex`, where the metadata is JSON-encoded into the response.

Every one of the three stored metadata fields has the same issue; `Referer`
is the cheapest trigger because it bypasses the expensive default
`User-Agent` regex checks documented in Dependency Findings 5.

### Measured results

Raw HTTP `GET /` with `User-Agent: Mozilla/5.0`, `X-Real-IP: 203.0.113.9`,
and a `Referer` of repeated `<` bytes (Go 1.27.5, `Options{}` server using the
repository test policy that mirrors the default browser challenge rule;
identity encoding, no `Accept-Encoding: gzip`):

| `Referer` | Status | Response body | Ratio | Time | TotalAlloc |
|---:|---:|---:|---:|---:|---:|
| baseline (29 B URL) | 200 | 7,054 B | — | 14.9 ms | 3.6 MiB |
| 100,000 `<` | 200 | 607,030 B | **6.07×** | 20.7 ms | 7.5 MiB |
| 400,000 `<` | 200 | 2,407,029 B | **6.02×** | 37.7 ms | 22.1 MiB |
| 900,000 `<` | 200 | **5,407,030 B** | **6.01×** | **81.3 ms** | **60.0 MiB** |
| 100,000 `&` | 200 | 607,030 B | 6.07× | 9.3 ms | 7.5 MiB |
| 400,000 `&` | 200 | 2,407,030 B | 6.02× | 39.6 ms | 21.9 MiB |
| 900,000 `&` | 200 | **5,407,030 B** | **6.01×** | **102.7 ms** | **60.0 MiB** |

The response body is the normal challenge page with the metadata escaped in
the `<script id="anubis_challenge" type="application/json">` block. A client
that omits `Accept-Encoding: gzip` receives the full 5.4 MB response, and even
a gzip-capable client causes the server to materialize the multi-megabyte
escaped JSON and run it through the compressor. The expanded JSON is written
through the `templ` streaming renderer, so the server allocates the escaped
form of every `<`/`&` (~60 MiB transient allocation per 900 KB request) and
spends ~80–100 ms of CPU before completing the response.

### Impact

* **Bandwidth / response amplification:** ~6× from request header bytes to
  response body bytes (900 KB → 5.4 MB) on a default-configuration challenge
  request, with no cookie or challenge solution required.
* **CPU / memory:** ~60 MiB of transient allocations and ~81–103 ms per
  request for a single 900 KB `Referer`; concurrent requests multiply both and
  stack with the stored-metadata retention issue (Additional Findings 3
  Finding 1).
* **Cheap trigger:** `Referer` does not incur the default `User-Agent` regex
  scans, and `X-Real-IP` / `User-Agent` can be substituted with the same
  escaping effect.

This is a distinct response-amplification and resource-exhaustion consequence
of the `templ.JSONScript`/`encoding/json` path, not a policy bypass or
authentication flaw.

### Distinctness from earlier findings

* Additional Findings 3 Finding 1 reports that attacker-sized metadata is
  stored verbatim and notes the challenge page embeds the same object, focusing
  on store memory retention. This report identifies and measures the
  `templ.JSONScript` + `encoding/json` HTML-escaping step that expands those
  same bytes up to **6×** in the HTTP response and allocates ~60 MiB per
  request. Bounding stored metadata would also mitigate this, but the response
  expansion is a separate encoding path.
* Additional Findings 10 covers the `Referer` being echoed through
  `url.QueryEscape` into the `original-referer` cookie on `pass-challenge`
  (~3×, requires solving/redeeming). This finding happens on ordinary
  challenge rendering before any challenge is solved and uses JSON `\u003c`
  escaping (~6×) inside the challenge page.
* Additional Findings 9 (metarefresh `redir` double-encoding), 11
  (`/check` redirect `X-Forwarded-*` `QueryEscape`), Dependency Findings 9
  (`X-Real-IP` `%q` + `makeCode`), and Dependency Findings 12 (`/metrics`
  `Accept-Encoding`) use different inputs, handlers, and encoders.
* Dependency Findings 5 Finding 1 covers policy regex CPU on a huge
  `User-Agent`; this finding uses `Referer` to avoid that path and adds a
  response-size/alloc amplification.

### Remediation

* Do not embed raw attacker-sized metadata in the challenge JSON. Store or
  render only bounded/truncated metadata values (for example hash or cap
  `User-Agent`, `X-Real-IP`, and `Referer`), or omit metadata from the
  `anubis_challenge` script and send only the fields the client actually needs.
* Set a small `http.Server.MaxHeaderBytes` (well below 1 MiB) and/or reject
  oversized individual request headers before the challenge handler.
* Bound the rendered response size / trail-write budget and cap metadata
  fields in the store (overlapping with Additional Findings 3 Finding 1).
* Upstream, consider a capped challenge JSON projection for
  `templ.JSONScript` that excludes server-side metadata, or encode JSON with
  size limits before writing.

No code in the target checkout was modified for this report.
