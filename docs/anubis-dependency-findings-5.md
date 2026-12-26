# Anubis v1.29.1: Dependency Findings 5 (Default-policy Go `regexp` `User-Agent` amplification, oversized request-log fields)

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
* [anubis-dependency-findings.md](anubis-dependency-findings.md)
* [anubis-dependency-findings-2.md](anubis-dependency-findings-2.md)
* [anubis-dependency-findings-3.md](anubis-dependency-findings-3.md)
* [anubis-dependency-findings-4.md](anubis-dependency-findings-4.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit`; the target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | The default policy ships 39 `user_agent_regex` rules, including a 705-character literal alternation in `ai-catchall`. `HeaderMatchesChecker.Check` runs every compiled Go `regexp` over the full `User-Agent` value and then runs it again over `strings.Join(values, ",")`. A single unauthenticated request with a 1,000,000-byte `User-Agent` (within Go's default ~1 MiB header budget) spends ~2.74 s of CPU in policy evaluation alone and ~3.11 s end-to-end. No cookie, challenge solution, feature flag, or non-default setting is required. | High (unauthenticated remote CPU exhaustion; repeated/concurrent requests pin Anubis) | Default built-in `botPolicies.yaml` (the default policy imports `meta/ai-block-aggressive.yaml`, which imports `bots/ai-catchall.yaml`); request reaches Anubis or a front proxy that permits near-1 MiB request headers; `User-Agent` is evaluated by the default rules |
| 2 | `GetRequestLogger` attaches the complete attacker-controlled `User-Agent`, `Accept-Language`, `Priority`, `X-Forwarded-For`, `X-Real-IP`, and `Host` strings to every log event. At the default `INFO` level, a request that receives a challenge or deny writes a JSON log line whose size is almost exactly the input header size: a 900,007-byte `User-Agent` produced a 900,307-byte log event (baseline: 323 bytes). | Low–Medium (synchronous log-volume amplification / disk or log-pipeline exhaustion; combines with Finding 1) | Default `INFO` logging and normal reverse-proxy/challenge path; attacker can trigger an `INFO` event (for example add `Mozilla` to the UA so the default browser rule selects a threshold challenge); near-1 MiB headers permitted |

## Finding 1 (High, DoS): default `user_agent_regex` rules scan a capped-size `User-Agent` twice per rule through Go `regexp`

### Root cause

The default policy enables the aggressive AI block:

```yaml
# data/botPolicies.yaml:25
- import: (data)/meta/ai-block-aggressive.yaml
```

which imports the large AI catch-all rule:

```yaml
# data/meta/ai-block-aggressive.yaml:3
- import: (data)/bots/ai-catchall.yaml
```

`data/bots/ai-catchall.yaml` contains a 705-character alternation of literal
product names:

```yaml
- name: "ai-catchall"
  user_agent_regex: >-
    AI2Bot|Ai2Bot-Dolma|aiHitBot|Amazonbot|anthropic-ai|Brightbot 1.0|...
  action: DENY
```

The default policy contains 39 `user_agent_regex` rules in total. Each becomes a
`HeaderMatchesChecker` (`lib/policy/checker.go`). Its `Check` method does this
for every request:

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

For the normal single `User-Agent` header, `values` has one element, so every
rule scans the **entire header twice**: once in the loop and once more after
joining the same value. The joined scan also copies the full value. Because
`user_agent_regex` is applied to an arbitrary public header, an unauthenticated
client controls both the size and contents of the string.

Go's `regexp` is RE2-based and linear in the input size for a fixed pattern, but
a long unanchored alternation has a large constant factor: the engine must
advance a large NFA state set over every byte of input. A 705-character literal
alternation is therefore not "cheap because it is linear". The default rules
are evaluated in order for every request, and an input that matches none of the
patterns forces every rule to scan the complete value.

### Direct measurements

The following measurements used the actual built-in default policy
(`LoadPoliciesOrDefault(ctx, "", 4, "info", false)`, 43 policy rules before the
runtime honeypot rule is appended) and a real `httptest.NewServer`, with the
request logger set to discard so logging was not part of the timing. The
attacker payload is `strings.Repeat("A", N)`; adding `Mozilla` at the end does
not change the policy-scan cost and only moves the request onto a challenge
threshold.

| `User-Agent` bytes | End-to-end status | End-to-end latency |
|---:|---:|---:|
| 14 (baseline) | 200 | 14.6 ms (first request; ~1 ms warm) |
| 100,000 | 200 | 303.8 ms |
| 300,000 | 200 | 936.8 ms |
| 600,000 | 200 | 1.884 s |
| 900,000 | 200 | 2.758 s |
| 1,000,000 | 200 | 3.114 s |

An in-process breakdown of all 43 default rules with a 900,000-byte `A` UA
takes 2.741 s total. The largest contributors are:

```text
ai-catchall             1.934 s
ai-crawlers-search      180 ms
ai-clients              161 ms
ai-crawlers-training    113 ms
generic-browser         106 ms
hyperbrowser             99 ms
lyrenth-ai-web-index     96 ms
lightpanda               51 ms
other rules             ~1 ms
TOTAL                   2.741 s
```

The regex microbenchmark confirms the mechanism:

```text
single regexp.MatchString(ai-catchall pattern, 900,000 'A' bytes) = 1.007 s
single regexp.MatchString(ai-catchall pattern, 1,000,000 'A' bytes) = 1.076 s
single regexp.MatchString("Mozilla|Opera", 900,000 'A' bytes)      = 54.5 ms
```

The `ai-catchall` rule alone costs ~1.93 s because `HeaderMatchesChecker.Check`
executes the ~1 s match twice. The remaining regex rules add another ~0.8 s.
This also holds when the payload is not a full header: even a 100 KiB
`User-Agent` costs ~304 ms of CPU per request, so the attack degrades linearly
with whatever header cap a front proxy enforces.

### Verified reproduction

A minimal test in the isolated checkout's `lib` package can reproduce the
finding without any challenge cookie or prior request:

```go
ctx := geoiptest.WithMockGeoIP(t)
p, err := lib.LoadPoliciesOrDefault(ctx, "", 4, "info", false)
if err != nil { t.Fatal(err) }
lg := slog.New(slog.NewTextHandler(io.Discard, nil))
srv, err := lib.New(lib.Options{Policy: p, Logger: lg})
if err != nil { t.Fatal(err) }
ts := httptest.NewServer(internal.RemoteXRealIP(true, "tcp", srv))
defer ts.Close()

req, _ := http.NewRequest("GET", ts.URL+"/", nil)
req.Header.Set("User-Agent", strings.Repeat("A", 1_000_000))
t0 := time.Now()
resp, err := http.DefaultClient.Do(req)
if err != nil { t.Fatal(err) }
resp.Body.Close()
fmt.Println(resp.StatusCode, time.Since(t0))
```

An equivalent raw HTTP request is simply a `GET / HTTP/1.1` whose `User-Agent`
value is 1,000,000 `A` bytes. Go's default `http.Server` header budget is 1 MiB
(`MaxHeaderBytes`), so a ~1,000,000-byte value plus ordinary request headers is
accepted; the measured request returned `200 OK` after ~3.1 s of single-core
CPU consumption. The `A` payload matches none of the default deny/challenge
rules, so on the default policy it receives weight 0 and ultimately reaches the
configured upstream after burning those ~3 seconds in policy evaluation. If the
attacker instead appends `Mozilla`, the same scan completes and the request is
placed on a challenge threshold, with the logging amplification from Finding 2
in addition.

### Preconditions and impact

* The shipped/default policy is vulnerable. A custom policy that removes or
  replaces the default `user_agent_regex` rules with a cheaper literal matcher
  is not affected by this exact payload.
* No authentication, cookie, challenge solution, GeoIP database, Open Graph
  setting, metrics listener, JA4H middleware, or non-default log level is
  needed.
* The impact is one request -> seconds of CPU. Go's `http.Server` serves each
  connection in its own goroutine and Anubis has no concurrency limit around
  policy evaluation. A small number of parallel requests (or a slow client that
  keeps connections busy) can consume all available cores and starve legitimate
  traffic.
* Front proxies that cap request headers at e.g. 8–16 KiB reduce the per-request
  cost proportionally (roughly 24–48 ms at the measured rate), but do not remove
  the amplification; direct or near-1 MiB-capable deployments pay the full
  multi-second cost.

### Distinctness from earlier findings

* This is not the `go-ja4h` Cookie-header reparse or method panic, the
  `Accept-Language` `x/text`/`go-i18n` amplification, JWT unverified-claim
  parsing, XFF parsing, `goautoneg` `Accept` parsing, or Prometheus label
  retention. It is the default policy's `user_agent_regex` checker and Go
  `regexp` matching of the `User-Agent` header.
* It does not require JA4H to be enabled, does not require `Accept-Language`,
  and does not require the challenge metadata/Open Graph paths.

### Remediation

* Cap `User-Agent` (and other untrusted request header values used by policy)
  to a small bound before policy evaluation, for example 512–1024 bytes, and
  reject or safely truncate oversized values. Real browser user agents are far
  below this.
* Do not represent a long static literal list as one unanchored `regexp`
  alternation evaluated per request. Compile the default bot lists to a
  literal-string matcher (Aho-Corasick/trie/`strings.Contains` set) or split the
  list into bounded literal prefix checks. If the generic `user_agent_regex`
  feature must stay, reject absurdly large compiled patterns and cap the input
  length before calling `MatchString`.
* Fix `HeaderMatchesChecker.Check` so a single value is not scanned twice. For
  duplicate header lines, either scan each value once or explicitly define the
  joined-value semantics and avoid re-running the regex on the already-scanned
  single value (`if len(values) > 1 { ... }`).
* Lower `MaxHeaderBytes` on the listener and/or configure the front proxy's
  header-buffer limits rather than relying on Go's 1 MiB default.
* Consider an early cheap reject for oversized headers and a CPU/rate budget on
  policy evaluation.

## Finding 2 (Low–Medium, log amplification): `GetRequestLogger` serializes attacker-sized request headers on every `INFO` event

### Root cause

`internal.GetRequestLogger` attaches raw request fields to the request logger
used by all handler logs:

```go
// internal/log.go:31-47
func GetRequestLogger(base *slog.Logger, r *http.Request) *slog.Logger {
    ...
    return base.With(
        "host", host,
        "method", r.Method,
        "path", r.URL.Path,
        "user_agent", r.UserAgent(),
        "accept_language", r.Header.Get("Accept-Language"),
        "priority", r.Header.Get("Priority"),
        "x-forwarded-for", r.Header.Get("X-Forwarded-For"),
        "x-real-ip", r.Header.Get("X-Real-IP"),
    )
}
```

The default log level is `INFO` (`cmd/anubis/main.go:69`, `--slog-level`
default `INFO`). Any handler `INFO` event carries those fields verbatim:

* `new challenge issued` (`lib/anubis.go:227`) is emitted for every normal
  challenge issuance and includes the full `User-Agent`, `Accept-Language`,
  `X-Forwarded-For`, and `Host` values.
* `explicit deny` (`lib/anubis.go:465`) does the same for denied requests.
* `challenge accepted` (`lib/anubis.go:748`) does the same for a submitted
  challenge.

`slog` JSON-encodes and escapes the value, but does not truncate it and writes
the whole field synchronously inside the request path.

### Measurement

Using the default built-in policy with a JSON `slog` handler at `INFO` and a
counting writer (discarding the bytes after counting), one request to `/`:

```text
baseline User-Agent "audit-baseline Mozilla" (22 bytes):
  status=200 logBytes=323
User-Agent 900,007 bytes ("A"*900,000 + "Mozilla"):
  status=200 logBytes=900,307   (~1.00x header bytes)
Accept-Language "en,"*300,000 (900,000 bytes) with baseline UA:
  status=200 logBytes=900,323   (~1.00x header bytes)
```

The baseline request is placed on a challenge threshold because its UA matches
`Mozilla`, yielding a normal `INFO` log event. The oversized request therefore
logs one line almost equal to the request header budget. (The response body for
the oversized UA was also ~907 KB because the challenge page echoes metadata;
that metadata amplification is already covered by
`anubis-additional-findings-3.md` and is not counted again here. Finding 2 is
specifically the synchronous log output.)

### Impact and distinctness

* An unauthenticated client can make Anubis write ~1 MiB to its log sink per
  request, at default `INFO` level, in addition to the CPU cost from Finding 1.
  This amplifies disk usage/rotation, stdout/pipe backpressure, and log
  collector ingestion; if the log sink blocks, request goroutines block with it.
* This is separate from the earlier metadata-store/response-body finding and
  from the `Accept-Language` CPU/allocation finding, which did not count or
  document log volume.

### Remediation

* Truncate or redact attacker-controlled fields in `GetRequestLogger` before
  adding them to `slog` (for example cap `user_agent`, `accept_language`,
  `priority`, `x_forwarded_for`, and `host` to a few hundred bytes or log a
  hash/length instead).
* Enforce a request-header size limit at the listener/proxy so the logging
  budget per request is bounded.
* Optionally move full header capture behind a debug-only setting; default
  `INFO` logging should not serialize entire attacker-supplied header values.
