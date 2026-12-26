# Anubis v1.29.1: Dependency Findings 7 (Default-policy FCrDNS lookups block the request path and amplify DNS queries)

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
* [anubis-dependency-findings-5.md](anubis-dependency-findings-5.md)
* [anubis-dependency-findings-6.md](anubis-dependency-findings-6.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against the
isolated copy at `/tmp/opencode/anubis-audit`; the target checkout at
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | The shipped default policy's `yandexbot` ALLOW rule evaluates `verifyFCrDNS(remoteAddress, ...)`, and CEL's short-circuiting `all` makes a single attacker-controlled User-Agent match trigger synchronous reverse DNS and one or more forward DNS lookups before any challenge is issued. Failed/NXDOMAIN reverse and forward results are never negatively cached, and `ReverseDNS`/`LookupHost` use `net.LookupAddr`/`net.LookupHost` with `context.Background()` (no request cancellation or deadline). Reusing the same no-PTR IP caused three 200 ms reverse lookups for three requests (627 ms total); a 40-name PTR RRset caused 1 reverse plus 120 forward lookups and ~414 ms per request after one reverse lookup was cached (121 DNS calls for 3 HTTP requests). A slow or unresponsive reverse/forward resolver therefore blocks a handler goroutine, and an attacker-controlled PTR set multiplies one HTTP request into many DNS queries. | Medium (unauthenticated application-layer DNS amplification and resolver/goroutine DoS) | Default policy (which imports `data/crawlers/yandexbot.yaml`); a client-supplied `User-Agent` matching `+http://yandex.com/bots`; working DNS resolution for the Anubis host. Default `--use-remote-address=false` lets the attacker also choose the queried IP with `X-Real-IP`; even with `--use-remote-address=true`, the attacker's own IP with no PTR record still triggers a fresh lookup per request. Multiple forward lookups require control of the chosen IP's reverse DNS PTR RRset |

## Finding 1 (Medium): Unbounded synchronous FCrDNS lookups triggered by the default UA rule

### Root cause and exposure

The default policy imports the shared crawler allow-list:

```yaml
# data/botPolicies.yaml:42
  - import: (data)/crawlers/_allow-good.yaml
```

which in turn imports the Yandex rule:

```yaml
# data/crawlers/_allow-good.yaml:12
- import: (data)/crawlers/yandexbot.yaml

# data/crawlers/yandexbot.yaml:1-6
- name: yandexbot
  action: ALLOW
  expression:
    all:
      - userAgent.matches("\\+http\\://yandex\\.com/bots")
      - verifyFCrDNS(remoteAddress, "^.*\\.yandex\\.(ru|com|net)$")
```

The two-argument `verifyFCrDNS` overload forwards directly to
`Dns.VerifyFCrDNS`:

```go
// lib/policy/expressions/environment.go:111-125
cel.Overload("verifyFCrDNS_string_string_bool",
    []*cel.Type{cel.StringType, cel.StringType},
    cel.BoolType,
    cel.BinaryBinding(func(addr, pattern ref.Val) ref.Val {
        ...
        p := string(patternStr)
        return types.Bool(dnsObj.VerifyFCrDNS(string(addrStr), &p))
    }),
),
```

`remoteAddress` is the request's raw `X-Real-IP` header:

```go
// lib/policy/celchecker.go:67-68
case "remoteAddress":
    return cr.Header.Get("X-Real-IP"), true
```

Rule evaluation is on the hot path of every request, before a challenge or
cookies are involved. `maybeReverseProxy` calls `s.check` at
`lib/anubis.go:338`, and `s.check` loops over the parsed rules and calls
`b.Rules.Check(r)` for each rule (`lib/anubis.go:915-927`). The default
`--use-remote-address` flag is `false` (`cmd/anubis/main.go:77`), so an
unauthenticated client can supply any valid IP in `X-Real-IP` (the request
still must be a syntactically valid IP, because `s.check` runs
`net.ParseIP` at `lib/anubis.go:907-910`). Even when `--use-remote-address` is
enabled and the proxy sets the true client IP, the attacker controls the
User-Agent match and can trigger the lookup for their own address.

Because the CEL expression is an `all(...)` list, the second condition is
only evaluated after the cheap User-Agent regex matches. An attacker thus
needs no valid crawler IP, no solved challenge, and no cookie: setting

```text
User-Agent: Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)
```

is enough to enter the FCrDNS path. When the reverse lookup has no PTR
record the rule evaluates to false and normal challenge issuance continues;
the request still paid for the DNS work.

### The DNS helper has no negative cache, no request context, and no per-request bound

`ReverseDNS` calls the package-level `net.LookupAddr` through `DNSLookupAddr`:

```go
// internal/dns/dns.go:34-61
func (d *Dns) ReverseDNS(addr string) ([]string, error) {
    if cached, ok := d.getCachedReverse(addr); ok {
        return cached, nil
    }

    names, err := DNSLookupAddr(addr)
    if err != nil {
        if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
            lg.Debug("DNS: no PTR record found", "addr", addr)
            return []string{}, nil
        }
        lg.Error("DNS: reverse lookup failed", "addr", addr, "err", err)
        return nil, err
    }
    ...
    d.reverseCachePut(addr, trimmedNames)
    return trimmedNames, nil
}
```

There are two gaps here:

1. **No negative caching.** The `IsNotFound` (NXDOMAIN/no-PTR) branch returns
   before `reverseCachePut`; other errors also return without caching. The
   same no-PTR or failing IP therefore performs a fresh lookup on every
   request. Only successful reverse lookups populate the 300-second reverse
   cache (`internal/dns/dns.go:59`,
   `internal/dns/cache.go:20-31,65-70`).
2. **No caller context or deadline.** `DNSLookupAddr` and `DNSLookupHost`
   default to `net.LookupAddr` and `net.LookupHost`
   (`internal/dns/dns.go:17-20`). In Go's standard library these package
   functions call the default resolver with `context.Background()`
   (`net/lookup.go:668-670` and `net/lookup.go:187-189` in the Go 1.27.5
   toolchain). Canceling the HTTP request or setting a server timeout does
   not cancel the lookup; the standard resolver's own timeout is typically
   about five seconds per query attempt (`net/dnsconfig_unix.go:22`), and
   with the system/cgo resolver it can be longer.

Forward lookups have the same pattern:

```go
// internal/dns/dns.go:64-86
func (d *Dns) LookupHost(host string) ([]string, error) {
    if cached, ok := d.getCachedForward(host); ok {
        return cached, nil
    }

    addrs, err := DNSLookupHost(host)
    if err != nil {
        if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
            lg.Debug("DNS: no A/AAAA record found", "host", host)
            return []string{}, nil
        }
        lg.Error("DNS: forward lookup failed", "host", host, "err", err)
        return nil, err
    }
    ...
    d.forwardCachePut(host, addrs)
    return addrs, nil
}
```

Again only successful forward lookups are cached. `verifyFCrDNSInternal`
iterates over every PTR name that matched the rule regex and performs a
forward lookup for each one until one confirms the IP:

```go
// internal/dns/dns.go:90-103
func (d *Dns) verifyFCrDNSInternal(addr string, names []string) bool {
    for _, name := range names {
        if cached, err := d.LookupHost(name); err == nil {
            if slices.Contains(cached, addr) {
                ...
                return true
            }
            continue
        }
    }
    return false
}
```

There is no cap on the number of PTR names considered, no cap on total
forward lookups per request, and no singleflight/coalescing of concurrent
lookups for the same address or name. `VerifyFCrDNS` compiles the rule regex
on every invocation and appends every matching name to `matchedNames`
(`internal/dns/dns.go:125-144`), then passes the whole list to the loop
above.

The same two-argument helper is also used by the shipped optional modules
`data/clients/vk-preview.yaml` and `data/clients/telegram-preview.yaml`; the
default policy reaches the Yandex rule through `_allow-good.yaml`.

## Verified proof of concept

Temporary tests in `/tmp/opencode/anubis-audit/lib/audit_dns_test.go` (package
`lib`) loaded the unmodified built-in default policy with
`LoadPoliciesOrDefault(t.Context(), "", 4, "info", false)`, started the server
with `spawnAnubis`, and sent ordinary HTTP GET requests to `/protected` with
the Yandex-compatible User-Agent above. The package-level
`dns.DNSLookupAddr`/`dns.DNSLookupHost` hooks were replaced with stubs that
return the same `*net.DNSError{IsNotFound: true}` values produced by a real
NXDOMAIN resolver and add a fixed sleep to simulate resolver latency, so the
test isolates Anubis's caching/control-flow behavior from external DNS.

### Repeated same-IP reverse lookup

With `dns.DNSLookupAddr` sleeping 200 ms and returning `IsNotFound`, and the
same `X-Real-IP: 203.0.113.10` sent three times:

```text
req 0 status=200 dt=220.271215ms
req 1 status=200 dt=202.856544ms
req 2 status=200 dt=204.107381ms
sameIP total=627.470188ms reverseCalls=3
```

The response is the normal Anubis challenge page (`status=200`, no auth
bypass), but each request performed a fresh blocking reverse lookup: the
NXDOMAIN result was not cached, so three requests produced three DNS calls and
~627 ms of handler time instead of one lookup or cache hits.

### Multiple PTR names amplify one request into many forward lookups

The reverse stub returned 40 PTR names matching the default rule pattern
(`audit0.yandex.com.` ... `audit39.yandex.com.`), and the forward stub slept
10 ms and returned `IsNotFound` for each name:

```text
req 0 status=200 dt=414.700625ms challengePage=true
req 1 status=200 dt=413.68701ms challengePage=true
req 2 status=200 dt=414.084677ms challengePage=true
ptrSet total=1.242881026s reverseCalls=1 forwardCalls=120
```

Three HTTP requests caused 121 DNS lookup calls total: the first reverse
lookup was cached for 300 seconds, but each request still performed 40
forward lookups because the NXDOMAIN forward results are not cached and the
rule has no per-request lookup cap. With a real attacker-controlled reverse
DNS zone, one IP can return an RRset with many names matching
`^.*\.yandex\.(ru|com|net)$`; each subsequent HTTP request then causes one
forward DNS query per PTR name. A slow or blackholed resolver (or an
authoritative reverse server that drops/delays PTR responses) similarly turns
each request into a handler blocked for the resolver timeout.

## Impact

* **Application-layer DNS amplification.** One unauthenticated HTTP request
  with a cheap User-Agent header can cause one or many DNS queries. With a
  controllable PTR RRset containing N names accepted by the rule regex, each
  request causes N forward lookups after the reverse result is cached (40
  matching PTR names produced 40 forward lookups per request in the test).
  The attacker does not need to send DNS packets themselves; Anubis's own
  resolver traffic does the work.
* **Handler/goroutine exhaustion.** A DNS lookup is performed synchronously
  during policy evaluation and is not tied to the request context. If the
  local resolver or authoritative servers are slow or unreachable, each
  request holds a server goroutine and connection until the resolver timeout
  (typically ~5 s per attempt), and the attacker can open many concurrent
  requests. This stacks with the missing `ReadTimeout`/WriteTimeout issue in
  [anubis-additional-findings-6.md](anubis-additional-findings-6.md), though
  the DNS path is independently reachable with a normal completed GET
  request.
* **Repeated resolver load for ordinary no-PTR clients.** Because NXDOMAIN
  and lookup errors are not cached by `ReverseDNS`, repeated requests from any
  client IP without a PTR record call the resolver every time the Yandex rule
  is evaluated. The attacker only controls the User-Agent; `--use-remote-address`
  does not prevent this case.
* **No policy bypass.** The test requests received the ordinary challenge
  page when the DNS results did not confirm the IP. The issue is availability
  and outbound DNS load, not authentication or clearance bypass.

## Distinctness from earlier findings

* [anubis-additional-findings-2.md](anubis-additional-findings-2.md) Finding 4
  covers the **one-argument** `verifyFCrDNS(addr)` overload returning `true`
  when there is no PTR record (fail-open policy bypass). This finding is about
  the **two-argument** overload used by the default Yandex rule, where the
  lookup result correctly fails closed but triggers uncontrolled synchronous
  DNS work.
* [anubis-additional-findings.md](anubis-additional-findings.md) Finding C
  covers trusting `X-Real-IP` by default. This finding remains reachable when
  the client IP is correctly supplied (`--use-remote-address` or a trusted
  proxy), through the User-Agent trigger and the missing negative cache; the
  default `X-Real-IP` trust additionally lets an attacker select arbitrary
  IPs with slow or attacker-controlled reverse DNS.
* [anubis-dependency-findings-5.md](anubis-dependency-findings-5.md) covers
  oversized User-Agent regex scanning and log amplification. Here the
  User-Agent is short and only used as the trigger for network DNS I/O during
  policy evaluation.
* The OpenGraph/HTML/MIME/publicsuffix and store-retention findings in
  [anubis-dependency-findings-6.md](anubis-dependency-findings-6.md) concern
  in-memory caches and response processing; this finding concerns the FCrDNS
  resolver path and outbound DNS queries.

## Remediation

1. **Use a request-scoped resolver with strict timeouts.** Replace the
   package-level `net.LookupAddr`/`net.LookupHost` calls with a `net.Resolver`
   invoked via `LookupAddr(ctx, ...)`/`LookupHost(ctx, ...)`, deriving a
   short per-lookup context (for example 1–2 seconds) and a total per-request
   DNS budget from the HTTP request context. Ensure cancellation propagates
   when the client disconnects.
2. **Cache negative and error results briefly.** Store NXDOMAIN and lookup
   failures (for example an explicit failure marker with a short TTL such as
   30–60 seconds), keyed by the same address/hostname, and cap the cache size
   so attacker-chosen addresses cannot create unbounded entries.
3. **Bound the FCrDNS work per request.** Limit the number of PTR names
   examined and the number of forward lookups (for example to a small constant
   or the first few names), and stop early on a per-request budget. Do not let
   a PTR RRset determine an unbounded number of outbound queries.
4. **Coalesce concurrent lookups.** Use singleflight or an in-flight map keyed
   by address/hostname so a burst of requests for the same IP or name shares
   one resolver query.
5. **Throttle the DNS-dependent rules.** Rate-limit FCrDNS evaluation per IP
   and/or per User-Agent fingerprint, especially before any challenge is
   issued, or keep DNS-dependent ALLOW rules out of the unauthenticated hot
   path. If the Yandex rule is retained, consider requiring a positive cached
   reverse result before issuing forward lookups, and make the default
   `--use-remote-address` posture explicit in deployment guidance.

## Notes / Non-issues verified

* `s.check` rejects non-IP `X-Real-IP` values before rule evaluation, so the
  attacker cannot inject arbitrary DNS names into the reverse lookup through
  `remoteAddress`; the input is constrained to syntactically valid IPv4/IPv6
  addresses.
* The default rule was verified to trigger the lookup even though the test
  request eventually received a challenge page (the DNS stub did not confirm
  the IP, so the ALLOW rule evaluated false).
* No attempt was made to modify the target checkout; all tests were added to
  `/tmp/opencode/anubis-audit`.
