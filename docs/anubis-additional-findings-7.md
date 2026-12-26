# Anubis v1.29.1: Additional Findings 7 (Cross-Site Honeypot Requests Poison a Shared /24 or /48 Policy Weight)

Companion to:

* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
* [anubis-additional-findings.md](anubis-additional-findings.md)
* [anubis-additional-findings-2.md](anubis-additional-findings-2.md)
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md)
* [anubis-additional-findings-4.md](anubis-additional-findings-4.md)
* [anubis-additional-findings-5.md](anubis-additional-findings-5.md)
* [anubis-additional-findings-6.md](anubis-additional-findings-6.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against an isolated
copy at `/tmp/opencode/anubis-audit` with the shipped default policy and a
temporary Go test; the target checkout was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | The unauthenticated honeypot endpoint increments a shared `/24` (IPv4) or `/48` (IPv6) network counter; 25 requests make the built-in policy add `+30` weight for every client in that network, forcing the default browser path from difficulty 2 to difficulty 6 for an hour | Medium (unauthenticated cross-site network DoS / global policy-state poisoning) | Default policy (honeypot enabled by default); a victim request from the targeted network is needed, normally induced by loading an attacker page in the victim's browser (no forged IP headers required) |

## Summary

With the default shipped `data/botPolicies.yaml`, the naive honeypot is
enabled:

```yaml
# data/botPolicies.yaml:125-131
honeypot:
  enabled: true
  implementation: naive
```

At startup `lib.New` exposes the decoy as a public GET route and appends a
global `WEIGH +30` policy rule that tests the stored per-network counter:

```go
// lib/config.go:217-232
if opts.Policy.Honeypot != nil && opts.Policy.Honeypot.Enabled {
    mazeGen, err := naive.New(opts.Policy.Honeypot, result.store, result.logger)
    if err == nil {
        registerWithPrefix(anubis.APIPrefix+"honeypot/{id}/{stage}", internal.NoStoreCache(mazeGen), http.MethodGet)

        opts.Policy.Bots = append(
            opts.Policy.Bots,
            policy.Bot{
                Rules:  mazeGen.CheckNetwork(),
                Action: config.RuleWeigh,
                Weight: &config.Weight{
                    Adjust: 30,
                },
                Name: "honeypot/network",
            },
        )
    }
}
```

The route is under `anubis.StaticPath` (`/.within.website/x/cmd/anubis/`).
`Server.ServeHTTP` sends every request under that prefix directly to the mux
before `maybeReverseProxy` runs (`lib/http.go:463-469`), and the handler is
registered without any authentication, nonce, cookie check, or rate limit.
Every GET increments the counter for the caller's clamped network:

```go
// internal/honeypot/naive/naive.go:218-258
realIP, _ := internal.RealIP(r)
if !realIP.IsValid() {
    realIP, _ = netip.ParseAddr(r.Header.Get("X-Real-IP"))
}

network, ok := internal.ClampIP(realIP)
...
networkCount := i.incrementNetwork(r.Context(), network.String())

stage := r.PathValue("stage")
...
millisecondAmount := min(math.Pow(float64(networkCount), 2), 1000)
time.Sleep(time.Duration(millisecondAmount) * time.Millisecond)
```

`incrementNetwork` is a read-modify-write with a one-hour sliding expiry
(`internal/honeypot/naive/naive.go:159-165`). `CheckNetwork` returns true as
soon as the count reaches `25` (`naive.go:167-185`). `ClampIP` maps an IPv4
address to its `/24` and an IPv6 address to its `/48`
(`internal/clampip.go:5-26`), so all addresses in that prefix share the same
state.

The default policy gives a browser-like User-Agent weight `+10`
(`data/botPolicies.yaml:104-109`), which normally selects the
`moderate-suspicion` challenge (difficulty 2, `data/botPolicies.yaml:268-277`).
Once the network count reaches 25, the honeypot rule adds `+30`, producing
weight 40 and selecting `extreme-suspicion` (difficulty 6,
`data/botPolicies.yaml:289-295`). The state lives for one hour after the last
hit and every additional hit refreshes it.

## Preconditions and distinctness

* The shipped default policy must be in use, or any policy that declares
  `honeypot.enabled: true` with the `naive` implementation and places a
  threshold at weight 30–39. This is the default.
* The attacker needs the victim's network to issue 25 GET requests to
  `/.within.website/x/cmd/anubis/api/honeypot/<unique>/<stage>`. This can be
  done from an attacker-controlled web page with `<img>` tags or
  `fetch(..., {mode: "no-cors"})`: these are ordinary cross-origin GETs, require
  no CORS readback, and use the victim's real network address as seen by the
  reverse proxy. It does not need the honeypot page's HTML response.
* The hidden honeypot link in every Anubis page (`web/index.templ:67-68`) is
  intended only for bots that parse hidden links, but the endpoint is public
  and has no bot check of its own. Any browser or HTTP client can call it.
* In a shared NAT/CGNAT, a single client can also issue 25 requests from its
  own address and penalize every other client in the same `/24`; the
  cross-site symptom is simply the targeted form of the same state mutation.

This is distinct from the earlier `X-Real-IP` / `X-Forwarded-For` trust
findings:

* Those findings are about a client forging the IP used for its own policy
  checks. This finding does not require forged headers at all: a
  correctly-configured reverse proxy sets the victim's real IP, and the victim
  browser itself calls the public endpoint. The vulnerability is the
  unauthenticated, persistent, network-scoped state mutation and the global
  policy weight it drives.
* This is also distinct from the challenge metadata memory amplification
  (findings-3 Finding 1) and the slow-body connection exhaustion
  (findings-6 Finding 1): it is a persistent per-network policy penalty, not a
  store-memory or connection-resource leak.
* The earlier XFF/Unix-socket finding is about sanitization bypass; this
  finding remains exploitable behind a correct sanitizing proxy.

## Verified proof of concept

The temporary test loaded the actual shipped `data/botPolicies.yaml`, wired
the same `naive` handler and appended honeypot rule that `lib.New` creates,
and served `Server.ServeHTTP` (including the real static-prefix mux branch)
with a browser User-Agent and proxy-style `X-Real-IP` values:

1. A baseline request with `User-Agent: Mozilla/5.0` and
   `X-Real-IP: 127.0.0.42` received a difficulty 2 challenge.
2. It then issued 25 ordinary GET requests to
   `/.within.website/x/cmd/anubis/api/honeypot/test-<n>/init` with
   `X-Real-IP: 127.0.0.42` (the same as a victim browser behind a proxy).
3. Another host in the same `/24`, `X-Real-IP: 127.0.0.99`, then received a
   difficulty 6 challenge. A client in the next `/24`, `X-Real-IP:
   127.0.1.42`, still received difficulty 2.

Observed output:

```text
loading policy file: ../data/botPolicies.yaml
INFO new challenge issued ... x-real-ip=127.0.0.42 ... weight=10
before poisoning, .42 difficulty=2
INFO new challenge issued ... x-real-ip=127.0.0.42 ... weight=40
INFO new challenge issued ... x-real-ip=127.0.0.99 ... weight=40
after 25 honeypot hits from .42: same IP difficulty=6, different host in same /24 (.99) difficulty=6
INFO new challenge issued ... x-real-ip=127.0.1.42 ... weight=10
different /24 (.1.42) difficulty=2
```

## Impact

* **Unauthenticated network-scoped DoS:** an attacker can make every browser in
  a targeted `/24` or `/48` solve the difficulty-6 proof-of-work challenge
  instead of difficulty 2. The attacker does not need to control the target
  network or spoof an IP; luring one user on that network to a page with 25
  hidden image requests is enough, and corporate NATs/CGNATs amplify the blast
  radius.
* **Persistent state mutation:** the poisoned network weight lasts one hour
  and is refreshed by each new hit. Every extra hit also makes the honeypot
  endpoint sleep up to one second, so 25 requests from each of many poisoned
  addresses can consume server goroutines as well.
* **Policy-evaluation side effect:** the counter is shared across all paths
  and all clients in the network, so even API/subrequest traffic from that
  network receives the extra policy weight.

## Remediation

1. Do not expose the honeypot maze as a publicly triggerable global
   policy-weight mutation without a per-client or per-request gate. At minimum,
   require a signed, short-lived token generated with each rendered page's
   hidden link, or apply a strict per-IP/per-network rate limit and a much
   smaller time window.
2. When the decoy is meant to penalize only crawlers that actually visit the
   hidden link, keep the penalty scoped to the specific client/User-Agent and
   make it non-persistent across unrelated clients, or require corroborating
   signal before adding a policy weight. Do not make 25 unauthenticated GETs
   from a network change policy for every user in a `/24` or `/48`.
3. Consider disabling the naive honeypot by default, or making its default
   policy effect an explicit administrator opt-in with clear documentation that
   any page embedding the endpoint can be used to penalize unrelated clients.
4. Add a regression test that a page's hidden honeypot URL cannot be replayed
   from another browser/client to change a shared `/24` or `/48` challenge
   weight; verify that cross-origin GETs do not alter policy for other users.
