# Anubis v1.29.1: Additional Findings 6 (Missing Read Deadline Lets Unfinished POST Bodies Pin Connections Indefinitely)

Companion to:

* [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md)
* [anubis-additional-findings.md](anubis-additional-findings.md)
* [anubis-additional-findings-2.md](anubis-additional-findings-2.md)
* [anubis-additional-findings-3.md](anubis-additional-findings-3.md)
* [anubis-additional-findings-4.md](anubis-additional-findings-4.md)
* [anubis-additional-findings-5.md](anubis-additional-findings-5.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against an isolated
copy at `/tmp/opencode/anubis-audit` with a temporary Go test; the target
checkout was left untouched.

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | Missing `ReadTimeout` lets a completed-header POST with an unfinished small/chunked body block response write and pin a server goroutine/connection past both `ReadHeaderTimeout` and `IdleTimeout` | Medium (unauth remote resource exhaustion) | Default HTTP server; any route whose handler writes a response without first consuming the request body (e.g. a POST that receives a challenge page) |

## Summary

`internal.NewHTTPServer` configures only a header-read timeout and an idle
timeout:

```go
// internal/http_server.go:7-13
func NewHTTPServer(handler http.Handler) http.Server {
	return http.Server{
		Handler:           handler,
		ErrorLog:          GetFilteredHTTPLogger(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
}
```

There is no `ReadTimeout` (and no `WriteTimeout`). `ReadHeaderTimeout` protects
only the header phase and `IdleTimeout` only the keep-alive idle period between
requests; neither applies while a request handler is active and its body is
still being read.

Go's `net/http` server has a default behavior before writing response headers:
when a POST request has a non-empty body that the handler did not consume and
the connection is eligible for keep-alive, the server tries to discard up to
`maxPostHandlerReadBytes` (256 KiB) of the remaining body so the connection can
be reused. With no read deadline, this discard read blocks indefinitely if the
client stops after sending the headers. The handler's challenge/render path does
not consume the body (`maybeReverseProxy` checks the request and `RenderIndex`
writes the challenge page without reading `r.Body`), so the server blocks
before the first response byte is sent.

The same design also relies on body reads inside handlers being bounded in size
by `http.MaxBytesReader` but not in time; here the issue is reachable on the
default reverse-proxy path without entering any form parser.

## Preconditions and distinctness

* Default deployment (`internal.NewHTTPServer`) without a custom front proxy
  that independently enforces a body-read timeout.
* A request that reaches a response path without consuming its body. An
  unauthenticated POST to a normal protected path with a browser-like
  `User-Agent` (e.g. containing `Mozilla`) triggers the configured challenge
  page in the default policy. The request only needs complete headers and a
  `Content-Length` of at most 256 KiB (or a chunked body); the body itself can
  then be withheld indefinitely.
* No special headers, cookies, challenge solution, or authenticated state are
  required. `X-Real-IP` must be present because `Server.check` requires it; the
  direct test supplied `X-Real-IP: 127.0.0.1`, matching deployments that set or
  trust that header. In normal direct TCP testing the server's IP middleware
  can also populate it.

This is distinct from the earlier timeout/header findings:

* `anubis-additional-findings-3.md` Finding 1 is an **header-size memory
  amplification** issue: a 1 MiB header becomes a 1 MiB challenge-store value.
  It quotes `NewHTTPServer` only to show `MaxHeaderBytes` is unchanged and
  `ReadHeaderTimeout` is 10 seconds. This finding is a **body-drain resource
  exhaustion** issue: headers are sent normally and finish well under the 10
  second header timeout; the connection is then held while Go reads a body
  with no deadline.
* It is not the earlier `headers_regex`, CEL, subrequest, redirect, or
  challenge-policy findings; those do not concern connection-level timeouts or
  body draining.

## Verified proof of concept

The isolated test built the server with the exact `internal.NewHTTPServer`
configuration (including `ReadHeaderTimeout: 10s` and `IdleTimeout: 2m`) and a
temporary `metarefresh` policy, then opened a raw TCP connection and sent:

```http
POST /protected HTTP/1.1
Host: allowed.example
User-Agent: test
X-Real-IP: 127.0.0.1
Content-Length: 100
Connection: keep-alive

```

The test did **not** send the 100-byte body and waited for a response with a
11.5-second read deadline. Observed output:

```text
no response byte after 11.501066965s (error: read tcp ...: i/o timeout); ReadHeaderTimeout=10s expired
```

The handler had already logged issuance of the challenge
(`INFO new challenge issued ... method=POST path=/protected`), but the server
sent no response byte because it was blocked in the pre-write body discard.
After the client finally sent 100 bytes (`strings.Repeat("x", 100)`), the
response arrived immediately:

```text
response arrived only after client sent the 100-byte body: "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Type: text"
```

Repeating this on many connections without sending bodies retains one active
goroutine and socket per connection. Because there is no `ReadTimeout`, the
connection stays blocked past `ReadHeaderTimeout`; because it is in an active
request rather than the inter-request idle state, `IdleTimeout` does not expire
it either.

## Impact

An unauthenticated client can exhaust Anubis's goroutine/connection capacity
with a small number of concurrent TCP connections, each requiring only a short
request header and a deliberately incomplete body. Because the challenge route
is reachable by arbitrary clients and the server has no concurrency cap, a
sustained Slowloris-in-the-body attack can prevent new legitimate visitors from
being served. The attacker does not need to solve or receive any challenge;
the resource remains held before the challenge response is written.

## Remediation

1. Set a finite `ReadTimeout` on the Anubis HTTP server (for example, 30–60
   seconds, or at least a bound compatible with expected upload/body sizes) so
   that the server's body-drain and handler body reads cannot block forever.
   `ReadHeaderTimeout` alone is insufficient; keep it for header-slow attacks
   but add a total-request read deadline.
2. Consider setting `WriteTimeout` as well to bound slow response readers, and
   set `ReadTimeout`/`WriteTimeout` consistently for the separate metrics
   server (`lib/metrics` also uses `internal.NewHTTPServer`).
3. As defense in depth, reject or immediately close request bodies that the
   challenge/error path does not intend to process (or set
   `Connection: close` / disable body reuse for those responses), and keep
   `http.MaxBytesReader` limits on handlers that actually parse bodies.
4. Add a regression test that uses `internal.NewHTTPServer`, completes a POST
   header with a non-empty `Content-Length`, withholds the body, and asserts
   that the connection is closed/denied within the configured read deadline
   instead of remaining pending indefinitely.
