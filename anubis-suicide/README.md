<p align="center"><img src="mascot/Untitled.png" alt="Anubis Suicide mascot" width="480"></p>

a part of Anubis-solver, Anubis-suicide kills itself faster then Sayori can

# Anubis Suicide — authorized DoS impact planner

A Tkinter GUI for the DoS findings in `../docs/`. Enter a URL you **own or have
written permission to test**, tick the findings you want, and the GUI shows the
measured per-request and aggregate impact (CPU, transient allocations, response
and log amplification, persistent memory retention, container OOM estimates, and
an overall Low/Medium/High/Critical rating). It can also build the requests for
a dry run, and send a bounded authorized test.

> ⚠️ **Authorized targets only.** These are live denial-of-service payloads.
> The run button is disabled until you confirm authorization. Start with modest
> payload sizes and repeats, keep concurrency at 1, and stop if the target owner
> asks you to.

## Run

```bash
cd anubis-suicide
python3 anubis_suicide.py
```

Standard library only (Python 3.10+ and Tk 8.6). No network access happens until
you press **Run authorized test**.

## How to use

1. Enter the **URL** (e.g. `http://127.0.0.1:8080` or your authorized staging host).
   For the two `/metrics` findings, also fill **Metrics URL** (default listener is
   `http://host:9090`); otherwise they are sent to the main URL, where they won't
   reproduce the issue.
2. Optionally adjust **Payload size (KB)** (default 900 — fits Go's ~1 MiB header
   budget), **Repeats**, **Concurrency**, and **Timeout**.
3. In the table, **click the ☐** (or double-click a row) to toggle a finding.
   Click once to preview its request and see its source doc/preconditions in the
   **Finding details** pane.
4. Watch **Estimated impact** update live:
   - **Impact rating** — Low / Medium / High / Critical from severity and load.
   - **CPU time**, **Allocations** (cumulative transient), **Peak transient**
     (allocation per request × concurrency), **Response bytes**, **Log bytes**,
     **Retained memory**.
   - **Requests to exhaust a container** — 256M / 512M / 1G / 64G, from the
     measured RSS per request. (For the metadata-store finding these match the
     live validation: ~143 requests OOM-killed Anubis in a 256M cgroup and ~302
     in 512M.)
5. Tick the authorization box. **Dry run** prints the exact requests without
   sending them. **Run authorized test** sends them; the run log shows per-finding
   requests, successes, errors, max latency, status, and bytes received.

Findings marked **manual** need a backend response, an opt-in flag, or a solved
challenge that this tool does not automate; their measured metrics and payload
shape are still shown and they still count toward the estimate.

## What is in the catalog

`exploits.py` contains 32 entries derived from the docs, each with its measured
per-request CPU, allocations, response size, log size, persistent retention,
preconditions, and source file. Highlights:

- `Accept-Language` i18n amplification (~2.55 s CPU, ~890 MB alloc)
- default-policy `User-Agent` regexp scan (~3.1 s CPU)
- invalid `X-Real-IP` `%q` + `makeCode` 500 page (~1.78 MB response, ~5.4 MB log)
- `Referer` `JSONScript` HTML escaping (~6× challenge page)
- `pass-challenge` missing-`id` / `nonce` ERROR log amplification (4–5× log)
- `/metrics` `Accept-Encoding` / `Accept` parse amplification
- Prometheus host-label, SNI client-cache, and OpenGraph cache-key retention
- OpenGraph HTML / `Content-Type` parse amplification and cached meta re-escape
- `metarefresh` `redir` 3× / 5× response amplification, `/check` redirect 6×
- `pass-challenge` retry `redir` 6×, `argon2id` replay, honeypot WARN 6× log
- challenge metadata store (~1.7 MB RSS/challenge, OOM validation)
- unfinished POST connection pinning, JA4H 1-byte method panic, honeypot `/24`
  weight poisoning

## Files

| file | purpose |
|---|---|
| `anubis_suicide.py` | Tkinter GUI, authorization gate, estimate panel, dry run and bounded runner |
| `exploits.py` | catalog of measured findings + raw HTTP/1.1 engine (`send_raw`) and challenge flows |
| `mascot/Untitled.png` | existing artwork |

## Notes

- Metrics are the measurements recorded in `../docs/anubis-*findings-*.md`,
  `../docs/metadata-dos.md`, and `../docs/anubis-additional-findings-*.md`.
  Real impact depends on whether the target is unpatched, its flags/policy,
  proxy header limits, and hardware. The `df1_ja4h_cookie_parse` figures are
  explicitly rough estimates (the doc did not micro-benchmark a single request).
- Payloads with raw `<`, quotes, or `0xff` bytes need a direct connection or a
  proxy that passes them; percent-encoding on the wire reduces the ratios.
- Challenge-dependent flows first request a normal challenge page to obtain a
  live id / verification-cookie name, then send the amplified request.
- The tool sends `Connection: close` and reads every response fully so the byte
  counters reflect what the server produced.
