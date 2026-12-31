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

`exploits.py` contains 38 entries derived from the docs, each with its measured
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
- `metarefresh`/`preact` validator error echo 3× log, `/check` invalid-protocol
  3× WARN log, no-target `redir` 6× response
- challenge metadata store (~1.7 MB RSS/challenge, OOM validation)
- memory-store FIFO eviction/state reset (25 honeypot hits + 10,000 challenge GETs)
- memory-store expired-key retention (200 × 500 KB keys still pinned after TTL)
- Docusaurus dev-server `/webpack-dev-server/invalidate` forced rebuild
- unfinished POST connection pinning, JA4H 1-byte method panic, honeypot `/24`
  weight poisoning

## Files

| file | purpose |
|---|---|
| `anubis_suicide.py` | Tkinter GUI, authorization gate, estimate panel, dry run and bounded runner |
| `exploits.py` | catalog of measured findings + raw HTTP/1.1 engine (`send_raw`) and challenge flows |
| `xss_cli.py` | standalone CLI injector/verifier for Additional Findings 18 (`preact` `javascript:` absolute-form XSS) |
| `monika_payload.py` / `monika_assets/` | builds the embedded DDLC Act 3 `monika` XSS example (compressed CG, textbox, fonts, music) |
| `mascot/Untitled.png` | existing artwork |

## Preact XSS injector CLI

`xss_cli.py` sends the AF-18 absolute-form `javascript:` request target and checks
whether the response's `preact_info.redir` contains the injected payload. It is an
authorized-testing helper for a target whose policy selects `algorithm: preact`.

```bash
cd anubis-suicide

# List built-in payloads
python3 xss_cli.py --list-examples

# Print the raw request without sending anything
python3 xss_cli.py --target http://127.0.0.1:8080 --example pwned --dry-run

# Inject a built-in example and verify preact_info.redir
python3 xss_cli.py --target http://127.0.0.1:8080 --example pwned --path /protected

# DDLC Monika takeover: live hijack of the real preact page -> 50% Just Monika -> reverse -> Act 3 Monika
python3 xss_cli.py --target http://127.0.0.1:8080 --example monika \
  --path /protected --save-html /tmp/anubis-monika.html

# Custom payload, Host override, save the challenge HTML for a browser test
python3 xss_cli.py --target http://127.0.0.1:8080 \
  --payload "document.body.innerHTML='XSS'" \
  --path /admin --host allowed.example --save-html /tmp/anubis-xss.html
```

Built-in examples: `pwned` (body replacement), `title`, `marker` (benign DOM
dataset flag), `origin`, `cookie`, and `monika`. The `monika` example embeds the
actual decompiled DDLC Act 3 assets (Monika CG, pink/white
`textbox_monika.png`, namebox, `ctc.png`, Aller and Riffic fonts, the
splash-glitched Team Salvato icon, the `monika-start.ogg` intro cue, and a
looped excerpt of the Act 3 `m1` music) under `monika_assets/`; everything is
base64url-encoded into the `javascript:` URI, so no extra network requests are
made. In the browser the normal preact Anubis page
(real title, pensive image, status and footer) appears first; the payload then
hijacks that live `#app` DOM, changes `#status` to `Calculating...`, injects
Anubis's own `#progress`/`.bar-inner` bar into the page, and drives it to 50%.
At 50% the status becomes `Just Monika`; the bar then reverses back down while
the hash count and rate flip negative. It cuts to the Act 3 opening: white
screen, the glitched Team Salvato splash fading in/out over the `monika-start`
intro cue, then three black-screen lines (`...`, `Uh, can you hear me?`,
`...Is it working?`) before the 1:1 Act 3 Monika CG and looped `m1` music
appear. The longer Act 3 dialogue uses the 30 CPS typewriter and bouncing
`ctc` (autoplay if allowed, otherwise audio resumes on the first
click/Space/Enter). Click / Space / Enter advances or completes the line;
Escape (or clicking after the final `Just Monika.` line) fades the
music/overlay out and restores the original Anubis DOM. Once Monika is done, the payload computes the real `preact` answer
(`SHA-256(challenge)`), submits `pass-challenge` for the original target path,
and lets Anubis issue the auth cookie and redirect through to the protected
page. Use
`--save-html` (or replay the response from the site origin with its original
verification cookie) to load the reflected challenge page in a browser.

The tool verifies server-side reflection only; loading the saved HTML in a
browser with a `preact` rule executes the script. Use `--json` for
machine-readable output (`payload` is summarized when it is large), `--dry-run`
to inspect the exact HTTP bytes, and `--insecure` only for lab/self-signed
targets.

> Only use this against systems you own or have written permission to test.

## Notes

- `af29_store_eviction` is intentionally heavy (10,025 requests per round by
  default; override with `opts["eviction_count"]` when scripting). The GUI asks
  for confirmation before any run estimated above 500 requests.
- `df19_wds_rebuild` targets a developer docs server (`docs/npm start`), not the
  Anubis Go binary; use its URL/port as the target.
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
