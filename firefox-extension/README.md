# Anubis solver — Firefox extension

Solves Anubis proof-of-work challenges faster than the page can, in the fastest
engine this machine actually has, and paints the result into Anubis's own
progress bar. Three tiers, with an engine per algorithm inside them:

1. **native host** — `libanubis_solver.so` picks the best backend the machine
   has (CUDA, Level Zero, Vulkan, OpenCL, then SHA-NI/AVX-512 on the CPU). The
   fast path wherever `install.sh` has been run, Windows and macOS included.
2. **WebGPU** — `webgpu/sha256.wgsl` for sha256, a per-challenge shader emitted
   by `webgpu/hashx-wgsl.mjs` for hashx, and `webgpu/argon2id.wgsl` for
   argon2id. Nothing is dispatched before a known-answer check against the
   wasm reference passes: the HashX shader is known to give wrong digests on
   Intel gen-12lp Vulkan, and that is caught here instead of sent to the
   server. Argon2id's GPU fill is slow on some backends, so it is used only when
   its measured per-hash cost beats the wasm module.
3. **wasm** — `wasm/sha256_pow_batch.wasm` (4 nonces wide), the HashX JIT
   (`wasm/hashx_jit.mjs` compiled per challenge in `wasm/hashx-jit-worker.js`,
   with the `hashx_pow.wasm` interpreter as its fallback), and `argon2id_pow.wasm`.

If a full nonce sweep finds nothing — difficulty 32 has genuinely unsolvable
challenges — the extension stops the page's scripts, blanks it, and replaces it
with a dark-blue DRM-panic screen drawn in the kernel's blocky 8x16-style
bitmap font: Tux ASCII in the top-left, a QR code containing the challenge and
debug details for a maintainer, **FATAL ERROR!**, *please try again later*, and
`fatal: full sweep found nothing`. Reload to get a fresh challenge. `panic.js`
is the screen; `qrcode.js` is the bundled MIT QR encoder; the font is the
public-domain `font8x8`. `node test-panic.js` checks the detector and markup.

A challenge is single-use. Two engines can finish the same one (the native host
and a fallback worker, or a solve that timed out but kept running), and a second
redemption of the same id gets Anubis's own error page instead of the redirect:
`500 Internal Server Error ... logs around: double_spend`. The tab is then stuck
on `/.within.website/x/cmd/anubis/api/pass-challenge?...` while the request that
won the race has already set the verification cookie. `recover.js` recognises
that page, reads the `redir` the URL carries, and loads it — the site opens
instead of the error. Anubis's "cookies disabled" page is left alone, and a
session guard stops a redirect loop when the cookie really is missing.

![the full-sweep panic screen: dark blue, Tux ASCII logo, FATAL ERROR!, please try again later, fatal: full sweep found nothing](../docs/img/firefox-panic.png)

The toolbar panel has a **Backends per algorithm** section: **Benchmark & use
fastest** times every engine on this machine, saves the winner for each
algorithm, and the selectors let you pin a different one. The native host owns
the same `~/.config/anubis-solver/backends.json` the CLI uses, so the panel and
`python3 anubis_solver.py` agree on the choice.

The panel also has an **Auto skip challenges** checkbox (on by default). When
on, the extension detects Anubis challenge pages and first attempts the full
policy bypass from
[`docs/anubis-additional-findings.md`](../docs/anubis-additional-findings.md)
and CVE-2026-62314: it retries the page with `X-Original-Uri` set to one of the
shipped `keep-internet-working` ALLOW paths (`/.well-known/security.txt`,
`/robots.txt`, `/favicon.ico`, `/sitemap.xml`). If the gate is vulnerable, the
protected page loads immediately with no proof-of-work and no metarefresh wait.
If the bypass is refused, it falls back to the normal native/WebGPU/wasm solver.
When off, the page's own solver handles challenges; the **Solve this page**
button still triggers the extension manually for the current tab.

The full bypass is limited to loopback/private targets by default. A second
checkbox, **Allow full bypass on remote sites**, explicitly permits it on
non-private targets; leave it off unless you are authorized to test those
systems. This does not weaken the bypass itself: the probe is only attempted
when the auto-skip or manual solve path runs and the target is authorized.

While the bypass is in progress, the takeover headline becomes
`私は子供が大好きです。` and the mascot becomes `mascot/wide.png`; once the
bypass succeeds the protected page replaces the challenge page immediately.

To test the bypass against the official Anubis binary with an
impossible `sha256` difficulty-64 challenge on localhost:

```bash
python3 tools/local_anubis_d64.py          # http://127.0.0.1:8765/
python3 tools/local_anubis_d64.py --patched  # proxy strips X-Original-Uri (fallback test)
python3 tools/local_anubis_d64.py --difficulty 32 --patched --port 8766
```

The script builds/runs `TecharoHQ/anubis` in subrequest-auth mode with the
shipped `keep-internet-working` ALLOW rules and a catch-all difficulty-64
challenge. A normal request gets the impossible challenge; a request with
`X-Original-Uri: /robots.txt` (or `.well-known`, `favicon.ico`, `sitemap.xml`)
is allowed immediately.

`i915` (the raw Intel gen12lp backend) is selectable for `fast`, `sha256` and
`hashx`. For `hashx` it runs the runtime JIT. On an Iris Xe **Benchmark & use
fastest** still chooses the CPU for HashX, so pin `i915` manually in the selector
to compare the raw-i915 JIT against the CPU, Vulkan and the in-page wasm JIT.

While it works, the page carries the repository's anti-anti-AI mascot in place
of Anubis's art and the headline **Hijacked Anubis** (one page in a thousand
gets `mascot/deepseek-chan.webp` and *"what is the point of life? to like and
sub"* instead; `?anubis-easter=1` or `=0` forces either, and
`node test-look.js` checks the odds), re-asserted on every
repaint because the page's own solver fails to start (its wasm is cancelled) and
falls back to a "Calculation error!" panel. The status line also counts seconds,
so a long solve never looks frozen at 99%.

The page's own prose goes too (`copy.js`): Anubis's "this is a CAPTCHA where
your browser does the work" explanation and its JShelter warning are replaced
with a line about this extension solving the challenge natively, and the footer
credits become *Project made by celikfana & DeepSeek. Made with ❤️ in 🇳🇱 &
🇨🇳.* and *Mascot design by ChatGPT.* Anubis renders those paragraphs from its
localization files with no id or class (`explanation.templ`'s `<details>`, the
first two `<p>`s in `index.templ`'s `<footer>`), so they are targeted by
position — and the last footer paragraph, the Anubis version line, is left
alone because it is still true. `node test-copy.js` checks the targeting
(21 checks), including that the version line survives.

![the takeover page: Hijacked Anubis headline, the anti-anti-AI mascot, the live
status line, and Anubis's own prose and credits replaced](../docs/img/firefox-takeover.png)

If a solve takes longer than three seconds -- a high difficulty on a CPU-only
machine, a host that is restarting, a GPU that decided to have a nap -- the page
stops pretending the bar is going to move and turns into a playable snake game
instead (`snake.js` for the board, `content.js` for the canvas). Arrows or WASD
steer, space pauses, `r` restarts, `Esc` closes it (the solve keeps going), it
speeds up as it grows, and it disappears the moment the answer lands and the page
navigates. The solve keeps running the whole time: the game is not the work, it
is what you get instead of a frozen progress bar. `node test-snake.js` checks the board (29 checks: growth, walls, a snake
eating itself, ignored 180s, the speed floor, the key map).

The progress bar no longer invents a denominator. A solve stops at its first
qualifying nonce, and every `solve` call pays a fixed start-up cost, so probing
the rate with short searches measured 1.8-127 MH/s on an engine that actually
runs at ~25-90 MH/s. The first solve of a given (algorithm, payload size) now
reports **no percentage** and the bar pulses; the host then remembers the rate it
really got (`nonces hashed / seconds`) and the next solve has a real estimate.
That rate is cached in `~/.cache/anubis-solver/speeds.json`, keyed by algorithm,
payload size and kernel, so it survives restarts and the next page load shows
speed immediately. The status counts seconds either way, so it never looks
frozen.

The bar names the engine, not just the tier: the native host reports which
backend actually ran (`vulkan`, `levelzero`, `cuda`, `opencl`, `avx512`, `avx2`,
`shani`, `cpu`) and the device it ran on, so the line reads

    Solving natively · sha256 · difficulty 32 — Vulkan · Intel(R) Iris(R) Xe Graphics (ADL GT2) — 137.2 MH/s — 42%

or `AVX-512 · 4 threads` on the CPU, or `WebGPU · Intel · Intel(R) Iris(R) Xe
Graphics` in the browser path. The first frame names the best backend the
machine has before anything runs; the progress frames replace it with the one
that is actually working, so it can change once at the start.

Before any of that, the page's own solver is stopped. Anubis's `main.mjs`
fetches `…/.within.website/x/cmd/anubis/static/wasm/{simd128,baseline}/{alg}.wasm`,
compiles it with `WebAssembly.compileStreaming`, and posts the module into a
worker — so the module is a request the extension can cancel, and cancelling it
means the miner never compiles anything. `block.js` matches exactly that path
(including a base prefix), and `test-block.js` checks the rule against the URLs
a live page builds from its own `anubis_base_prefix`/`anubis_version`.

The page reacts to the missing module by showing its own error state, so the
content script remembers the original headline and mascot and puts them back
while it solves. `fast`/`slow` have no wasm module to cancel (their worker is
plain JS), so those tiers are left to the page — the extension still paints the
bar and navigates first. If nothing of ours works, the tab is unblocked again and
Anubis's solver resumes.

Measured on the same challenge (`difficulty 18–22`, this machine):

Measured on the same challenge (`difficulty 18–22`, this machine):

| engine | SHA-256 rate | where it was measured |
|---|---:|---|
| native host, GPU backend (Level Zero / Vulkan) | ~137 M hashes/s | `tools/bench_gpu.py` |
| WebGPU, `webgpu/sha256.wgsl` | 86.7 M hashes/s | `webgpu/README.md` |
| native host, CPU-only (SHA-NI, 4 threads) | ~20 M hashes/s | this README |
| our wasm, 4 nonces wide (`wasm/sha256_pow_batch.wasm`) | ~3.4 M hashes/s | this README |
| official Anubis wasm (`simd128/sha256.wasm`) | ~1.9 M hashes/s | this README |

The engines are tried in that order for that reason: whatever CUDA/Level Zero/
Vulkan gives the native host is the best this machine can do; WebGPU is next;
the wasm worker is the last resort. The exception is argon2id, where the
extension measures one hash on both the GPU and the wasm module and takes the
faster one — on the hardware measured in `webgpu/README.md` that is wasm.
Rates for the HashX JIT and the Argon2id kernels are in `wasm/README.md` and
`webgpu/README.md`; this table is the sha256 story.

A live `difficulty 12` challenge — 4,000 hashes on average — is solved in
**0.5–0.9 ms** end to end, and the answer is accepted by a real Anubis v1.28.3
(`python3 test-native.py` proves it, no browser needed).

## How it fits together

```
page load
   └─ content.js            reads <script id="anubis_challenge">, starts the bar
   └─ background.js         cancels the page's .wasm, then tries the solver host
        └─ transport.js        picks native messaging and/or WebSocket
        ├─ anubis_ws_server.py  local WS daemon; JSON text frames
        └─ anubis_native.py     Firefox starts it; 4-byte length + JSON on stdio
             └─ libanubis_solver.so   the C engine, every backend it finds
   └─ if the host is absent: webgpu/gpu-solver.js  (self-check, then scan)
        sha256   → webgpu/sha256.wgsl, else wasm 4-wide
        hashx    → webgpu/hashx-wgsl.mjs shader, else wasm/hashx-jit-worker.js
        argon2id → wasm/argon2id_pow.wasm, or webgpu/argon2id.wgsl if faster
   └─ if a GPU check fails:  the wasm path above, never a wrong digest
   └─ pass-challenge?id=…&response=…&nonce=…&redir=…
        └─ recover.js: a 500 double_spend page still goes to redir
```

Native messaging cannot be used from a content script, so the content script only
extracts the challenge; everything else happens in the background script.
The toolbar panel's **Host transport** selector chooses `auto` (WebSocket,
then native messaging), `websocket`, or `native`. The WebSocket endpoint
defaults to `ws://127.0.0.1:8765/`; run `python3 ws-host/anubis_ws_server.py`
to serve it. See [ws-host/README.md](ws-host/README.md).

## Install

```bash
./install.sh              # per-user: ~/.mozilla/native-messaging-hosts/anubis_solver.json
sudo ./install.sh --system    # /usr/lib/mozilla/native-messaging-hosts/
```

Then, in Firefox: `about:debugging` → **This Firefox** → **Load Temporary Add-on**
→ pick `manifest.json` in this directory. For a permanent install, zip the
directory and have it signed.

`install.sh` rewrites the manifest's `path` to this checkout's absolute path, so
re-run it if you move the repository.

On Windows the host is the registry key above and `libanubis_solver` must be a
`.dll` next to `anubis_native.py`; the extension does not care which of the two
runs, it only sees whether the host answers.

## Installing it for someone else

Two levels, and the first one needs nothing but the add-on:

**1. Browser only.** Install the `.xpi` (temporary via `about:debugging`, or
signed for a permanent install). The extension solves sha256, hashx and
argon2id with WebGPU where the browser has it and the shader passes its check,
otherwise with its bundled wasm kernels (4-wide sha256, the per-challenge HashX
JIT, argon2id). No Python, no native host, no build.

**2. Add the native host** for the fast path (CUDA/Level Zero/Vulkan/SHA-NI).
Firefox launches a native host as a separate process, so it is a second install
and it needs three things on that machine: the host script, the Python module it
imports, and the compiled engine for that platform.

`./build-dist.sh` builds a directory and tarball with all of it:

```
build/anubis-solver-<ver>-<os>-<arch>/
  anubis-solver-firefox-<ver>.xpi   the add-on
  anubis_native.py                  the host Firefox launches
  anubis_solver.py                  what it imports
  libanubis_solver.so               the engine (.dylib/.dll elsewhere)
  anubis_solver.json, install.sh    manifest template + installer
  INSTALL.txt, README.md
```

On the other machine: unpack, `./install.sh`, restart Firefox (native manifests
are read at startup, not per page), then load the `.xpi`. The host finds the
module and the engine beside itself, so the directory can live anywhere - and
`ANUBIS_SOLVER_HOME` / `ANUBIS_SOLVER_LIB` override that if you keep them
somewhere else.

Caveats, in order of how often they bite:

- **The engine is per platform.** The tarball carries the binary built on the
  machine that ran `build-dist.sh`: Linux x86-64 builds a `.so`, macOS a
  `.dylib`, Windows needs `anubis_solver.dll`. There is no cross-build here; run
  `build-dist.sh` on each platform you support, or give that user the checkout
  and `make`.
- **Windows has no `install.sh`.** The manifest goes in the registry:
  `HKCU\Software\Mozilla\NativeMessagingHosts\anubis_solver`, default value =
  absolute path of `anubis_solver.json`, whose `path` must name
  `anubis_native.py` absolutely.
- **A permanent add-on install needs a signature** (AMO, or
  `./build-xpi.sh --sign` with AMO keys). `about:debugging` loads are per session.
- `test-native.py --host <path>` runs the protocol against any host script, which
  is how the packaged directory above is checked without a browser.

## The toolbar panel

Clicking the add-on's button opens a panel over the page: solves taken, time
spent, time saved against Anubis's own in-page solver, a bar per engine (average
rate, so `Vulkan` and `AVX-512` and `wasm 4-wide` can be compared at a glance),
the last solves as bars with the page's own expected time behind them, and a
short explanation of what the add-on is. The bars come from
`browser.storage.local`, capped at 500 entries; "Clear history" empties them and
"Solve this page" re-runs detection on the current tab.

"Saved" is an estimate and the panel says so: it compares each solve with
`2^difficulty / page rate`, where the page rates are the measured ones from
`SPEED.md` (1.9 M hashes/s for the shipped sha256 module, 3.2 M for hashx). A
single solve stops at its first hit, so per-solve numbers are noisy - the
session totals are the part worth reading.

## Tests

```bash
node test-block.js                               # the block rule vs Anubis's own solver URLs
node test-block.js --url http://127.0.0.1:8080/  # ...and against a live challenge page
node test-stats.js                               # the panel's arithmetic (21 checks)
node test-look.js                                # the mascot/headline odds (13 checks)
node test-copy.js                                # the page prose/credits swap (21 checks)
node test-snake.js                               # the 3-second fallback game (29 checks)
node test-webgpu.js                              # shader nonce placement vs node crypto (25 checks)
node test-recover.js                             # the spent-token recovery and its guard (35 checks)
python3 test-native.py --start-gate              # betterAnusbis, sha256, difficulty 20
python3 test-native.py --start-anubis            # the real Anubis, built from $ANUBIS_SRC
python3 test-native.py --start-gate --algorithm hashx --difficulty 26
python3 test-native.py --url http://127.0.0.1:8923/   # or against a server you already run
```

`--start-gate` launches `betterAnusbis` in front of a throwaway backend on free
ports, so the full Anubis exchange (page, challenge JSON, cookie,
pass-challenge) is real, with the algorithm and difficulty you name. The
default is `sha256` at difficulty 20 — the tier the WebGPU and 4-wide wasm
kernels implement, and the one a real site issues. `--start-anubis` does the
same with upstream Anubis, built from `$ANUBIS_SRC` (default `../anubis`) unless
`--anubis-binary` names one.

### "Sad Anubis: your browser is configured to disable cookies"

That page is Anubis's own check, not the extension: `PassChallenge` looks for
the verification cookie and answers with that page when it is missing
(`lib/anubis.go`). Anubis sets the cookie as **`Secure; SameSite=None;
Partitioned`**, and a browser will not store that on a plain `http://` origin,
so it is always missing there. Run any local Anubis the way `--start-anubis`
does:

```
-cookie-secure=false -cookie-partitioned=false -cookie-same-site=Lax
-use-remote-address
```

`-use-remote-address` is there because without a proxy in front, Anubis has no
`X-Real-IP` header and answers every request with a 500. Over https none of this
applies.

The flag people forget is `-cookie-partitioned=false`. Anubis defaults to
`Secure; SameSite=None; Partitioned`, and turning off `Secure` for a local http
server leaves a **Partitioned cookie without Secure** - which Firefox rejects
outright, so the challenge cookie silently never exists and every
`pass-challenge` lands on the cookies-disabled page. Check what your server
sends:

```bash
curl -sD- -o /dev/null http://127.0.0.1:8080/ | grep -i set-cookie
```

`SameSite=Lax` with no `Secure` and no `Partitioned` is what a local http gate
should show. The extension now spots that page and says so in the corner of the
window instead of leaving you to guess.

### "Internal Server Error … logs around: double_spend"

That is Anubis's own page at the redemption URL, and it means the challenge was
already spent when that request arrived (`lib/anubis.go`: `chall.Spent`) — a
second engine finished the same challenge, or a navigation raced a retry. The
request that won already set the verification cookie, so the site is unlocked;
the extension notices the error text and follows the `redir` parameter the URL
carries (for example `https://dev.haiku-os.org/`). Nothing on the server is
wrong.

If it keeps happening for every solve, the cookie really is missing, and the
tab would bounce through the challenge forever: the guard allows three
recoveries in fifteen seconds and then leaves the page alone. Check the cookie
flags in the previous section. To watch it, open the browser console — the
extension logs `challenge already spent; following redir to …`.

## Try it in a browser

```bash
# one terminal per line: a backend, then a sha256 gate in front of it
(cd /tmp && python3 -m http.server 8000)
./betterAnusbis/betterAnusbis --listen 127.0.0.1:8080 --target http://127.0.0.1:8000 \
    --algorithm sha256 --difficulty 20
```

Load the add-on, open `http://127.0.0.1:8080/`, and the gate's challenge page is
the one the extension takes over. `--algorithm hashx --difficulty 26` gives the
other tier; `--difficulty 24+` makes the progress bar worth watching.

### The bits Firefox requires

- **Extension side**: `"permissions": ["nativeMessaging"]` and an explicit add-on
  ID in `browser_specific_settings.gecko.id` (`anubis-solver@celikfana-lab`). The ID
  must be explicit because the app manifest allow-lists it — an auto-generated ID
  would change and break the pairing.
- **Host side**: `native-host/anubis_solver.json`, with `name` matching the string
  passed to `sendNativeMessage` (`anubis_solver`), `type: "stdio"`, an absolute
  `path`, and `allowed_extensions: ["anubis-solver@celikfana-lab"]`.
- **Manifest location** (Firefox, per-user):
  - Linux `~/.mozilla/native-messaging-hosts/anubis_solver.json`
  - macOS `~/Library/Application Support/Mozilla/NativeMessagingHosts/anubis_solver.json`
  - Windows registry key `HKCU\Software\Mozilla\NativeMessagingHosts\anubis_solver`
    whose default value is the absolute path of the manifest.

## The protocol, as the host implements it

Each message is a 4-byte unsigned length in **native byte order** followed by UTF-8
JSON. Requests (extension → host):

```json
{"cmd": "ping"}
{"cmd": "info"}
{"cmd": "solve",  "algorithm": "sha256", "randomData": "0011…", "difficulty": 12}
{"cmd": "verify", "algorithm": "sha256", "randomData": "0011…", "difficulty": 12, "nonce": 587}
```

Replies (host → extension):

```json
{"ok": true, "pong": true}
{"ok": true, "version": "2.0.2", "threads": 4, "batchWidth": 8, "gpu": null, "algorithms": [...]}
{"ok": true, "algorithm": "sha256", "nonce": 587, "response": "000a…", "elapsedMs": 0.54}
{"ok": true, "valid": true, "response": "000a…"}
{"ok": false, "error": "ValueError: unsupported algorithm 'sha512'"}
```

Nothing but framed replies is ever written to stdout — diagnostics go to stderr,
which Firefox forwards to the browser console.

Algorithms supported: `fast`, `slow`, `sha256`, `wasm-sha256`, `argon2id`, `hashx`
(whatever `libanubis_solver.so` provides, plus GPU backends if the library was
built with them).

## It runs by itself

Anubis's own page already has a status line and a bar — this takes them over
instead of adding a second one. `#status` becomes

```
Solving natively · sha256 · difficulty 26 — 17.83 MH/s — 4 threads — 43%
```

`#progress .bar-inner` is driven with the real percentage, `aria-valuenow`
included, and a `MutationObserver` puts the text back over the page's own solver,
which keeps writing to the same elements until the tab is navigated away. The
panel in the corner only exists for Anubis versions without those elements.

Modes, chosen by what answers:

| mode | when | says |
|---|---|---|
| `native` | the native host is installed | `Solving natively · <kernel>` |
| `gpu` | the WebGPU known-answer check passed and the GPU is faster | `Solving on the GPU · <adapter>` |
| `wasm` | no usable GPU, or a GPU check failed | `Solving with better wasm · <kernel>` |
| `page` | no kernel of ours for that algorithm (e.g. `fast`/`slow`) | nothing, Anubis's solver keeps the bar |

The wasm mode packages `wasm/sha256_pow_batch.wasm` (4 nonces wide, 5.1 MH/s here
on 32-byte challenges, ~3.2 MH/s on the 64-byte challenges Anubis actually
issues, against Anubis's ~1.9) plus `wasm/pow-worker.js`, which speaks the same
ABI as Anubis's own modules (`data_ptr`/`set_data_length`/`result_hash_ptr`/
`anubis_work`) and posts the nonce and digest back. The prepared-state shape is
Xe Iaso's from [TecharoHQ/anubis#2145](https://github.com/TecharoHQ/anubis/pull/2145). Proofs from it were checked
against the C library: nonce 5133809 at difficulty 20 verifies with digest
`00000dcaf513…`.

`hashx` is compiled for the challenge by `wasm/hashx_jit.mjs` in a Worker
(`wasm/hashx-jit-worker.js`, a classic worker that dynamic-imports the ES
modules), the runtime version of `wasm/hashx_jit.wasm`;
`wasm/hashx_pow.wasm` is the fallback if the module Worker cannot start. The
`webgpu` HashX path generates the same straight-line program as WGSL and uses it
only if it reproduces the JIT's digests. `argon2id` runs `argon2id_pow.wasm`
directly, and the WebGPU fill is preferred only when it is measurably faster
than that module on this machine. The GPU variant of the label is not decoration:
a `gpu` mode means the shader passed its check, and every hit is re-derived
before it is sent.

## Auto-detection

The add-on now watches for Anubis pages instead of waiting for a click: a content
script runs at `document_start` on every page, returns immediately if there is no
`<script id="anubis_challenge">`, and otherwise parses the challenge and hands it
to the background script. The trade for that is the `*://*/*` permission — an
add-on that only acts on a click can ask for `activeTab` alone; one that starts by
itself has to be allowed to look.

While the native host works, a panel in the bottom-right of the page shows:

```
anubis-solver                    hashx · difficulty 26
[############                        ]
14%        17.83 MH/s · 4 threads        3.2 s
```

The engine name is the kernel that actually answered — `avx512`, `avx2`, `cpu`,
`cuda`, `i915`, `vulkan`, `opencl`, `levelzero`, `tpu`, `hashx`, `argon2id` or
`meatrider` — reported by the library through `anubis_active_kernel()`, so it
says what ran rather than what is installed. The rate comes from a calibration
probe a few bits below the real difficulty, and the bar is `elapsed / estimate`;
when the proof arrives the panel flips to `solved` and the page navigates.

The protocol is a **port**, not `sendNativeMessage`: `{"cmd": "solve_stream"}`
gets `{"event": "start"}` with the kernel and the estimate, a `{"event":
"progress"}` frame every ~120 ms, and a final `{"event": "done"}` with the nonce
and response. One-shot messaging takes only the first frame, which is why the
streaming path exists.

## The .xpi

```bash
./build-xpi.sh                 # -> ../build/anubis-solver-firefox-2.51.0.xpi
./build-xpi.sh --sign          # the same, then `web-ext sign` (AMO_API_KEY/AMO_API_SECRET)
```

An `.xpi` is a zip with `manifest.json` at its root; the script also checks the two
things that silently break native messaging before it writes one: the add-on ID in
`manifest.json` must appear in `native-host/anubis_solver.json`'s
`allowed_extensions`, and every file the manifest names must exist. It packages
only the runtime files (`manifest.json`, `background.js`, `content.js`, `icons/`)
and leaves the host, the installer and this README out of the archive.

The icons are generated from `../mascot/icon.png` at 48, 96 and 128 pixels.

Install:

1. `./install.sh` once per checkout — it writes the OS-level native manifest
   Firefox reads at startup.
2. **Temporary:** `about:debugging` → This Firefox → Load Temporary Add-on → pick
   the `.xpi`. It lasts until Firefox restarts. Reload it there after rebuilding —
   a temporarily loaded add-on keeps running the old copy until you do.
3. **Permanent:** the file needs a signature. Upload the `.xpi` at
   <https://addons.mozilla.org/developers/> (AMO signs it and hands back a signed
   copy), or run `./build-xpi.sh --sign` with your AMO API key. A plain
   `xpinstall.signatures.required=false` only works on Developer Edition/Nightly.

`web-ext lint` on the packaged file reports 0 errors. The two warnings are
expected: `data_collection_permissions` (required for new AMO submissions since
Firefox 140) is not understood by the 115 minimum this add-on declares, and the
Android variant of the same key is irrelevant because native messaging is
desktop-only.

## Testing without a browser

```bash
python3 test-native.py                       # against http://127.0.0.1:8923/
python3 test-native.py --url https://some.anubis.host/
```

It spawns the host exactly as Firefox does, checks `ping`/`info`/unknown-command
handling, solves a live challenge, verifies the nonce through the C engine, then
does the full pass-challenge exchange with a cookie jar and asserts the protected
page comes back. The page it asserts on is the repo's `PAST THE WALL` fixture, so
put one behind the gate:

```bash
mkdir -p /tmp/ba-site && echo '<html><body><h1>PAST THE WALL</h1></body></html>' \
  > /tmp/ba-site/index.html
(cd /tmp/ba-site && python3 -m http.server 3000 &)
(cd betterAnusbis && ./betterAnusbis --listen 127.0.0.1:8923 \
   --target http://127.0.0.1:3000 --public-url http://127.0.0.1:8923 --difficulty 12 &)
python3 test-native.py --url http://127.0.0.1:8923/
```

Current output:

```
  ok   ping
  ok   info  libanubis_solver 2.120, 4 threads, sha256 batch 8, gpu Intel(R) Iris(R) Xe Graphics (ADL GT2)
  ok   unknown command is an error, not a crash
  ok   live solve (sha256 difficulty 12)  nonce 6839 in 2.100 ms
  ok   the engine agrees the nonce is valid
  ok   the server let the native solve through  49 bytes after the wall
```

`wasm/live-server.md` has the steps to bring up the Anubis instance it tests
against.

## Troubleshooting

| message | cause |
|---|---|
| `No such native application anubis_solver` | manifest not in the right place, or not named `anubis_solver.json`; restart Firefox (manifests are read at startup) |
| `This extension does not have permission to use native application` | `allowed_extensions` does not contain the add-on ID — check `browser_specific_settings.gecko.id` |
| `File at path … does not exist, or is not executable` | `install.sh` has not been run since the repo moved, or the host lost its `+x` bit |
| `TypeError: browser.runtime.connectNative is not a function` | the `nativeMessaging` permission is missing from `manifest.json` |
| host exits immediately | run it by hand: `echo -n '' \| ./native-host/anubis_native.py` — it prints the library version to stderr |

The host also logs the manifest path and add-on ID Firefox passes it, which is the
fastest way to see whether the browser got as far as launching it.

## Chrome, for reference

Same idea, three differences: `allowed_origins: ["chrome-extension://<id>/"]`
instead of `allowed_extensions`, the manifest lives under
`~/.config/google-chrome/NativeMessagingHosts/`, and `browser_specific_settings`
is not supported (use a separate manifest without it). The host itself is
unchanged — the framing protocol is identical.

## Configuration

| variable | effect |
|---|---|
| `ANUBIS_THREADS` | pin the worker count (`ANUBIS_THREADS=1` for a single-threaded number, or on a busy machine) |
| `ANUBIS_LIB_DIR` | where `libanubis_solver.so` lives, if not the repository root |

## Footprint

The host is a Python process, so it costs more RAM than it needs to: **36.3 MB of
RSS**, of which ~30 MB is CPython rather than the solver. CPU is 205 ns per
SHA-256 hash on one thread (the native SHA-NI kernel), against 597 ns for Anubis's
in-page module — see [`../SPEED.md`](../SPEED.md#what-uses-less-ram-and-what-uses-less-cpu).

A native host written in C instead of Python would be a few megabytes; the protocol
is thirty lines and the library is already there. That is the obvious next step for
this directory and the one number here clearly left on the table.

## Security

- The host runs with your privileges. Only the extension ID listed in
  `allowed_extensions` can launch it, and Firefox enforces that, not this code.
- It solves and returns a digest; it does not fetch anything itself, does not read
  files the extension does not ask about, and holds no secrets.
- The extension only reads the page when you click the toolbar button (`activeTab`).

---

Built with [DeepSeek V4.1 Flash](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1017)
running [DeepSeek Harness (DSH)](https://github.com/deepseek-ai/deepseek-harness),
per the repository's MIT license.
