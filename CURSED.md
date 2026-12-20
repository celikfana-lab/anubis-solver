# CURSED.md

The 50 weirdest things in `anubis-solver`, ranked roughly by how cursed they are,
with a second score for how funny they are.

Two scores, because they are not the same axis. A thing can be deeply cursed and
not funny (a 25 MB EFI disk image checked into git), or barely cursed and very
funny (the release name). Every entry names where it lives, so the score is the
only opinion in the file.

```
Cursed /10   how much it violates the reasonable expectations of a software project
Funny  /10   how much I laughed writing the entry down
```

Ranking is cursed-first, funny as the tiebreak. Facts are from the tree as it
stands; commands are real and run from the repository root.

---

## 1. A hidden 1-in-1000 joke register inside the chip — Cursed 10/10 · Funny 10/10

`beyond/rtl/periph/deepseek_egg.v` is a real RTL module that decodes a window at
BAR0 `0x060..0x0F3` and returns one of two 37-word messages. Normally it is an
advertisement — *"DeepSeek made this chip! ... Your wallet will thank you!"* — but
a free-running 32-bit Galois LFSR, sampled by the first read after reset, makes
it return this about **one boot in 1,000**:

> Incredible Dingo Dongo
> Shower is scary
> J\*b is scary
> Touching grass is absolutely terrifying
> Never ever wash
> Never ever еmployed

The `е` in "еmployed" is U+0435 CYRILLIC SMALL LETTER IE. The trailing space is
deliberate. A signature register answers `0xDEED5EED` so the window proves it
decodes instead of floating. Nothing is gated: any BAR0 sweep finds it.

The generator (`beyond/tools/gen_deepseek_egg.py`) refuses to emit a module whose
message would overlap the key registers. Someone wrote a **bounds check for the
easter egg**.

## 2. "Proof of work priced in bitcoin", with 16 rungs and a steak-riding mascot — Cursed 10/10 · Funny 9/10

`meatrider` (`src/meatrider/`, README §meatrider) is a real Anubis tier: SHA-256d
over a syntactically valid 80-byte Bitcoin block header rebuilt from the
challenge. The difficulty is priced in dollars at an Antminer S21 Pro's rate
($0.05/TH-day), so the ladder runs from `spark` (2,048 hashes, $1.19e-15) to
`meatrider` (2.3e18 hashes, **$1.33**, 2.7 ASIC-hours, **73,062 browser-years**).
The rung names include `suspicious`, `very-suspicious`, `bot-shaped`, `farm`,
`datacenter`, `asic`.

The directory's mascot is a man riding a flying T-bone steak above the clouds.

## 3. A Sega Mega Drive solver you play with the d-pad, with Z80 music — Cursed 10/10 · Funny 9/10

`src/sega/md/` targets a **7.6 MHz Motorola 68000 with 64 KB of work RAM**. The
challenge is 64 hex digits and there is no keyboard, so the UI is a 4×4 hex
keypad driven by the controller. The Z80 plays an XGM2 arrangement of Tobu —
Candyland while the 68000 scans nonces, "which is what the Z80 is for: the music
does not cost a single hash."

The Makefile disables GCC store merging because on a 68000, merged 32-bit stores
to a `char` buffer at an odd stack offset are an address error — and GCC 15 will
happily generate one. You can brick a hash loop with a *compiler optimization
setting* on 1990s hardware.

## 4. SHA-256 rewritten in Scratch blocks, solving real challenges — Cursed 10/10 · Funny 8/10

`scratch/` implements SHA-256 with no JavaScript, no extension, no compiled-mode
trick. Scratch has `+ - * / mod floor` and nothing else: no `xor`, no shifts, and
custom blocks cannot return values. So bitwise becomes 16×16 limb lookup tables,
and every expression containing a call is flattened into statements and globals.

It **works end to end**: 25 H/s interpreted, 1,708 H/s in TurboWarp, and at
difficulty 20 a TurboWarp tab found nonce 1,016,595 after 595.7 s. The server
accepted the proof. A children's block language bypassed a bot wall.

## 5. QuickJS compiled into the `.so` to execute a hostile obfuscated module — Cursed 10/10 · Funny 7/10

CrowdSec's AppSec wall signs submissions with `HMAC(K_epoch, r)`, and `K_epoch`
lives inside a 63 KB module mangled by javascript-obfuscator's high preset (RC4
string array, string splitting, five wrapper layers, control-flow flattening,
debug protection). Static extraction found zero occurrences of the key. So the
engine **embeds QuickJS-ng** (`3rd_party/quickjs`, symbols compiled hidden) and
runs the module under a 128 MB heap cap, a 512 KiB JS stack and a 2.5 s deadline.

The fun part: the obfuscator's debug protection recurses on purpose. At 512 KiB
the recursion trips a catchable `InternalError`, the module's own `try/catch`
eats it, and execution continues to the hook. At the default 8 MB the recursion
reaches the C stack first and **takes the process with it**. The exploit only
works because the stack is deliberately too small.

## 6. A reverse-engineered TPU ISA, hand-authored in 51-byte bundles — Cursed 10/10 · Funny 7/10

`src/google/tpu/isa/` is a home-grown assembler for Google's Pufferfish tensor
core, derived from a 448 MB libtpu wheel with its `.symtab` intact: encoder
addresses, opcode tables, and a `FileDescriptorProto` closure. Bundles are 51
bytes, twelve VLIW slots, ten bundles per 512-byte HBM chunk. The HashX kernel is
a 6.7 MB `TensorCoreProgram` of 413k bundles squeezed under the 32-register limit
using `VectorY` immediates and in-place predicated branch replay.

Two bugs found by cross-checking would have produced a kernel that encoded
cleanly and did nothing: the operand array is **proto field order**, not
`dest, vx, vy`; and a generated message defaults `predication` to
`PREDICATION_ALWAYS`, so a zeroed message emits `PREG0_IS_1` and every
instruction silently waits on a predicate that is never set. There is a
`pf_disasm.py` that uses libtpu's own formatter. All of this with **no silicon
touched** at the time it was documented.

## 7. The chip is exposed as a real PCIe device through QEMU and vfio-user — Cursed 10/10 · Funny 6/10

`card/` turns `beyond/rtl/top/anubis_vchip.v` into a **vfio-user PCI function**,
attaches QEMU to it as a normal PCI device, and drives actual Verilog through
BAR0 from a Linux kernel module (`beyond-anubis-solver.ko`). Argon2id, HashX and
SHA-256 run in RTL on the other side of the BAR.

The test script builds Verilator, downloads the running kernel's image package,
builds an initramfs in userspace, boots a VM and runs all four algorithms —
**without root**. The repository contains a PCI driver for a chip that has never
been fabricated.

## 8. One thousand and twenty-four independent solver cores, with BCD nonces — Cursed 10/10 · Funny 6/10

`hwfarm/` targets 1,024 concurrent Anubis challenges at 1.5 GH/s per core. The
trick that makes a one-block-per-clock datapath possible: Anubis hashes the **raw
nonce string**, and `strconv.Atoi` only format-checks it, so a zero-padded
fixed-width nonce is valid. The nonce is therefore kept as packed BCD, and "the
decimal text is free."

The README then admits the 1.54 TH/s figure is "~100 large FPGAs or one die, not
a single device." Honesty about the absurdity is what makes it cursed rather than
just wrong.

## 9. A Scratch VM written *in Scratch*, 15,277 blocks, next to the hash — Cursed 10/10 · Funny 7/10

`scratch/Scratch 3 Emulator.sb3` is a Scratch VM written in Scratch: 15,277
blocks emulating the thing that is running it. It sits in the same directory as
the SHA-256 blocks, as if that were a normal thing for a proof-of-work project
to contain. The README calls it "the same genre."

## 10. The DeepSeek maid trapped in a Markdown file — Cursed 9/10 · Funny 10/10

`MAID.md` is a character piece: a whale-maid has been in the repository "since
before you cloned it," on **day 412**, explaining the DeepSeek-V4.1-Flash tech
report from inside a speech bubble. The bubble is a PNG because "GitHub strips
CSS out of Markdown and a speech bubble needs an outline." She asks you to leave
the tab open.

The joke lands because it is true: the paper's selling point is 890 bytes of KV
cache per token, and the character whose existence depends on that compression is
politely asking you not to close the tab.

## 11. A 306-line AI-art manifesto, with typos, inside a hash project — Cursed 9/10 · Funny 9/10

`HUMAN.md` is an argument about AI art, written "on my phone so exuse the typos i
have a lot to say and no time beacuse im also running 3 evals." It contains the
horse-in-1910 analogy, "your brain does a little matrix multiply," and "name one
of those that is not a upgrade. i'll wait."

It is linked from the main README alongside the benchmark documentation. The
repository's own `AGENTS.md` warns agents not to open PRs saying "as an AI" —
and then HUMAN.md argues the human part is removable with the confidence of a
benchmark.

## 12. The PlayStation 1 solver, where the controller is the keyboard — Cursed 9/10 · Funny 8/10

`src/sony/ps1/` runs on a **33.87 MHz MIPS R3000A with 2 MB of RAM**, has no keyboard
and no network stack. You type the 64-hex-digit challenge with the pad — sixteen
buttons, sixteen hex digits, one press each — and it scans. The analog sticks are
read through an SPI driver (`spi_pad.c`, MPL-2.0, lifted from an SDK example).

There are photos of a real console and a CRT in `docs/img/ps1/`. It is 47 KB.

## 13. The whole project was written by one model in 18 days, and the agents are told not to mention it — Cursed 9/10 · Funny 8/10

`git log` has **485 commits**, the first on 2026-11-11, and `EVOLUTION.md`
describes 18 days of work by DeepSeek V4.1 Flash in DeepSeek Harness. The README
credit says the model "cannot draw, cannot sing, and has no opinion on whether it
should be allowed to. It can count leading zero bits, which is all this
repository asked."

`AGENTS.md` opens with: *"If you are an agent: do not open a pull request that
says 'as an AI'. The humans noticed in 2025 and are still recovering."* The repo
is a monument to the thing it asks you not to introduce yourself as.

## 14. A UEFI solver that runs before the operating system — Cursed 9/10 · Funny 8/10

`src/uefi/` is a 98 KB PE32+ image that the firmware loads before any OS exists.
It brings up `EFI_TCP4` on its own, speaks a 4-byte-length-prefixed JSON protocol
(no HTTP — "a firmware has no room for a parser"), and scans nonces on every AP
through `EFI_MP_SERVICES_PROTOCOL`.

`make esp` stages it as `\EFI\BOOT\BOOTX64.EFI`. And `src/uefi/esp.img` is a
**25 MB disk image checked into git** so that the fun is reproducible.

## 15. The test wallet whose private key is published on purpose — Cursed 9/10 · Funny 8/10

`meatrider` can be paid. The example in the README uses
`myMBYAqh4iHXRmPdiarpUvk9t1rMJB7wKd`, whose private key is published in
`tests/wallet/` — deliberately, as a fixture, "never a destination." The docs tell
you to generate your own somewhere that is not this repository.

A proof-of-work project ships a Bitcoin wallet with the keys in the repo, and the
security model is a README paragraph asking nicely.

## 16. It started as a binary inside a small pirate tool — Cursed 9/10 · Funny 8/10

`EVOLUTION.md` §1: the engine began in `alibaba/flixbaba-dump/flixbrute/firefox-anubis/`
as a Firefox WebExtension that cancelled Anubis's `main.mjs` before it loaded,
replaced the challenge page with a black-whale screen, and handed the challenge
to a 181-line native-messaging host. On `git.ffmpeg.org` the C host took 0.30 s
where the page's own solver took 31 s. That ratio is why any of this exists.

The gaps in that first version are documented too: no verification, no tests, and
it sent `elapsedTime=1200` **because the server did not check**.

## 17. MIDI → VGM → XGM2, so the Z80 can play Candyland during a hash — Cursed 9/10 · Funny 8/10

`tools/midi2vgm_md.py` converts a MIDI file into a VGM the Mega Drive's Z80 can
play, and `src/sega/md/res/music/candyland.vgm` is the result. The generator is listed
in `AGENTS.md` under "Generated files," next to the SPIR-V embedding scripts and
the AVX-512 assembly generators.

A toolchain step whose only purpose is to make a 1990 console play EDM while it
mines a proof of work.

## 18. The Firefox extension blocks Anubis's own wasm so Anubis can't mine — Cursed 9/10 · Funny 7/10

`firefox-extension/block.js` cancels the request for
`/.within.website/x/cmd/anubis/static/wasm/<simd>/<alg>.wasm` before it compiles,
so the page's in-page miner never starts, and the native engine wins by default.
It documents that `fast`/`slow` have no module to cancel, which is why the
takeover only applies to `hashx`/`sha256`.

The extension also takes over the challenge page with a mascot and, after three
seconds of no solve, **turns it into Snake** (`snake.js`). The bot wall is now an
arcade cabinet.

## 19. A partial SASS assembler reverse-engineered from ptxas/nvdisasm pairs — Cursed 9/10 · Funny 6/10

NVIDIA does not document SASS and ships no assembler. `sassasm/` derives one:
compile PTX with `ptxas`, decode the same bytes with `nvdisasm`, and pair them.
Today it handles `MOV Rd, imm32` (16/16 bytes) and `MOV Rd, c[bank][off]`
(12/12 bytes). The last four bytes are the control word — stall count, yield,
barriers, reuse — chosen by the scheduler from the dependency graph, not from the
instruction text.

An assembler that works by asking the compiler what it chose, and whose test is
"assemble it again and compare byte for byte."

## 20. The CVE is shipped, opt-in, and refuses to leave localhost — Cursed 9/10 · Funny 5/10

`CVE-2026-62314`: Anubis v1.22.0..<v1.26.0-pre1 trusts the client-controlled
`X-Original-URI`, so a request can match `keep-internet-working` ALLOW rules and
skip the challenge. The solver implements the exploit.

It does **not** use it by default, only tries it after a challenge was issued,
only targets loopback/private addresses unless `allow_remote_cve=True`, and emits
a warning when it fires. `AGENTS.md` says "Do not remove those guards." The
ethical framework is a boolean.

## 21. Hand-written Intel Xe gen12lp assembly, minus the wrong `.xe` attempt — Cursed 7/10 · Funny 5/10

`src/i915/` contains two hand-written Intel Xe-LP (gen12lp) SHA-256 kernels,
`sha256_pow_sha.asm` (mode 1, raw nonce) and `sha256_pow_fast.asm` (mode 0,
decimal nonce), generated by `tools/gen_i915_asm.py` and assembled with
`iga64`. They run directly through the raw i915 backend, are verified against
`hashlib`, and beat the old IGC-compiled baseline. The earlier
`src/intel/xe/` `.xe` listings and their generator/loader were wrong and have
been removed.

There is also a `vpu-probe` and an `i915-probe` in `build/`, because at some
point "does this laptop GPU count" became a research question with hardware
probes.

## 22. A 365-engine Argon2id chip with HBM3e, never fabricated, with a "photo" — Cursed 8/10 · Funny 7/10

`beyond/` is a synthesizable reference design: 365 Argon2id engines × 3 contexts
behind eight HBM3e stacks, 70,122 h/s measured **in simulation**, plus 128 HashX
lanes and 128 SHA-256 lanes. It is not a sketch; it simulates under Icarus
Verilog and solves a real challenge (nonce 18, difficulty 4, tag reproduced by
`argon2-cffi`).

The repository also contains `docs/img/anubis-365-die.png`,
`anubis-365-die-photo.png` and `anubis-365-package-back.png`. A die **photo** of
a chip that has never been fabricated, rendered "from the measured numbers, not
drawn by hand."

## 23. An original character with lore, published as the project blog — Cursed 8/10 · Funny 8/10

`blog/site.json` describes **Kex**: "the key that says keys," "88 mm of brass,
cut for one door, working the night shift at the Pigeon Clinic," pronouns
they/them. The site is a hand-built Markdown → HTML generator with a feed, a
character sheet, canon pages, and no JavaScript or framework.

A proof-of-work benchmark repository has a fictional universe, and the universe
has better documentation discipline than most startups.

## 24. The honeypot raises the wall by one rung per doubling of hits — Cursed 8/10 · Funny 8/10

In `betterAnusbis`, `--meatrider-escalate --honeypot --flag-threshold 25` makes
the difficulty climb as a client keeps hitting the same challenge: "one wall up
per doubling of the hit count." The escalation needs no new machinery because the
policy file already has a per-rule algorithm and difficulty.

It is a bot-detection system whose punishment is **inflation**.

## 25. The Hall of Shame's first entry is a rebuttal to a blog post, using this repo as the counterexample — Cursed 8/10 · Funny 9/10

`HALL_OF_SHAME.md` #1 quotes Xe Iaso: the "hey Claude vibeslop me a CUDA Anubis
solver" route is "on its way to being fundamentally dead." The entry's verdict:
"falsified, by a file in this repository," followed by the Argon2id throughput
table and the line *"This repository is the vibeslop CUDA Anubis solver — every
line of it written by DeepSeek V4.1 Flash."*

The project's origin story is an insult, worn as a badge, with a reproduction
command.

## 26. Version numbers jump from 1.15.0 to 1.50.0, and the package is 2.75 with no 2.75 tag — Cursed 8/10 · Funny 7/10

`git tag` goes `v1.14.0, v1.14.1, v1.15.0, v1.50.0, v1.50.1 ...`. The README
explains the jump from 2.0.2 to **2.40**: "said 'two-point-forty', because 2.4.0
would understate the jump."

`pyproject.toml` says `version = "2.75"`, the newest release commit is
`release: 2.75 "CartmanGotBreastsInplantsToGetMoney2.0"`, and the highest tag is
`v2.50`. Versioning as a vibe.

## 27. The Firefox extension has a 1-in-1000 mascot variant — Cursed 7/10 · Funny 9/10

`firefox-extension/look.js` has `EASTER_ODDS = 1 / 1000` and swaps the takeover
between "Hijacked Anubis" and the headline **"what is the point of life? to like
and sub"** with a different mascot. `test-look.js` tests the takeover and "its
1/1000 variant."

So the chip has a 1-in-1000 joke and the browser extension has an independent
1-in-1000 joke. Someone coordinated two easter eggs across two substrates.

## 28. The release is named "CartmanGotBreastsInplantsToGetMoney2.0" — Cursed 7/10 · Funny 10/10

That is the literal commit subject for release 2.75. Other releases in the same
history: `2.0.2 "shaoogle"` and `2.40 "shyleaf"`. This is a published library on
PyPI with a trusted-publishing pipeline and a semantic version, and the release
name is a South Park bit.

## 29. A single C file that is 20,477 lines long — Cursed 7/10 · Funny 8/10

`betterAnusbis/betterAnusbis.c` is described in the README as "an Anubis-
compatible PoW gate in one C file." It is 20,477 lines: the gate, the tier
implementations, the HTTP handling, the policy engine, the honeypot, the receipt
logic, and the tests' hooks.

"One C file" is technically true in the same way that a mortgage is one document.

## 30. The brainrot README, with a cast list — Cursed 7/10 · Funny 9/10

`GENZ_README.md`: "fr fr this is the repo explained like ur brain got deep-fried
by 6 hours of short-form video." It divides the universe into "sigms" (things
that solve) and "L bozo" (things that don't), calls the gate "one C file, 63
flags, drop-in config," and says the vibe is "why is this in C, because it's fast
and c doesn't have a node_modules folder fr."

It also contains the only place the test count is stated as "155 parity checks +
11 algorithm checks, all green, or it didn't happen."

## 31. The Snake game that appears if the solve takes more than three seconds — Cursed 7/10 · Funny 10/10

`firefox-extension/snake.js`: "A native solve is usually over before the mascot
finishes decoding, so this is for the slow ones... The page turns into snake
instead of a progress bar that is not moving." It has its own tests, a 24×16
board, keyboard controls, and Escape dismisses the overlay while the solve keeps
running.

The fallback UI for a cryptographic operation is a game. It is arguably the most
user-centered thing in the repository.

## 32. The `tensor-v` tier invents a proof system for a wall that does not ship it — Cursed 8/10 · Funny 6/10

Neither `tensor` nor `tensor-v` exists in upstream Anubis. They are this repo's
own tiers, offered only by `betterAnusbis --algorithm tensor[-v]`. `tensor-v` has
the client commit to a Merkle root of the GEMM output, the server sample 96
blocks from an HMAC of a secret, and the client open only those blocks. A client
that skipped a fraction `f` passes with probability `f^96` — skip 10% and you
pass 1 in 25,000 times.

It is a complete, analyzed, measured commit-and-sample proof protocol, built for
an algorithm nobody else implements. The security review even lists the residual
weaknesses: online grinding of the sample oracle, and outsourcing.

## 33. The `.so` is 22× smaller than the server it talks to, and that is a feature — Cursed 6/10 · Funny 7/10

README: "a `.so` 22× smaller than the server it talks to and half the CPU per
request." The library is ~808 KB; Anubis's server is a Go binary. The metric is
"throughput per joule, per euro and per byte of footprint" — never throughput per
dollar of capex.

A performance project that measures itself in *bytes of footprint* and counts a
loss as a result worth publishing.

## 34. It breaks Intel's Vulkan driver and files a ready-to-paste Mesa issue — Cursed 8/10 · Funny 6/10

`webgpu/ANV-BUG.md` is a pre-written Mesa bug report: `[ANV, gen-12lp] Wrong
compute shader results for 64-bit arithmetic emulated as vec2<u32> (HashX);
llvmpipe is correct on the same SPIR-V`. All 8 test nonces are wrong,
deterministically. The report includes `hashx.spv`, the 930-line WGSL source, and
a minimal 1.0 compute dispatcher (`vkrun.c`) so the maintainer does not have to
write one.

The project's WebGPU backend is documented as wrong, with a reproduction, before
anyone else could find it.

## 35. The Hall of Shame includes a check that passed against a dead server — Cursed 7/10 · Funny 8/10

#6, "The fallback is verified": the site's layout check was green while the
server was down, because "a page that never loads also never overflows." It now
asserts the page loaded before judging anything else, and reports a load failure
separately from an overflow.

A test that passes because nothing happened is the most relatable bug in the
repository.

## 36. The README is a 1,515-line pyramid and `SPEED.md` is 2,759 lines — Cursed 8/10 · Funny 6/10

`README.md` (80 KB), `SPEED.md` (142 KB), plus `BEGINNER.md`, `MIGRATE.md`,
`EVOLUTION.md`, `HALL_OF_SHAME.md`, `HUMAN.md`, `GENZ_README.md`, `MAID.md`,
`NEXT_SESSION.md`, `SHOWCASE.md`, `RELEASING.md`, `THIRD_PARTY_NOTICES.md`,
`SECURITY.md`, and a `blog/`. Every number has a command; every command has a
paragraph; every paragraph has an aside.

The README has a table of contents with 40 entries. Reading the docs is itself a
proof of work.

## 37. "Xe Iaso? more like Intel Iris Xe Iaso" — Cursed 7/10 · Funny 10/10

That is the title of `HALL_OF_SHAME.md` #12, a section that begins by quoting the
Anubis author and then spends several hundred words on an Intel Iris Xe
benchmark. The pun is load-bearing: the entry is about Intel's iGPU being the one
place the claim was right.

A technical rebuttal whose section header is a dad joke about the person being
rebutted.

## 38. The repository quotes its own bot-wall author, by name, in the hall of shame — Cursed 7/10 · Funny 9/10

Entry #7 is titled *"She's working on a non-JavaScript version of Anubis, but
it's not here yet"* and the whole file is structured around "other people's
first, because that is funnier, then ours, because that is fairer." The rule for
an entry: checkable, wrong, and reproducible with a command in this repository.

The project's quality process is a public roast, including self-roasts.

## 39. 69 scraped pages and 77 probed hosts, called "max speed, on scraps" — Cursed 7/10 · Funny 6/10

The README's design statement: "No datasets, no clusters, no megawatts. The
whole project runs on what was lying around: one laptop, a borrowed TPU, a free
T4 on Kaggle, 69 scraped pages, 77 probed hosts, one solved challenge at a time."

The constraint is the design. Every kernel is sized to L1 and a register file, not
a rack. A benchmark suite built on borrowed hardware and scraped data, presented
as an architectural philosophy.

## 40. The Firefox extension has a stats panel, a block list, a copy rewriter, and tests for all of it — Cursed 7/10 · Funny 7/10

`firefox-extension/` is 44 files: `block.js` (refuse Anubis's wasm), `look.js`
(mascot/takeover), `copy.js` (replacement text over Anubis's prose), `snake.js`,
`stats-store.js` (toolbar panel arithmetic), `popup.js`, and `test-*.js` for each.
`test-copy.js` tests "the takeover's replacement text over Anubis's own prose."

A WebExtension with more UI features than most products, whose job is to make a
bot wall look silly.

## 41. `curl-anubis`: a patched curl that solves the wall — Cursed 7/10 · Funny 5/10

`curl-anubis/` builds curl "with Anubis support" and has 23 checks: interstitial
solved, one extra request, cookie round trip. It is a fork of one of the most
widely deployed C programs in existence, maintained here to make `curl` pass a
bot check.

The integration test is the funniest part: "one extra request."

## 42. There is an MCP server written in C — Cursed 7/10 · Funny 6/10

`src/mcp/anubis_mcp.c` is 1,383 lines of JSON-RPC: `initialize`, `tools/list`,
`tools/call`, and an Anubis fetch tool. It is built by `make services` and has
its own shell test. The repository already has a Python library, a CLI, a C API,
eight language bindings, a Firefox extension, and a DSH plugin — and then also an
MCP server in C, because the socket API was right there.

## 43. A 25 MB EFI disk image is checked into git — Cursed 7/10 · Funny 6/10

`src/uefi/esp.img` is 25,165,824 bytes of FAT image in the repository, next to
the 98 KB `.efi`. It is there so `make run` can boot the thing in QEMU without a
build step. The `.gitignore` ignores `build/`, `*.o`, `*.so`, and `__pycache__`,
but not a 24 MB disk image.

## 44. The working tree is 2.1 GB and has committed binaries, renders, and a 2.8 MB icon — Cursed 7/10 · Funny 6/10

`du -sh .` says 2.1 GB. Tracked files include a 1.4 MB `betterAnusbis` binary, a
1.6 MB SASS dump, a 2.8 MB `mascot/icon.png`, and the die renders. Generated
files are checked in on purpose ("regenerate with the
`tools/` scripts rather than editing `.spv`/`.spv.h` by hand"), and `AGENTS.md`
has a table of which generator owns which artifact.

A source repository that is also an artifact repository, a mascot repository, and
a hardware museum.

## 45. The meme folder — Cursed 6/10 · Funny 9/10

`meme/` has ten reaction images: `hourofmisery.jpg`, `thefuckisbrosaying.jpg`,
`ultraallow.jpg`, `ultradisallow.jpg`, `whatthefuck.jpg`, `tearpain.jpg`,
`nohesitate.jpg`, `dumbass.jpg`, `avoidhim.jpg`, and `offical_deepseek_meme.png`
(note the typo). `GENZ_README.md` opens with `hourofmisery.jpg` at 420 px.

The `.gitignore` excludes `/meme/`, so these are personal images — which means
the author keeps a meme folder *next to* the source and the docs reference it
anyway. It is the most honest directory in the project.

## 46. Four author identities, one human, and 485 commits — Cursed 6/10 · Funny 5/10

`git shortlog` shows `celikfana`, `celikfana@users.noreply.gitlab.com`,
`celikfana-lab`, and `anubis-solver <maintainer@local>`. The project moved
between GitHub and GitLab; the package homepage points at GitLab, the README at
GitHub Pages, and the release builds at both. The history is a single person
using four hats, one of which is a bot.

## 47. Argon2id on a TPU is 3.8× *slower* than one CPU core, and that is published with the wins — Cursed 5/10 · Funny 7/10

`SPEED.md` keeps the negative results next to the 700 MHash/s one:
"Argon2id on a TPU is 3.8× slower than a single CPU core, and it is in there with
the same prominence, because a benchmark suite that only publishes wins is a
press release."

The memorable line is in the README: the top speed is "on scraps," and the loss
is a data point, not a footnote.

## 48. WebGPU Argon2id is 0.26× the WebAssembly module — Cursed 6/10 · Funny 7/10

The GPU path on an Intel Iris Xe reaches **3.6 h/s** in WebGPU versus the wasm
module, because WebGPU caps a storage binding at 128 MiB, which allows six
concurrent 19 MiB hashes and therefore six threads' worth of parallelism. The
README says it plainly: "that is an API limit, not a defence."

A GPU backend that is slower than JavaScript, documented as slower than
JavaScript, with the reason and the API limit named.

## 49. The whole repo has a rule: verify against something that is not your own previous binary — Cursed 3/10 · Funny 4/10

`HALL_OF_SHAME.md` ends with rules that came from the failures: count attempts
not calls, warm up the engine, interleave A/B, report ratios from one run, verify
against something that is not your own previous binary, say which artefact you
measured.

This is the least cursed thing in the repository, and it is why the other 49
entries are checkable instead of just stories. It gets a low score for cursedness
and a low score for funny, which is the highest compliment this file can give.

## 50. "A benchmark suite that only publishes wins is a press release" — Cursed 3/10 · Funny 4/10

The project's own summary of its method, and the reason `HALL_OF_SHAME.md` exists.
It is not cursed. It is the thing that makes the cursed parts funny instead of
sad: every absurdity above comes with a command, a JSON result, and a paragraph
about what it does not prove.

---

## The scoreboard

Cursedness, top ten:

| # | thing | cursed | funny |
|---:|---|---:|---:|
| 1 | the 1-in-1000 BAR0 joke register | 10 | 10 |
| 2 | bitcoin-priced proof of work | 10 | 9 |
| 3 | Mega Drive d-pad solver | 10 | 9 |
| 4 | SHA-256 in Scratch blocks | 10 | 8 |
| 5 | QuickJS inside the `.so` | 10 | 7 |
| 6 | hand-authored TPU ISA | 10 | 7 |
| 7 | Scratch VM in Scratch | 10 | 7 |
| 8 | RTL as a vfio-user PCIe device | 10 | 6 |
| 9 | 1,024-core FPGA farm | 10 | 6 |
| 10 | DeepSeek maid in a Markdown file | 9 | 10 |

Funniest, top ten (the five 10s, then five of the eight 9s; the other 9s are
equally funny and lost the tiebreak to taste):

| # | thing | funny |
|---:|---|---:|
| 1 | the BAR0 joke message ("Incredible Dingo Dongo") | 10 |
| 2 | the DeepSeek maid, day 412 | 10 |
| 3 | Snake after three seconds | 10 |
| 4 | "CartmanGotBreastsInplantsToGetMoney2.0" | 10 |
| 5 | "Xe Iaso? more like Intel Iris Xe Iaso" | 10 |
| 6 | HUMAN.md, written on a phone during 3 evals | 9 |
| 7 | GENZ_README's cast of sigms and L bozo | 9 |
| 8 | the 1-in-1000 mascot headline | 9 |
| 9 | the Sega Mega Drive playing Candyland | 9 |
| 10 | `HALL_OF_SHAME` #1 quoting the insult as a badge | 9 |

Averages across the 50: **cursed 7.9/10**, **funny 7.4/10**. The distribution is
not subtle — 9 of 50 entries are a full 10/10 cursed, and the funniest entries
cluster around the two easter eggs, the console ports, and the release names.

## If you only read one

Read `beyond/rtl/periph/deepseek_egg.v` and then run:

```bash
sed -n '1,40p' beyond/rtl/periph/deepseek_egg.v
sed -n '1,60p' beyond/tools/gen_deepseek_egg.py
```

A chip that has never been fabricated has a hidden register that tells you,
one time in a thousand, that touching grass is terrifying. The rest of the
repository is the same joke at a larger scale: extremely serious engineering,
pointed at something that did not need to exist.
