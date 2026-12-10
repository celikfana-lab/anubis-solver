# Evolution: where this began

Twenty-five days of commits (`2026-11-11` → `2026-12-05`, 490 of them at the
time of writing) plus the two weeks of code before the repository existed. Dates are from `git log`, and each
chapter names the commits that carry it, so any claim here can be checked with
`git show`. Nothing in this file is a feature: it is the story of why the
features exist.

## 1. A `.so` in a small pirate tool (October 2026)

The engine did not start as a solver. It started as one file in a small pirate
tool, as a test: could a C hashing loop get a browser through an Anubis wall
without the page's own eight wasm workers? The answer was yes, and the leftover
is still on the maintainer's disk at
`alibaba/flixbaba-dump/flixbrute/firefox-anubis/`.

It contains no solver repository: a Firefox WebExtension, a 181-line
native-messaging host (`native/anubis_native.c`), and an `anubis.h` the host
shared with `flixbrute`. The extension cancelled `main.mjs` before it loaded,
replaced the challenge page with a black-whale screen, and handed the challenge
JSON over native messaging. On `git.ffmpeg.org` the C host took 0.30 s where the
page's own solver took 31 s. That ratio is the whole reason any of this exists.

Mechanically it is already the engine this repository ships, in 560 lines:
`anubis_pass_url()` finds the `<script id="anubis_challenge">` block, hex-decodes
`randomData`, picks the nonce byte order from the challenge's last byte, and
folds every whole 64-byte block of the constant prefix into one midstate that
each lane copies — so a `sha256` candidate costs one compression. The `fast`
tier's decimal nonce is assembly (`mapple_solve.s`, written first for
mapple.fun): an odometer over the digits instead of `snprintf`, eight nonces per
AVX2 compression, SHA-NI for Atoms, CPUID/XGETBV dispatch. The portable C it
replaced cost ~2,500 cycles per nonce, most of it in `snprintf`; this
repository's `fast`/`slow` path is ~420 cycles per candidate, which is that idea
regenerated and widened.

The gaps are equally instructive: it had no `anubis_verify_*`, no GPU, no wasm,
no tests, and it sent `elapsedTime=1200` because the server did not check.

## 2. Posted to GitHub with half of it missing

The first public posting was that extension. The add-on was public; the engine
behind it was a binary, so the interesting half — the hashing, the midstate, the
JIT — was not there. It was taken down, and the replacement is this repository.

The first commit here, `e10e626` on 2026-11-11, is the opposite: 1,239 lines of
`src/anubis_solver.c`, the AVX2 and SHA-NI assembly, the 2,275-line HashX port,
the Python CLI, and measured JSON for the CVE and the version matrix. Nothing is
missing this time, and that has been the rule since.

## 3. Two days of everything (`11-11` → `11-13`: 7, 78, 79 commits)

The first day added `SPEED.md` and the Vulkan compute backend (`218e5c7`:
"optional" because a laptop iGPU is not obviously a win). The second added CUDA
(`61fe7b6`), Level Zero, OpenCL, AVX-512, AArch64 NEON, the first public header,
the docs tree, and v1.1.0. The third added the T4 SASS kernels, six language
bindings, the wasm kernels, `betterAnusbis`, a documentation site, and v1.2.0.

That is not a schedule anyone should copy. It is what happens when the engine
already exists and only the packaging was missing.

## 4. The chip (`11-12` → `11-13`)

On day two, the same history contains an Argon2id engine in Verilog that solves a
real Anubis challenge (`2fa3f83`), on the way to a 365-engine card with eight
HBM3e stacks (`86aa39d`), a QEMU PCI device with a Linux driver (`card/`), and a
rendered die shot. It has never been fabricated. It is in the repository because
the question "what would this cost in silicon" has a numerical answer, and
because `SPEED.md` is more interesting when the top row is hardware nobody has.

## 5. "Argon2id on a GPU is capped" — and by how much (`11-12` → `11-15`)

On 2026-11-12 the maintainer asked Google Gemini whether Argon2id can run on a
GPU. The answer was not the usual yes-or-no, and it has aged well: CUDA and
OpenCL implementations exist; the algorithm is *designed* to limit the win; each
thread wants its own 19 MiB, so a card runs out of VRAM long before it runs out
of cores; a GPU only wins when it can batch thousands of guesses; and at high
memory settings a big server CPU can come close to a multi-GPU rig.

The two sentences worth quoting, because they are the whole argument:

> Argon2id's high memory requirements prevent graphics cards from utilizing all
> their cores at once.

> a high-end server CPU with large system RAM can nearly match the hashing speed
> of an eight-GPU rig running RTX 5090 cards when high memory costs are used

What the answer did not have was a number for this algorithm at this memory cost.
On the same day the first measurements came out of a Kaggle T4
(`results/argon2id-cuda-t4.json`), and they are the same claim with units:

| the answer's claim | measured here | verdict |
|---|---|---|
| capacity, not cores, is the limit | 128 concurrent hashes per T4, 19 MiB each (2.5 GiB per card) | right |
| ... so throughput is bandwidth-bound | 20.7x the 4-vCPU host at d8 (1,759 vs 85 h/s) | right, and small |
| ... and a big CPU can come close | ~4.3x the 28-thread Xeon (1,759 vs 411 h/s) | right |
| ... and it can lose outright | 3.8x **slower** than one CPU core on a TPU | right, past the wall |

Read the 20.7x with its baseline, because that is where the confusion lives:
85 h/s is a four-vCPU Kaggle VM, and each vCPU manages 21 h/s because four
threads filling 19 MiB each share one memory system — a single laptop core does
38-43 h/s. The same pair of T4s is 4.3x the 28-thread Xeon, and **46x one laptop
core**, which is the honest way to say "20x faster": 1,759 hashes/second is the
hardware, the ratio is the thing you compared it to. Per card it is ~880 h/s.

So the useful form of "a GPU won't help much" is **4x**, not 4000x — and on the
TPU it is a slowdown, because Argon2id's wall is a dependency chain through
memory, not the multiplier count. HashX, which is not memory-hard, is the other
half of the story: 8-12x one CPU thread on the same card. The losing rows are
published next to the winning ones, which is why `SPEED.md` is worth reading.

## 6. Kaggle, age verification, and the TPU (`11-15` → `11-22`)

The TPU work starts at `6ee670f` (a PJRT probe and the Kaggle harness). Between
`11-15` and `11-20` the commit counts fall off a cliff — 3, 5, 5 — and that gap
is the cost of the hardware: an account, an age gate, a phone number, and a
notebook that dies at nine hours. The result was worth it on `11-22`
(`1c0ee64`): **700.2 MHash/s** SHA-256 and **284.6 MHash/s** HashX on one TPU
device, 84x and 29x one CPU core.

## 7. `tensor` and `tensor-v`: the tiers that are ours (`11-15` → `11-20`)

Every Anubis tier scales with integer throughput, the axis a CPU with good ILP
wins. `tensor` (`479d4f7`) is the one primitive where a GPU is actually faster:
one int8 GEMM whose digest is the proof. `tensor-v` (`5d464b0`) is the same GEMM
with the server's cost removed — the client commits to the output with a Merkle
root, the server samples 96 blocks from a secret, and a client that skipped a
fraction `f` of the matrix passes with probability `f^96`. Also in that week:
a bare-metal UEFI solver (`129bf2a`), because "no operating system" turned out
to be a smaller step than expected.

## 8. PyPI, and one `.so` (`11-21` → `11-22`)

`64c2ce3` published `libanubis-solver` to PyPI as an sdist and a manylinux
wheel, with trusted publishing for the next release. The `2.0.2 "shaoogle"`
release is the one-`.so` release: CUDA, Level Zero, Vulkan, OpenCL, the TPU and
the CPU in a single library that picks a backend at runtime and always keeps the
CPU as the fallback.

## 9. Scratch: SHA-256 in blocks (`11-23`)

Then came the joke that refused to be a joke. Scratch has no bitwise operators,
and its custom blocks cannot return values, so a SHA-256 has to be written with
limb tables and flattened temporaries. It works (`ffac6b5`, and it solves real
challenges end to end): **25 H/s** interpreted, **1,708 H/s** in TurboWarp, a
difficulty-20 challenge in 9m56s. It also removed the last third-party asset from
the project — the MIT Scratch Cat — and replaced it with the mascot.

The point of the exercise is in `SPEED.md`: the compiled path buys only 1.0-1.6x
over TurboWarp, and the tier is still 410,000x below the TPU kernel. "Compile
it" is not a strategy; it is a constant factor.

## 10. ROCm: the free test drive that was not (`11-23`)

After the TPU, the next obvious question was a Radeon. A web search turned up
Grando's "experience AMD ROCm on Radeon PRO" test drive, and the request was
sent on 2026-11-23 — one hand-written HIP kernel for Argon2id, a few GPU-hours,
results into the public benchmark. The answer, from Comino's sales desk the same
day:

> As your request is an evaluation without a planned procurement, unfortunately
> we cannot offer you test access at this time.

Which is a perfectly normal commercial policy and a completely fair answer, and
also the reason this repository has **no ROCm backend**: the free hardware is
for customers who are buying. The TPU path exists because Kaggle gives away
time; the ROCm path does not, because nobody gives away a W7900.

## 11. `meatrider`: the tier that pays you (`11-24`)

The last chapter is the first one that is about money. Every tier before it
charges the gate's operator in CPU time; `meatrider` (`03036d9`) charges the
client instead, in bitcoin, at a price that is what an Antminer S21 Pro would
earn doing the same hashes. Sixteen rungs from a femtocent to $1.33, which is
2.7 ASIC-hours and 73,000 browser-years.

It exists for the reason the whole repository exists in public: the maintainer
likes money and does not like subscriptions, so the tier is priced per request,
the address is the operator's (`654f916` added the receipt that lets a payer buy
their way past the ASIC rungs), and **no code path pays celikfana or the
project**. The honest limits are in the README next to the ladder: the gate does
not detect the payment, the operator mints the receipt, and nothing pays at all
unless an address is published.

## 12. 2.40 "shyleaf" (`11-24`)

The release that names all of it. `meatrider` became a real tier — a price
ladder, escalation driven by the honeypot, and a receipt that lets a payer skip
the rungs only an ASIC can mine. This file was written down. The Argon2id GPU
tables were re-derived from their JSONs after three cells were found quoting
milliseconds their own hashes disagreed with, and the Gemini answer they belong
to turned out to have been right, which is a better ending than being wrong.

The version string moves for the first time since 2.0.2, to **2.40** — said
"two-point-forty", because 2.4.0 would understate the jump.

## 13. Another vendor's wall (`11-28`)

The first challenge here that Anubis did not write. CrowdSec's AppSec can answer
a suspicious request with its own PoW landing page (`pkg/appsec/challenge`), and
on the wire it looks almost too familiar: `sha256(salt || base36(nonce))` with
`difficulty` leading zero bits, 18/20/22 for low/medium/high. The PoW took an
afternoon.

The wall was elsewhere. A submission is signed with `s = HMAC(K_epoch, r)`, and
`K_epoch` is not in the page, not in a cookie, and not derivable from the salt
MAC — that is HMAC with `K_epoch` as the *key*. It is delivered inside a
per-epoch module compiled by javascript-obfuscator's high preset (RC4 string
array, five-character string splitting, five wrapper layers, control-flow
flattening, dead code, debug protection), and it reaches the page as executable
JavaScript. The only thing that can read it is something that runs it.

The static route was measured before it was abandoned: a 63 KB module, zero
occurrences of the key, zero of its 8-character halves, and no base64 string
that decoded to it. WebCrack is the right tool if the goal is readable source,
but porting it to C would mean writing a JavaScript parser and evaluator to
avoid linking a JavaScript engine. So the engine came in instead.

QuickJS-ng is an optional `3rd_party/` checkout (`QUICKJS=auto|0|1`); its
objects compile hidden, so none of its `JS_*`/`lre_*` symbols join the ABI. The
module runs under a 128 MB heap cap, a 512 KiB JS stack and a 2.5 s deadline.
Two details made it work:

- the hook is installed as a property with a getter that returns the capture
  function and a setter that swallows the static bundle's own assignment, so
  the whole module script runs without splitting the bundle from the key
  module;
- the high preset's debug protection recurses on purpose. At 512 KiB the
  recursion trips a catchable `InternalError`, its own `try/catch` eats it, and
  execution continues to the hook. At the default 8 MB the recursion reached
  the C stack first and took the process with it.

The rest is arithmetic that was already here: a threaded base36 nonce search,
and the `s`/`f`/`sig` derivation. d=12 lands in ~2 ms across eight threads; a
59 KB module yields its key in ~0.3 s and the real page (static bundle plus
dynamic module) in ~1 s. The `.so` grows from 915 KB to 2.35 MB with QuickJS,
927 KB with `QUICKJS=0`.

The honest boundary is the one every chapter has: this solves CrowdSec's
challenge, not CrowdSec. `impossible` is a hard reject, a rule that denies
instead of challenging leaves nothing to solve, and the fingerprint we send is a
clean synthetic object rather than a measurement — operator rules that demand
real signals can still say no. HTTP stayed in the client. The proof is complete;
the admission decision is not ours.

Commit `1361230`, tested end to end against the real `pkg/appsec/challenge` with
a small Go gate: page, PoW, key, submit, cookie, protected page.

## 14. The compiler off-switch: straight pxc ASM (`12-03`)

Chapter 6 ended with the TPU tier compiled by XLA. This one starts from the
opposite question: what if the tensor core ran *our* packets, with no XLA in the
loop? Not because the compiler is slow at run time — it is not — but because
every new kernel costs a 25-second compile and a 28 MB template, and because a
program you can write byte by byte is a program you can check.

The target is Pufferfish, the tensor core in libtpu 0.0.54. The wheel is
448 MB with its `.symtab` intact, so the encoders, the formatters, the generated
protobuf descriptors and the PJRT plugin are all reachable. `pfisa_extract.py`
and `pfdesc.py` pull out the per-slot `EncodeImpl` addresses, the case-number →
opcode tables, and the `FileDescriptorProto` closure: a 51-byte bundle, twelve
VLIW slots, ten bundles to a 512-byte HBM chunk. `ISA_PXC.md` is the recovered
reference.

The loader half came first (`ed38a11`): real 51-byte bundles with the real check
byte, the bit-packed HBM image, the `TensorCoreProgram` wire form, and a
patcher that replaces only field 12 of a serialized `TPUExecutableProto`.
`hashx_pjrt --load` then deserializes and runs it — no compile. One XLA compile
is still required to produce the template, because the sequencer program, the
channel program and the memory-segment table are not ours to author yet. That is
the honest boundary of "without the compiler": the compiler runs once, then
never again for that shape.

The HashX kernel was the hard part, and the handoff that night said it was
blocked: the pxc destination field is five bits, so the vector file is 32
registers, and the straightforward lowering had a live-set peak of **88**. The
next day's work went at that number from two directions found in the
descriptors, not in a scalar rewrite:

- **`VectorY` immediates.** The vector ALU selects its y operand from an enum;
  `VECTOR_Y_IMM1_IMM0` makes y the 32-bit `(imm1 << 16) | imm0`. Every HashX
  constant — SipHash keys, `0xee`/`0xdd`, sign-extended add/xor immediates, and
  the shift amounts — became an operand instead of a register. About twenty
  long-lived constant registers disappeared.
- **In-place predicated replay.** The old branch lowering kept a 16-register
  snapshot and ran the body a second time on a copy, so 32 registers were state
  alone. The body now replays in place with each write predicated per lane:
  `dst = take ? new : dst`. Lanes that did not branch keep their pass-1 value.

That took the peak to exactly 32. `pf_alloc.rewrite` renames the program into
0..31 and the simulator still matches `hashx.c` bit for bit, before and after
the rewrite: 413,631 bundles, a 6.7 MB `TensorCoreProgram`. `pf_build.py` writes
it and refuses to unless the wire path and libtpu's own slot encoders produce
byte-identical HBM images.

The cross-check earned its keep immediately. It caught two bugs that would have
produced a kernel which encoded cleanly and did nothing:

- the operand array is **proto field order** — `vx, y_src, dest, y_src_vreg` —
  not the `dest, vx, vy` the first handoff assumed, so the old "verified anchor"
  was writing the wrong registers;
- a generated message defaults `predication` to `PREDICATION_ALWAYS`; a zeroed
  message emits `PREG0_IS_1`, and every instruction silently waits on a
  predicate that is never set.

Where it stands: the host-side path is complete and tested — 10 checks in
`test_hashx_pf.py`, 21 in `test_pf_loader.py`, no silicon touched. What remains
is the first load of a patched template on Colab, and the silicon semantics the
simulator cannot prove: that `veq` really writes a mask (`vmdest`) and not a
vector register, that the immediate broadcast is per lane, and that multi-slot
bundles do not hazard. The schedule is also correctness-first: 413k bundles is
an unrolled program, and packing adjacent slots only buys 1.17x on a dependency
chain. The fast version is the scalar core the first handoff recommended — 32
scalar registers, a hardware `smul.u32`, and real predicated branches instead of
a two-pass replay.

## 15. The fourth gate, and the chip that runs the other three (`12-05`)

mCaptcha is the first wall here whose work is not a leading-zero test. The
instance hands the client `{string, difficulty_factor, salt}` from
`POST /api/v1/pow/config`; the hash is
`sha256(salt || u64_le(len(string)) || string || decimal(nonce))`, and the first
16 bytes are a big-endian u128 *score*. The proof is valid when
`score >= u128_max - u128_max / difficulty_factor`, and the submitted `result`
is the decimal score itself. The factor is a rate, not a bit count: 5000 means
about one hash in five thousand.

Two details make it different from every tier before it. The length prefix is
there because the Rust crate hashes a bincode-serialized `String`, not the bare
bytes — a reimplementation that concatenates `salt || string || nonce` produces
proofs the server rejects. And the nonce must be canonical decimal, not
zero-padded: the server receives the nonce as a JSON integer and hashes
`nonce.to_string()`, so the padding trick that is legal for Anubis and CrowdSec
is not legal here. The canonical band (`10^(w-1) .. 10^w-1`) gives hardware a
fixed width without a leading zero.

The C core and Python library went in together: `anubis_mcaptcha_pow/verify`,
`MCaptchaChallenge`, `MCaptchaSolution`, and `MCaptchaClient`, which walks
config → solve → verify and returns the one-use token the host page puts in
`m-captcha-response`. The golden vectors came from `mcaptcha_pow_sha256` 0.5.0
and were re-checked through `libmcaptcha` 0.2.4's own `is_valid_proof`, so the
byte layout is pinned by the two crates the mCaptcha server actually runs, not
by our reading of the spec. The honest boundary is the same as chapter 13:
this solves the client-side proof; `/api/v1/pow/siteverify` needs the site's
secret and is not ours.

Then the hardware half. `hwfarm` had been a SHA-256 farm with one nonce encoding;
mCaptcha, CrowdSec and go-away turned it into four protocols on identical cores,
selected by a 2-bit `mode` in the job. The job grew from 896 to 1024 bits to
carry the mode and mCaptcha's 128-bit target; the result grew by two bits so a
returned hit says which rule it satisfied. The lane keeps a radix-10 and a
radix-36 packed-digit counter, a binary counter for go-away's raw little-endian
nonce, and a hit-test mux between nibbles, bits and the u128 comparison.

The bug that would have shipped: base36 digits are 0..35, so they need **six**
bits each, not a nibble. The first counter packed them four bits wide and would
have truncated every digit above 15; the fix is five 6-bit digits (36^5−1 =
60,466,175, enough for the AppSec gate's 18/20/22-bit levels). Decimal stays
eight 4-bit digits. Anubis and CrowdSec hash the nonce string as submitted, so
their padding is legal; mCaptcha's canonical band is the one path that must not
pad.

Receipts: Icarus 1×1 and 4×2 pass all seven protocol jobs; Verilator 4×2 and
64×2 pass 67 mixed-mode jobs in 8,512 cycles. The 1024-core × 4-lane figure is
still a synthesis target — 262,144 pipeline stages is not a simulation problem
this host builds.

The same server answered the hxfarm question the README had left open: the
512-core configuration did not build on a 16 GB host because a single
Verilator-generated translation unit ran `cc1plus` out of memory, not because
the RTL was wrong. On a 62 GB / 56-thread box, with `VJOBS=8 VSPLIT=8000`, the
512-core build takes 15m35s and the run passes **512/512 challenges in 323,137
cycles**, comparing all 32 bytes of every tag against `src/hashx/hashx.c`. The
Icarus and Verilator 4×9 runs agree to three clocks at 305,861 cycles, so
neither harness is fudging the clock. 512 cores is still ten to twelve FPGAs or one die; what
changed is that the largest configuration is now a measured simulation rather
than a parameter nobody had built.

Commit `5bcc839`.

## 16. The wall, measured (`12-09` → `12-10`)

Twenty-one configurations had landed inside 7% of each other, so the question
was no longer "which knob" but "is 2.75 GH/s this kernel's ceiling or the card's".
Both can be answered from the checked-in SASS, so no GPU was needed to ask.

`nvidiaT4_sha256_opt.sass` is 2,872 instructions for two nonces: **86.6% of them
are ALU-pipe** (`SHF` 1,229, `LOP3` 684, `IADD3` 494). The whitepaper's page 12
explains why that is the whole story — each processing block has 16 INT32 lanes,
so a warp-wide integer instruction occupies the ALU for two clocks. 1,237 ALU
instructions per hash × 2 clocks = 2,474 cycles per warp-hash, which models
2.98 GH/s at 1.44 GHz. The kernel measures 2.75. It was already 92% of the
roofline; the plateau was not a tuning failure.

That leaves exactly one lever: move work off the ALU. The README had already
declared it dead — "`ptxas` canonicalises `mad.lo.u32 d, a, 1, b` back to
`IADD3`, byte-identical SASS" — and that sentence is true of the literal `1`
and false of the kernel. With `%one` read from a kernel parameter ptxas cannot
fold anything: 993 `IMAD`, 287 fewer `IADD3`, 3,296 instructions against 2,816.
The round constants were the missing half (`add.u32 %t1, %t1, 0xK` had been
hard-coded past the add helper), which moved the prediction from 1.13x to 1.20x.

Measured on a Colab T4: **2.82 GH/s against 2.68**, or +5.2% at ILP 1, +3.7% at
ILP 2, +1.1% at ILP 4. `imad=1` is at or above `imad=0` in 9 of 9 rows. So the
direction held and the magnitude did not — the roofline was wrong by 4x. The
table says why: `imad=1` (1,030 ALU/hash) and `imad=2` (1,094) measure the same
1.918 vs 1.916 MH/s/MHz, so the lanes stop binding after the first ~287 adds
move; ~2,306 cycles per warp-hash is ~1.4 cycles per instruction, which is
latency and issue, not lanes. The model counted instructions per pipe with no
cost term for an `IMAD` and no latency term, and a 3-input `IADD3` had been doing
two adds in one slot all along.

Then the ISA hunt, because "the pipes are balanced" is not the same as "there is
nothing left". `nvdisasm` does not carry plaintext mnemonics (`IMAD`, `LOP3`,
`IADD3` are all absent from the binary), but it decodes raw instruction streams,
which is enough to locate the opcode: flipping the low 9 bits of an `IMAD.MOV`
template from `0x024` to `0x019` yields `SHF.L.S64`, so bits 0-8 are the opcode
and a unit field above them must agree — which is why brute-forcing all 512
values decodes nothing. Compiling `wmma` for sm_75 enumerates the exotic part
instead: `IMMA.8816.S8.S8`, `IMMA.8832.S4.S4`, `BMMA.88128.XOR.POPC`,
`LDSM.16.M88.4`, `MOVM.16.MT88`. All matrix units. `dp4a` emits **no** `IDP` on
sm_75 — Turing dropped the integer-dot pipe Pascal had. PTX ISA 9.5 contains no
`sha256`, `sha1` or `aes` at all.

Hashcat's source settles the last question. It uses `bitselect` for Ch and Maj
(one op), `hc_add3` for the 3-input adds, rotates the register names at the call
site so a round needs no moves, and keeps K as literals. This kernel already
does all four. What hashcat has that a proof-of-work cannot is
`SHA256_STEP_REV`: it inverts the tail of the hash from the **known target
digest** so the comparison happens at an intermediate state. A PoW has a
property (N leading zero bits), not a target value, so there is nothing to
invert from. That, plus per-hash setup, is the 10-12% that looked like a
scheduling gap.

The same census on HashX finds the opposite kernel: 3,064 instructions,
**1,495 ALU / 1,473 FMA** — a 50/50 split, both pipes at ~97%, issue-bound at
3,064 cycles. 48% of it is 64-bit multiply machinery, and no GPU has a 64-bit
multiplier, so that cannot shrink either. It measures 58-75% of its roofline
(1.512 GH/s, clock-dependent) which means its headroom is latency, and its lever
is ILP — one nonce per thread, no `--ilp` option, not built yet.

What the wall means concretely: 1,237 ALU instructions × 2 clocks is 3.29 GH/s
at the T4's 1.59 GHz maximum, and the kernel measures 2.75. Nothing in the
instruction set removes those instructions, because the algorithm is rotations,
3-input booleans and 3-input adds, and each already has a one-instruction
primitive. The remaining levers are not ISA: ~3% from baking the challenge into
the kernel, ~0.5% from launch amortisation, HashX ILP, and more lanes — which is
Blackwell, where the `IMAD` variant inverts to a 19% loss and this chapter's
optimisation becomes a capability check rather than a win.

Three things in this chapter are unproven and stay labelled as such: the +5.2%
is one unpinned session and the interleaved confirmation (`AB_ROUNDS`) was never
run; the "1.20x" prediction above was wrong and is kept as the wrong number; and
the exhaustive opcode enumeration was started and abandoned, so the claim is
"the reachable ISA has nothing", not "every opcode has been listed".

## Altcha learns the other two hashes (2026-12-10)

Altcha arrived as SHA-256 only, and the port said so in every error message:
`SHA-384`/`SHA-512` raised `UnsupportedAlgorithm` rather than being solved
wrong. But the widget's `sha` algorithm has all three, and a server is free to
issue any of them; a challenge the engine cannot parse is the same as a wall.

The CPU side was the honest part of the work. SHA-512 is SHA-256's construction
with 64-bit words, an 80-round schedule and a 128-byte block, and SHA-384 is the
same compression with its own IV and a 48-byte cut. The one rule that is easy
to get wrong is the chaining: each `cost` round hashes the previous digest **in
full**, so a SHA-512 `cost=10` is nine 64-byte hashes and then a truncation to
`keyLength`, not ten 32-byte ones. The first attempt wrote the 128-bit length
field low-half-first; empty messages passed (all zeroes) and every real message
failed, which is exactly how a padding bug hides. The fix is one line, and the
golden vectors from `altcha` 3.8.0 plus hashlib across the block/padding edges
keep it honest.

The GPU side was the interesting part. SHA-512 has no 64-bit rotate in PTX, so
every `rotr` is shift/shift/or — three instructions, twelve per round where
SHA-256 needs `shf.r.wrap` once. The kernel therefore does not chase the
SHA-256 kernels' instruction budget: one thread per counter, the `cost` rounds
as a serial chain, the message and the 80-word schedule in local memory and
only A..H in registers. Counters are the parallelism, `cost` only lengthens a
thread. It is generated (`gen_altcha_ptx.py`) because 64-bit rotates and eighty
constants are mechanical, and it is checked in `ptxsim` against hashlib for
both algorithms, ten base lengths, three costs, both an even-byte and an
odd-nibble prefix, and a no-match range — 180 checks before a GPU sees it.

The rule that keeps a GPU kernel from lying is the one already in AGENTS.md:
every hit is re-derived on the CPU before it is accepted, and a disagreement
falls back to the CPU search. The kernel is allowed to be fast; it is not
allowed to be trusted.

The T4 was unkind twice, and both are worth writing down because the offline
tests were green through both. First a register was used without being
declared; `ptxsim` grew registers on write, `ptxas` did not, and the module
failed to load. Then the round constants: `cvta.const` produced a *generic*
address and `ld.const` wants the const-space one, so all 80 constants read as
zero and every digest was wrong while the simulator reproduced the bug
faithfully. The tell was that simulating with `K = 0` matched the hardware
digest bit for bit. After the fix a T4 measures 94M counters/s at cost 1 and
~100M compressions/s at cost 10 (`results/altcha-sha512-t4-2026-12-10.json`),
and the kernel dumps `K[0..3]` so the self-test fails loudly next time.

## What it is now

- A TPU tensor-core path that authors Pufferfish packets directly: no XLA at
  run time, a 32-register HashX kernel, and a recovered ISA reference
  (`ISA_PXC.md`) to go with it.
- One `.so`, nine Anubis tiers (`fast`, `slow`, `sha256`, `argon2id`, `hashx`,
  `meatrider`, `tensor`, `tensor-v`, `metarefresh`), five backends plus a CPU
  fallback, a gate in one C file, and a browser path that needs no native code.
- Three other vendors' challenges: CrowdSec's AppSec gate (per-epoch key
  recovered from its obfuscated module by an embedded QuickJS), go-away's
  `js-pow-sha256`, and mCaptcha's 128-bit score. The same `.so` solves the PoW;
  the admission decision stays on their servers.
- 490 commits in twenty-five days at the time of writing, every number in
  `SPEED.md` reproducible from a command printed next to it, and a
  `HALL_OF_SHAME.md` for the ones that were wrong — including this project's
  own.
- A hardware half that now covers four protocols per SHA-256 core, with the
  512-core HashX configuration verified in simulation at 512/512 challenges.
- Started as a binary in a pirate tool. Ended as a published library that says
  exactly where the money goes.

## Read it yourself

```bash
git log --oneline --reverse | head -20     # the first day
git log --stat --reverse | less            # every change, with file counts
git log --date=short --pretty="%ad %s" | awk '{print $1}' | uniq -c   # the days
grep -n "Argon2id on a TPU" SPEED.md       # the claim that came true
grep -n "Argon2id on CUDA" SPEED.md        # the one that did not
git show e10e626 --stat                    # what "all the source" looked like
```
