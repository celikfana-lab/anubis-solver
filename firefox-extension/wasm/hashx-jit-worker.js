// wasm/hashx-jit-worker.js — compile this challenge's HashX program and search.
//
// A HashX program is fixed for a whole challenge, so the interpreter's dispatch
// per nonce is avoidable. hashx_jit.mjs derives the program from the challenge
// bytes and emits a wasm module with that program baked in; this worker drives
// it. The same worker also emits the WebGPU shader for the GPU path
// (webgpu/hashx-wgsl.mjs), so the page never has to load an ES module itself.
//
// A classic worker that dynamic-imports the two ES modules. Dynamic import in a
// worker is the supported path in a WebExtension content-script context (and
// does not depend on the `type: "module"` Worker option); if it cannot start,
// content.js falls back to the interpreter in wasm/pow-worker.js, which always
// works.
//
// Messages in:
//   {kind:"prepare", challengeHex}
//   {kind:"solve", challengeHex, difficulty}
//   {kind:"digest", challengeHex, nonce}
// Messages out:
//   {kind:"prepared", ok:true, ninstr, wgsl, checks:[{nonce,digest}], compileMs}
//   {kind:"solved", ok:true, nonce, response, elapsedMs, hashes, rate}
//   {kind:"progress", hashes, ms, rate}
//   {kind:"digest", ok:true, nonce, response}
//   anything else: {kind, ok:false, error}

const WINDOW = 1 << 18;          // nonces per wasm call; ~50-100 ms of work
const CHECK_NONCES = [0, 1, 2, 3, 0xdeadbeef, 0x7fffffff];

const built = new Map();         // challengeHex -> { instance, wgsl }
let resultKind = "solved";
let MOD = null;

async function loadModules() {
  if (MOD) return MOD;
  const jit = await import("./hashx_jit.mjs");
  const wgsl = await import("../webgpu/hashx-wgsl.mjs");
  MOD = { deriveProgram: jit.deriveProgram, buildModule: jit.buildModule,
          buildHashxWgsl: wgsl.buildHashxWgsl };
  return MOD;
}

const bytesOf = (hex) => new Uint8Array(
  (hex.match(/.{2}/g) ?? []).map((b) => parseInt(b, 16)),
);
const hexOf = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");

/** Built module for one challenge, cached: prepare and solve share it. */
async function build(challengeHex) {
  let slot = built.get(challengeHex);
  if (slot) return slot;
  const { deriveProgram, buildModule, buildHashxWgsl } = await loadModules();
  const challenge = bytesOf(challengeHex);
  const { registerKey, program } = deriveProgram(challenge);
  const started = performance.now();
  const module = new WebAssembly.Module(buildModule(challenge));
  const instance = new WebAssembly.Instance(module, {}).exports;
  const wgsl = buildHashxWgsl(registerKey, program);
  slot = { instance, wgsl, ninstr: program.length, compileMs: performance.now() - started };
  built.set(challengeHex, slot);
  return slot;
}

/** Digest of one nonce: hash() writes the 32 bytes at result_hash_ptr() (0). */
function digestOf(instance, nonce) {
  instance.hash(BigInt(nonce >>> 0));
  return hexOf(new Uint8Array(instance.memory.buffer, 0, instance.result_hash_size()));
}

async function prepare(challengeHex) {
  const slot = await build(challengeHex);
  const checks = CHECK_NONCES.map((nonce) => ({ nonce, digest: digestOf(slot.instance, nonce) }));
  // One no-hit window, so the page can compare the GPU's measured rate with
  // this one and keep the faster engine (SwiftShader "passes" but is slower).
  const n = 1 << 18;
  const t0 = performance.now();
  slot.instance.solve(0n, 255n, BigInt(n));
  slot.rate = n / Math.max((performance.now() - t0) / 1000, 1e-6);
  return { wgsl: slot.wgsl, ninstr: slot.ninstr, compileMs: slot.compileMs, checks, rate: slot.rate };
}

async function solve(challengeHex, difficulty, id) {
  const slot = await build(challengeHex);
  const instance = slot.instance;
  const diff = BigInt(difficulty >>> 0);
  const step = BigInt(WINDOW);
  const started = performance.now();
  let base = 0n;
  const limit = 0x100000000n;
  for (;;) {
    const count = base + step > limit ? limit - base : step;
    const hit = Number(instance.solve(base, diff, count));
    const done = base + count;
    const ms = performance.now() - started;
    const rate = Number(done) / Math.max(ms / 1000, 1e-9);
    if (hit >= 0) {
      // solve() stops at the hit, so count the nonces actually tested, not the
      // whole window; otherwise the reported rate is inflated by the window.
      const hashed = BigInt(hit) + 1n;
      // performance.now() can return the same value before and after a solve
      // that stops after a handful of nonces; use the measured window rate
      // instead of dividing by a zero.
      const rateHit = ms > 0.5
        ? Number(hashed) / (ms / 1000)
        : (slot.rate || Number(hashed) * 1000);
      return {
        nonce: hit,
        response: digestOf(instance, hit),
        elapsedMs: ms,
        hashes: Number(hashed),
        rate: rateHit,
      };
    }
    // Yield so the page can repaint and a newer message can arrive.
    globalThis.postMessage({ kind: "progress", id, hashes: Number(done), ms, rate });
    base = done;
    if (base >= limit) throw new Error("nonce space exhausted");
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

self.onmessage = async (event) => {
  const { kind, challengeHex, difficulty, nonce, id } = event.data ?? {};
  resultKind = kind === "prepare" ? "prepared" : kind === "digest" ? "digest" : "solved";
  try {
    if (kind === "prepare") {
      const result = await prepare(challengeHex);
      self.postMessage({ kind: "prepared", ok: true, id, ...result });
      return;
    }
    if (kind === "digest") {
      const { instance } = await build(challengeHex);
      const got = nonce >>> 0;
      self.postMessage({ kind: "digest", ok: true, id, nonce: got,
                         response: digestOf(instance, got) });
      return;
    }
    const result = await solve(challengeHex, difficulty, id);
    self.postMessage({ kind: "solved", ok: true, id, ...result });
  } catch (err) {
    self.postMessage({ kind: resultKind, ok: false, id, error: String(err) });
  }
};
