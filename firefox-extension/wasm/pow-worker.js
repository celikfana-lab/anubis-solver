// wasm/pow-worker.js — solve an Anubis challenge with this repository's kernels.
//
// Runs in a Worker so a multi-second `anubis_work` cannot freeze the page. The
// module ABI is the one Anubis's own modules use (see wasm/sha256_pow.c):
//
//   data_ptr(), set_data_length(n)
//   result_hash_ptr(), result_hash_size()
//   anubis_work(difficulty, nonce, iterand) -> nonce
//
// so one driver serves sha256 (scalar and 4-wide), argon2id and the hashx
// interpreter. The hashx JIT has its own worker (hashx-jit-worker.js),
// because it emits a wasm module per challenge instead of loading one.
//
// Messages in:
//   {kind:"calibrate", wasmUrl, algorithm, challengeHex, difficulty}
//   {kind:"solve",     wasmUrl, algorithm, challengeHex, difficulty}
//   {kind:"digest",    wasmUrl, algorithm, challengeHex, nonce}
// Messages out:
//   {kind:"calibrated", ok, rate, ms, digest, nonce}
//   {kind:"solved", ok, nonce, response, elapsedMs, algorithm}
//   {kind:"digest", ok, nonce, response}
//   anything else: {kind, ok:false, error}

const instances = new Map(); // wasmUrl -> { ex, challengeHex }
let resultKind = "solved";

async function load(wasmUrl) {
  let slot = instances.get(wasmUrl);
  if (slot) return slot;
  const bytes = await (await fetch(wasmUrl)).arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, {
    anubis: { anubis_update_nonce: () => {} },
  });
  slot = { ex: instance.exports, challengeHex: null };
  instances.set(wasmUrl, slot);
  return slot;
}

function setChallenge(slot, challengeHex) {
  if (slot.challengeHex === challengeHex) return;
  const bytes = new Uint8Array(
    (challengeHex.match(/.{2}/g) ?? []).map((b) => parseInt(b, 16)),
  );
  new Uint8Array(slot.ex.memory.buffer).set(bytes, slot.ex.data_ptr());
  slot.ex.set_data_length(bytes.length);
  slot.challengeHex = challengeHex;
}

function digestHex(ex) {
  const digest = new Uint8Array(ex.memory.buffer, ex.result_hash_ptr(), ex.result_hash_size());
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function solveWith(wasmUrl, challengeHex, difficulty) {
  const slot = await load(wasmUrl);
  setChallenge(slot, challengeHex);
  const started = performance.now();
  const nonce = slot.ex.anubis_work(difficulty, 0, 1) >>> 0;
  const elapsedMs = performance.now() - started;
  return { nonce, response: digestHex(slot.ex), elapsedMs };
}

/** One hash at a fixed nonce, for the GPU's known-answer checks. */
async function digestAt(wasmUrl, challengeHex, nonce) {
  const slot = await load(wasmUrl);
  setChallenge(slot, challengeHex);
  // difficulty 0 qualifies on the first hash, so anubis_work returns the nonce
  // it was given and leaves that nonce's digest in result_hash_ptr().
  const got = slot.ex.anubis_work(0, nonce >>> 0, 1) >>> 0;
  return { nonce: got, response: digestHex(slot.ex) };
}

self.onmessage = async (event) => {
  const { kind, wasmUrl, algorithm, challengeHex, difficulty, id } = event.data ?? {};
  resultKind = kind === "calibrate" ? "calibrated" : kind === "digest" ? "digest" : "solved";
  try {
    if (kind === "digest") {
      const result = await digestAt(wasmUrl, challengeHex, event.data.nonce);
      self.postMessage({ kind: "digest", ok: true, id, algorithm, ...result });
      return;
    }
    const result = await solveWith(wasmUrl, challengeHex, difficulty);
    if (kind === "calibrate") {
      self.postMessage({
        kind: "calibrated",
        ok: true,
        id,
        rate: (2 ** difficulty) / Math.max(result.elapsedMs / 1000, 1e-6),
        ms: result.elapsedMs,
        digest: result.response,
        nonce: result.nonce,
        algorithm,
      });
    } else {
      self.postMessage({ kind: "solved", ok: true, id, algorithm, ...result });
    }
  } catch (err) {
    self.postMessage({ kind: resultKind, ok: false, id, error: String(err) });
  }
};
