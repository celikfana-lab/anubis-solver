// gpu-solver.js — the Anubis sha256 challenge on WebGPU, for the extension.
//
// This is the WebGPU side of content.js: probe once, self-check against a
// reference implementation, then scan nonces in batches and re-derive every
// hit with WebCrypto before it is sent anywhere. The shader is
// webgpu/sha256.wgsl, the same module the webgpu/ page measures; the layout of
// the message and the nonce byte order are the ones the C core and the wasm
// kernels use:
//
//   message  = challenge bytes || 4-byte nonce
//   order    = little-endian if the challenge's last byte is >= 0x80, else big
//   hit      = the digest has `difficulty` leading zero bits
//   response = the 32 digest bytes as hex (what pass-challenge wants)
//
// Loaded as a classic content script before content.js, so it only publishes
// one global. The pure helpers are exported for node when it is run there
// (test-webgpu.js checks the nonce placement against node's crypto).
(function (root) {
  "use strict";

  const LANES = 4;            // nonces per invocation, must match the shader
  const THREADS = 64;         // @workgroup_size
  const N_PER_GROUP = LANES * THREADS;
  const RESULTS_U32 = 76;     // 4 header + 8 nonces + 64 hash words
  const DEFAULT_CHUNK = 1 << 22;

  const bytes = (h) => new Uint8Array((h.match(/../g) ?? []).map((x) => parseInt(x, 16)));
  const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");

  /**
   * Padded message words for a challenge, with the four nonce bytes left zero,
   * plus the shifts and masks the shader uses to drop the nonce in. Same math
   * as webgpu/sha256.html and wasm/sha256_pow.c, both nonce byte orders.
   */
  function template(challengeHex) {
    const ch = bytes(challengeHex);
    if (!ch.length) throw new Error("empty challenge");
    const len = ch.length;
    const total = len + 4;
    const blocks = Math.ceil((total + 9) / 64);
    const msg = new Uint8Array(blocks * 64);
    msg.set(ch, 0);
    msg[len + 4] = 0x80;
    const bits = BigInt(total) * 8n;
    for (let i = 0; i < 8; i++) msg[blocks * 64 - 1 - i] = Number((bits >> BigInt(8 * i)) & 255n);

    const words = new Uint32Array(blocks * 16);
    for (let i = 0; i < words.length; i++) {
      words[i] = ((msg[4 * i] << 24) | (msg[4 * i + 1] << 16) | (msg[4 * i + 2] << 8) | msg[4 * i + 3]) >>> 0;
    }

    const r = len & 3;
    const wpA = len >>> 2;
    let wpB = 0xffffffff, keepA = 0, shiftA = 0, keepB = 0, shiftB = 0;
    if (r > 0) {
      const b = 4 - r;
      keepA = (0xffffffff << (8 * b)) >>> 0;
      shiftA = 8 * r;
      wpB = wpA + 1;
      keepB = (1 << (8 * r)) - 1;
      shiftB = 8 * b;
    }
    const swap = ch[len - 1] >= 0x80 ? 1 : 0;
    return { challengeHex, len, blocks, words, wpA, wpB, keepA, shiftA, keepB, shiftB, swap };
  }

  /** Digest words -> hex, big-endian (SHA-256 state words in order). */
  const digestHex = (w) => Array.from(w, (x) => (x >>> 0).toString(16).padStart(8, "0")).join("");

  /** The message the shader hashes, for checking it against WebCrypto. */
  function message(challengeHex, nonce) {
    const ch = bytes(challengeHex);
    const n = (nonce >>> 0);
    const le = ch[ch.length - 1] >= 0x80;
    const out = new Uint8Array(ch.length + 4);
    out.set(ch, 0);
    const b = le ? [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]
                 : [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
    out.set(b, ch.length);
    return out;
  }

  async function referenceDigest(challengeHex, nonce) {
    const d = await crypto.subtle.digest("SHA-256", message(challengeHex, nonce));
    return new Uint8Array(d);
  }

  function hitsFrom(u32) {
    const total = u32[0];
    const hits = [];
    for (let s = 0; s < Math.min(8, total); s++) {
      hits.push({ nonce: u32[4 + s], words: Array.from(u32.slice(12 + s * 8, 12 + s * 8 + 8)) });
    }
    return { total, hits };
  }

  // ---- device ---------------------------------------------------------

  let device = null, pipeline = null, bind = null;
  let paramsBuf, resultsBuf, msgBuf, readBuf, limits = null, adapterInfo = "";

  async function probe(opts) {
    const want = (opts && opts.checks) || 4;
    if (!root.navigator?.gpu) return { ok: false, why: "navigator.gpu is missing" };
    let adapter;
    try {
      adapter = await root.navigator.gpu.requestAdapter({ powerPreference: "high-performance" });
    } catch (e) {
      return { ok: false, why: `requestAdapter threw: ${e}` };
    }
    if (!adapter) return { ok: false, why: "no adapter" };
    const info = adapter.info ?? {};
    adapterInfo = [info.vendor, info.architecture, info.description || info.device].filter(Boolean).join(" · ") || "gpu";

    try {
      device = await adapter.requestDevice();
    } catch (e) {
      return { ok: false, why: `requestDevice threw: ${e}` };
    }
    device.addEventListener("uncapturederror", (e) => console.warn("[anubis-gpu]", e.error?.message));
    limits = {
      maxComputeWorkgroupsPerDimension: device.limits.maxComputeWorkgroupsPerDimension,
      maxStorageBufferBindingSize: device.limits.maxStorageBufferBindingSize,
      maxPerDispatch: Math.min(device.limits.maxComputeWorkgroupsPerDimension * N_PER_GROUP, 1 << 26),
    };

    // The shader has to compile here; SwiftShader and some drivers reject it.
    const code = await (await fetch(chromeUrl("webgpu/sha256.wgsl"))).text();
    const module = device.createShaderModule({ code, label: "anubis-sha256" });
    const ci = module.getCompilationInfo ? await module.getCompilationInfo() : { messages: [] };
    const errs = (ci.messages ?? []).filter((m) => m.type === "error");
    if (errs.length) return { ok: false, why: `shader: ${errs[0].message}` };

    try {
      pipeline = device.createComputePipeline({ layout: "auto", compute: { module, entryPoint: "main" } });
      paramsBuf = device.createBuffer({ size: 48, usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST });
      resultsBuf = device.createBuffer({ size: RESULTS_U32 * 4, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC | GPUBufferUsage.COPY_DST });
      msgBuf = device.createBuffer({ size: 4096, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST });
      readBuf = device.createBuffer({ size: RESULTS_U32 * 4, usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST });
      bind = device.createBindGroup({
        layout: pipeline.getBindGroupLayout(0),
        entries: [
          { binding: 0, resource: { buffer: paramsBuf } },
          { binding: 1, resource: { buffer: resultsBuf } },
          { binding: 2, resource: { buffer: msgBuf } },
        ],
      });
    } catch (e) {
      return { ok: false, why: `pipeline: ${e}` };
    }

    // Known-answer test against WebCrypto: both byte orders, nonzero nonces.
    // A backend that miscompiles the shader returns wrong digests, not slow
    // ones, so nothing is dispatched before this passes.
    const chal = "6a1f8c2e4d0b9a7f3c5e2d1b0a9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d";
    const chalLe = chal.slice(0, -2) + "fd";
    const checks = [[chal, 1], [chal, 0xdeadbeef], [chalLe, 1], [chalLe, 0xdeadbeef]].slice(0, want);
    let bad = 0;
    try {
      for (const [c, nonce] of checks) {
        const tpl = template(c);
        const { u32 } = await dispatch(tpl, nonce, 4, 0);
        const hit = hitsFrom(u32).hits.find((h) => h.nonce === (nonce >>> 0));
        const mine = hit ? digestHex(hit.words) : "(missing)";
        const theirs = hex(await referenceDigest(c, nonce));
        if (mine !== theirs) bad++;
      }
    } catch (e) {
      return { ok: false, why: `self-check threw: ${e}` };
    }
    if (bad) return { ok: false, why: `${bad}/${checks.length} digests differ from WebCrypto` };
    return { ok: true, adapter: adapterInfo, limits, why: `${checks.length} known answers match` };
  }

  async function dispatch(tpl, base, count, difficulty) {
    device.queue.writeBuffer(msgBuf, 0, tpl.words);
    device.queue.writeBuffer(paramsBuf, 0, new Uint32Array([
      base >>> 0, count >>> 0, difficulty >>> 0, tpl.blocks,
      tpl.wpA, tpl.wpB, tpl.keepA, tpl.shiftA, tpl.keepB, tpl.shiftB, tpl.swap, 0,
    ]));
    device.queue.writeBuffer(resultsBuf, 0, new Uint32Array(RESULTS_U32));
    const groups = Math.ceil(count / N_PER_GROUP);
    const t0 = performance.now();
    const enc = device.createCommandEncoder();
    const pass = enc.beginComputePass();
    pass.setPipeline(pipeline);
    pass.setBindGroup(0, bind);
    pass.dispatchWorkgroups(groups);
    pass.end();
    enc.copyBufferToBuffer(resultsBuf, 0, readBuf, 0, RESULTS_U32 * 4);
    device.queue.submit([enc.finish()]);
    await device.queue.onSubmittedWorkDone();
    const ms = performance.now() - t0;
    await readBuf.mapAsync(GPUMapMode.READ);
    const u32 = new Uint32Array(readBuf.getMappedRange()).slice(0);
    readBuf.unmap();
    return { u32, ms, groups };
  }

  /**
   * Scan nonces from 0 until one qualifies. Calls onProgress({nonces, ms,
   * rate, pct}) after every chunk. Returns {ok, nonce, response, elapsedMs,
   * nonces, rate} or {ok:false, error}.
   */
  async function solve(challengeHex, difficulty, onProgress) {
    if (!pipeline) return { ok: false, error: "probe() was not called or failed" };
    const tpl = template(challengeHex);
    const chunk = Math.min(DEFAULT_CHUNK, limits.maxPerDispatch);
    const t0 = performance.now();
    let base = 0, rate = 0;

    for (;;) {
      const n = Math.min(chunk, 0xffffffff - base);
      const { u32, ms } = await dispatch(tpl, base, n, difficulty);
      const got = hitsFrom(u32);
      const done = base + n;
      const chunkRate = n / Math.max(ms, 1) * 1000;
      rate = rate ? rate * 0.7 + chunkRate * 0.3 : chunkRate;

      if (got.total > 0) {
        // Never trust the GPU: re-derive every hit with WebCrypto.
        for (const h of got.hits) {
          const ref = await referenceDigest(challengeHex, h.nonce);
          if (digestHex(h.words) === hex(ref)) {
            if (onProgress) onProgress({ nonces: done, ms, rate, pct: 100 });
            return { ok: true, nonce: h.nonce, response: hex(ref), elapsedMs: performance.now() - t0, nonces: done, rate };
          }
        }
      }

      const expectedMs = Math.pow(2, difficulty) / Math.max(rate, 1) * 1000;
      const pct = Math.min(99, (performance.now() - t0) / Math.max(expectedMs, 1) * 100);
      if (onProgress) onProgress({ nonces: done, ms, rate, pct });
      base = done;
      if (base >= 0xffffffff) return { ok: false, error: "nonce space exhausted" };
    }
  }

  function chromeUrl(path) {
    if (root.browser?.runtime?.getURL) return root.browser.runtime.getURL(path);
    return new URL(path, root.location?.href ?? "http://localhost/").toString();
  }

  // ---- HashX on WebGPU -------------------------------------------------
  //
  // hashx.wgsl is compiled per challenge (a HashX program is fixed for the whole
  // challenge), so the worker sends the shader text: webgpu/hashx-wgsl.mjs is
  // the runtime port of tools/gen_hashx_wgsl.py. One invocation per nonce and
  // per-invocation u64s as vec2<u32>. The shader counts leading zero bits and
  // records up to eight hits per dispatch through an atomic.
  //
  // The same rule as everywhere else applies: nothing is dispatched before the
  // GPU reproduces known digests from the HashX JIT (the reference that the C
  // engine and Anubis's module agree with), and every hit is re-derived before
  // it is sent. The Intel gen-12lp Vulkan backend is known to miscompile this
  // shader; that failure is caught here and content.js falls back to the JIT.

  const HX_WORKGROUP = 64;
  const HX_RESULTS_U32 = 76;
  let hx = null;

  function digestWordsLE(words) {
    const out = new Uint8Array(32);
    const dv = new DataView(out.buffer);
    for (let i = 0; i < 4; i++) {
      dv.setUint32(8 * i, words[2 * i] >>> 0, true);
      dv.setUint32(8 * i + 4, words[2 * i + 1] >>> 0, true);
    }
    return out;
  }

  function leadingZeroBits(u8) {
    let bits = 0;
    for (const b of u8) {
      if (b === 0) { bits += 8; continue; }
      bits += Math.clz32(b) - 24;
      break;
    }
    return bits;
  }

  async function dispatchHashx(base, count, difficulty) {
    hx.device.queue.writeBuffer(hx.paramsBuf, 0, new Uint32Array([
      0, difficulty >>> 0, base >>> 0, count >>> 0,
    ]));
    hx.device.queue.writeBuffer(hx.resultsBuf, 0, new Uint32Array(HX_RESULTS_U32));
    const groups = Math.ceil(count / HX_WORKGROUP);
    const t0 = performance.now();
    const enc = hx.device.createCommandEncoder();
    const pass = enc.beginComputePass();
    pass.setPipeline(hx.pipeline);
    pass.setBindGroup(0, hx.bind);
    pass.dispatchWorkgroups(groups);
    pass.end();
    enc.copyBufferToBuffer(hx.resultsBuf, 0, hx.readBuf, 0, HX_RESULTS_U32 * 4);
    hx.device.queue.submit([enc.finish()]);
    await hx.device.queue.onSubmittedWorkDone();
    const ms = performance.now() - t0;
    await hx.readBuf.mapAsync(GPUMapMode.READ);
    const u32 = new Uint32Array(hx.readBuf.getMappedRange()).slice(0);
    hx.readBuf.unmap();
    return { u32, ms };
  }

  /**
   * Compile the challenge's shader and check it against the JIT's digests.
   * checks: [{nonce, digest}] from hashx-jit-worker.js.
   */
  async function probeHashx(wgsl, checks) {
    if (!root.navigator?.gpu) return { ok: false, why: "navigator.gpu is missing" };
    let adapter;
    try {
      adapter = await root.navigator.gpu.requestAdapter({ powerPreference: "high-performance" });
    } catch (e) {
      return { ok: false, why: `requestAdapter threw: ${e}` };
    }
    if (!adapter) return { ok: false, why: "no adapter" };
    const info = adapter.info ?? {};
    const adapterName = [info.vendor, info.architecture, info.description || info.device]
      .filter(Boolean).join(" · ") || "gpu";
    let device;
    try {
      device = await adapter.requestDevice();
    } catch (e) {
      return { ok: false, why: `requestDevice threw: ${e}` };
    }
    device.addEventListener("uncapturederror", (e) => console.warn("[anubis-gpu]", e.error?.message));

    const module = device.createShaderModule({ code: wgsl, label: "anubis-hashx" });
    const ci = module.getCompilationInfo ? await module.getCompilationInfo() : { messages: [] };
    const errs = (ci.messages ?? []).filter((m) => m.type === "error");
    if (errs.length) return { ok: false, why: `shader: ${errs[0].message}` };

    try {
      const pipeline = device.createComputePipeline({ layout: "auto", compute: { module, entryPoint: "main" } });
      const paramsBuf = device.createBuffer({ size: 16, usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST });
      const resultsBuf = device.createBuffer({ size: HX_RESULTS_U32 * 4, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC | GPUBufferUsage.COPY_DST });
      const readBuf = device.createBuffer({ size: HX_RESULTS_U32 * 4, usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST });
      const bind = device.createBindGroup({
        layout: pipeline.getBindGroupLayout(0),
        entries: [
          { binding: 0, resource: { buffer: paramsBuf } },
          { binding: 1, resource: { buffer: resultsBuf } },
        ],
      });
      hx = { device, pipeline, paramsBuf, resultsBuf, readBuf, bind,
             adapter: adapterName,
             limits: { maxPerDispatch: Math.min(device.limits.maxComputeWorkgroupsPerDimension * HX_WORKGROUP, 1 << 22) } };
    } catch (e) {
      return { ok: false, why: `pipeline: ${e}` };
    }

    let bad = 0;
    try {
      for (const c of checks) {
        const { u32 } = await dispatchHashx(c.nonce >>> 0, 1, 0);
        const words = Array.from(u32.slice(12, 20));
        const mine = hex(digestWordsLE(words));
        if (mine !== c.digest) bad++;
      }
    } catch (e) {
      return { ok: false, why: `self-check threw: ${e}` };
    }
    if (bad) return { ok: false, why: `${bad}/${checks.length} digests differ from the HashX JIT` };

    // A short no-hit dispatch gives the rate the progress bar needs. Difficulty
    // 255 is unreachable, so this cannot record a hit.
    let rate = 0;
    try {
      const n = 1 << 17;
      const { ms } = await dispatchHashx(0, n, 255);
      rate = n / Math.max(ms, 1) * 1000;
    } catch (e) {
      return { ok: false, why: `rate probe threw: ${e}` };
    }
    return { ok: true, adapter: adapterName, rate, limits: hx.limits,
             why: `${checks.length} known digests match the HashX JIT` };
  }

  /**
   * Scan nonces from 0. `verify(nonce)` must return the reference digest (hex)
   * from the HashX JIT; a GPU hit is accepted only when the two agree.
   */
  async function solveHashx(difficulty, verify, onProgress) {
    if (!hx) return { ok: false, error: "probeHashx() was not called or failed" };
    const chunk = Math.min(1 << 20, hx.limits.maxPerDispatch);
    const t0 = performance.now();
    let base = 0, rate = 0;

    for (;;) {
      const n = Math.min(chunk, 0x100000000 - base);
      const { u32, ms } = await dispatchHashx(base, n, difficulty);
      const total = u32[0];
      const done = base + n;
      const chunkRate = n / Math.max(ms, 1) * 1000;
      rate = rate ? rate * 0.7 + chunkRate * 0.3 : chunkRate;
      if (total > 0) {
        for (let s = 0; s < Math.min(8, total); s++) {
          const nonce = u32[4 + s];
          const gpuDigest = hex(digestWordsLE(Array.from(u32.slice(12 + s * 8, 20 + s * 8))));
          const reference = await verify(nonce);
          if (reference && reference === gpuDigest) {
            if (onProgress) onProgress({ nonces: done, ms, rate, pct: 100 });
            return { ok: true, nonce, response: reference,
                     elapsedMs: performance.now() - t0, nonces: done, rate };
          }
        }
      }
      const expectedMs = Math.pow(2, difficulty) / Math.max(rate, 1) * 1000;
      const pct = Math.min(99, (performance.now() - t0) / Math.max(expectedMs, 1) * 100);
      if (onProgress) onProgress({ nonces: done, ms, rate, pct });
      base = done;
      if (base >= 0x100000000) return { ok: false, error: "nonce space exhausted" };
    }
  }

  // ---- Argon2id on WebGPU ---------------------------------------------
  //
  // argon2id.wgsl fills the 19 MiB arena with one workgroup of eight invocations
  // per hash; the host derives B0/B1 and turns the last block into the tag
  // (webgpu/argon2id-blake2b.js). The fill is known to be bit-exact on the
  // backends tested here and slower than the wasm module on some of them, so
  // content.js compares the measured per-hash cost and uses the faster path.
  // Every hit is re-derived with the wasm module before it is sent.

  const A2_BLOCKS = 19459;               // 19456 data + address + input + zero
  const A2_BYTES = A2_BLOCKS * 1024;
  const A2_WORDS = 256;
  let a2 = null;

  function argonHost() {
    return root.AnubisArgon2 ?? null;
  }

  async function dispatchArgon2(init, count) {
    a2.device.queue.writeBuffer(a2.initBuf, 0, init);
    a2.device.queue.writeBuffer(a2.paramsBuf, 0, new Uint32Array([0, count, 0, 0]));
    const t0 = performance.now();
    const enc = a2.device.createCommandEncoder();
    const pass = enc.beginComputePass();
    pass.setPipeline(a2.pipeline);
    pass.setBindGroup(0, a2.bind);
    pass.dispatchWorkgroups(count);
    pass.end();
    enc.copyBufferToBuffer(a2.finalBuf, 0, a2.readBuf, 0, count * A2_WORDS * 4);
    a2.device.queue.submit([enc.finish()]);
    await a2.device.queue.onSubmittedWorkDone();
    const ms = performance.now() - t0;
    await a2.readBuf.mapAsync(GPUMapMode.READ);
    const finals = new Uint8Array(a2.readBuf.getMappedRange()).slice(0);
    a2.readBuf.unmap();
    return { finals, ms };
  }

  function argonInit(checks) {
    const A2 = argonHost();
    const init = new Uint32Array(checks.length * 512);
    for (let i = 0; i < checks.length; i++) {
      const { b0, b1 } = A2.initialBlocks(bytes(checks[i].challengeHex), checks[i].nonce >>> 0);
      init.set(new Uint32Array(b0.buffer, b0.byteOffset, 256), i * 512);
      init.set(new Uint32Array(b1.buffer, b1.byteOffset, 256), i * 512 + 256);
    }
    return init;
  }

  function argonTags(finals, count) {
    const A2 = argonHost();
    return Array.from({ length: count }, (_, i) =>
      A2.tagFromFinalBlock(finals.subarray(i * 1024, (i + 1) * 1024), 32));
  }

  /**
   * checks: [{challengeHex, nonce, digest}] tags from wasm/argon2id_pow.wasm.
   * Returns the measured per-hash cost, so the caller can compare it with wasm.
   */
  async function probeArgon2(checks) {
    if (!argonHost()) return { ok: false, why: "the Argon2 host derivation is not loaded" };
    if (!root.navigator?.gpu) return { ok: false, why: "navigator.gpu is missing" };
    let adapter;
    try {
      adapter = await root.navigator.gpu.requestAdapter({ powerPreference: "high-performance" });
    } catch (e) {
      return { ok: false, why: `requestAdapter threw: ${e}` };
    }
    if (!adapter) return { ok: false, why: "no adapter" };
    const info = adapter.info ?? {};
    const adapterName = [info.vendor, info.architecture, info.description || info.device]
      .filter(Boolean).join(" · ") || "gpu";
    // A CPU emulator computes Argon2id correctly but takes seconds per hash.
    // Firefox does not expose SwiftShader; Chrome and the webgpu/ test harness
    // do, and there the wasm module is unambiguously faster. Do not spend the
    // self-check on it.
    if (/swiftshader|llvmpipe|softpipe|software|basic render/i.test(adapterName)) {
      return { ok: false, why: `software adapter (${adapterName}) is not used for Argon2id` };
    }
    let device;
    try {
      device = await adapter.requestDevice();
    } catch (e) {
      return { ok: false, why: `requestDevice threw: ${e}` };
    }
    device.addEventListener("uncapturederror", (e) => console.warn("[anubis-gpu]", e.error?.message));

    let code;
    try {
      code = await (await fetch(chromeUrl("webgpu/argon2id.wgsl"))).text();
    } catch (e) {
      return { ok: false, why: `could not read the shader: ${e}` };
    }
    const module = device.createShaderModule({ code, label: "anubis-argon2id" });
    const ci = module.getCompilationInfo ? await module.getCompilationInfo() : { messages: [] };
    const errs = (ci.messages ?? []).filter((m) => m.type === "error");
    if (errs.length) return { ok: false, why: `shader: ${errs[0].message}` };

    const maxSlots = Math.max(1, Math.min(8, Math.floor(Math.min(
      device.limits.maxStorageBufferBindingSize, device.limits.maxBufferSize) / A2_BYTES)));
    try {
      const pipeline = device.createComputePipeline({ layout: "auto", compute: { module, entryPoint: "main" } });
      const paramsBuf = device.createBuffer({ size: 16, usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST });
      const memoryBuf = device.createBuffer({ size: maxSlots * A2_BYTES, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC });
      const initBuf = device.createBuffer({ size: maxSlots * 2 * A2_WORDS * 4, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST });
      const finalBuf = device.createBuffer({ size: maxSlots * A2_WORDS * 4, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC });
      const readBuf = device.createBuffer({ size: maxSlots * A2_WORDS * 4, usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST });
      const bind = device.createBindGroup({
        layout: pipeline.getBindGroupLayout(0),
        entries: [
          { binding: 0, resource: { buffer: paramsBuf } },
          { binding: 1, resource: { buffer: memoryBuf } },
          { binding: 2, resource: { buffer: initBuf } },
          { binding: 3, resource: { buffer: finalBuf } },
        ],
      });
      a2 = { device, pipeline, paramsBuf, memoryBuf, initBuf, finalBuf, readBuf, bind,
             slots: maxSlots, adapter: adapterName,
             limits: { maxSlots, bytesPerHash: A2_BYTES } };
    } catch (e) {
      return { ok: false, why: `buffers: ${e}` };
    }

    const use = checks.slice(0, a2.slots);
    let checked = 0, bad = 0;
    let ms = 0;
    try {
      const init = argonInit(use);
      const out = await dispatchArgon2(init, use.length);
      const tags = argonTags(out.finals, use.length);
      for (let i = 0; i < use.length; i++) {
        checked++;
        if (hex(tags[i]) !== use[i].digest) bad++;
      }
      ms = out.ms;
    } catch (e) {
      return { ok: false, why: `self-check threw: ${e}` };
    }
    if (bad) return { ok: false, why: `${bad}/${checked} tags differ from argon2id_pow.wasm` };
    const msPerHash = ms / Math.max(checked, 1);
    return { ok: true, adapter: adapterName, msPerHash, rate: 1000 / Math.max(msPerHash, 1e-9),
             slots: a2.slots, limits: a2.limits,
             why: `${checked} known tags match argon2id_pow.wasm` };
  }

  /**
   * Scan nonces from 0 in dispatches of `slots` hashes. `verify(nonce)` returns
   * the wasm module's tag for the hit, so no GPU result is sent unverified.
   */
  async function solveArgon2(challengeHex, difficulty, verify, onProgress) {
    if (!a2) return { ok: false, error: "probeArgon2() was not called or failed" };
    const t0 = performance.now();
    let rate = 0, base = 0;
    for (;;) {
      const count = Math.min(a2.slots, 0x100000000 - base);
      const checks = Array.from({ length: count }, (_, i) => ({ challengeHex, nonce: base + i }));
      const init = argonInit(checks);
      const { finals, ms } = await dispatchArgon2(init, count);
      const tags = argonTags(finals, count);
      const done = base + count;
      const chunkRate = count / Math.max(ms, 1) * 1000;
      rate = rate ? rate * 0.7 + chunkRate * 0.3 : chunkRate;
      for (let i = 0; i < count; i++) {
        if (leadingZeroBits(tags[i]) < difficulty) continue;
        const nonce = base + i;
        const reference = await verify(nonce);
        if (reference && hex(tags[i]) === reference) {
          if (onProgress) onProgress({ nonces: done, ms, rate, pct: 100 });
          return { ok: true, nonce, response: reference,
                   elapsedMs: performance.now() - t0, nonces: done, rate };
        }
      }
      const expectedMs = Math.pow(2, difficulty) / Math.max(rate, 1) * 1000;
      const pct = Math.min(99, (performance.now() - t0) / Math.max(expectedMs, 1) * 100);
      if (onProgress) onProgress({ nonces: done, ms, rate, pct });
      base = done;
      if (base >= 0x100000000) return { ok: false, error: "nonce space exhausted" };
    }
  }

  /** Drop a probed backend that was not chosen (the 19 MiB buffer is real). */
  function releaseArgon2() {
    if (!a2) return;
    for (const b of [a2.paramsBuf, a2.memoryBuf, a2.initBuf, a2.finalBuf, a2.readBuf]) {
      try { b.destroy(); } catch { /* already gone */ }
    }
    try { a2.device.destroy(); } catch { /* already gone */ }
    a2 = null;
  }

  function releaseHashx() {
    if (!hx) return;
    for (const b of [hx.paramsBuf, hx.resultsBuf, hx.readBuf]) {
      try { b.destroy(); } catch { /* already gone */ }
    }
    try { hx.device.destroy(); } catch { /* already gone */ }
    hx = null;
  }

  root.AnubisWebGPU = {
    probe, solve, template, message, digestHex, hitsFrom, referenceDigest,
    probeHashx, solveHashx, probeArgon2, solveArgon2,
    digestWordsLE, leadingZeroBits, releaseArgon2, releaseHashx,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { template, message, digestHex, hitsFrom,
                       digestWordsLE, leadingZeroBits };
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
