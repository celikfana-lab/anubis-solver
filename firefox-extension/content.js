// content.js — take over Anubis's own progress bar, and drive it with whichever
// solver this machine actually has.
//
// The mascot was drawn by a human and is credited. The solving is done by a
// native solver. The discourse that conflates those two things is exactly why
// the page has to say so.
//
// Anubis renders:
//   <p id="status">Calculating… Difficulty: 26, Speed: 1103 kH/s</p>
//   <div id="progress"><div class="bar-inner"></div></div>
// and its own single-core wasm keeps updating both. This replaces the text and
// the bar with the real solver's numbers, and re-asserts them over Anubis's
// writes (an observer, because the page's solver would otherwise keep
// overwriting #status).
//
// The page's own solver is stopped before it starts: once a challenge is seen,
// the background script cancels the challenge page's .wasm module requests. If
// nothing of ours works, we ask the background to unblock, so the tab is never
// left with a dead solver and no replacement.
//
// Four modes, chosen in this order by what answers:
//   native   the Firefox native host: libanubis_solver.so, which picks the best
//            backend it has (CUDA, Level Zero, Vulkan, OpenCL, SHA-NI/AVX-512)
//            — the fast path on Windows/macOS/Linux when the host is installed
//   gpu      WebGPU per algorithm, after a known-answer self-check against the
//            bundled wasm reference (sha256.wgsl, a shader generated from the
//            challenge for hashx, argon2id.wgsl) — the fast path when the host
//            is missing but the browser has a real GPU
//   wasm     the bundled kernels in a Worker: 4-wide sha256, the per-challenge
//            HashX JIT (with the interpreter as fallback), argon2id
//   page     nothing of ours: the tab is unblocked and Anubis's solver resumes
// A GPU that fails its self-check is not used, and neither is one that is slower
// than the wasm engine: wrong answers are not fast, and neither are slow ones.
(async () => {
  "use strict";


  // Only where our kernel is actually faster than the page's: the 4-wide
  // SHA-256 does 5.1 MH/s against Anubis's ~1.9. HashX is compiled for the
  // challenge (hashx JIT, ~2-6 MH/s against the page's ~3.2) and also has a
  // WebGPU path; argon2id uses the wasm module, with WebGPU only when the
  // measured GPU fill beats wasm on this machine. Every path is wired below.
  const WASM_FOR = {
    sha256: "sha256_pow_batch.wasm",
    "wasm-sha256": "sha256_pow_batch.wasm",
    hashx: "hashx_pow.wasm",
    argon2id: "argon2id_pow.wasm",
  };

  const state = {
    mode: null,          // "native" | "gpu" | "wasm" | "page"
    challenge: null,
    kernel: "",
    rate: 0,
    estimateMs: 0,
    started: 0,
    ticker: 0,
    worker: null,
    gpu: null,
  };

  /** "Vulkan · Intel(R) Iris(R) Xe Graphics (ADL GT2)" or "AVX-512 · 4 threads". */
  function engineLabel() {
    if (state.mode === "bypass") return "full bypass";
    if (state.mode === "gpu") return state.kernel ? `WebGPU · ${state.kernel}` : "WebGPU";
    if (state.mode === "wasm") return state.kernel || "wasm";
    if (state.mode !== "native") return "page solver";
    const kernel = state.kernel || "native";
    const label = KERNEL_LABEL[kernel] ?? kernel;
    if (CPU_KERNELS.has(kernel)) {
      return state.threads ? `${label} · ${state.threads} threads` : label;
    }
    return state.gpu ? `${label} · ${state.gpu}` : label;
  }

  // anubis_active_kernel() names: the GPU backends and the CPU SIMD kernels.
  const KERNEL_LABEL = {
    cuda: "CUDA",
    levelzero: "Level Zero",
    vulkan: "Vulkan",
    opencl: "OpenCL",
    avx512: "AVX-512",
    avx2: "AVX2",
    shani: "SHA-NI",
    cpu: "CPU",
    tpu: "TPU",
    hashx: "HashX",
  };
  const CPU_KERNELS = new Set(["avx512", "avx2", "shani", "cpu"]);

  // What the page shows while we work: our mascot and headline in place of the
  // page's own error state (its solver cannot start, we cancelled its wasm).
  // look.js owns the choice, including the one-page-in-a-thousand variant.
  const NORMAL_LOOK = AnubisLook.pickLook(location.search);
  let LOOK = NORMAL_LOOK;

  const MODE_LABEL = {
    native: "Solving natively",
    gpu: "Solving on the GPU",
    wasm: "Solving with better wasm",
    page: "Solving",
    bypass: "Bypassing",
  };

  function $(id) {
    return document.getElementById(id);
  }

  /**
   * The challenge JSON lives in <head>, but a document_start script can run
   * before the parser has inserted it, so wait for the node instead of reading
   * once. Resolves with null if the page turns out not to be Anubis.
   */
  function whenChallenge() {
    const now = challenge();
    if (now) return Promise.resolve(now);
    return new Promise((resolve) => {
      let done = false;
      const finish = (value) => {
        if (done) return;
        done = true;
        observer.disconnect();
        resolve(value);
      };
      const observer = new MutationObserver(() => {
        const found = challenge();
        if (found) finish(found);
      });
      observer.observe(document.documentElement ?? document, {
        childList: true, subtree: true,
      });
      addEventListener("load", () => finish(challenge()), { once: true });
    });
  }

  function challenge() {
    const el = $("anubis_challenge");
    if (!el) return null;
    try {
      const payload = JSON.parse(el.textContent);
      const rules = payload?.rules ?? {};
      const chal = payload?.challenge ?? {};
      const difficulty = rules.difficulty ?? chal.difficulty ?? null;
      const randomData = chal.randomData ?? rules.randomData ?? null;
      if (difficulty == null || !randomData) return null;
      return {
        algorithm: String(rules.algorithm ?? chal.method ?? "sha256"),
        difficulty: Number(difficulty),
        randomData: String(randomData),
        id: chal.id ?? "",
      };
    } catch {
      return null;
    }
  }

  function humanRate(hps) {
    if (!hps || !isFinite(hps)) return "";
    if (hps >= 1e9) return `${(hps / 1e9).toFixed(2)} GH/s`;
    if (hps >= 1e6) return `${(hps / 1e6).toFixed(2)} MH/s`;
    if (hps >= 1e3) return `${(hps / 1e3).toFixed(0)} kH/s`;
    return `${Math.round(hps)} H/s`;
  }

  // ---- painting Anubis's own elements ---------------------------------

  function wantStatus() {
    const pct = state.pct ?? 0;
    if (state.phase === "done") {
      const rate = state.rate ? ` at ${humanRate(state.rate)}` : "";
      return `Solved with ${state.kernel} in ${(state.elapsedMs / 1000).toFixed(2)} s${rate}`;
    }
    const label = MODE_LABEL[state.mode] ?? "Solving";
    const bits = [`${label} · ${state.challenge?.algorithm ?? ""} · difficulty ${state.challenge?.difficulty ?? "?"}`];
    bits.push(engineLabel());
    if (state.rate) bits.push(`~${humanRate(state.rate)}`);
    if (state.phase === "error") bits.push(String(state.error ?? "failed").slice(0, 48));
    else if (pct) bits.push(`${pct.toFixed(0)}%`);
    else if (state.phase !== "done") bits.push("searching");
    const elapsed = state.elapsedMs ?? (state.started ? performance.now() - state.started : 0);
    if (elapsed > 1000 && state.phase !== "done") bits.push(`${(elapsed / 1000).toFixed(0)} s`);
    return bits.join(" — ");
  }

  // Anubis's own words: it explains a proof of work the visitor has to do and
  // credits Techaro. Neither is true on a page this extension is solving, so
  // copy.js's text goes in instead. The version line at the end of the footer
  // is left alone -- it still names the Anubis that served the page.
  function swapCopy() {
    const details = document.querySelector("details");
    const footer = document.querySelector("footer");
    const dP = details ? Array.from(details.querySelectorAll("p")) : [];
    const fP = footer ? Array.from(footer.querySelectorAll("p")) : [];
    const targets = AnubisCopy.plan(dP.map((el) => el.textContent), fP.map((el) => el.textContent));
    for (const t of targets) {
      const el = (t.where === "details" ? dP : fP)[t.index];
      if (el && el.textContent !== t.text) el.textContent = t.text;
    }
  }

  // ---- the 3-second fallback: snake -----------------------------------
  //
  // A solve that has taken this long is not going to finish while you watch, so
  // the page turns into a game instead of a bar that stopped moving. The solve
  // keeps running in the background; the overlay goes away the moment the answer
  // lands, and the page navigates. The board logic is snake.js (no DOM).
  const SNAKE_AFTER_MS = 3000;
  let snake = null;
  let snakeArmed = false;
  let snakeDismissed = false;

  function drawSnake() {
    if (!snake) return;
    const { ctx, game } = snake;
    const cell = 16;
    const w = AnubisSnake.COLS * cell;
    const h = AnubisSnake.ROWS * cell;
    ctx.fillStyle = "#0b0e13";
    ctx.fillRect(0, 0, w, h);
    ctx.strokeStyle = "rgba(255, 255, 255, 0.045)";
    ctx.lineWidth = 1;
    for (let x = 1; x < AnubisSnake.COLS; x++) {
      ctx.beginPath(); ctx.moveTo(x * cell + 0.5, 0); ctx.lineTo(x * cell + 0.5, h); ctx.stroke();
    }
    for (let y = 1; y < AnubisSnake.ROWS; y++) {
      ctx.beginPath(); ctx.moveTo(0, y * cell + 0.5); ctx.lineTo(w, y * cell + 0.5); ctx.stroke();
    }
    ctx.fillStyle = "#f78166";
    ctx.fillRect(game.food.x * cell + 3, game.food.y * cell + 3, cell - 6, cell - 6);
    game.snake.forEach((part, i) => {
      ctx.fillStyle = i === 0 ? "#8fe3a8" : "#58c8ff";
      ctx.fillRect(part.x * cell + 1, part.y * cell + 1, cell - 2, cell - 2);
    });
    if (game.dead || game.paused) {
      ctx.fillStyle = "rgba(11, 14, 19, 0.72)";
      ctx.fillRect(0, h / 2 - 22, w, 44);
      ctx.fillStyle = "#e6e9f0";
      ctx.font = "13px ui-monospace, monospace";
      ctx.textAlign = "center";
      ctx.fillText(game.dead ? "game over — r to retry" : "paused — space to resume",
                   w / 2, h / 2 + 4);
      ctx.textAlign = "start";
    }
    snake.score.textContent = `score ${game.score}`;
  }

  function snakeTick() {
    if (!snake) return;
    const g = snake.game;
    AnubisSnake.step(g);
    drawSnake();
    snake.timer = setTimeout(snakeTick, g.dead ? 900 : AnubisSnake.tickMs(g.score));
  }

  function onSnakeKey(e) {
    if (!snake) return;
    if (AnubisSnake.DISMISS_KEYS[e.key]) {
      e.preventDefault();
      // Close the game, not the page: the solve is still running in the
      // background. It stays closed for this challenge instead of reappearing
      // on the next paint.
      snakeDismissed = true;
      hideSnake();
      return;
    }
    const g = snake.game;
    if (e.key === " ") {
      e.preventDefault();
      g.paused = !g.paused;
      drawSnake();
      return;
    }
    if (e.key === "r" || e.key === "R") {
      e.preventDefault();
      snake.game = AnubisSnake.create();
      drawSnake();
      return;
    }
    const dir = AnubisSnake.KEYS[e.key];
    if (dir) {
      e.preventDefault();
      AnubisSnake.turn(g, dir);
    }
  }

  function showSnake() {
    if (snake) return;
    const root = document.createElement("div");
    root.id = "anubis-snake";
    root.setAttribute("role", "dialog");
    root.setAttribute("aria-label", "snake while the challenge finishes");
    const card = document.createElement("div");
    card.className = "as-card";
    const title = document.createElement("p");
    title.className = "as-title";
    title.textContent = "solving in the background — snake while you wait";
    const canvas = document.createElement("canvas");
    canvas.width = AnubisSnake.COLS * 16;
    canvas.height = AnubisSnake.ROWS * 16;
    canvas.tabIndex = 0;
    canvas.setAttribute("aria-label", "snake board; arrow keys or WASD to steer");
    const hint = document.createElement("p");
    hint.className = "as-hint";
    hint.textContent = "arrows / WASD to steer · space pauses · r restarts";
    const score = document.createElement("p");
    score.className = "as-score";
    card.append(title, canvas, hint, score);
    root.appendChild(card);
    document.documentElement.appendChild(root);

    snake = { root, canvas, ctx: canvas.getContext("2d"), score, game: AnubisSnake.create(), timer: 0 };
    canvas.addEventListener("click", () => canvas.focus());
    window.addEventListener("keydown", onSnakeKey, true);
    canvas.focus();
    drawSnake();
    snake.timer = setTimeout(snakeTick, AnubisSnake.tickMs(0));
  }

  function hideSnake() {
    if (!snake) return;
    clearTimeout(snake.timer);
    window.removeEventListener("keydown", onSnakeKey, true);
    snake.root.remove();
    snake = null;
  }

  function maybeSnake() {
    const solving = state.started && state.phase !== "done" && state.phase !== "error";
    if (!solving || snakeDismissed) {
      hideSnake();
      return;
    }
    const elapsed = performance.now() - state.started;
    if (elapsed >= SNAKE_AFTER_MS) {
      showSnake();
      return;
    }
    // The host streams progress frames, but a quiet solver means no repaints, so
    // arm a timer instead of waiting for the next paint() that may never come.
    if (!snakeArmed) {
      snakeArmed = true;
      setTimeout(() => {
        if (state.started && state.phase !== "done" && state.phase !== "error") showSnake();
      }, Math.max(0, SNAKE_AFTER_MS - elapsed));
    }
  }

  function paint(force) {
    ensureStyle();
    // The page's own solver cannot start (its wasm is cancelled), so it paints
    // "Calculation error!" and the reject mascot. Keep our headline and our
    // mascot there instead, on every repaint.
    const title = $("title");
    if (title && title.textContent !== LOOK.title) title.textContent = LOOK.title;
    const image = $("image");
    const mascot = browser.runtime.getURL(LOOK.mascot);
    if (image && image.getAttribute("src") !== mascot) image.setAttribute("src", mascot);
    swapCopy();
    const status = $("status");
    if (status) {
      const text = wantStatus();
      if (force || status.textContent !== text) status.textContent = text;
      status.style.display = "";
    }
    const progress = $("progress");
    const inner = progress?.querySelector?.(".bar-inner");
    const indeterminate = state.phase !== "done" && state.pct == null && state.mode === "native";
    const pct = state.phase === "done" ? 100 : Math.min(99, state.pct ?? 0);
    if (inner) inner.classList.toggle("anubis-indeterminate", indeterminate);
    if (progress) progress.style.display = "";   // the page hides it on error
    if (inner) inner.style.width = `${pct}%`;
    if (progress && progress.setAttribute) {
      // Setting an attribute to the value it already has still queues a
      // MutationObserver record in some engines, and watch() observes this one:
      // unconditional writes here are an infinite paint loop.
      const now = String(Math.round(pct));
      if (progress.getAttribute("aria-valuenow") !== now) {
        progress.setAttribute("aria-valuenow", now);
      }
      progress.setAttribute("aria-valuemin", "0");
      progress.setAttribute("aria-valuemax", "100");
    }
    // if the page has no such elements (some Anubis versions), fall back to a panel
    if (!status && !progress) ensurePanel();
    if (panelRefs) {
      panelRefs.engine.textContent = engineLabel();
      panelRefs.fill.style.width = `${pct}%`;
      panelRefs.pct.textContent = `${pct.toFixed(0)}%`;
      panelRefs.rate.textContent = humanRate(state.rate);
    }
    maybeSnake();
  }

  // A bar cannot show progress it does not know: while the host has no measured
  // rate for this challenge shape, pulse instead of filling a fake bar.
  function ensureStyle() {
    if (document.getElementById("anubis-solver-style")) return;
    const style = document.createElement("style");
    style.id = "anubis-solver-style";
    style.textContent = `
      @keyframes anubis-indeterminate {
        0%   { background-position: -120% 0; }
        100% { background-position: 220% 0; }
      }
      .bar-inner.anubis-indeterminate {
        width: 100% !important;
        background: linear-gradient(90deg, #1b1e24 0%, #58c8ff 40%, #8fe3a8 60%, #1b1e24 100%);
        background-size: 60% 100%;
        background-repeat: no-repeat;
        animation: anubis-indeterminate 1.4s linear infinite;
      }
      /* a slow solve turns the page into snake, see snake.js */
      #anubis-snake {
        position: fixed; inset: 0; z-index: 2147483000;
        display: flex; align-items: center; justify-content: center;
        background: rgba(8, 10, 14, 0.9);
      }
      #anubis-snake .as-card {
        background: #12141a; border: 1px solid #2b3040; border-radius: 12px;
        padding: 14px 16px 12px; color: #e6e9f0;
        font: 13px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace;
        box-shadow: 0 18px 48px rgba(0, 0, 0, 0.6);
      }
      #anubis-snake .as-title { margin: 0 0 8px; color: #98a0b3; }
      #anubis-snake canvas { display: block; border-radius: 6px; background: #0b0e13; }
      #anubis-snake canvas:focus { outline: 1px solid #2b3040; }
      #anubis-snake .as-hint { margin: 8px 0 0; color: #6b7280; }
      #anubis-snake .as-score { margin: 6px 0 0; color: #8fe3a8; }`;
    document.documentElement.appendChild(style);
  }

  let panelRefs = null;
  function ensurePanel() {
    if (panelRefs) return;
    const host = document.createElement("div");
    host.style.cssText = "position:fixed;right:18px;bottom:18px;z-index:2147483647";
    const root = host.attachShadow({ mode: "closed" });
    root.innerHTML = `
      <style>
        .p{width:280px;padding:10px 12px;border-radius:10px;background:#1c1f26;color:#e8eaf0;
           border:1px solid #3a4150;font:12px/1.4 system-ui,sans-serif}
        .b{display:flex;justify-content:space-between;margin-bottom:8px}
        .e{color:#8fe3a8;font-family:ui-monospace,monospace}
        .t{height:6px;border-radius:999px;background:#2a303c;overflow:hidden}
        .f{height:100%;width:0;background:linear-gradient(90deg,#58c8ff,#8fe3a8)}
        .m{display:flex;justify-content:space-between;color:#9aa3b2;margin-top:6px;
           font-family:ui-monospace,monospace}
      </style>
      <div class="p"><div class="b"><b>anubis-solver</b><span class="e">…</span></div>
      <div class="t"><div class="f"></div></div>
      <div class="m"><span class="pct">0%</span><span class="rate"></span></div></div>`;
    document.documentElement.appendChild(host);
    panelRefs = {
      engine: root.querySelector(".e"),
      fill: root.querySelector(".f"),
      pct: root.querySelector(".pct"),
      rate: root.querySelector(".rate"),
    };
  }

  // Anubis's solver keeps writing to #status; put ours back.
  const observer = new MutationObserver(() => paint(false));
  function watch() {
    const status = $("status");
    if (status) observer.observe(status, { childList: true, characterData: true, subtree: true });
    const progress = $("progress");
    if (progress) observer.observe(progress, { attributes: true, attributeFilter: ["aria-valuenow"] });
    for (const id of ["title", "image"]) {
      const el = $(id);
      if (el) observer.observe(el, { childList: true, characterData: true, subtree: true, attributes: true });
    }
  }

  // ---- the dead end: full sweep, no nonce -------------------------------
  //
  // A difficulty-32 challenge uses the whole 32-bit nonce space, and about a
  // third of those challenges have no solution at all. When the host reports
  // that, the page has nothing left to do: stop its scripts, blank it, then
  // put up the DRM-panic screen. This is terminal for the tab; reloading is
  // the only way out, which is exactly what the message says.
  let panicked = false;

  function maybePanic(error) {
    if (!panicked && typeof AnubisPanic !== "undefined" &&
        AnubisPanic.isUnsolvable(error)) {
      panicNoSolution();
      return true;
    }
    return false;
  }

  function panicNoSolution() {
    if (panicked) return;
    panicked = true;
    state.phase = "error";
    state.error = "fatal: full sweep found nothing";

    try { observer.disconnect(); } catch (_) {}
    try { clearInterval(state.ticker); } catch (_) {}
    try { if (snake) { clearTimeout(snake.timer); snake = null; } } catch (_) {}
    try { window.stop(); } catch (_) {}
    // Remove the page's scripts so nothing new can run, then empty it. The
    // short blank gap is intentional: the screen goes quiet before the panic.
    try { document.querySelectorAll("script").forEach((s) => s.remove()); } catch (_) {}
    try { document.body.innerHTML = ""; } catch (_) {}
    try {
      document.documentElement.style.background = "#000080";
      document.documentElement.style.overflow = "hidden";
    } catch (_) {}
    document.title = "FATAL ERROR!";
    let version = "?";
    try { version = browser.runtime.getManifest().version; } catch (_) {}
    const info = {
      version,
      algorithm: state.challenge?.algorithm,
      difficulty: state.challenge?.difficulty,
      challenge: state.challenge?.id,
      randomData: state.challenge?.randomData,
      backend: state.kernel,
      url: location.href,
      ua: navigator.userAgent,
    };

    setTimeout(() => {
      try {
        document.documentElement.innerHTML =
          '<head><meta charset="utf-8"><title>FATAL ERROR!</title></head>' +
          '<body style="margin:0;background:#000060;overflow:hidden">' +
          AnubisPanic.markup() + "</body>";
        AnubisPanic.paint(info);
      } catch (_) {
        try {
          document.body.innerHTML = AnubisPanic.markup();
          AnubisPanic.paint(info);
        } catch (_) {}
      }
    }, 350);
  }

  // ---- native mode -----------------------------------------------------

  browser.runtime.onMessage.addListener((message) => {
    if (!message) return;
    if (message.type === "anubis-native-progress") {
      const frame = message.frame ?? {};
      if (frame.event === "start") {
        state.mode = "native";
        state.kernel = frame.kernel ?? "native";
        state.gpu = frame.gpu ?? state.gpu;
        state.rate = frame.rate ?? 0;
        state.estimateMs = frame.estimateMs ?? 0;
        state.threads = frame.threads ?? 0;
        state.started = performance.now();
        state.phase = "running";
      } else if (frame.event === "progress") {
        state.pct = frame.pct ?? 0;
        state.rate = frame.rate ?? state.rate;
        if (frame.kernel) state.kernel = frame.kernel;
        state.gpu = frame.gpu ?? state.gpu;
      } else if (frame.event === "done") {
        if (!frame.ok && maybePanic(frame.error)) return;
        state.phase = frame.ok ? "done" : "error";
        state.error = frame.error;
        state.elapsedMs = frame.elapsedMs ?? performance.now() - state.started;
        state.rate = frame.rate ?? state.rate;
        state.kernel = frame.kernel ?? state.kernel;
      }
      paint(true);
    } else if (message.type === "anubis-native-mode") {
      // the host is not there: pick the in-page engine if we have one
      startFallback();
    }
  });

  // ---- fallback engines -------------------------------------------------

  function baseUrl(path) {
    return browser.runtime.getURL(path);
  }

  /** Anubis's algorithm names; "wasm-sha256" is the old spelling of sha256. */
  function canonicalAlgorithm(chal) {
    const a = String(chal?.algorithm ?? "").toLowerCase();
    return a === "wasm-sha256" ? "sha256" : a;
  }

  // One request/response channel per worker. Worker replies echo the request id,
  // so the digest requests made while the GPU searches cannot be mistaken for
  // the solve's own progress and result frames.
  let rpcId = 0;
  function rpc(worker, message, onProgress, timeoutMs = 0) {
    return new Promise((resolve, reject) => {
      const id = ++rpcId;
      let timer = 0;
      const cleanup = () => {
        if (timer) clearTimeout(timer);
        worker.removeEventListener("message", onMessage);
        worker.removeEventListener("error", onError);
      };
      const onMessage = (event) => {
        const data = event.data ?? {};
        if (data.id !== id) return;
        if (data.kind === "progress") {
          if (onProgress) onProgress(data);
          return;
        }
        cleanup();
        resolve(data);
      };
      const onError = (event) => {
        cleanup();
        reject(new Error(event.message || "worker error"));
      };
      worker.addEventListener("message", onMessage);
      worker.addEventListener("error", onError);
      if (timeoutMs) {
        timer = setTimeout(() => {
          cleanup();
          reject(new Error("the worker did not answer"));
        }, timeoutMs);
      }
      worker.postMessage({ ...message, id });
    });
  }

  /**
   * Everything that can be prepared while the native host is being tried:
   * the WebGPU self-check, the HashX JIT module, or the Argon2id reference
   * hashes. Resolves once; startFallback() uses the result or falls back.
   */
  let prime = null;
  function primeFallback(chal) {
    if (!prime) {
      prime = (async () => {
        const algo = canonicalAlgorithm(chal);
        if (algo === "sha256") {
          const gpu = (typeof AnubisWebGPU !== "undefined" && AnubisWebGPU.probe)
            ? await AnubisWebGPU.probe().catch((e) => ({ ok: false, why: String(e) }))
            : { ok: false, why: "no WebGPU support compiled in" };
          return { kind: "sha256", gpu };
        }
        if (algo === "hashx") return primeHashx(chal);
        if (algo === "argon2id") return primeArgon2id(chal);
        return { kind: "none" };
      })();
    }
    return prime;
  }

  async function primeHashx(chal) {
    let jit;
    try {
      jit = new Worker(baseUrl("wasm/hashx-jit-worker.js"));
    } catch (e) {
      return { kind: "hashx", error: String(e) };
    }
    try {
      const prep = await rpc(jit, { kind: "prepare", challengeHex: chal.randomData }, null, 10000);
      if (!prep.ok) {
        jit.terminate();
        return { kind: "hashx", error: prep.error ?? "the HashX JIT would not compile" };
      }
      const gpu = (typeof AnubisWebGPU !== "undefined" && AnubisWebGPU.probeHashx)
        ? await AnubisWebGPU.probeHashx(prep.wgsl, prep.checks)
          .catch((e) => ({ ok: false, why: String(e) }))
        : { ok: false, why: "no WebGPU support compiled in" };
      return { kind: "hashx", jit, prep, gpu };
    } catch (e) {
      try { jit.terminate(); } catch { /* already gone */ }
      return { kind: "hashx", error: String(e) };
    }
  }

  async function primeArgon2id(chal) {
    const wasmUrl = baseUrl("wasm/argon2id_pow.wasm");
    let worker;
    try {
      worker = new Worker(baseUrl("wasm/pow-worker.js"));
    } catch (e) {
      return { kind: "argon2id", error: String(e) };
    }
    try {
      // Difficulty 0 is one hash: the honest per-hash cost of the wasm fill.
      const cal = await rpc(worker, {
        kind: "calibrate", wasmUrl, algorithm: "argon2id",
        challengeHex: chal.randomData, difficulty: 0,
      }, null, 120000);
      if (!cal.ok || !(cal.ms > 0)) throw new Error(cal.error ?? "the argon2id module would not load");
      // The calibration hash is one reference tag already; add a second nonce so
      // the GPU check is not a single known answer. One more hash, not three.
      const checks = [{ challengeHex: chal.randomData, nonce: cal.nonce ?? 0, digest: cal.digest }];
      const d = await rpc(worker, {
        kind: "digest", wasmUrl, algorithm: "argon2id",
        challengeHex: chal.randomData, nonce: 1,
      }, null, 120000);
      if (!d.ok) throw new Error(d.error ?? "the argon2id reference failed");
      checks.push({ challengeHex: chal.randomData, nonce: 1, digest: d.response });
      const gpu = (typeof AnubisWebGPU !== "undefined" && AnubisWebGPU.probeArgon2)
        ? await AnubisWebGPU.probeArgon2(checks).catch((e) => ({ ok: false, why: String(e) }))
        : { ok: false, why: "no WebGPU support compiled in" };
      return {
        kind: "argon2id", worker, wasmUrl, checks, gpu,
        calibration: { rate: 1000 / Math.max(cal.ms, 1e-6), ms: cal.ms },
      };
    } catch (e) {
      try { worker.terminate(); } catch { /* already gone */ }
      return { kind: "argon2id", error: String(e) };
    }
  }

  /** The host is not there: use the fastest engine that passed its checks. */
  async function startFallback() {
    if (state.mode === "gpu" || state.mode === "wasm" || state.mode === "page") return;
    const chal = state.challenge;
    if (!chal) return;
    const algo = canonicalAlgorithm(chal);
    // The native host is not answering; say so while the in-page engine is
    // prepared (Argon2id's reference hashes take a second or two).
    state.mode = "wasm";
    state.kernel = "preparing";
    state.phase = "running";
    if (!state.started) state.started = performance.now();
    paint(true);
    const p = await primeFallback(chal);

    if (algo === "sha256") {
      if (p.gpu && p.gpu.ok) {
        startGPU(p.gpu);
        return;
      }
      state.gpuWhy = p.gpu ? p.gpu.why : "no WebGPU";
      if (WASM_FOR[chal.algorithm] || WASM_FOR[algo]) startWasm(chal);
      else giveUp(state.gpuWhy);
      return;
    }
    if (algo === "hashx") {
      if (!p.jit) {
        startWasm(chal, { kernel: "HashX interpreter", calDifficulty: 14 });
        return;
      }
      // A GPU that passes its check can still be slower than the compiled
      // module (SwiftShader is the example). Keep the faster one.
      if (p.gpu && p.gpu.ok && p.gpu.rate > (p.prep.rate ?? 0) * 1.1) {
        startGpuHashx(chal, p);
        return;
      }
      state.gpuWhy = p.gpu ? p.gpu.why : "no WebGPU";
      if (typeof AnubisWebGPU !== "undefined") AnubisWebGPU.releaseHashx?.();
      startJitHashx(chal, p);
      return;
    }
    if (algo === "argon2id") {
      if (!p.worker) {
        giveUp(p.error ?? "the argon2id kernel would not load");
        return;
      }
      // Argon2id's WebGPU fill is slower than wasm on some backends (the
      // repository's own measurement says so). Only take the GPU when its
      // measured per-hash cost is really lower.
      if (p.gpu && p.gpu.ok && p.gpu.rate > p.calibration.rate * 1.05) {
        startGpuArgon2id(chal, p);
        return;
      }
      if (typeof AnubisWebGPU !== "undefined") AnubisWebGPU.releaseArgon2?.();
      startWasm(chal, {
        worker: p.worker, calibration: p.calibration,
        kernel: "argon2id wasm", calDifficulty: 0,
      });
      return;
    }
    giveUp("no kernel of ours for this algorithm");
  }

  // ---- wasm mode -------------------------------------------------------

  function startWasm(chal, opts = {}) {
    const wasmName = WASM_FOR[chal.algorithm] ?? WASM_FOR[canonicalAlgorithm(chal)];
    if (!wasmName) {
      giveUp("no kernel of ours for this algorithm");
      return;
    }
    state.mode = "wasm";
    state.kernel = opts.kernel ?? (wasmName.includes("batch") ? "wasm 4-wide" : "wasm");
    state.phase = "running";
    if (!state.started) state.started = performance.now();
    paint(true);

    const wasmUrl = baseUrl(`wasm/${wasmName}`);
    const worker = opts.worker ?? new Worker(baseUrl("wasm/pow-worker.js"));
    state.worker = worker;
    let calibrated = false;

    const startSolve = (cal) => {
      calibrated = true;
      state.rate = cal.rate;
      state.estimateMs = (2 ** chal.difficulty) / Math.max(cal.rate, 1) * 1000;
      clearInterval(state.ticker);
      state.ticker = setInterval(() => {
        const elapsed = performance.now() - state.started;
        state.pct = Math.min(99, (elapsed / Math.max(state.estimateMs, 1)) * 100);
        paint(false);
      }, 120);
      worker.postMessage({
        kind: "solve", wasmUrl, algorithm: chal.algorithm,
        challengeHex: chal.randomData, difficulty: chal.difficulty, id: ++rpcId,
      });
    };

    worker.onmessage = (event) => {
      const msg = event.data ?? {};
      // Late replies to a digest RPC are not a solve result.
      if (msg.kind === "digest") return;
      if (msg.kind === "calibrated") {
        if (!msg.ok) {
          giveUp(msg.error ?? "the wasm module would not load");
          return;
        }
        startSolve(msg);
        return;
      }
      clearInterval(state.ticker);
      if (!calibrated && !msg.ok) {
        giveUp(msg.error ?? "the wasm module would not load");
        return;
      }
      if (msg.ok) {
        state.phase = "done";
        state.elapsedMs = msg.elapsedMs;
        paint(true);
        noteSolve(chal, state.kernel || wasmName, msg.elapsedMs, 0);
        passThrough(chal, msg);
      } else {
        if (maybePanic(msg.error)) return;
        state.phase = "error";
        state.error = msg.error;
        paint(true);
      }
    };
    worker.onerror = () => {
      if (!calibrated) giveUp("the wasm worker would not start");
    };

    if (opts.calibration) {
      startSolve(opts.calibration);
    } else {
      const cal = opts.calDifficulty
        ?? Math.max(8, Math.min(chal.difficulty - 4, 18));
      worker.postMessage({
        kind: "calibrate", wasmUrl, algorithm: chal.algorithm,
        challengeHex: chal.randomData, difficulty: cal, id: ++rpcId,
      });
    }
  }

  // ---- gpu mode --------------------------------------------------------

  function startGPU(gpu) {
    const chal = state.challenge;
    state.mode = "gpu";
    state.kernel = gpu.adapter || "webgpu";
    state.phase = "running";
    state.started = performance.now();
    paint(true);

    AnubisWebGPU.solve(chal.randomData, chal.difficulty, (p) => {
      state.pct = p.pct;
      state.rate = p.rate;
      paint(false);
    }).then((res) => {
      if (res && res.ok) {
        state.phase = "done";
        state.elapsedMs = res.elapsedMs;
        state.rate = res.rate ?? state.rate;
        paint(true);
        noteSolve(chal, `webgpu ${gpu.adapter || ""}`.trim(), res.elapsedMs, res.rate ?? 0);
        passThrough(chal, res);
        return;
      }
      if (res && !res.ok && maybePanic(res.error)) return;
      state.gpuWhy = res?.error ?? "the GPU scan failed";
      if (WASM_FOR[chal.algorithm]) startWasm(chal);
      else giveUp(state.gpuWhy);
    }).catch((err) => {
      state.gpuWhy = String(err);
      if (WASM_FOR[chal.algorithm]) startWasm(chal);
      else giveUp(state.gpuWhy);
    });
  }

  function hashxDigest(jit, chal, nonce) {
    return rpc(jit, { kind: "digest", challengeHex: chal.randomData, nonce }, null, 30000)
      .then((d) => (d.ok ? d.response : ""))
      .catch(() => "");
  }

  function startGpuHashx(chal, p) {
    state.mode = "gpu";
    state.kernel = p.gpu.adapter || "webgpu";
    state.phase = "running";
    state.started = performance.now();
    state.rate = p.gpu.rate ?? 0;
    paint(true);

    AnubisWebGPU.solveHashx(
      chal.difficulty,
      (nonce) => hashxDigest(p.jit, chal, nonce),
      (prog) => {
        state.pct = prog.pct;
        state.rate = prog.rate;
        paint(false);
      },
    ).then((res) => {
      if (res && res.ok) {
        state.phase = "done";
        state.elapsedMs = res.elapsedMs;
        state.rate = res.rate ?? state.rate;
        paint(true);
        noteSolve(chal, `webgpu ${p.gpu.adapter || "hashx"}`.trim(), res.elapsedMs, res.rate ?? 0);
        passThrough(chal, res);
        return;
      }
      if (res && !res.ok && maybePanic(res.error)) return;
      state.gpuWhy = res?.error ?? "the GPU HashX scan failed";
      startJitHashx(chal, p);
    }).catch((err) => {
      state.gpuWhy = String(err);
      startJitHashx(chal, p);
    });
  }

  function startJitHashx(chal, p) {
    state.mode = "wasm";
    state.kernel = "HashX JIT";
    state.phase = "running";
    if (!state.started) state.started = performance.now();
    paint(true);

    rpc(p.jit, { kind: "solve", challengeHex: chal.randomData, difficulty: chal.difficulty },
      (prog) => {
        state.rate = prog.rate;
        state.elapsedMs = prog.ms;
        state.pct = Math.min(99, (prog.hashes / Math.max(2 ** chal.difficulty, 1)) * 100);
        paint(false);
      },
    ).then((res) => {
      if (res && res.ok) {
        state.phase = "done";
        state.elapsedMs = res.elapsedMs;
        state.rate = res.rate ?? state.rate;
        paint(true);
        noteSolve(chal, "hashx jit wasm", res.elapsedMs, res.rate ?? 0);
        passThrough(chal, res);
        return;
      }
      state.gpuWhy = res?.error ?? "the HashX JIT scan failed";
      try { p.jit.terminate(); } catch { /* already gone */ }
      startWasm(chal, { kernel: "HashX interpreter", calDifficulty: 14 });
    }).catch(() => {
      try { p.jit.terminate(); } catch { /* already gone */ }
      startWasm(chal, { kernel: "HashX interpreter", calDifficulty: 14 });
    });
  }

  function startGpuArgon2id(chal, p) {
    state.mode = "gpu";
    state.kernel = p.gpu.adapter || "webgpu";
    state.phase = "running";
    state.started = performance.now();
    state.rate = p.gpu.rate ?? 0;
    paint(true);

    const verify = (nonce) => rpc(p.worker, {
      kind: "digest", wasmUrl: p.wasmUrl, algorithm: "argon2id",
      challengeHex: chal.randomData, nonce,
    }, null, 120000).then((d) => (d.ok ? d.response : "")).catch(() => "");

    AnubisWebGPU.solveArgon2(
      chal.randomData, chal.difficulty, verify,
      (prog) => {
        state.pct = prog.pct;
        state.rate = prog.rate;
        paint(false);
      },
    ).then((res) => {
      if (res && res.ok) {
        state.phase = "done";
        state.elapsedMs = res.elapsedMs;
        state.rate = res.rate ?? state.rate;
        paint(true);
        noteSolve(chal, `webgpu ${p.gpu.adapter || "argon2id"}`.trim(), res.elapsedMs, res.rate ?? 0);
        passThrough(chal, res);
        return;
      }
      if (res && !res.ok && maybePanic(res.error)) return;
      state.gpuWhy = res?.error ?? "the GPU Argon2id scan failed";
      startWasm(chal, {
        worker: p.worker, calibration: p.calibration,
        kernel: "argon2id wasm", calDifficulty: 0,
      });
    }).catch((err) => {
      state.gpuWhy = String(err);
      startWasm(chal, {
        worker: p.worker, calibration: p.calibration,
        kernel: "argon2id wasm", calDifficulty: 0,
      });
    });
  }

  /** Nothing of ours worked: put the page's own solver back in charge. */
  function giveUp(why) {
    if (maybePanic(why)) return;
    state.mode = "page";
    state.kernel = "page wasm";
    state.phase = "running";
    state.error = why;
    paint(true);
    browser.runtime.sendMessage({ type: "anubis-unblock" }).catch(() => {});
  }

  /**
   * Anubis has its own page for "your browser is configured to disable
   * cookies", shown when /pass-challenge arrives without its verification
   * cookie. That is a server-side cookie problem, not something the extension
   * causes or can fix, but it is easy to misread as the extension failing:
   * Anubis's default cookie is Secure; SameSite=None; Partitioned, and a
   * Partitioned cookie without Secure is rejected by Firefox, so a local http
   * server that passes -cookie-secure=false but forgets
   * -cookie-partitioned=false silently drops its own cookie.
   */
  function noteCookiePage() {
    const text = (document.body?.innerText || "").toLowerCase();
    if (!text.includes("disable cookies") || !text.includes("anubis")) return;
    if (document.getElementById("anubis-solver-cookie-hint")) return;
    const host = document.createElement("div");
    host.id = "anubis-solver-cookie-hint";
    host.style.cssText =
      "position:fixed;right:16px;bottom:16px;z-index:2147483647;max-width:330px";
    const root = host.attachShadow({ mode: "closed" });
    root.innerHTML = `
      <style>
        .c{background:#1c1f26;color:#e8eaf0;border:1px solid #3a4150;border-radius:10px;
           padding:11px 13px;font:12px/1.45 system-ui,sans-serif}
        b{color:#ffcf7a} code{font-family:ui-monospace,monospace;color:#8fe3a8;font-size:11px}
        .x{float:right;cursor:pointer;color:#9aa3b2;margin-left:8px}
      </style>
      <div class="c">
        <span class="x" id="x">dismiss</span>
        <b>This is Anubis's own cookie page.</b>
        Its challenge cookie was dropped before <code>/pass-challenge</code>, so the
        server never saw it. If you run this gate yourself, add
        <code>-cookie-partitioned=false</code>: Anubis sends a Partitioned cookie,
        Firefox rejects those unless they are also Secure, and
        <code>-cookie-secure=false</code> (needed on plain http) removes Secure.
        The full local set is
        <code>-cookie-secure=false -cookie-partitioned=false -cookie-same-site=Lax -use-remote-address</code>.
      </div>`;
    document.documentElement.appendChild(host);
    root.getElementById("x").addEventListener("click", () => host.remove());
  }

  /** One row for the toolbar panel; the native path is recorded in background.js. */
  function noteSolve(chal, engine, ms, rate) {
    if (typeof AnubisStats === "undefined" || !(ms >= 0)) return;
    AnubisStats.record({
      algorithm: chal.algorithm,
      difficulty: chal.difficulty,
      engine,
      ms,
      rate: rate || 0,
      url: location.href,
    }).catch(() => {});
  }

  // One token, one redemption. Two engines can finish the same challenge (the
  // native host and a fallback worker, or a solve that times out but keeps
  // running), and a second /pass-challenge for an already-spent id is a 500:
  // "double_spend". The first one to report here wins.
  let submitted = false;

  function passThrough(chal, solution) {
    if (submitted) return;
    submitted = true;
    const url = new URL(AnubisRecover.PASS_PATH, location.href);
    url.searchParams.set("id", chal.id ?? "");
    url.searchParams.set("response", solution.response);
    url.searchParams.set("nonce", String(solution.nonce));
    url.searchParams.set("redir", location.href);
    url.searchParams.set("elapsedTime", String(Math.max(1, Math.round(solution.elapsedMs))));
    location.assign(url.toString());
  }

  // ---- a spent challenge left the tab on the API URL -------------------
  //
  // The redemption URL is a one-shot: Anubis marks the challenge spent and
  // answers any second redemption with its own error page ("Oh noes! ...
  // double_spend", lib/anubis.go). The tab then sits on the API URL with no
  // challenge to solve and no way forward, although the request that won
  // already set the verification cookie. The URL still carries `redir` — the
  // page the challenge was protecting — so go there, which is what the 302
  // would have done had it not lost the race.
  //
  // Only the double_spend page is recovered: redirecting from the
  // "cookies disabled" page would just bounce through a fresh challenge with
  // no cookie to show for it, forever.
  function spentPageText(deadlineMs) {
    return new Promise((resolve) => {
      const began = performance.now();
      const look = () => {
        const body = document.body;
        // textContent keeps working if a stylesheet hides the error text.
        const text = body ? `${body.innerText || ""}\n${body.textContent || ""}` : "";
        if (AnubisRecover.isSpentErrorText(text)) {
          resolve(true);
          return;
        }
        if (performance.now() - began >= deadlineMs) {
          resolve(false);
          return;
        }
        setTimeout(look, 60);
      };
      look();
    });
  }

  async function recoverSpentPass() {
    const target = AnubisRecover.redirTarget(location.search, location.href);
    if (!target) return false;
    if (!(await spentPageText(4000))) return false;

    let stored = "";
    try {
      stored = sessionStorage.getItem(AnubisRecover.GUARD_KEY) || "";
    } catch (_) {
      /* storage off: the guard below still applies to this attempt */
    }
    const gate = AnubisRecover.guard(stored, Date.now());
    try {
      sessionStorage.setItem(AnubisRecover.GUARD_KEY, gate.value);
    } catch (_) {
      /* best effort */
    }
    if (!gate.allowed) {
      console.log("[anubis-native] the challenge keeps coming back spent; leaving the error page alone");
      return false;
    }
    console.log(`[anubis-native] challenge already spent; following redir to ${target}`);
    location.replace(target);
    return true;
  }

  // ---- start -----------------------------------------------------------

  // "Auto skip challenges" (popup checkbox): when off, leave the page's own
  // solver alone. A manual "Solve this page" click forces activation.
  async function autoSkipEnabled() {
    try {
      const got = await browser.storage.local.get({ anubis_auto_skip: true });
      return got.anubis_auto_skip !== false;
    } catch (_) {
      return true;
    }
  }

  let activated = false;

  async function fullBypassAuthorized() {
    if (typeof AnubisBypass === "undefined") return false;
    if (AnubisBypass.isPrivateHost(location.hostname)) return true;
    try {
      const got = await browser.storage.local.get({ anubis_allow_remote_bypass: false });
      return got.anubis_allow_remote_bypass === true;
    } catch (_) {
      return false;
    }
  }

  /** Full policy bypass: X-Original-Uri spoof against ALLOW rules, no wait/PoW. */
  async function tryFullBypass(chal) {
    if (typeof AnubisBypass === "undefined") return false;
    if (!(await fullBypassAuthorized())) return false;
    // The challenge may be rendered under /.within.website/?redir=<target>.
    // Probe and re-navigate to the *protected* URL, not the challenge URL:
    // navigating the challenge URL with the spoof header makes Anubis answer
    // with a redirect to the target and burns the one-shot header.
    let targetUrl = location.href;
    try {
      const here = new URL(location.href);
      if (here.pathname.startsWith("/.within.website/")) {
        const redir = here.searchParams.get("redir");
        if (redir) targetUrl = new URL(redir, here).toString();
      }
    } catch (_) { /* keep location.href */ }
    if (typeof AnubisLook !== "undefined" && AnubisLook.BYPASS_LOOK) {
      LOOK = AnubisLook.BYPASS_LOOK;
    }
    state.challenge = chal;
    state.mode = "bypass";
    state.phase = "running";
    watch();
    paint(true);
    for (const probe of AnubisBypass.PROBE_PATHS) {
      try {
        const resp = await fetch(targetUrl, {
          method: "GET",
          credentials: "same-origin",
          // A fixed gate answers 401 and our local proxy turns that into a 307;
          // do not follow it into rendering a full challenge page on every
          // failed probe. A vulnerable gate answers 200 directly.
          redirect: "manual",
          cache: "no-store",
          headers: AnubisBypass.headersFor(probe),
        });
        const html = await resp.text();
        if (!resp.ok || AnubisBypass.looksLikeChallenge(html)) continue;
        console.log(`[anubis-native] full bypass via X-Original-Uri: ${probe}`);
        // Let the background attach the probe header to a real top-level
        // navigation. That loads the protected page natively (scripts run,
        // relative URLs resolve) instead of document.write() rewriting this one.
        try {
          const reply = await browser.runtime.sendMessage({
            type: "anubis-bypass-navigate",
            probe,
            url: targetUrl,
          });
          if (reply && reply.ok) return true;
        } catch (_) {
          /* background did not handle it: fall back to in-place rewrite */
        }
        if (document.readyState !== "complete") {
          await new Promise((resolve) => {
            addEventListener("load", resolve, { once: true });
          });
        }
        document.open();
        document.write(html);
        document.close();
        return true;
      } catch (_) {
        /* try the next probe */
      }
    }
    LOOK = NORMAL_LOOK;
    state.mode = "native";
    state.phase = "running";
    paint(true);
    return false;
  }

  async function activate(force = false) {
    if (activated) return;
    if (!force && !(await autoSkipEnabled())) return;
    activated = true;

    // Anubis's spent-token error page, not a challenge page: hand the tab back
    // to the site instead of painting a solver panel on the error.
    if (typeof AnubisRecover !== "undefined" &&
        AnubisRecover.isPassPage(location.pathname) &&
        (await recoverSpentPass())) {
      return;
    }

    const chal = await whenChallenge();
    if (!chal) {
      noteCookiePage();
      return;
    }
    if (await tryFullBypass(chal)) return;
    state.challenge = chal;
    state.mode = "native";             // until the host says otherwise
    state.phase = "running";
    watch();
    paint(true);

    // Warm up the fallback while the native host is being tried: the WebGPU
    // self-check for sha256, or the HashX JIT compile plus its GPU check. Argon2id
    // is not primed here: two reference hashes cost seconds, and a native host
    // that answers makes that work pure waste. startFallback() primes it on demand.
    if (canonicalAlgorithm(chal) !== "argon2id") primeFallback(chal).catch(() => {});

    browser.runtime
      .sendMessage({ type: "anubis-native-detected", challenge: chal })
      .catch(() => startFallback());
  }

  globalThis.__anubisActivate = () => activate(true);
  browser.runtime.onMessage.addListener((message) => {
    if (message?.type === "anubis-solve-now") {
      activate(true).catch(() => {});
    }
  });

  await activate(false);
})();
