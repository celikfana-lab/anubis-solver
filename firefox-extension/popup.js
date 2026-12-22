// popup.js — draw the panel: totals, a bar per engine, the recent solves.
//
// No chart library: two SVG blocks built from strings. Everything numeric comes
// from stats-store.js, which is also what the tests drive.
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const S = globalThis.AnubisStats;

  function esc(text) {
    return String(text).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  }

  /** Horizontal bars: average rate per engine, MH/s. */
  function engineChart(engines) {
    const rows = Object.entries(engines)
      .map(([name, v]) => ({ name, rate: v.rate || v.bestRate || 0, n: v.n, best: v.bestRate || 0 }))
      .filter((r) => r.rate > 0)
      .sort((a, b) => b.rate - a.rate);
    if (!rows.length) return `<div class="empty">No speed recorded yet — solve once and this fills in.</div>`;

    const width = 356, labelW = 86, rowH = 20, pad = 4;
    const top = rows[0].rate;
    const height = rows.length * rowH + pad * 2;
    const parts = rows.map((r, i) => {
      const y = pad + i * rowH;
      const w = Math.max(2, ((width - labelW - 46) * r.rate) / top);
      return `
        <text class="lbl" x="0" y="${y + 12}">${esc(r.name)}</text>
        <rect x="${labelW}" y="${y + 2}" width="${w}" height="${rowH - 8}" rx="3" fill="#58c8ff" opacity="${0.55 + 0.45 * (r.rate / top)}"/>
        <text class="val" x="${labelW + w + 5}" y="${y + 12}">${S.humanRate(r.rate)}</text>`;
    }).join("");
    return `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="speed by engine">${parts}</svg>`;
  }

  /** Bars: the last solves, height = time, green = ours, grey = the page would have taken. */
  function recentChart(recent) {
    if (!recent.length) return `<div class="empty">Nothing yet.</div>`;
    const rows = recent.slice(0, 12).reverse();
    const width = 356, height = 74, gap = 4;
    const slot = (width - gap * (rows.length - 1)) / rows.length;
    const maxMs = Math.max(...rows.map((r) => Math.max(r.ms, S.pageMs(r.algorithm, r.difficulty) || 0)), 1);
    const bars = rows.map((r, i) => {
      const x = i * (slot + gap);
      const ours = Math.max(1, (height * r.ms) / maxMs);
      const page = S.pageMs(r.algorithm, r.difficulty);
      const pageH = page ? Math.max(1, (height * Math.min(page, maxMs)) / maxMs) : 0;
      const better = page ? r.ms < page : true;
      return `
        <rect x="${x}" y="${height - pageH}" width="${slot}" height="${pageH}" fill="#333b48"/>
        <rect x="${x}" y="${height - ours}" width="${slot}" height="${ours}" fill="${better ? "#8fe3a8" : "#e0a05a"}"/>
        <title>${esc(r.engine)} · ${esc(r.algorithm)} d${r.difficulty} · ${S.humanMs(r.ms)}${
          page ? ` (page ≈ ${S.humanMs(page)})` : ""}</title>`;
    }).join("");
    return `<svg viewBox="0 0 ${width} ${height + 12}" role="img" aria-label="recent solves">
      <line class="axis" x1="0" y1="${height}" x2="${width}" y2="${height}"/>
      ${bars}
      <text class="lbl" x="0" y="${height + 10}">last ${rows.length} solves — green beats the page, grey is what the page would have taken</text>
    </svg>`;
  }

  function recentList(recent) {
    if (!recent.length) return `<div class="empty">Nothing yet.</div>`;
    return `<ol>${recent.slice(0, 6).map((r) => `
      <li><span class="e">${esc(r.engine)}</span>
          <span class="m">${esc(r.algorithm)} d${r.difficulty} · ${S.humanMs(r.ms)}${
            r.rate ? ` · ${S.humanRate(r.rate)}` : ""}</span></li>`).join("")}</ol>`;
  }

  async function render() {
    const entries = await S.all();
    const sum = S.summarize(entries);

    $("version").textContent = browser.runtime.getManifest().version;
    $("count").textContent = String(sum.count);
    $("spent").textContent = S.humanMs(sum.totalMs);
    $("saved").textContent = sum.compared ? S.humanMs(sum.savedMs) : "—";

    const engines = Object.entries(sum.engines);
    if (engines.length) {
      const fastest = engines.sort((a, b) => (b[1].rate || 0) - (a[1].rate || 0))[0][0];
      $("fastest").textContent = fastest;
    } else {
      $("fastest").textContent = "—";
    }

    $("engines").innerHTML = engineChart(sum.engines);
    $("recent").innerHTML = recentChart(sum.recent) + recentList(sum.recent);
    $("note").textContent = sum.compared
      ? `"Saved" compares each solve with what Anubis's own in-page solver would have needed ` +
        `(${(S.PAGE_RATE.sha256 / 1e6).toFixed(1)} M hashes/s for sha256, ` +
        `${(S.PAGE_RATE.hashx / 1e6).toFixed(1)} M for hashx). One solve stops at its first hit, ` +
        `so the per-solve numbers are noisy; the totals are the useful part.`
      : `Nothing to compare against yet: solve a challenge and the panel fills in.`;
  }

  $("clear").addEventListener("click", async () => {
    await S.clear();
    await render();
  });

  $("resolve").addEventListener("click", async () => {
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    if (tab && tab.id != null) {
      try {
        await browser.tabs.sendMessage(tab.id, { type: "anubis-solve-now" });
      } catch (_) {
        try {
          await browser.tabs.executeScript(tab.id, { file: "content.js" });
          await browser.tabs.executeScript(tab.id, {
            code: "globalThis.__anubisActivate && globalThis.__anubisActivate();",
          });
        } catch (err) {
          console.warn("[anubis-solver] cannot inject here:", err);
        }
      }
    }
    window.close();
  });

  // ---- auto skip challenges -------------------------------------------
  async function initAutoSkip() {
    const box = $("auto-skip");
    if (!box) return;
    let got = {};
    try {
      got = await browser.storage.local.get({ anubis_auto_skip: true });
    } catch (_) { /* default on */ }
    box.checked = got.anubis_auto_skip !== false;
    box.addEventListener("change", async () => {
      try {
        await browser.storage.local.set({ anubis_auto_skip: box.checked });
        $("auto-skip-note").textContent = box.checked
          ? "Auto skip challenges is on: challenge pages are solved and skipped automatically."
          : "Auto skip challenges is off: the page's own solver handles challenges unless you click Solve this page.";
      } catch (err) {
        $("auto-skip-note").textContent = `Could not save auto-skip: ${err.message || err}`;
      }
    });
  }

  async function initRemoteBypass() {
    const box = $("allow-remote-bypass");
    if (!box) return;
    let got = {};
    try {
      got = await browser.storage.local.get({ anubis_allow_remote_bypass: false });
    } catch (_) { /* default off */ }
    box.checked = got.anubis_allow_remote_bypass === true;
    box.addEventListener("change", async () => {
      try {
        await browser.storage.local.set({ anubis_allow_remote_bypass: box.checked });
        $("allow-remote-bypass-note").textContent = box.checked
          ? "Remote full bypass is ON — only use it against systems you are authorized to test."
          : "Remote full bypass is OFF; bypass attempts stay limited to loopback/private targets.";
      } catch (err) {
        $("allow-remote-bypass-note").textContent = `Could not save remote-bypass setting: ${err.message || err}`;
      }
    });
  }


  // ---- per-algorithm backends -----------------------------------------
  //
  // The native host owns the benchmark and the saved choice (the same JSON
  // file the CLI uses), so a solve started from this extension and a solve
  // started from `python3 anubis_solver.py` agree on which backend to use.
  const ALGORITHMS = ["fast", "sha256", "argon2id", "hashx", "meatrider"];
  const BACKENDS = {
    fast: ["cuda", "i915", "levelzero", "vulkan", "opencl", "cpu"],
    sha256: ["cuda", "i915", "levelzero", "vulkan", "opencl", "tpu", "ptx", "cpu"],
    argon2id: ["cuda", "levelzero", "vulkan", "cpu"],
    hashx: ["cuda", "i915", "levelzero", "vulkan", "ptx", "cpu"],
    meatrider: ["cpu", "shani", "avx2", "avx512", "opencl", "vulkan", "levelzero", "cuda", "tpu"],
  };
  let backendRates = null;   // last benchmark: {alg: [{backend, ok, rate}]}

  function hostRequest(message, timeoutMs = 60000) {
    return AnubisTransport.request(message, timeoutMs);
  }

  async function initHostMode() {
    const sel = $("host-mode");
    if (!sel) return;
    let got = {};
    try {
      got = await browser.storage.local.get([
        "anubis_host_mode", "anubis_ws_url", "anubis_ws_token",
      ]);
    } catch (_) { /* defaults below */ }
    const mode = ["auto", "websocket", "native"].includes(got.anubis_host_mode)
      ? got.anubis_host_mode : "auto";
    sel.value = mode;
    const url = got.anubis_ws_url || AnubisTransport.DEFAULT_WS_URL;
    $("host-mode-note").textContent = got.anubis_ws_token ? `${url} (token set)` : url;
    sel.addEventListener("change", async () => {
      try {
        await browser.storage.local.set({ anubis_host_mode: sel.value });
        $("bench-note").textContent =
          `Host mode: ${sel.value}. The next solve or popup request uses it.`;
      } catch (err) {
        $("bench-note").textContent = `Could not save host mode: ${err.message || err}`;
      }
    });
  }

  function rateLabel(row) {
    if (!row || !row.ok) return "not available";
    const r = row.rate || 0;
    if (r >= 1e9) return `${(r / 1e9).toFixed(2)} G/s`;
    if (r >= 1e6) return `${(r / 1e6).toFixed(2)} M/s`;
    if (r >= 1e3) return `${(r / 1e3).toFixed(1)} k/s`;
    return `${r.toFixed(1)}/s`;
  }

  function backendSelect(alg, chosen) {
    const rows = backendRates?.[alg] || [];
    const options = ["auto", ...(rows.length ? rows.map((r) => r.backend) : BACKENDS[alg])];
    return `<select id="be-${esc(alg)}" data-alg="${esc(alg)}">` + options.map((name) => {
      const row = rows.find((r) => r.backend === name);
      const label = name === "auto"
        ? "auto (built-in order)"
        : `${name}${row ? ` — ${rateLabel(row)}` : ""}`;
      return `<option value="${esc(name)}"${name === chosen ? " selected" : ""}>${esc(label)}</option>`;
    }).join("") + `</select>`;
  }

  async function renderBackends() {
    const el = $("backends");
    let state;
    try {
      state = await hostRequest({ cmd: "get_backends" });
    } catch (err) {
      el.innerHTML = `<div class="empty">Solver host not available: ${esc(err.message || err)}</div>`;
      return;
    }
    const chosen = state.backends || {};
    const rows = ALGORITHMS.map((alg) => {
      const current = chosen[alg] || "auto";
      const rate = backendRates?.[alg]?.find((r) => r.backend === current);
      return `<div class="backend">
        <label for="be-${esc(alg)}">${esc(alg)}</label>
        ${backendSelect(alg, current)}
        <span class="rate">${rate ? `saved: ${esc(rateLabel(rate))}` : ""}</span>
      </div>`;
    }).join("");
    el.innerHTML = rows;
    el.querySelectorAll("select").forEach((sel) => {
      sel.addEventListener("change", async () => {
        const alg = sel.dataset.alg;
        const backend = sel.value;
        $("bench-note").textContent = `Saving ${alg} → ${backend}…`;
        try {
          await hostRequest({ cmd: "set_backend", algorithm: alg, backend });
          $("bench-note").textContent = `Saved ${alg} → ${backend}. The next solve uses it.`;
        } catch (err) {
          $("bench-note").textContent = `Could not save: ${err.message || err}`;
        }
      });
    });
  }

  $("bench").addEventListener("click", async () => {
    const button = $("bench");
    button.disabled = true;
    button.textContent = "Benchmarking…";
    $("bench-note").textContent = "Measuring every backend for all five algorithms; this takes a few seconds.";
    try {
      const reply = await hostRequest({ cmd: "autotune", budgetMs: 3000 });
      if (!reply.ok) throw new Error(reply.error || "benchmark failed");
      backendRates = {};
      for (const item of reply.benchmark?.backends || []) {
        backendRates[item.algorithm] = item.results || [];
      }
      const chosen = Object.entries(reply.benchmark?.backends || [])
        .map((item) => `${item.algorithm}: ${item.fastest}`)
        .join(", ");
      $("bench-note").textContent = `Chosen fastest — ${chosen}.`;
      await renderBackends();
    } catch (err) {
      $("bench-note").textContent = `Benchmark failed: ${err.message || err}`;
    } finally {
      button.disabled = false;
      button.textContent = "Benchmark & use fastest";
    }
  });

  renderBackends();
  initHostMode();
  initAutoSkip();
  initRemoteBypass();

  render();
})();
