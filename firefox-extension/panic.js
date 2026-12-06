// panic.js — the screen shown when every nonce in the space has been checked
// and none of them is a solution.
//
// This is the Linux DRM panic aesthetic: dark blue, the public-domain font8x8
// bitmap font (8x16-style stretched 8x8 glyphs), the Tux ASCII logo from
// drivers/gpu/drm/drm_panic_helper.c in the top-left, a QR code with the debug
// details for a maintainer, and the message centred under it.
//
// No network is touched. The QR encoder is the MIT qrcode-generator library
// bundled as qrcode.js; the font is Daniel Hepper's public-domain font8x8.
(() => {
  "use strict";

  const BG = "#000060";
  const FG = "#ffffff";

  // font8x8_basic (public domain, Daniel Hepper / Marcel Sondaar / IBM VGA).
  const FONT_B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGDw8GBgAGAA2NgAAAAAAADY2fzZ/NjYADD4DHjAfDAAAYzMYDGZjABw2HG47M24ABgYDAAAAAAAYDAYGBgwYAAYMGBgYDAYAAGY8/zxmAAAADAw/DAwAAAAAAAAADAwGAAAAPwAAAAAAAAAAAAwMAGAwGAwGAwEAPmNze29nPgAMDgwMDAw/AB4zMBwGMz8AHjMwHDAzHgA4PDYzfzB4AD8DHzAwMx4AHAYDHzMzHgA/MzAYDAwMAB4zMx4zMx4AHjMzPjAYDgAADAwAAAwMAAAMDAAADAwGGAwGAwYMGAAAAD8AAD8AAAYMGDAYDAYAHjMwGAwADAA+Y3t7ewMeAAweMzM/MzMAP2ZmPmZmPwA8ZgMDA2Y8AB82ZmZmNh8Af0YWHhZGfwB/RhYeFgYPADxmAwNzZnwAMzMzPzMzMwAeDAwMDAweAHgwMDAzMx4AZ2Y2HjZmZwAPBgYGRmZ/AGN3f39rY2MAY2dve3NjYwAcNmNjYzYcAD9mZj4GBg8AHjMzMzseOAA/ZmY+NmZnAB4zBw44Mx4APy0MDAwMHgAzMzMzMzM/ADMzMzMzHgwAY2Nja393YwBjYzYcHDZjADMzMx4MDB4Af2MxGExmfwAeBgYGBgYeAAMGDBgwYEAAHhgYGBgYHgAIHDZjAAAAAAAAAAAAAAD/DAwYAAAAAAAAAB4wPjNuAAcGBj5mZjsAAAAeMwMzHgA4MDA+MzNuAAAAHjM/Ax4AHDYGDwYGDwAAAG4zMz4wHwcGNm5mZmcADAAODAwMHgAwADAwMDMzHgcGZjYeNmcADgwMDAwMHgAAADN/f2tjAAAAHzMzMzMAAAAeMzMzHgAAADtmZj4GDwAAbjMzPjB4AAA7bmYGDwAAAD4DHjAfAAgMPgwMLBgAAAAzMzMzbgAAADMzMx4MAAAAY2t/fzYAAABjNhw2YwAAADMzMz4wHwAAPxkMJj8AOAwMBwwMOAAYGBgAGBgYAAcMDDgMDAcAbjsAAAAAAAAAAAAAAAAAAA==";
  const FONT = Uint8Array.from(atob(FONT_B64), (c) => c.charCodeAt(0));

  // The Tux + right-hand bar exactly as drm_panic_helper.c contains it.
  const ART = [
    "     .--.        _",
    "    |o_o |      | |",
    "    |:_/ |      | |",
    "   //   \\ \\     |_|",
    "  (|     | )     _",
    " /'\\_   _/`\\    (_)",
    " \\___)=(___/",
  ];

  // Only "the search space is empty" errors should nuke the page. A host that
  // is missing, a failed build or a denied permission must still fall through
  // to the normal fallback path.
  const UNSOLVABLE = /no solution found|full sweep found nothing|UNSOLVED/i;

  function isUnsolvable(error) {
    return UNSOLVABLE.test(String(error ?? ""));
  }

  function glyph(code) {
    return FONT.subarray((code & 127) * 8, (code & 127) * 8 + 8);
  }

  // 8x8 glyphs stretched vertically, which is the 8x16 VGA shape the kernel
  // draws. All coordinates are CSS pixels; the canvas is scaled by DPR.
  function drawText(ctx, text, x, y, sx, sy, color) {
    ctx.fillStyle = color;
    for (let i = 0; i < text.length; i++) {
      const g = glyph(text.charCodeAt(i));
      for (let row = 0; row < 8; row++) {
        const bits = g[row];
        if (!bits) continue;
        for (let col = 0; col < 8; col++) {
          if (bits & (1 << col)) {
            ctx.fillRect(x + (i * 8 + col) * sx, y + row * sy, sx, sy);
          }
        }
      }
    }
  }

  function textWidth(text, sx) {
    return text.length * 8 * sx;
  }

  function drawCentered(ctx, text, y, sx, sy, color, width) {
    drawText(ctx, text, Math.round((width - textWidth(text, sx)) / 2), y,
             sx, sy, color);
  }

  function drawTux(ctx) {
    for (let i = 0; i < ART.length; i++) {
      drawText(ctx, ART[i], 8, 8 + i * 16, 1, 2, FG);
    }
  }

  function panicLines() {
    return [
      "FATAL ERROR!",
      "",
      "please try again later",
      "",
      "fatal: full sweep found nothing",
    ];
  }

  function drawMessage(ctx, W, H, top, ts) {
    const lines = panicLines();
    const lineH = 20 * ts;
    const total = lines.length * lineH;
    let y = Math.max(top, Math.round((H - total) / 2));
    if (y + total > H) y = Math.max(4, H - total - 4);
    for (const line of lines) {
      if (line) drawCentered(ctx, line, y, ts, ts * 2, FG, W);
      y += lineH;
    }
  }

  function qrImage(text) {
    const enc = globalThis.qrcode;
    if (typeof enc !== "function") return null;
    for (const candidate of [text, text.slice(0, 900), text.slice(0, 500)]) {
      try {
        const qr = enc(0, "L");
        qr.addData(candidate);
        qr.make();
        return qr;
      } catch (_) { /* try a shorter payload */ }
    }
    return null;
  }

  function drawQr(ctx, qr, W, H, ts) {
    if (!qr) return null;
    const n = qr.getModuleCount();
    const textH = panicLines().length * 20 * ts;
    let max = Math.min(W * 0.52, H * 0.52, H - textH - 70 * ts);
    if (!isFinite(max) || max < 80) max = Math.min(W * 0.4, H * 0.4);
    let scale = Math.max(2, Math.floor(max / (n + 8)));
    let size = (n + 8) * scale;
    const logoW = 22 * 8 + 8;
    let x = Math.round((W - size) / 2);
    let y = Math.round(H * 0.08);
    if (x < logoW + 8 && y < 8 + ART.length * 16 + 8) {
      y = 8 + ART.length * 16 + 8;
    }
    // If the message below would run off the screen, shrink the QR by one
    // module-scale step until it fits.
    while (y + size + textH + 20 > H && scale > 2) {
      scale--;
      size = (n + 8) * scale;
      x = Math.round((W - size) / 2);
    }
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(x, y, size, size);
    ctx.fillStyle = BG;
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (qr.isDark(r, c)) {
          ctx.fillRect(x + (c + 4) * scale, y + (r + 4) * scale, scale, scale);
        }
      }
    }
    return { bottom: y + size };
  }

  function debugText(info) {
    const lines = [
      "anubis-solver fatal sweep",
      `version=${info.version ?? "?"}`,
      "fatal: full sweep found nothing",
      `algorithm=${info.algorithm ?? "?"}`,
      `difficulty=${info.difficulty ?? "?"}`,
      `challenge=${info.challenge ?? "?"}`,
      `randomData=${info.randomData ?? "?"}`,
      `backend=${info.backend ?? "?"}`,
      `url=${info.url ?? "?"}`,
      `ua=${info.ua ?? "?"}`,
    ];
    let text = lines.join("\n");
    if (text.length > 1400) text = text.slice(0, 1400);
    return text;
  }

  function markup() {
    const msg = panicLines().filter(Boolean).join(" ");
    return `
<style>
  html, body {
    margin: 0 !important;
    padding: 0 !important;
    background: #000060 !important;
    overflow: hidden !important;
  }
  .anubis-panic {
    position: fixed;
    inset: 0;
    z-index: 2147483647;
    background: #000060;
  }
  .anubis-panic canvas {
    display: block;
    width: 100vw;
    height: 100vh;
    image-rendering: pixelated;
  }
  .anubis-panic-sr {
    position: absolute;
    width: 1px; height: 1px;
    margin: -1px; padding: 0; border: 0;
    overflow: hidden; clip: rect(0 0 0 0);
    white-space: nowrap;
  }
</style>
<div class="anubis-panic" role="alert" aria-live="assertive">
  <canvas id="anubis-panic-canvas" aria-hidden="true"></canvas>
  <div class="anubis-panic-sr">${msg}</div>
</div>`;
  }

  function paint(info = {}) {
    const doc = globalThis.document;
    if (!doc) return;
    const canvas = doc.getElementById("anubis-panic-canvas");
    if (!canvas) return;
    // Apply these through CSSOM as well as the <style> block: a page CSP that
    // rejects inline styles would otherwise leave a 300x150 canvas in the
    // corner. CSSOM writes are not blocked by style-src.
    try {
      doc.documentElement.style.cssText =
        "margin:0;padding:0;background:#000060;overflow:hidden";
      if (doc.body) {
        doc.body.style.cssText = "margin:0;background:#000060;overflow:hidden";
      }
      canvas.style.cssText =
        "display:block;width:100vw;height:100vh;background:#000060;" +
        "image-rendering:pixelated";
      const sr = doc.querySelector(".anubis-panic-sr");
      if (sr) {
        sr.style.cssText =
          "position:absolute;width:1px;height:1px;margin:-1px;padding:0;" +
          "border:0;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap";
      }
    } catch (_) {}
    const W = Math.max(320, Math.round(globalThis.innerWidth || 640));
    const H = Math.max(240, Math.round(globalThis.innerHeight || 480));
    const dpr = Math.max(1, Math.min(3, Math.round(globalThis.devicePixelRatio || 1)));
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.imageSmoothingEnabled = false;
    ctx.fillStyle = BG;
    ctx.fillRect(0, 0, W, H);

    drawTux(ctx);

    const ts = W >= 900 ? 2 : 1;
    const qr = qrImage(debugText(info));
    const placed = drawQr(ctx, qr, W, H, ts);
    const textTop = placed ? placed.bottom + Math.round(H * 0.035)
                           : Math.round(H * 0.45);
    drawMessage(ctx, W, H, textTop, ts);
  }

  globalThis.AnubisPanic = { isUnsolvable, markup, paint, debugText, ART };
})();
