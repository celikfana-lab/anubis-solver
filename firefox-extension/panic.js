// panic.js — the screen shown when every nonce in the space has been checked
// and none of them is a solution.
//
// This is deliberately the Linux DRM panic aesthetic: black, white, one
// monospace font, the Tux ASCII logo from drivers/gpu/drm/drm_panic_helper.c,
// and the message centred on an otherwise dead page.
(() => {
  "use strict";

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

  function markup() {
    return `
<style>
  html, body {
    margin: 0 !important;
    padding: 0 !important;
    background: #000060 !important;
    color: #ffffff !important;
    overflow: hidden !important;
  }
  .anubis-panic {
    position: fixed;
    inset: 0;
    z-index: 2147483647;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 0;
    background: #000060;
    color: #fff;
    font-family: "DejaVu Sans Mono", "Liberation Mono", ui-monospace,
                 SFMono-Regular, Menlo, Consolas, monospace;
    text-align: center;
    padding: 24px;
    box-sizing: border-box;
  }
  .anubis-panic pre {
    margin: 0 0 26px;
    font: inherit;
    font-size: clamp(11px, 1.55vw, 16px);
    line-height: 1.18;
    white-space: pre;
    color: #fff;
  }
  .anubis-panic h1 {
    margin: 0;
    font: inherit;
    font-size: clamp(24px, 3.4vw, 38px);
    line-height: 1.1;
    font-weight: 700;
    letter-spacing: .04em;
  }
  .anubis-panic .sub {
    margin: 18px 0 0;
    font: inherit;
    font-size: clamp(13px, 1.5vw, 18px);
    color: #fff;
  }
  .anubis-panic .err {
    margin: 28px 0 0;
    font: inherit;
    font-size: clamp(12px, 1.35vw, 16px);
    color: #c9d4ff;
  }
  .anubis-panic .cursor {
    display: inline-block;
    margin-left: .45em;
    color: #fff;
    animation: anubis-panic-blink 1.05s steps(1, end) infinite;
  }
  @keyframes anubis-panic-blink {
    50% { opacity: 0; }
  }
  @media (prefers-reduced-motion: reduce) {
    .anubis-panic .cursor { animation: none; }
  }
</style>
<div class="anubis-panic" role="alert" aria-live="assertive">
  <pre aria-hidden="true">${ART.join("\n")}</pre>
  <h1>FATAL ERROR!</h1>
  <p class="sub">please try again later</p>
  <p class="err">fatal: full sweep found nothing<span class="cursor">▮</span></p>
</div>`;
  }

  globalThis.AnubisPanic = { isUnsolvable, markup, ART };
})();
