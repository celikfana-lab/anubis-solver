/*
 * report-beacon.js — let a browser with no DevTools bridge carry its own result
 * home.
 *
 * The desktop harness drives Chrome over the DevTools protocol
 * (tools/webgpu-run.mjs) and reads window.__result directly. A phone is not
 * always reachable that way: Firefox for Android has no CDP endpoint at all, and
 * a phone's Chrome tab is usually busy with the user's own pages. So the page
 * POSTs its result to the little server that served it — webgpu/phone-serve.py —
 * which prints it as one JSON line.
 *
 * Opt in with ?report=1, so opening a page normally still just draws its table.
 * The beacon is one POST, once: a harness that reruns in place would otherwise
 * report every intermediate result.
 */
(() => {
  'use strict';
  if (!new URLSearchParams(location.search).has('report')) return;

  const post = (body) =>
    fetch('/__report', { method: 'POST', body: JSON.stringify(body) })
      .catch(() => { /* no server (file://, a static host): the table still shows the number */ });

  let sent = false;
  const timer = setInterval(() => {
    if (sent || typeof window.__result === 'undefined') return;
    sent = true;
    clearInterval(timer);
    /* The URL identifies which page and which query produced the numbers, so
     * one server log holds a whole matrix of runs without a filename guess. */
    post({ url: location.href, result: window.__result }).then(() => {
      window.__reported = true;
    });
  }, 500);
})();
