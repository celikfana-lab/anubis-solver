// background.js — the extension side of native messaging.
//
// Native messaging cannot be used from a content script, so the content script
// only finds the challenge and draws; everything else happens here.
//
// Flow: the content script sees <script id="anubis_challenge"> -> this asks the
// native host over a *port* (so the host can stream progress frames) -> each
// frame is relayed to the tab's panel -> the final frame carries the nonce and
// this navigates to the pass URL.
//
// A port is used instead of sendNativeMessage because the host writes a frame
// every ~120 ms: one-shot messaging would take only the first and drop the rest.
//
// The point is the engine: the in-page solver is single-core WebAssembly, while
// the native host uses the SHA-NI/AVX2 kernels, every core, and an accelerator
// when one is available.
//
// The page's own solver is stopped at the network layer: once a tab has shown a
// challenge, its .wasm requests under /.within.website/ are cancelled, so the
// single-core in-page miner never starts and the progress bar is ours. If the
// page asks us to stand down (nothing of ours worked), the tab is unblocked.

const PASS_PATH = "/.within.website/x/cmd/anubis/api/pass-challenge";

/** tabId -> true while a native solve is running for that tab */
const solving = new Map();

/** tabIds whose challenge we took over: their own wasm module is cancelled */
const challenged = new Set();

/** tabId -> probe path for a one-shot full-bypass navigation */
const bypassNext = new Map();
let bypassHeadersBlocking = false;

/* The page's own solver is cancelled so it cannot race ours. The blocking form
 * needs the webRequestBlocking permission, which is privileged on Firefox for
 * Android: registering with ["blocking"] there throws and would take the whole
 * background script down with it (no native relay, no fallback tier). Register
 * defensively and keep an observing listener when blocking is refused - the
 * extension still works, the page's solver just also keeps running. */
const anubisBlockFilter = {
  urls: ["*://*/*"],
  types: ["script", "xmlhttprequest", "other", "object_subrequest"],
};
function onAnubisRequest(details) {
  if (details.tabId < 0 || !challenged.has(details.tabId)) return {};
  // Only the module Anubis's own solver would compile (see block.js). The
  // page keeps its scripts and its pass-challenge navigation.
  if (typeof AnubisBlock !== "undefined" && AnubisBlock.isAnubisSolver(details.url)) {
    console.log(`[anubis-native] blocked the page's wasm: ${details.url}`);
    return { cancel: true };
  }
  return {};
}
try {
  browser.webRequest.onBeforeRequest.addListener(onAnubisRequest, anubisBlockFilter, ["blocking"]);
} catch (err) {
  console.log(`[anubis-native] webRequest blocking is not available (${err}); observing only`);
  try {
    browser.webRequest.onBeforeRequest.addListener(onAnubisRequest, anubisBlockFilter);
  } catch (err2) {
    console.log(`[anubis-native] webRequest is not available at all (${err2})`);
  }
}

// The full-bypass probe found a working X-Original-Uri path in the content
// script. Add it as a real request header on the next top-level navigation, so
// the gate returns the protected page natively (scripts and all) instead of the
// content script trying to rewrite the document with document.write().
function onBypassHeaders(details) {
  if (details.tabId < 0 || details.type !== "main_frame") return {};
  const entry = bypassNext.get(details.tabId);
  if (!entry) return {};
  bypassNext.delete(details.tabId);
  const headers = (details.requestHeaders || []).filter((h) =>
    !/^x-original-uri$/i.test(h.name) && !/^x-forwarded-uri$/i.test(h.name));
  headers.push({ name: "X-Original-Uri", value: entry.probe });
  headers.push({ name: "X-Forwarded-Uri", value: entry.probe });
  return { requestHeaders: headers };
}
const bypassFilter = { urls: ["<all_urls>"], types: ["main_frame"] };
try {
  browser.webRequest.onBeforeSendHeaders.addListener(
    onBypassHeaders, bypassFilter, ["blocking", "requestHeaders"]);
  bypassHeadersBlocking = true;
} catch (err) {
  console.log(`[anubis-native] header rewriting is not available (${err})`);
  try {
    browser.webRequest.onBeforeSendHeaders.addListener(
      onBypassHeaders, bypassFilter, ["requestHeaders"]);
  } catch (err2) {
    console.log(`[anubis-native] onBeforeSendHeaders is not available (${err2})`);
  }
}

browser.tabs.onRemoved.addListener((tabId) => {
  challenged.delete(tabId);
  solving.delete(tabId);
  bypassNext.delete(tabId);
});
browser.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status === "loading" || info.url) challenged.delete(tabId);
});

async function activeTab() {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  return tab ?? null;
}

/** One row for the toolbar panel. Best effort: a solve never waits on this. */
function recordSolve(entry) {
  if (typeof AnubisStats === "undefined") return;
  AnubisStats.record({ ...entry, at: Date.now() }).catch(() => {});
}

function passUrl(tabUrl, challenge, solution) {
  const url = new URL(PASS_PATH, tabUrl);
  url.searchParams.set("id", challenge.id ?? "");
  url.searchParams.set("response", solution.response);
  url.searchParams.set("nonce", String(solution.nonce));
  url.searchParams.set("redir", tabUrl);
  url.searchParams.set("elapsedTime", String(Math.max(1, Math.round(solution.elapsedMs))));
  return url.toString();
}

function relay(tabId, frame) {
  browser.tabs
    .sendMessage(tabId, { type: "anubis-native-progress", frame })
    .catch(() => {}); // the tab may already be navigating away
}

/** Solve one challenge for one tab, streaming progress back to its panel. */
function solveForTab(tabId, tabUrl, challenge) {
  if (solving.has(tabId)) return;
  solving.set(tabId, true);

  let finished = false;
  let started = null;          // what the start frame said, for the stats panel
  let transport = null;

  const unblockPage = () => {
    relay(tabId, { event: "unavailable" });
    browser.tabs
      .sendMessage(tabId, { type: "anubis-native-mode", platform: platform() })
      .catch(() => {});
  };

  const stop = () => {
    if (finished) return false;
    finished = true;
    solving.delete(tabId);
    try { transport?.close(); } catch (_) { /* already gone */ }
    return true;
  };

  const noHost = (err) => {
    if (!stop()) return;
    unblockPage();
    const message = err?.message ?? String(err);
    notify("solver host not reachable", withInstallHint(message));
  };

  transport = AnubisTransport.stream({
    cmd: "solve_stream",
    algorithm: challenge.algorithm,
    randomData: challenge.randomData,
    difficulty: challenge.difficulty,
  }, {
    onFrame(frame) {
      relay(tabId, frame);
      if (frame.event === "start") {
        started = { kernel: frame.kernel, rate: frame.rate };
        return;
      }
      if (frame.event !== "done") return;
      // A stream has one end, and the challenge is single-use: a duplicate done
      // frame would navigate twice and the second redemption answers 500
      // "double_spend".
      if (finished) return;
      finished = true;
      solving.delete(tabId);
      try { transport?.close(); } catch (_) { /* already gone */ }
      if (frame.ok) {
        recordSolve({
          algorithm: challenge.algorithm,
          difficulty: challenge.difficulty,
          engine: frame.kernel || started?.kernel || "native",
          ms: frame.elapsedMs ?? 0,
          rate: frame.rate ?? started?.rate ?? 0,
          url: tabUrl,
        });
        browser.tabs.update(tabId, { url: passUrl(tabUrl, challenge, frame) });
      } else {
        notify("solve failed", frame.error ?? "unknown error");
      }
    },
    onUnavailable(err) {
      noHost(err);
    },
    onDisconnect(err) {
      if (finished) return;
      // Connected, then the host went away before a done frame. The page must
      // still get its wasm fallback and a final error, as with native messaging.
      if (!stop()) return;
      unblockPage();
      relay(tabId, { event: "done", ok: false,
                     error: err?.message ?? "the host disconnected" });
      notify("solver host stopped", withInstallHint(err?.message ?? String(err)));
    },
  });
}

// The content script's auto-detection.
browser.runtime.onMessage.addListener((message, sender) => {
  if (!message) return;
  if (message.type === "anubis-unblock") {
    if (sender.tab?.id != null) challenged.delete(sender.tab.id);
    return;
  }
  if (message.type === "anubis-bypass-navigate") {
    const tabId = sender.tab?.id;
    if (tabId == null || !bypassHeadersBlocking) return Promise.resolve({ ok: false });
    const probe = message.probe;
    if (typeof probe !== "string" || !probe) return Promise.resolve({ ok: false });
    bypassNext.set(tabId, { probe });
    const url = message.url || sender.tab.url;
    return browser.tabs.update(tabId, { url })
      .then(() => ({ ok: true }))
      .catch(() => {
        bypassNext.delete(tabId);
        return { ok: false };
      });
  }
  if (message.type !== "anubis-native-detected") return;
  if (!sender.tab?.id) return;
  challenged.add(sender.tab.id);
  solveForTab(sender.tab.id, sender.tab.url, message.challenge);
});

// The toolbar button: re-run detection on the active tab (useful when the
// content script ran before the challenge element existed, or for a retry).
// Android has no toolbar button object at all (and browserAction can be absent
// in other shells); the extension is still usable from the page icon, so the
// listener is registered conditionally rather than breaking the whole script.
if (browser.browserAction?.onClicked) browser.browserAction.onClicked.addListener(async () => {
  const tab = await activeTab();
  if (!tab || !tab.id) return;
  if (solving.has(tab.id)) {
    notify("already solving", "the native host is working on this tab");
    return;
  }
  try {
    await browser.tabs.executeScript(tab.id, { file: "content.js" });
  } catch (err) {
    notify("cannot read this page", String(err));
  }
});

/** Where this browser is running: the native host is a per-OS install. */
function platform() {
  const p = (navigator.userAgentData?.platform || navigator.platform || "").toLowerCase();
  if (p.includes("win")) return "windows";
  if (p.includes("mac")) return "macos";
  if (p.includes("linux")) return "linux";
  return p || "unknown";
}

function withInstallHint(message) {
  if (!/No such native application|not found/i.test(message)) return message;
  return `${message}\n\nRun firefox-extension/install.sh, then restart Firefox.`;
}

function notify(title, message) {
  // notifications are best-effort: absent on Android, and the call itself can
  // fail on some desktops. The console line below is the part that always works.
  try {
    if (typeof browser.notifications?.create === "function") {
      browser.notifications.create({ type: "basic", title, message: message ?? "" }).catch(() => {});
    }
  } catch {
    /* a missing API is not a reason to break the solve path */
  }
  console.log(`[anubis-native] ${title} — ${message ?? ""}`);
}
