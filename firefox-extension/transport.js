// transport.js — the two ways the extension reaches the local solver host.
//
//   native   browser.runtime.connectNative("anubis_solver")
//            stdio JSON frames, Firefox launches anubis_native.py
//   websocket ws://127.0.0.1:8765/ (or the saved anubis_ws_url)
//            a long-lived local server, same JSON commands/frames over WS
//
// The stored key `anubis_host_mode` picks the path:
//   "auto"      WebSocket first, native messaging if it is not listening (default)
//   "websocket" WebSocket only
//   "native"    native messaging only
//
// `anubis_ws_token`, when set, is appended as ?token=... to the WebSocket URL.
(() => {
  "use strict";

  const NATIVE_HOST = "anubis_solver";
  const DEFAULT_WS_URL = "ws://127.0.0.1:8765/";
  const WS_CONNECT_TIMEOUT_MS = 1200;
  const MODES = new Set(["auto", "websocket", "native"]);

  async function config() {
    let mode = "auto";
    let url = DEFAULT_WS_URL;
    let token = "";
    try {
      const got = await browser.storage.local.get([
        "anubis_host_mode", "anubis_ws_url", "anubis_ws_token",
      ]);
      if (MODES.has(got.anubis_host_mode)) mode = got.anubis_host_mode;
      if (typeof got.anubis_ws_url === "string" && got.anubis_ws_url.trim()) {
        url = got.anubis_ws_url.trim();
      }
      if (typeof got.anubis_ws_token === "string") token = got.anubis_ws_token;
    } catch (_) {
      /* storage can be unavailable in a test page: use the defaults */
    }
    if (token) {
      try {
        const u = new URL(url);
        u.searchParams.set("token", token);
        url = u.toString();
      } catch (_) {
        /* keep the malformed URL; WebSocket will report it */
      }
    }
    return { mode, url };
  }

  /**
   * Open a WebSocket stream. handlers:
   *   onFrame(frame)        one decoded JSON frame from the server
   *   onUnavailable(error)  could not connect; safe to try another transport
   *   onDisconnect(error)   connected, then closed before the caller closed it
   * Returns { close() }.
   */
  function openWs(message, handlers) {
    let ws = null;
    let stopped = false;
    let opened = false;
    let failed = false;
    let timer = 0;
    const handle = {
      close() {
        if (stopped) return;
        stopped = true;
        clearTimeout(timer);
        try { ws?.close(); } catch (_) { /* already gone */ }
      },
    };
    config().then(({ url }) => {
      if (stopped) return;
      try {
        ws = new WebSocket(url);
      } catch (err) {
        failed = true;
        handlers.onUnavailable?.(err);
        return;
      }
      timer = setTimeout(() => {
        if (stopped || opened || failed) return;
        failed = true;
        try { ws.close(); } catch (_) { /* already gone */ }
        handlers.onUnavailable?.(new Error("WebSocket connect timed out"));
      }, WS_CONNECT_TIMEOUT_MS);
      ws.onopen = () => {
        if (stopped) {
          try { ws.close(); } catch (_) { /* already gone */ }
          return;
        }
        opened = true;
        clearTimeout(timer);
        try {
          ws.send(JSON.stringify(message));
        } catch (err) {
          handle.close();
          handlers.onUnavailable?.(err);
        }
      };
      ws.onmessage = (event) => {
        if (stopped) return;
        let frame;
        try {
          frame = JSON.parse(event.data);
        } catch (_) {
          return;
        }
        handlers.onFrame?.(frame);
      };
      ws.onerror = () => {
        if (opened || failed) return;
        failed = true;
        clearTimeout(timer);
        handlers.onUnavailable?.(new Error("WebSocket connection failed"));
      };
      ws.onclose = () => {
        clearTimeout(timer);
        if (stopped) return;
        if (!opened) {
          if (!failed) {
            failed = true;
            handlers.onUnavailable?.(new Error("WebSocket closed before opening"));
          }
          return;
        }
        stopped = true;
        handlers.onDisconnect?.(new Error("WebSocket closed"));
      };
    });
    return handle;
  }

  /**
   * Open a native-messaging stream. handlers: onFrame, onUnavailable,
   * onDisconnect. Returns { close() }.
   */
  function openNative(message, handlers) {
    let port = null;
    let stopped = false;
    const handle = {
      close() {
        if (stopped) return;
        stopped = true;
        try { port?.disconnect(); } catch (_) { /* already gone */ }
      },
    };
    try {
      if (typeof browser.runtime.connectNative !== "function") {
        throw new Error("native messaging is not available in this browser");
      }
      port = browser.runtime.connectNative(NATIVE_HOST);
    } catch (err) {
      handlers.onUnavailable?.(err);
      return handle;
    }
    port.onMessage.addListener((frame) => {
      if (!stopped) handlers.onFrame?.(frame);
    });
    port.onDisconnect.addListener(() => {
      if (stopped) return;
      stopped = true;
      const err = browser.runtime.lastError?.message || "the native host exited";
      handlers.onDisconnect?.(new Error(err));
    });
    try {
      port.postMessage(message);
    } catch (err) {
      handle.close();
      handlers.onUnavailable?.(err);
    }
    return handle;
  }

  /**
   * Stream a command (solve_stream) over the selected transport. In "auto" a
   * failed WebSocket connection falls through to native messaging. handlers:
   * onFrame, onUnavailable (neither transport connected), onDisconnect.
   */
  function stream(message, handlers) {
    let current = null;
    let stopped = false;
    const startNative = (why) => {
      if (stopped) return;
      if (why) {
        console.log("[anubis-transport] WebSocket unavailable, trying native messaging:",
                    String(why.message || why));
      }
      current = openNative(message, {
        onFrame(frame) { if (!stopped) handlers.onFrame?.(frame); },
        onUnavailable(err) { if (!stopped) handlers.onUnavailable?.(err); },
        onDisconnect(err) { if (!stopped) handlers.onDisconnect?.(err); },
      });
    };
    config().then(({ mode }) => {
      if (stopped) return;
      if (mode === "native") {
        startNative();
        return;
      }
      current = openWs(message, {
        onFrame(frame) { if (!stopped) handlers.onFrame?.(frame); },
        onUnavailable(why) {
          if (stopped) return;
          if (mode === "websocket") {
            handlers.onUnavailable?.(why);
            return;
          }
          startNative(why);
        },
        onDisconnect(err) { if (!stopped) handlers.onDisconnect?.(err); },
      });
    });
    return {
      close() {
        stopped = true;
        try { current?.close(); } catch (_) { /* already gone */ }
      },
    };
  }

  /**
   * One request/response command (info, get_backends, set_backend, autotune).
   * Uses the same mode selection as stream().
   */
  function request(message, timeoutMs = 60000) {
    return new Promise((resolve, reject) => {
      let settled = false;
      let handle = null;
      const finish = (fn, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { handle?.close(); } catch (_) { /* already gone */ }
        fn(value);
      };
      const timer = setTimeout(
        () => finish(reject, new Error("host request timed out")), timeoutMs,
      );
      const onFrame = (frame) => finish(resolve, frame);
      const onDisconnect = (err) =>
        finish(reject, err instanceof Error ? err : new Error(String(err)));
      const startNative = (why) => {
        if (settled) return;
        if (why) {
          console.log("[anubis-transport] WebSocket unavailable, trying native messaging:",
                      String(why.message || why));
        }
        handle = openNative(message, {
          onFrame,
          onDisconnect,
          onUnavailable: (err) => finish(reject, err),
        });
      };
      config().then(({ mode }) => {
        if (settled) return;
        if (mode === "native") {
          startNative();
          return;
        }
        handle = openWs(message, {
          onFrame,
          onDisconnect,
          onUnavailable(why) {
            if (settled) return;
            if (mode === "websocket") {
              finish(reject, why instanceof Error ? why : new Error(String(why)));
              return;
            }
            startNative(why);
          },
        });
      });
    });
  }

  globalThis.AnubisTransport = {
    request,
    stream,
    DEFAULT_WS_URL,
    MODES: [...MODES],
  };
})();
