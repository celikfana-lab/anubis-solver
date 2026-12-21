# WebSocket host

A local alternative to Firefox native messaging. The extension can talk to the
same solver over a WebSocket on loopback:

```sh
python3 firefox-extension/ws-host/anubis_ws_server.py
# [anubis-ws] listening on ws://127.0.0.1:8765/
```

The protocol is the native host's JSON commands and frames, sent as WebSocket
text frames. `solve_stream` still emits `start` / `progress` / `done`.

## Extension modes

The toolbar panel has **Host transport**:

| mode | what happens |
|---|---|
| `auto` (default) | try the WebSocket at `ws://127.0.0.1:8765/`, fall back to native messaging |
| `websocket` | WebSocket only |
| `native` | `browser.runtime.connectNative("anubis_solver")` only |

Two optional `browser.storage.local` keys configure the WebSocket endpoint:

```js
browser.storage.local.set({
  anubis_host_mode: "websocket",       // "auto" | "websocket" | "native"
  anubis_ws_url: "ws://127.0.0.1:8765/",
  anubis_ws_token: "shared-secret",    // becomes ?token=...
});
```

Server-side token: `--token shared-secret` or `ANUBIS_WS_TOKEN=...`.

## Safety

- Binds `127.0.0.1` by default; a non-loopback bind prints a warning.
- Rejects WebSocket connections whose `Origin` is an ordinary web page; only
  `moz-extension://` and `chrome-extension://` origins are accepted.
- `--port 0` picks a free port and logs the actual port, useful for tests.
