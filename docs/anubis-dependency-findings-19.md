# Anubis v1.29.1: Dependency Findings 19 (`docs/` Docusaurus lockfile has 192 OSV advisories and exposes vulnerable `webpack-dev-server` endpoints on `0.0.0.0`)

Companion to:

* [anubis-dependency-findings.md](anubis-dependency-findings.md)
* [anubis-dependency-findings-17.md](anubis-dependency-findings-17.md)
* [anubis-dependency-findings-18.md](anubis-dependency-findings-18.md)
* [anubis-additional-findings-20.md](anubis-additional-findings-20.md)

Target: `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`). Verified against an isolated
copy at `/tmp/opencode/anubis-docs-audit`; the target checkout
`/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis` was left untouched.
The affected tree is the repository's Docusaurus documentation site under
`anubis/docs/`, not the Go server binary and not the statically deployed docs
artifact.

## Summary

| # | Finding | Severity | Preconditions |
|---|---|---|---|
| 1 | The docs-site lockfile (`docs/package-lock.json`) pins 1,386 packages with **192 unique OSV advisory IDs** across 212 package/version hits. In particular it pins `webpack-dev-server 4.15.2` (six advisories), while `docs/package.json:7` explicitly runs `docusaurus start --host 0.0.0.0`. In the real Docusaurus dev server, unauthenticated cross-origin `GET` requests to `/webpack-dev-server/invalidate` and `/webpack-dev-server/open-editor` return `200` and trigger rebuilds/editor launches (verified); dev bundles are also served with `access-control-allow-origin: *`, enabling the documented cross-origin source-exposure paths. | Low (developer workstation/dev-server only; not the Anubis binary or production static docs; requires a developer to run `npm start` on a network-reachable interface or visit an attacker site while it runs) | `cd anubis/docs && npm ci && npm start` (or a developer running `npm run start` from the docs directory). The script binds all interfaces, so any LAN peer can reach the server directly; for the cross-origin CSRF/source-exposure variants, the attacker needs the developer to visit an attacker-controlled page while the dev server is running. No authentication is required. |

## Finding 1 (Low, developer-environment): Docusaurus docs dev server pins vulnerable `webpack-dev-server` and binds `0.0.0.0`

### Root cause and exposure

The docs project is a separate Docusaurus application under
`anubis/docs/`. Its `start` script deliberately overrides Docusaurus's normal
localhost-only default:

```json
// anubis/docs/package.json:5-9
"scripts": {
  "docusaurus": "docusaurus",
  "start": "docusaurus start --host 0.0.0.0",
  "build": "docusaurus build",
```

The docs dependencies are declared at `anubis/docs/package.json:18-29` and the
committed lockfile is `anubis/docs/package-lock.json` (19,033 lines). The lock
resolves `@docusaurus/core 3.8.1` (`docs/package-lock.json:3500` and related
entries), which in turn requires `webpack-dev-server ^4.15.2`
(`docs/package-lock.json:3340`), locking it to `4.15.2`
(`docs/package-lock.json:18630-18634`).

An OSV.dev querybatch over every package in `anubis/docs/package-lock.json`
found **212 package/version hits and 192 unique advisories**. The largest
clusters are:

| Package | Locked version | Unique OSV IDs | Example advisories |
|---|---:|---:|---|
| `node-forge` | 1.3.1 (`docs/package-lock.json:13519`) | 33 | `GHSA-2328-f5f3-gj25`, ... |
| `dompurify` | 3.2.6 (`docs/package-lock.json:8233`) | 24 | `GHSA-39q2-94rc-95cp`, ... |
| `fast-uri` | 3.0.6 (`docs/package-lock.json:8888`) | 12 | `GHSA-333x-w4r6-6crp`, ... |
| `websocket-driver` | 0.7.4 (`docs/package-lock.json:18826`) | 10 | `GHSA-7487-9gcw-9w8w`, ... |
| `mermaid` | 11.11.0 (`docs/package-lock.json:11456`) | 9 | `GHSA-2v8p-3f2j-5mp7`, ... |
| `webpack-dev-server` | 4.15.2 (`docs/package-lock.json:18630`) | 6 | `GHSA-f5vj-f2hx-8m93`, `GHSA-m28w-2pqf-7qgj`, `GHSA-4v9v-hfq4-rm2v`, `GHSA-9jgg-88mc-972h`, `GHSA-79cf-xcqc-c78w`, `GHSA-mx8g-39q3-5c79` |

The `webpack-dev-server` advisories are the clearest dev-server exposure:

* `GHSA-f5vj-f2hx-8m93` (fixed 5.2.6): `/webpack-dev-server/invalidate` and
  `/webpack-dev-server/open-editor` are state-changing `GET` endpoints with no
  same-origin/Sec-Fetch-Site check. Any page a developer visits can trigger
  them cross-origin; repeated invalidations force rebuilds, and repeated
  `open-editor` requests can spawn editor processes and open arbitrary existing
  local files.
* `GHSA-4v9v-hfq4-rm2v`, `GHSA-9jgg-88mc-972h`, `GHSA-79cf-xcqc-c78w`
  (source exposure via classic `<script>`/WebSocket, including plain HTTP
  origins): a malicious page can load the dev server's JavaScript bundles and
  use webpack runtime/prototype tricks to recover module source. Docusaurus
  additionally emits `access-control-allow-origin: *` on dev-server responses
  (observed on `/main.js`), making cross-origin fetches even easier.
* `GHSA-mx8g-39q3-5c79` (HMR WebSocket interception via permissive proxies):
  not reachable unless the docs config defines a broad user proxy with
  `ws: true`; this repo's docs config does not.
* `GHSA-m28w-2pqf-7qgj` (malformed `Host`/`Origin` DoS): Docusaurus sets
  `allowedHosts: 'all'` in its generated webpack-dev-server options
  (`node_modules/@docusaurus/core/lib/commands/start/webpack.js:90`), and
  `webpack-dev-server`'s `checkHeader` returns early before parsing a malformed
  host in that mode. The malformed-Host crash was therefore **not**
  reproducible in the real Docusaurus dev server (see verification).

The lockfile also contains many advisories in build-only/static-site packages
such as `dompurify`, `node-forge`, `mermaid`, `fast-uri`, and
`websocket-driver`. These are shipped in docs build tooling or embedded in
client-side Docusaurus bundles, not in the Anubis server; no production exploit
against the Anubis binary or the deployed static docs is being claimed here.

### Verification

The docs directory was copied to `/tmp/opencode/anubis-docs-audit`, then
installed using the committed lockfile:

```sh
cd /tmp/opencode/anubis-docs-audit
npm ci --no-audit --no-fund
# added 1386 packages in 19s
node -p "require('./node_modules/webpack-dev-server/package.json').version"
# 4.15.2
BROWSER=none npm start -- --port 4123 --no-open
```

The dev server logged:

```text
[INFO] Starting the development server...
[SUCCESS] Docusaurus website is running at: http://localhost:4123/
[webpackbar] Client: Compiled successfully in 31.92s
```

The `--host 0.0.0.0` from `package.json:7` remained active. The following
cross-origin requests were made against `127.0.0.1:4123`:

```sh
curl -i -H 'Origin: https://evil.example' \
  http://127.0.0.1:4123/webpack-dev-server/invalidate
# HTTP/1.1 200 OK
# Content-Length: 0

curl -i -H 'Origin: https://evil.example' \
  'http://127.0.0.1:4123/webpack-dev-server/open-editor?file=/tmp/opencode/docusaurus-start.log'
# HTTP/1.1 200 OK
# Content-Length: 0
```

After the `/invalidate` request, the server log immediately showed a new client
rebuild (`Compiled successfully in 977.61ms`), proving that a cross-origin GET
forces recompilation. The `/open-editor` request returned `200` for an
arbitrary existing path (`/tmp/opencode/docusaurus-start.log`); the headless
test had no `$EDITOR`/VS Code installed, so the resulting editor process was
not observable, but the endpoint accepted the path without an origin check.
On a developer workstation with an editor configured this endpoint spawns the
editor and allows repeated-process/file-open abuse.

The dev bundle was also directly fetchable:

```text
GET http://127.0.0.1:4123/main.js
HTTP/1.1 200 OK
access-control-allow-origin: *
Content-Type: application/javascript; charset=utf-8
Content-Length: 5339372
```

For completeness, the malformed-Host advisory was tested with a raw socket
request:

```http
GET / HTTP/1.1
Host: [::1
Connection: close
```

It returned `HTTP/1.1 200 OK` and the dev-server process stayed alive, because
Docusaurus's `allowedHosts: 'all'` short-circuits `webpack-dev-server`'s host
parser. That specific DoS advisory is therefore not claimed as exploitable in
this configuration.

### Impact

* **Unauthenticated LAN exposure:** `--host 0.0.0.0` makes the docs dev server
  reachable from any host on the developer's network, with no authentication.
  An attacker on that network can call `/webpack-dev-server/invalidate`
  repeatedly (CPU/memory/wall-time rebuild DoS) and `/open-editor` with
  arbitrary existing file paths.
* **Cross-origin abuse from a web page:** when a developer visits an
  attacker-controlled page while `npm start` is running, that page can issue
  blind cross-origin GETs to the two endpoints (forced recompiles/editor
  launches) and, subject to browser local-network restrictions, load the dev
  server's classic scripts/WebSocket to recover bundled module source
  (`GHSA-4v9v-hfq4-rm2v`, `GHSA-9jgg-88mc-972h`, `GHSA-79cf-xcqc-c78w`).
* **Scope limit:** this is a documentation/development-tooling issue. The
  Anubis Go binary does not depend on the docs npm tree; production docs are
  static `docusaurus build` output served without `webpack-dev-server`. No
  Anubis challenge bypass, origin compromise, or remote code execution is
  demonstrated.

### Distinctness from earlier findings

* The base [dependency findings inventory](anubis-dependency-findings.md)
  scanned only the root `anubis-dep/npm/package-lock.json` (the production
  frontend/build lock with eight `dev: true` advisory packages) and explicitly
  did not cover the separate `anubis/docs/package-lock.json`. The docs lock is a
  different 19,033-line application lockfile with 192 advisory IDs and a
  network-exposed `webpack-dev-server` runtime via the `docs` `start` script.
* The base document's production npm dependencies (`preact`,
  `@aws-crypto/sha256-js`, `wasm-feature-detect`) are clean; this finding does
  not change that result.
* The `x/net`, `go-ja4h`, request-log, OG, and other dependency findings concern
  the Go server/runtime paths, not the Docusaurus Node development server.
* No earlier additional finding covers the docs site dev server or its
  state-changing endpoints.

### Remediation

1. **Bind the docs dev server to localhost by default.** Change
   `anubis/docs/package.json:7` from `docusaurus start --host 0.0.0.0` to
   `docusaurus start` (Docusaurus's default is loopback-only). Developers who
   need remote/container access should opt in temporarily and firewall it;
   never leave the `0.0.0.0` binding running on untrusted networks.
2. **Upgrade the docs dependency tree and lockfile.** Regenerate
   `anubis/docs/package-lock.json` with the current patched Docusaurus release
   and transitive packages so `webpack-dev-server` is at least 5.2.6 (and
   update `dompurify`, `node-forge`, `mermaid`, `fast-uri`,
   `websocket-driver`, etc.). If Docusaurus 3.8.1 pins the vulnerable 4.x
   `webpack-dev-server`, upgrade Docusaurus or use a reviewed npm override and
   test `npm run build`.
3. **Add an audit/update gate.** Run `npm audit --omit=dev` / OSV scanning for
   `anubis/docs/package-lock.json` in CI or dependency automation and keep docs
   tooling out of production exposure. For the state-changing endpoint issue,
   upgrading to `webpack-dev-server >= 5.2.6` adds the required same-origin
   `Sec-Fetch-Site` check.
4. **Treat docs dev server as a developer tool.** Do not run `npm start` on
   shared hosts or CI runners, and do not expose it through a public reverse
   proxy. If remote preview is required, serve a static `npm run build` output
   instead of the live webpack dev server.
