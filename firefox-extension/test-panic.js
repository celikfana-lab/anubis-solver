#!/usr/bin/env node
// Checks the full-sweep detector and the DRM-panic markup without a browser.
const fs = require("fs");
const vm = require("vm");
const path = require("path");
const assert = require("assert");

const source = fs.readFileSync(path.join(__dirname, "panic.js"), "utf8");
const ctx = { atob };
vm.createContext(ctx);
vm.runInContext(source, ctx);
const P = ctx.AnubisPanic;

assert(P, "AnubisPanic is exported");
assert(P.isUnsolvable("SolverError: bit search failed: no solution found"));
assert(P.isUnsolvable("fatal: full sweep found nothing"));
assert(P.isUnsolvable("ANUBIS_ERR_UNSOLVED"));
assert(!P.isUnsolvable("native host exited"));
assert(!P.isUnsolvable("the wasm module would not load"));

const html = P.markup();
for (const want of ["FATAL ERROR!", "please try again later",
                    "fatal: full sweep found nothing", "anubis-panic",
                    "anubis-panic-canvas"]) {
  assert(html.includes(want), `markup contains ${JSON.stringify(want)}`);
}
assert.strictEqual(P.ART.length, 7, "seven Tux lines");
assert(P.ART.join("\n").includes("\\___)=(___/"), "Tux body is present");

const debug = P.debugText({
  version: "2.60.0", algorithm: "sha256", difficulty: 32,
  challenge: "abc", randomData: "deadbeef", backend: "avx2",
  url: "http://127.0.0.1:18923/", ua: "test-agent",
});
for (const want of ["2.60.0", "sha256", "32", "abc", "deadbeef", "avx2",
                    "127.0.0.1:18923", "test-agent"]) {
  assert(debug.includes(want), `debug payload contains ${want}`);
}

console.log("panic checks passed");
