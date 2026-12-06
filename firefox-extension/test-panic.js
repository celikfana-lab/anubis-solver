#!/usr/bin/env node
// Checks the panic detector and the DRM-panic markup without a browser.
const fs = require("fs");
const vm = require("vm");
const path = require("path");
const assert = require("assert");

const source = fs.readFileSync(path.join(__dirname, "panic.js"), "utf8");
const ctx = {};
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
                    "fatal: full sweep found nothing", ".--.",
                    "|o_o |", "\\___)=(___/", "anubis-panic"]) {
  assert(html.includes(want), `markup contains ${JSON.stringify(want)}`);
}
assert.strictEqual(P.ART.length, 7, "seven Tux lines");
console.log("panic checks passed");
