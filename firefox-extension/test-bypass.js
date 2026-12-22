#!/usr/bin/env node
// test-bypass.js — checks the full-bypass probe helpers (no browser needed).
const assert = require("node:assert");
const path = require("node:path");

require(path.join(__dirname, "bypass.js"));
const B = globalThis.AnubisBypass;

let passed = 0;
function check(name, cond) {
  if (!cond) {
    console.error(`  FAIL ${name}`);
    process.exitCode = 1;
    return;
  }
  passed++;
  console.log(`  ok   ${name}`);
}

check("exports probe paths", Array.isArray(B.PROBE_PATHS) && B.PROBE_PATHS.length >= 4);
check("well-known probe", B.PROBE_PATHS.includes("/.well-known/security.txt"));
check("robots probe", B.PROBE_PATHS.includes("/robots.txt"));
check("proxy sets X-Original-Uri", B.headersFor("/robots.txt")["X-Original-Uri"] === "/robots.txt");
check("proxy sets X-Forwarded-Uri", B.headersFor("/robots.txt")["X-Forwarded-Uri"] === "/robots.txt");
check("localhost is private", B.isPrivateHost("localhost"));
check("127.0.0.1 is private", B.isPrivateHost("127.0.0.1"));
check("10.x is private", B.isPrivateHost("10.1.2.3"));
check("192.168.x is private", B.isPrivateHost("192.168.1.5"));
check("172.16.x is private", B.isPrivateHost("172.16.0.1"));
check("172.31.x is private", B.isPrivateHost("172.31.255.1"));
check("172.32.x is public", !B.isPrivateHost("172.32.0.1"));
check("example.com is public", !B.isPrivateHost("example.com"));
check("::1 is private", B.isPrivateHost("::1"));
check("fd00:: is private", B.isPrivateHost("fd00::1"));
check("detects challenge HTML", B.looksLikeChallenge('<script id="anubis_challenge">'));
check("normal content is not a challenge", !B.looksLikeChallenge("<h1>Secret page</h1>"));

if (!process.exitCode) {
  console.log(`\nall ${passed} bypass checks passed`);
}
