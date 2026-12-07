#!/usr/bin/env node
// test-recover.js — the spent-challenge recovery on Anubis's pass URL.
//
// Anubis spends a challenge once. A second redemption answers 500 with
// "double_spend", and the tab is left on the API URL even though the winning
// request stored the cookie. content.js follows the `redir` the URL carries;
// this file checks the parsing that decides where to go, the text that says
// the page is that error (not the "cookies disabled" page, which must not be
// followed), and the guard that stops a redirect loop.
//
//   node firefox-extension/test-recover.js
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const {
  PASS_PATH, GUARD_KEY, GUARD_WINDOW_MS, GUARD_MAX,
  isPassPage, redirTarget, isSpentErrorText, guard,
} = require(join(here, "recover.js"));

let checks = 0;
let fails = 0;
function check(what, ok, detail) {
  checks++;
  if (!ok) fails++;
  console.log(`  ${ok ? "ok  " : "FAIL"} ${what}${ok || !detail ? "" : ` — ${detail}`}`);
}

// The exact URL from the report: Haiku's tracker, a solved sha256 challenge,
// and the 500 the second redemption got.
const REPORTED_QUERY =
  "?id=01a24f08-9fba-73f6-bf41-0d7d42e20afc" +
  "&response=0000d7e8ec5f575441392c4f24aeda6e17457a2bccf04ae29ae4363a91c00500" +
  "&nonce=3071&redir=https%3A%2F%2Fdev.haiku-os.org%2F&elapsedTime=92";
const REPORTED_URL = `https://dev.haiku-os.org${PASS_PATH}${REPORTED_QUERY}`;
const REPORTED_PAGE =
  "Oh noes!\n\nInternal Server Error: administrator has misconfigured Anubis. " +
  "Please contact the administrator and ask them to look for the logs around: " +
  "double_spend.\n\nGo home\n\nProtected by Anubis From Techaro.";

console.log("which pages are the pass URL");
check("the endpoint", isPassPage(PASS_PATH));
check("under a base prefix", isPassPage(`/sub${PASS_PATH}`));
check(`the reported URL's path`, isPassPage(new URL(REPORTED_URL).pathname));
check("with a query", isPassPage(`${PASS_PATH}?id=x`));
check("not the make-challenge endpoint",
  !isPassPage("/.within.website/x/cmd/anubis/api/make-challenge"));
check("not a page below it", !isPassPage(`${PASS_PATH}/extra`));
check("not a path that merely starts like it", !isPassPage(`${PASS_PATH}ology`));
check("not the site root", !isPassPage("/"));
check("not the empty string", !isPassPage(""));

console.log("\nwhere a redemption was meant to go");
check("the reported redirect", redirTarget(REPORTED_QUERY, REPORTED_URL) === "https://dev.haiku-os.org/",
  redirTarget(REPORTED_QUERY, REPORTED_URL));
check("a relative target resolves against the pass URL",
  redirTarget("?redir=%2Fwiki", REPORTED_URL) === "https://dev.haiku-os.org/wiki",
  redirTarget("?redir=%2Fwiki", REPORTED_URL));
check("target query and fragment survive",
  redirTarget("?redir=https%3A%2F%2Fdev.haiku-os.org%2Fwiki%3Fx%3D1%23top") ===
    "https://dev.haiku-os.org/wiki?x=1#top");
check("a missing redir has no target", redirTarget("?id=x&nonce=1") === "");
check("an empty redir has no target", redirTarget("?redir=") === "");
check("javascript: is not a redirect", redirTarget("?redir=javascript%3Aalert(1)") === "");
check("data: is not a redirect",
  redirTarget("?redir=data%3Atext%2Fhtml%2C%3Cscript%3Ealert(1)%3C%2Fscript%3E") === "");
check("mailto: is not a redirect", redirTarget("?redir=mailto%3Aa%40b.c") === "");
check("a malformed escape has no target", redirTarget("?redir=%E0%A4%A") === "");

console.log("\nwhich page says the token was already spent");
check("Anubis's double_spend page", isSpentErrorText(REPORTED_PAGE));
check("the bare marker", isSpentErrorText("logs around: double_spend."));
check("with a space", isSpentErrorText("double spend"));
check("with a dash", isSpentErrorText("double-spend"));
check("uppercase", isSpentErrorText("DOUBLE_SPEND"));
check("not the cookies-disabled page",
  !isSpentErrorText("Sad Anubis: your browser is configured to disable cookies"));
check("not a normal challenge page",
  !isSpentErrorText("Calculating… Difficulty: 26, Speed: 1103 kH/s"));
check("not empty", !isSpentErrorText(""));

console.log("\nthe redirect-loop guard");
check("the key is namespaced", GUARD_KEY === "anubis-recover");
check("one attempt a few seconds apart is allowed",
  guard("", 1000).allowed === true);
{
  let stored = "";
  let allowed = 0;
  for (let i = 0; i < GUARD_MAX; i++) {
    const gate = guard(stored, 1000 + i * 1000);
    if (gate.allowed) allowed++;
    stored = gate.value;
  }
  check(`exactly ${GUARD_MAX} recoveries inside the window`, allowed === GUARD_MAX,
    `${allowed} allowed`);
  check("the next one is refused", guard(stored, 1000 + GUARD_MAX * 1000).allowed === false);
  check("storing a refusal does not count another attempt",
    JSON.parse(guard(stored, 7000).value).n === GUARD_MAX);
  check("but the window reopening allows again",
    guard(stored, 1000 + GUARD_WINDOW_MS + 1).allowed === true);
}
check("a corrupt entry starts over", guard("{not json", 5000).allowed === true);
check("a clock that went backwards starts over",
  guard(JSON.stringify({ n: GUARD_MAX, t: 99_999 }), 1000).allowed === true);
check("an entry without numbers starts over",
  guard(JSON.stringify({ n: "x", t: null }), 1000).allowed === true);

console.log(`\n${checks - fails}/${checks} checks passed`);
process.exit(fails ? 1 : 0);
