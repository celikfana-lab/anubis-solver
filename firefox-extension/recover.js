// recover.js — what to do when Anubis answers the pass URL with "double_spend".
//
// Anubis spends a challenge token exactly once (lib/anubis.go: `chall.Spent`).
// A second redemption of the same id — two engines finishing one challenge, a
// racing navigation, a reload — gets
//
//   500  Internal Server Error: administrator has misconfigured Anubis.
//        ... logs around: double_spend.
//
// and the tab stays on that error page at the API URL. The request that won the
// race already stored the verification cookie, so the site itself is unlocked:
// the pass URL carries the page the user was going to in `redir`, and that is
// where the tab belongs.
//
// Kept out of content.js so the parsing and the loop guard can be tested
// without a DOM (test-recover.js).
(function (root) {
  "use strict";

  // The endpoint Anubis serves the redemption on. It can sit under a base
  // prefix, so match the suffix rather than the whole path.
  const PASS_PATH = "/.within.website/x/cmd/anubis/api/pass-challenge";

  // One recovery per tab per window: if the cookie really is missing, the
  // redirect lands on the challenge again, and an endless solve/redirect loop
  // is worse than the error page. The state lives in sessionStorage, which,
  // unlike cookies, is not the thing that was broken.
  const GUARD_KEY = "anubis-recover";
  const GUARD_WINDOW_MS = 15000;
  const GUARD_MAX = 3;

  /** True for the pass URL, with or without a base prefix and a query. */
  function isPassPage(pathname) {
    const path = String(pathname || "").split("?")[0].split("#")[0];
    return path.endsWith(PASS_PATH);
  }

  /**
   * The URL the redemption was meant to land on, resolved against `base`, or
   * "" when there is no usable target. Only http(s): the value comes from a
   * page, and a content script must not follow `javascript:` as a "redirect".
   *
   * @param {string} search  location.search (may be missing the leading ?)
   * @param {string} [base]  the pass URL, for relative targets
   */
  function redirTarget(search, base) {
    let value;
    try {
      value = new URLSearchParams(search || "").get("redir") || "";
    } catch (_) {
      return "";
    }
    if (!value) return "";
    let url;
    try {
      url = new URL(value, base || undefined);
    } catch (_) {
      return "";
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") return "";
    return url.toString();
  }

  /** Anubis's spent-token error page names the condition in its body. */
  function isSpentErrorText(text) {
    return /double[\s_-]?spend/i.test(String(text || ""));
  }

  /**
   * Count one recovery attempt. `stored` is the previous `value`; store the
   * new one before navigating. A stale, corrupt or clock-skewed entry starts
   * the window over instead of locking the tab out for good.
   *
   * @param {string} stored  previous guard JSON, "" for none
   * @param {number} now     Date.now()
   * @param {number} [windowMs]
   * @param {number} [max]
   * @returns {{allowed: boolean, value: string}}
   */
  function guard(stored, now, windowMs, max) {
    const window = windowMs ?? GUARD_WINDOW_MS;
    const limit = max ?? GUARD_MAX;
    let count = 0;
    let since = 0;
    try {
      const prev = JSON.parse(stored || "null");
      if (prev && Number.isFinite(prev.n) && Number.isFinite(prev.t)) {
        count = prev.n;
        since = prev.t;
      }
    } catch (_) {
      /* a corrupt entry just starts over */
    }
    if (!since || now - since > window || now < since) {
      count = 0;
      since = now;
    }
    const allowed = count < limit;
    return {
      allowed,
      value: JSON.stringify({ n: allowed ? count + 1 : count, t: since }),
    };
  }

  root.AnubisRecover = {
    PASS_PATH,
    GUARD_KEY,
    GUARD_WINDOW_MS,
    GUARD_MAX,
    isPassPage,
    redirTarget,
    isSpentErrorText,
    guard,
  };
  if (typeof module !== "undefined" && module.exports) {
    module.exports = root.AnubisRecover;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
