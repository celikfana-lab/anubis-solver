#!/usr/bin/env python3
"""Verify that the pure-CSS page really computes SHA-256.

The page itself has no JavaScript.  This test loads the generated page in a
headless browser, flips the 64 bit checkboxes to several messages and reads
the opacity of the hex glyphs back out of computed style, comparing the
result with hashlib.  A final form.reset() checks the default message too.
"""

import hashlib
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

MESSAGES = [
    b"anubis!!",
    b"\x00" * 8,
    b"\xff" * 8,
    b"12345678",
    b"aaaaaaaa",
    b"deepseek",
    b"  \t\n \t\n ",
    b"\x80\x81\xfe\xff\x00\x7f\x01\x02",
]
assert all(len(m) == 8 for m in MESSAGES)

CHROME_CANDIDATES = [
    os.environ.get("CHROME"),
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
]


def find_chrome():
    for c in CHROME_CANDIDATES:
        if not c:
            continue
        path = shutil.which(c)
        if path:
            return path
    raise SystemExit("no Chrome/Chromium found (set CHROME=/path/to/chrome)")


def main():
    index = os.path.join(HERE, "index.html")
    css = os.path.join(HERE, "sha256.css")
    if not os.path.exists(index) or not os.path.exists(css):
        raise SystemExit("run `make` first (index.html and sha256.css are generated)")

    html_text = open(index, encoding="utf-8").read()
    if re.search(r"<script\b", html_text, re.I):
        raise SystemExit("index.html contains a <script> tag - it must be pure HTML/CSS")
    if re.search(r"\son[a-z]+\s*=", html_text, re.I):
        raise SystemExit("index.html contains an inline event handler")

    expected = [hashlib.sha256(m).hexdigest() for m in MESSAGES]

    # The probe runs inside the page, but is only in the temporary test copy.
    probe = """
<script>
(function () {
  const msgs = %s;
  const expected = %s;
  const readDigest = () => {
    let out = '';
    for (let n = 0; n < 64; n++) {
      const el = document.querySelector('.n' + n);
      let ch = '?';
      for (const s of el.children) {
        if (parseFloat(getComputedStyle(s).opacity) > 0.5) ch = s.textContent;
      }
      out += ch;
    }
    return out;
  };
  const lines = [];
  for (let t = 0; t < msgs.length; t++) {
    const m = msgs[t];
    for (let b = 0; b < 8; b++)
      for (let j = 0; j < 8; j++)
        document.getElementById('m' + b + '_' + j).checked = ((m[b] >> j) & 1) === 1;
    const got = readDigest();
    lines.push((got === expected[t] ? 'OK ' : 'BAD ') + got +
      (got === expected[t] ? '' : ' expected ' + expected[t]));
  }
  document.querySelector('form').reset();
  const gotDefault = readDigest();
  lines.push((gotDefault === expected[0] ? 'OK ' : 'BAD ') + 'reset:' + gotDefault);
  const pre = document.createElement('pre');
  pre.id = 'check-results';
  pre.textContent = lines.join('\\n');
  document.body.appendChild(pre);
})();
</script>
""" % (
        repr([list(m) for m in MESSAGES]),
        repr(expected),
    )

    test_html = html_text.replace("</body>", probe + "\n</body>")
    test_path = os.path.join(HERE, ".check-tmp.html")
    chrome = find_chrome()
    try:
        with open(test_path, "w", encoding="utf-8") as f:
            f.write(test_html)
        with tempfile.TemporaryDirectory(prefix="css-sha256-chrome-") as profile:
            proc = subprocess.run(
                [
                    chrome,
                    "--headless",
                    "--no-sandbox",
                    "--disable-gpu",
                    "--user-data-dir=" + profile,
                    "--dump-dom",
                    "file://" + test_path,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=120,
            )
    finally:
        if os.path.exists(test_path):
            os.unlink(test_path)

    m = re.search(r'<pre id="check-results">(.*?)</pre>', proc.stdout, re.S)
    if not m:
        raise SystemExit("test page did not produce results (browser failed?)")
    lines = html.unescape(m.group(1)).strip().splitlines()
    ok = True
    labels = [f"message {m!r}" for m in MESSAGES] + ["default reset"]
    for label, line in zip(labels, lines):
        passed = line.startswith("OK ")
        ok = ok and passed
        print(("ok   " if passed else "FAIL ") + label + ": " + line)
    if len(lines) != len(labels):
        print("unexpected result line count", file=sys.stderr)
        ok = False
    print("all pure-CSS SHA-256 checks passed" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
