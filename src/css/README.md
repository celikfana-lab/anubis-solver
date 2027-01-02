# `src/css/` — SHA-256 in pure CSS

A real, no-JavaScript HTML/CSS page that hashes an 8-byte message with the
browser's style engine. There is no script tag, no WebAssembly, no canvas and
no image: only HTML checkboxes and about 2.5 MB of generated CSS.

```
$ make
python3 gen_css.py
wrote index.html (39,467 bytes) and sha256.css (2,579,xxx bytes)
default sha256(b'anubis!!') = 38b06340ebd0138455250eb78a14c386b9680db50a1384495544e6c619a5f4ee

$ make check
python3 check.py
ok   message b'anubis!!': OK 38b06340...
...
all pure-CSS SHA-256 checks passed
```

Open `index.html` in a modern browser, or `make serve` and visit
<http://localhost:8000>. Click any of the 64 bit cells to change one of the eight
message bytes; the digest updates immediately. The `reset` button restores the
default message `anubis!!`.

## What is here

| file | what |
|---|---|
| `gen_css.py` | generates the circuit, `index.html` and `sha256.css` |
| `index.html` | the site (generated; no JavaScript) |
| `sha256.css` | the CSS SHA-256 circuit (generated) |
| `style.css` | the hand-written page/controls/digest styling |
| `check.py` | headless-Chrome test against `hashlib` and form reset |
| `Makefile` | `all`, `check`, `serve`, `clean` |

## How the CSS computes SHA-256

* The 64 message bits are hidden checkboxes. `.app:has(#m0_0:checked) .stage`
  sets a registered `<number>` custom property `--m0_0: 1`; the default is 0.
* Every wire is a registered `@property` number whose value is exactly 0 or 1.
  Boolean logic uses only `abs(a - b)` (XOR), `min` (AND), `max` (OR) and
  `1 - a` (NOT).
* The message is fixed at 8 bytes, so SHA-256 pads it into one 512-bit block:
  `W[0..1]` are the message, `W[2] = 0x80000000`, `W[15] = 64`, the rest zero.
* Each of the 64 compression rounds is a nested `<div class="rN">`. It defines
  the round's bit variables from inherited parent values, so the browser stores
  the computed number at each DOM level instead of expanding an ever-larger
  `var()` expression. All values are kept as two 16-bit halves: Blink's CSS
  numbers are single-precision floats, and 32-bit integers lose their low bits
  above 2^24. A carry between halves is `round(down, loSum / 65536, 1)`.
* The output nibbles are 16 stacked glyphs per hex digit. Each glyph's `opacity`
  is a conjunction of the four digest bits (or their complements), so exactly
  one character per nibble is visible.
* `make check` flips the checkboxes to eight messages (including all-zero,
  all-ones and random bytes), reads the visible glyphs from computed style, and
  compares with `hashlib.sha256`.

## Limits

* Exactly 8 input bytes, like the Brainfuck and DNA tiers fix their input
  length. There is no free-text field because CSS cannot read an `<input>`
  value; the 64 bit toggles are the input.
* Modern browser required: `@property`, `:has()`, `calc()` math functions
  (`abs`, `mod`, `round`) and CSS nesting of inheritance. Tested in Chrome 154.
* Toggling a bit recomputes the whole 64-round circuit (~0.3 s in Chrome).
  The page is art, not an Anubis solver; the actual engine is the C library.

MIT, like the rest of the original code here.
