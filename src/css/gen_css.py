#!/usr/bin/env python3
"""Generate a pure-CSS SHA-256 page for one 8-byte (64-bit) message.

No JavaScript, no WebAssembly, no images.  SHA-256 is evaluated by the CSS
engine: every wire is a registered CSS custom property holding 0 or 1, every
round is a nested element so inherited computed values stay cheap, and the
hex digest is printed by 16 stacked glyphs per nibble whose opacity is a
Boolean function of the digest bits.

Outputs index.html and sha256.css next to this script.
"""

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

DEFAULT_MESSAGE = b"anubis!!"
assert len(DEFAULT_MESSAGE) == 8

IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]

K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]


# --------------------------------------------------------------------------
# CSS math helpers.  Bits are expressions that evaluate to 0 or 1.  We only
# need abs / min / max / + / - : no multiplication for logic, no bitwise CSS.
# --------------------------------------------------------------------------

def xor2(a, b):
    return f"abs(({a}) - ({b}))"


def xor3(a, b, c):
    return xor2(xor2(a, b), c)


def bnot(a):
    return f"(1 - ({a}))"


def band(a, b):
    return f"min(({a}), ({b}))"


def bor(a, b):
    return f"max(({a}), ({b}))"


def ch_bit(e, f, g):
    return bor(band(e, f), band(bnot(e), g))


def maj_bit(a, b, c):
    return bor(band(a, b), band(bor(a, b), c))


def _weighted(bits, start, width):
    """Turn ``width`` bit expressions into a small integer (< 2**width).

    CSS numbers in Blink are single precision, so a whole 32-bit word would
    lose its low bits.  We keep every value below 2**16 and carry between the
    two halves ourselves; 16-bit integers are exact.
    """
    terms = []
    for k in range(width):
        b = bits[start + k]
        if b == "0":
            continue
        w = 1 << k
        if b == "1":
            terms.append(str(w))
        else:
            terms.append(f"({b}) * {w}")
    return " + ".join(terms) if terms else "0"


def pair_from_bits(bits):
    """Two 16-bit halves (lo, hi) reconstructed from 32 LSB-first bit expressions."""
    return _weighted(bits, 0, 16), _weighted(bits, 16, 16)


def pair_const(value):
    return str(value & 0xFFFF), str((value >> 16) & 0xFFFF)


def add32(*pairs):
    """Sum any number of uint32 (lo, hi) pairs modulo 2**32."""
    lo_sum = " + ".join(f"({lo})" for lo, hi in pairs)
    hi_sum = " + ".join(f"({hi})" for lo, hi in pairs)
    carry = f"round(down, ({lo_sum}) / 65536, 1)"
    return (
        f"mod(({lo_sum}), 65536)",
        f"mod(({hi_sum}) + {carry}, 65536)",
    )


def const_bits(value):
    return [str((value >> i) & 1) for i in range(32)]


class Sheet:
    def __init__(self):
        self.registered = set()
        self.blocks = []  # (selector, [declarations])

    def reg(self, name):
        self.registered.add(name)
        return f"var(--{name})"

    def block(self, selector):
        decls = []
        self.blocks.append((selector, decls))
        return decls

    def set(self, decls, name, expr, register=True):
        if register:
            self.reg(name)
        decls.append(f"--{name}: calc({expr});")

    def set_bit(self, decls, name, expr):
        self.set(decls, name, expr)

    def make_chunks(self, decls, name, pair):
        """Declare the low and high 16-bit halves of a uint32 word."""
        lo, hi = pair
        self.set(decls, f"{name}_l", lo)
        self.set(decls, f"{name}_h", hi)
        return f"var(--{name}_l)", f"var(--{name}_h)"

    def make_num_word(self, decls, name, pair):
        """Declare a uint32 word (two 16-bit halves) and extract its 32 bits."""
        lo_ref, hi_ref = self.make_chunks(decls, name, pair)
        bits = []
        for i in range(16):
            bname = f"{name}_{i}"
            self.set(
                decls,
                bname,
                f"mod(round(down, var(--{name}_l) / {1 << i}, 1), 2)",
            )
            bits.append(f"var(--{bname})")
        for i in range(16):
            bname = f"{name}_{i + 16}"
            self.set(
                decls,
                bname,
                f"mod(round(down, var(--{name}_h) / {1 << i}, 1), 2)",
            )
            bits.append(f"var(--{bname})")
        return (lo_ref, hi_ref), bits


def add_property_rules(sheet):
    lines = []
    for name in sorted(sheet.registered):
        lines.append(
            f'@property --{name} {{ syntax: "<number>"; inherits: true; initial-value: 0; }}'
        )
    return "\n".join(lines)


def sha256_padding_constants(message):
    """W[2..15] for an 8-byte message in one 512-bit block."""
    assert len(message) == 8
    words = [0] * 16
    words[0] = int.from_bytes(message[0:4], "big")
    words[1] = int.from_bytes(message[4:8], "big")
    words[2] = 0x80000000
    words[15] = 64  # 8 bytes = 64 bits, big-endian length at the end
    return words


def build():
    sheet = Sheet()

    # ---- input bits (the 8 message bytes, LSB bit index 0..7) ----
    for b in range(8):
        for j in range(8):
            sheet.reg(f"m{b}_{j}")

    # ---- W[0..15] for the padded single block ----
    w_const = sha256_padding_constants(DEFAULT_MESSAGE)

    # W0 and W1 bits are direct references to the message input bits.
    w0_bits = []
    w1_bits = []
    for i in range(32):
        byte0 = 3 - i // 8
        bit0 = i % 8
        w0_bits.append(f"var(--m{byte0}_{bit0})")
        byte1 = 7 - i // 8
        bit1 = i % 8
        w1_bits.append(f"var(--m{byte1}_{bit1})")

    w_num = {}
    w_bits = {}
    const_block = sheet.block(".stage")
    w_num[0] = sheet.make_chunks(const_block, "w0", pair_from_bits(w0_bits))
    w_num[1] = sheet.make_chunks(const_block, "w1", pair_from_bits(w1_bits))
    w_bits[0] = w0_bits
    w_bits[1] = w1_bits
    for t in range(2, 16):
        w_num[t] = pair_const(w_const[t])
        w_bits[t] = const_bits(w_const[t])

    # ---- initial state ----
    state_num = {}
    state_bits = {}
    for name, value in zip("abcdefgh", IV):
        state_num[name] = pair_const(value)
        state_bits[name] = const_bits(value)

    def schedule_word(t):
        """Compute W[t] for t >= 16 inside .r{t}."""
        x1 = w_bits[t - 2]
        x0 = w_bits[t - 15]
        s1 = []
        s0 = []
        for i in range(32):
            a = x1[(i + 17) % 32]
            b = x1[(i + 19) % 32]
            c = x1[i + 10] if i + 10 < 32 else "0"
            s1.append(xor3(a, b, c))
            a = x0[(i + 7) % 32]
            b = x0[(i + 18) % 32]
            c = x0[i + 3] if i + 3 < 32 else "0"
            s0.append(xor3(a, b, c))
        return add32(
            pair_from_bits(s1),
            w_num[t - 7],
            pair_from_bits(s0),
            w_num[t - 16],
        )

    def compression_round(t, decls):
        e_bits = state_bits["e"]
        f_bits = state_bits["f"]
        g_bits = state_bits["g"]
        a_bits = state_bits["a"]
        b_bits = state_bits["b"]
        c_bits = state_bits["c"]

        es1 = [
            xor3(
                e_bits[(i + 6) % 32],
                e_bits[(i + 11) % 32],
                e_bits[(i + 25) % 32],
            )
            for i in range(32)
        ]
        ch = [ch_bit(e_bits[i], f_bits[i], g_bits[i]) for i in range(32)]
        as0 = [
            xor3(
                a_bits[(i + 2) % 32],
                a_bits[(i + 13) % 32],
                a_bits[(i + 22) % 32],
            )
            for i in range(32)
        ]
        maj = [maj_bit(a_bits[i], b_bits[i], c_bits[i]) for i in range(32)]

        t1_pair = add32(
            state_num["h"],
            pair_from_bits(es1),
            pair_from_bits(ch),
            pair_const(K[t]),
            w_num[t],
        )
        t1_pair = sheet.make_chunks(decls, f"t1_{t}", t1_pair)

        t2_pair = add32(pair_from_bits(as0), pair_from_bits(maj))
        t2_pair = sheet.make_chunks(decls, f"t2_{t}", t2_pair)

        new_a_pair = add32(t1_pair, t2_pair)
        a_num_ref, a_bits_new = sheet.make_num_word(
            decls, f"a{t + 1}", new_a_pair
        )

        new_e_pair = add32(state_num["d"], t1_pair)
        e_num_ref, e_bits_new = sheet.make_num_word(
            decls, f"e{t + 1}", new_e_pair
        )

        return a_num_ref, a_bits_new, e_num_ref, e_bits_new

    # ---- 64 nested round elements ----
    for t in range(64):
        decls = sheet.block(f".r{t}")
        if t >= 16:
            w_pair = schedule_word(t)
            w_num[t], w_bits[t] = sheet.make_num_word(decls, f"w{t}", w_pair)
        a_num, a_bits, e_num, e_bits = compression_round(t, decls)

        old = {k: (state_num[k], state_bits[k]) for k in "abcdefgh"}
        state_num = {
            "a": a_num,
            "b": old["a"][0],
            "c": old["b"][0],
            "d": old["c"][0],
            "e": e_num,
            "f": old["e"][0],
            "g": old["f"][0],
            "h": old["g"][0],
        }
        state_bits = {
            "a": a_bits,
            "b": old["a"][1],
            "c": old["b"][1],
            "d": old["c"][1],
            "e": e_bits,
            "f": old["e"][1],
            "g": old["f"][1],
            "h": old["g"][1],
        }

    # ---- feed-forward + digest bits ----
    digest_decls = sheet.block(".digest")
    digest_bits = {}
    for j, name in enumerate("abcdefgh"):
        digest_pair = add32(pair_const(IV[j]), state_num[name])
        _, digest_bits[j] = sheet.make_num_word(
            digest_decls, f"d{j}", digest_pair
        )

    # ---- hex glyph opacities ----
    for n in range(64):
        word = n // 8
        nib = n % 8
        top = 31 - 4 * nib
        b = [digest_bits[word][top - k] for k in range(4)]
        for v in range(16):
            conds = []
            for k in range(4):
                vk = (v >> (3 - k)) & 1
                conds.append(b[k] if vk else bnot(b[k]))
            expr = conds[0]
            for c in conds[1:]:
                expr = band(expr, c)
            # register the little expression as a property so the rule stays short
            name = f"hx_{n}_{v}"
            sheet.reg(name)
            sheet.blocks.append(
                (
                    f".hex .n{n} .c{v:x}",
                    [f"--{name}: calc({expr});", f"opacity: var(--{name});"],
                )
            )

    # ---- checkbox wiring: a checked bit sets its inherited input property ----
    wire_rules = []
    for b in range(8):
        for j in range(8):
            wire_rules.append(
                f".app:has(#m{b}_{j}:checked) .stage {{ --m{b}_{j}: 1; }}"
            )

    # ---- assemble generated CSS ----
    parts = ["/* Generated by gen_css.py.  Do not edit by hand. */"]
    parts.append(add_property_rules(sheet))
    parts.extend(wire_rules)
    for selector, decls in sheet.blocks:
        if not decls:
            continue
        parts.append(selector + " {\n  " + "\n  ".join(decls) + "\n}")
    css = "\n".join(parts) + "\n"

    # ---- HTML ----
    def checked(b, j):
        return " checked" if (DEFAULT_MESSAGE[b] >> j) & 1 else ""

    bit_cols = []
    for b in range(8):
        cells = []
        for j in range(7, -1, -1):
            cid = f"m{b}_{j}"
            cells.append(
                f'<div class="cell">'
                f'<input class="bit" type="checkbox" id="{cid}" autocomplete="off"{checked(b, j)}>'
                f'<label for="{cid}" title="byte {b}, bit {j}"></label>'
                f"</div>"
            )
        bit_cols.append(
            f'<div class="byte"><div class="byte-index">{b}</div>'
            + "".join(cells)
            + "</div>"
        )

    nibbles = []
    for n in range(64):
        spans = "".join(
            f'<span class="c{v:x}">{v:x}</span>' for v in range(16)
        )
        nibbles.append(f'<span class="n{n}">{spans}</span>')

    rounds_open = "".join(f'<div class="r{t}">' for t in range(64))
    rounds_close = "</div>" * 64

    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SHA-256 in pure CSS</title>
<link rel="stylesheet" href="style.css">
<link rel="stylesheet" href="sha256.css">
</head>
<body>
<div class="app">
  <header>
    <p class="kicker">no JavaScript · no WebAssembly · no canvas</p>
    <h1>SHA-256 in <em>pure CSS</em></h1>
    <p class="lede">One 8-byte message, padded and hashed by the browser's style engine.
      Every bit is a registered custom property; every round is a nested element.</p>
  </header>
  <form autocomplete="off">
    <section class="panel">
      <div class="panel-head">
        <h2>message <span>8 bytes · 64 bits</span></h2>
        <input class="reset" type="reset" value="reset to anubis!!">
      </div>
      <div class="bytes">
        {''.join(bit_cols)}
      </div>
      <p class="hint">click any bit to flip it. byte 0 is leftmost, bits run 7 → 0.</p>
    </section>
    <section class="panel digest-panel">
      <div class="panel-head">
        <h2>digest <span>sha256(message)</span></h2>
      </div>
      <div class="stage">
        {rounds_open}
        <div class="digest hex">{''.join(nibbles)}</div>
        {rounds_close}
      </div>
    </section>
  </form>
  <footer>
    <p>the CSS cascade runs the padding, message schedule, 64 compression rounds,
      feed-forward add and hex rendering. view source: <code>sha256.css</code>.</p>
  </footer>
</div>
</body>
</html>
"""

    with open(os.path.join(HERE, "sha256.css"), "w") as f:
        f.write(css)
    with open(os.path.join(HERE, "index.html"), "w") as f:
        f.write(html)

    expected = hashlib.sha256(DEFAULT_MESSAGE).hexdigest()
    return css, html, expected


def main():
    css, html, expected = build()
    print(
        f"wrote index.html ({len(html):,} bytes) and sha256.css ({len(css):,} bytes)"
    )
    print(f"default sha256({DEFAULT_MESSAGE!r}) = {expected}")


if __name__ == "__main__":
    main()
