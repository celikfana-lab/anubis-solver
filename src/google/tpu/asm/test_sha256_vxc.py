#!/usr/bin/env python3
"""Tests for the generated vxc SHA-256 kernel.

The functional checks run the emitted assembly text on a small independent
model of the vector ALU subset and compare every lane with hashlib.sha256.
The encoding check puts the listing through libtpu's real vxc encoder.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ISA_DIR = os.path.normpath(os.path.join(HERE, "..", "isa"))
for p in (HERE, ISA_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import gen_sha256_vxc as g  # noqa: E402
from vxcasm import BUNDLE_BYTES, VxcRuntime  # noqa: E402


class Sha256VxcTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rt = VxcRuntime()

    def check_case(self, raw, bases=(0, 0xFFFFFFFE), lanes=4):
        text, _, use_le, _ = g.render(raw, raw.hex())
        for base in bases:
            got = g.emulate(text, raw, base, lanes=lanes)
            for lane, digest in enumerate(got):
                nonce = (base + lane) & 0xFFFFFFFF
                want = g.expected_digest(raw, nonce, use_le)
                self.assertEqual(digest, want,
                                 f"raw={raw.hex()} base={base:#x} lane={lane}")

    def test_single_block_fast_path_matches_hashlib(self):
        # Nonce offsets 0,1,2,3 within a word; both Anubis byte orders; min/max
        # single-block challenge lengths.
        cases = [
            b"\x00",
            b"\xff",
            b"abc",
            b"hello world",
            bytes(range(16)),
            bytes((i * 37 + 11) & 0xFF for i in range(51)),
            bytes([0] * 31 + [0x80]),
            bytes([0] * 32 + [0x7F]),
            bytes.fromhex(g.DEFAULT_CHALLENGE),
        ]
        for raw in cases:
            with self.subTest(length=len(raw), le=raw[-1] >= 0x80):
                self.check_case(raw)

    def test_nonce_byte_order_and_word_offsets(self):
        for last in (0x7F, 0x80):
            for n in (1, 2, 3, 4, 5, 51):
                raw = bytes([0x5A]) * (n - 1) + bytes([last])
                with self.subTest(n=n, last=last):
                    self.check_case(raw, bases=(0x01020304, 0xFFFFFFFD), lanes=4)

    def test_nonce_wraps_at_2_32(self):
        text, _, _, _ = g.render(b"abc", "616263")
        base = 0xFFFFFFFE
        got = g.emulate(text, b"abc", base, lanes=4)
        for lane, digest in enumerate(got):
            nonce = (base + lane) & 0xFFFFFFFF
            self.assertEqual(digest, g.expected_digest(b"abc", nonce, False),
                             digest.hex())

    def test_checked_in_listing_is_current(self):
        path = os.path.join(HERE, "sha256_vxc.s")
        raw = bytes.fromhex(g.DEFAULT_CHALLENGE)
        text, _, _, _ = g.render(raw, g.DEFAULT_CHALLENGE)
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), text)
        # Every non-comment/non-empty line is one 64-byte bundle.
        bundles = [ln for ln in text.splitlines()
                   if ln.strip() and not ln.lstrip().startswith("#")]
        self.assertGreater(len(bundles), 1000)

    def test_listing_encodes_with_libtpu_vxc_encoder(self):
        path = os.path.join(HERE, "sha256_vxc.s")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        image = self.rt.assemble(text)
        bundles = sum(1 for ln in text.splitlines()
                      if ln.strip() and not ln.lstrip().startswith("#"))
        self.assertEqual(len(image), bundles * BUNDLE_BYTES)
        self.assertEqual(image[63::BUNDLE_BYTES], bytes([0x55]) * bundles)

    def test_bundles_respect_vliw_and_immediate_limits(self):
        raw = bytes.fromhex(g.DEFAULT_CHALLENGE)
        ops, _, _ = g.build_ops(raw)
        bundles = g.schedule(ops)
        for bundle in bundles:
            self.assertLessEqual(len(bundle["ops"]), 4)
            self.assertLessEqual(bundle["imm_pairs"], 3)


if __name__ == "__main__":
    unittest.main()
