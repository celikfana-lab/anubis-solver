#!/usr/bin/env python3
"""Tests for vxcasm: all 386 opcodes through libtpu's real vxc encoder."""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from vxcasm import BUNDLE_BYTES, VxcAsmError, VxcRuntime, VxcRuntimeError  # noqa: E402

SLOT_FOR_KIND = {
    "TensorCoreVectorAlu": "va0",
    "TensorCoreVectorExtended": "ve0",
    "TensorCoreScalarAlu": "s0",
    "TensorCoreVectorLoad": "vl2",
    "TensorCoreVectorStore": "vstore",
    "TensorCoreVectorResult": "vr0",
    "TensorCoreDma": "dma",
    "TensorCoreImmediates": "imm",
    "TensorCoreVectorScalar": "vscalar",
}

KNOWN_VADD = bytes.fromhex(
    "003c000f00f000000f00003c0000780000f00000003c000000f0000000"
    "c0030000001f0c40183800000000000000000000000000000000000000000f00007855"
)


class VxcAsmTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rt = VxcRuntime()

    def test_schema_has_all_386_ops(self):
        self.assertEqual(len(self.rt.op_defs), 386)
        counts = {}
        for od in self.rt.op_defs:
            counts[od.slot_kind] = counts.get(od.slot_kind, 0) + 1
        self.assertEqual(counts, {
            "TensorCoreVectorAlu": 131,
            "TensorCoreVectorExtended": 98,
            "TensorCoreScalarAlu": 77,
            "TensorCoreVectorLoad": 51,
            "TensorCoreVectorStore": 20,
            "TensorCoreVectorResult": 4,
            "TensorCoreDma": 3,
            "TensorCoreImmediates": 1,
            "TensorCoreVectorScalar": 1,
        })

    def test_known_64_byte_record_matches_libtpu(self):
        got = self.rt.assemble(
            "va0.vector_integer_add dest=1 x=2 y_src=0 y_vreg=3\n")
        self.assertEqual(len(got), BUNDLE_BYTES)
        self.assertEqual(got, KNOWN_VADD)
        self.assertEqual(got[63], 0x55)

    def test_y_register_shorthand_matches_explicit_fields(self):
        explicit = self.rt.assemble(
            "vector_integer_add dest=1 x=2 y_src=VECTOR_Y_VREG y_vreg=3\n")
        short = self.rt.assemble("vector_integer_add dest=1 x=2 y=3\n")
        self.assertEqual(short, explicit)
        # symbolic y picks the constant selector instead of a vreg
        const = self.rt.assemble(
            "vector_integer_add dest=1 x=2 y_src=VECTOR_Y_ZERO y_vreg=0\n")
        self.assertEqual(self.rt.assemble(
            "vector_integer_add dest=1 x=2 y=VECTOR_Y_ZERO\n"), const)

    def test_all_386_ops_with_every_operand_field(self):
        lines = []
        for od in self.rt.op_defs:
            slot = SLOT_FOR_KIND[od.slot_kind]
            if od.slot_kind == "TensorCoreScalarAlu" and od.opcode > 76:
                slot = "s1"
            elif od.slot_kind == "TensorCoreVectorAlu" and od.opcode > 128:
                slot = "va3"
            assigns = []
            for f in od.fields:
                if f.type == "bool":
                    val = "true"
                elif f.type == "enum":
                    vals = sorted((f.enum_by_value or {}).keys())
                    val = str(vals[0] if vals else 0)
                else:
                    val = "1"
                assigns.append("%s=%s" % (f.name, val))
            lines.append("%s.%s %s" % (slot, od.name, " ".join(assigns)))
        data = self.rt.assemble("\n".join(lines))
        self.assertEqual(len(data), 386 * BUNDLE_BYTES)
        for i in range(386):
            self.assertEqual(data[i * BUNDLE_BYTES + 63], 0x55)

    def test_auto_slot_allocation_and_parallel_slots(self):
        src_auto = (
            "vector_integer_add dest=1 x=2 y=3; "
            "vector_integer_add dest=4 x=5 y=6\n"
        )
        src_explicit = (
            "va0.vector_integer_add dest=1 x=2 y=3; "
            "va1.vector_integer_add dest=4 x=5 y=6\n"
        )
        self.assertEqual(self.rt.assemble(src_auto), self.rt.assemble(src_explicit))

    def test_brace_block_and_sidebands(self):
        src = """
        # a multi-line bundle with sidebands
        {
          va0.vector_integer_add dest=1 x=2 y=3
          s0.halt
          imm imm_0=0x12345678 imm_5=0xdeadbeef
          vscalar vs0=1 vs3=32
        }
        """
        data = self.rt.assemble(src)
        self.assertEqual(len(data), BUNDLE_BYTES)
        self.assertEqual(data[63], 0x55)

    def test_sideband_no_instructions(self):
        data = self.rt.assemble("imm.no_instructions; vscalar.no_instructions\n")
        self.assertEqual(len(data), BUNDLE_BYTES)
        self.assertEqual(data[63], 0x55)

    def test_eup_and_scalar_extended_slot_restrictions(self):
        # EUP 129..135 only in ALU slot 3
        self.rt.assemble("reciprocal_sqrt x=1\n")
        self.rt.assemble("va3.reciprocal_sqrt x=1\n")
        with self.assertRaises(VxcAsmError):
            self.rt.assemble("va0.reciprocal_sqrt x=1\n")
        # scalar ops 77..82 only fit scalar slot 1
        self.rt.assemble("scalar_load_smem_x_y dest=1 x=2 y=3\n")
        with self.assertRaises(VxcAsmError):
            self.rt.assemble("s0.scalar_load_smem_x_y dest=1 x=2 y=3\n")
        # load opcodes 13..55 only fit load slot 2
        self.rt.assemble("read_prng dest_vreg=1\n")
        with self.assertRaises(VxcAsmError):
            self.rt.assemble("vl0.read_prng dest_vreg=1\n")

    def test_scalar_and_dma_are_mutually_exclusive(self):
        with self.assertRaises(VxcAsmError):
            self.rt.assemble("s0.halt; dma.simple_dma\n")

    def test_duplicate_slot_is_rejected(self):
        with self.assertRaises(VxcAsmError):
            self.rt.assemble(
                "va0.vector_integer_add dest=1 x=2 y=3; "
                "va0.vector_integer_add dest=4 x=5 y=6\n")
        with self.assertRaises(VxcAsmError):
            self.rt.assemble("imm imm_0=1; imm imm_1=2\n")

    def test_raw_directive_and_bundle_order(self):
        raw = bytes(range(64))
        text = (".raw %s\ns0.halt\n.raw %s\n" %
                (raw.hex(), bytes([0xA5] * 64).hex()))
        out = self.rt.assemble(text)
        self.assertEqual(len(out), 3 * BUNDLE_BYTES)
        self.assertEqual(out[:64], raw)
        self.assertEqual(out[128:], bytes([0xA5] * 64))
        self.assertEqual(out[64 + 63], 0x55)
        with self.assertRaises(VxcAsmError):
            self.rt.assemble(".raw 00\n")

    def test_error_messages_have_line_numbers(self):
        with self.assertRaises(VxcAsmError) as cm:
            self.rt.assemble("s0.halt\nnot_an_instruction\n")
        self.assertIn("line 2", str(cm.exception))
        with self.assertRaises(VxcAsmError):
            self.rt.assemble("va0.vector_integer_add dest=1 bogus=2\n")
        with self.assertRaises(VxcAsmError):
            self.rt.assemble("va0.vector_integer_add dest=1 pred=NOT_A_PRED\n")

    def test_list_ops_and_cli_binary_output(self):
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, "vxcasm.py"), "--list-ops"],
            capture_output=True, text=True, check=True)
        self.assertEqual(len(r.stdout.strip().splitlines()), 386)
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "p.s")
            dst = os.path.join(td, "p.bin")
            with open(src, "w", encoding="utf-8") as f:
                f.write("va0.vector_integer_add dest=1 x=2 y_src=0 y_vreg=3\n")
            subprocess.run(
                [sys.executable, os.path.join(HERE, "vxcasm.py"), src, "-o", dst],
                check=True)
            with open(dst, "rb") as f:
                self.assertEqual(f.read(), KNOWN_VADD)


if __name__ == "__main__":
    unittest.main()
