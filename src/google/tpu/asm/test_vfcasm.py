#!/usr/bin/env python3
"""Tests for the SparseCore VFC assembler / native codec bridge.

Every encoding check goes through libtpu.so's real VFC protobuf parser and
native encoder; every decode check goes through native DecodeProgram.
"""
import contextlib
import io
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ISA_DIR = os.path.normpath(os.path.join(HERE, "..", "isa"))
for p in (HERE, ISA_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import vfcasm  # noqa: E402
from vfcasm import (  # noqa: E402
    RECORD_BYTES,
    VfcAsmError,
    VfcRuntime,
    _known_halt_images,
    _sample_assignments,
    slot_accepts_opcode,
)
from vfc_codec import decode_body, encode_body  # noqa: E402


class VfcAsmTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rts = {
            p: VfcRuntime(program=p) for p in ("scs", "tac", "tec")
        }
        cls.scs = cls.rts["scs"]
        cls.tac = cls.rts["tac"]
        cls.tec = cls.rts["tec"]

    def test_schema_is_complete_416_variants(self):
        rt = self.scs
        self.assertEqual(len(rt.full_op_defs), 416)
        counts = {}
        for od in rt.full_op_defs:
            counts[od.slot_kind] = counts.get(od.slot_kind, 0) + 1
        self.assertEqual(counts, {
            "SparseCoreScalarAlu": 100,
            "SparseCoreScalarMisc": 100,
            "SparseCoreStream": 4,
            "SparseCoreDma": 3,
            "SparseCoreTecDma": 3,
            "SparseCoreTecVectorAlu": 148,
            "SparseCoreTecVectorExtended": 28,
            "SparseCoreTecVectorLoad": 5,
            "SparseCoreTecVectorStore": 15,
            "SparseCoreTecVectorResult": 8,
            "SparseCoreImmediates": 1,
            "SparseCoreVectorScalar": 1,
        })
        self.assertEqual(len(self.scs.op_defs), 209)
        self.assertEqual(len(self.tac.op_defs), 209)
        self.assertEqual(len(self.tec.op_defs), 413)
        # Exhaustive smoke check of the legality table.
        for p, rt in self.rts.items():
            for slot in rt.slot_info:
                kind = rt.slot_info[slot][2]
                for od in rt.op_by_slot[kind]:
                    want = od.opcode in rt.supported.get(slot, frozenset())
                    self.assertEqual(
                        slot_accepts_opcode(p, slot, od.opcode), want,
                        (p, slot, od.opcode, od.name),
                    )

    def test_known_halt_records_and_geometry(self):
        known = _known_halt_images()
        for p, rt in self.rts.items():
            self.assertEqual(rt.record_bytes, RECORD_BYTES[p])
            self.assertEqual(rt._get_bytes_per_bundle(rt._codec), rt.bytes_per_bundle)
            self.assertEqual(rt._get_bytes_per_dma_chunk(rt._codec), rt.record_bytes)
            self.assertEqual(rt._get_bundles_per_dma_chunk(rt._codec), 1)
            got = rt.assemble("s0.halt\n")
            self.assertEqual(len(got), rt.record_bytes)
            self.assertEqual(got.hex(), known[p])
            prog = rt.decode_bundles(got)
            self.assertEqual(len(prog.bundles), 1)
            b = prog.bundles[0]
            self.assertTrue(b.HasField("scalar_alu"))
            self.assertEqual(b.scalar_alu.scalar_alu_0.WhichOneof("inst"), "halt")
        self.assertEqual((self.scs.record_bytes, self.tac.record_bytes,
                          self.tec.record_bytes), (32, 64, 64))
        self.assertEqual((self.scs.bytes_per_bundle, self.tac.bytes_per_bundle,
                          self.tec.bytes_per_bundle), (24, 24, 59))

    def test_selftest_covers_all_416_across_roots(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = vfcasm._selftest()
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("all 416 VFC variants covered", out)
        self.assertIn("root scs: encoded+decoded 263", out)
        self.assertIn("root tac: encoded+decoded 264", out)
        self.assertIn("root tec: encoded+decoded 694", out)

    def test_multislot_and_sideband_roundtrip_via_codec(self):
        src = (
            "s0.integer_add dest=1 x=2 y=SREG3; "
            "sm.sync_done x=5; "
            "imm imm_0=0x1234 imm_1=0x2345\n"
        )
        data = self.scs.assemble(src)
        self.assertEqual(len(data), 32)
        prog = decode_body(self.scs, data)
        self.assertEqual(encode_body(self.scs, prog), data)
        b = prog.bundles[0]
        op = b.scalar_alu.scalar_alu_0.integer_add
        self.assertEqual((op.dest, op.x, op.y), (1, 2, 3))
        self.assertEqual(b.scalar_misc.sync_done.x, 5)
        self.assertEqual(b.immediates.imm_0, 0x1234)
        self.assertEqual(b.immediates.imm_1, 0x2345)

    def test_pseudo_sidebands_and_explicit_no_instructions(self):
        for p, slot, field, text in (
            ("scs", "imm", "imm_0", "0x1234"),
            ("scs", "vscalar", "vs1", "2"),
            ("tec", "imm", "imm_2", "0x55"),
            ("tec", "vscalar", "vs3", "7"),
        ):
            rt = self.rts[p]
            data = rt.assemble("%s %s=%s\n" % (slot, field, text))
            b = rt.decode_bundles(data).bundles[0]
            msg = getattr(b, "immediates" if slot == "imm" else "vector_scalar")
            self.assertEqual(getattr(msg, field), int(text, 0))
        data = self.scs.assemble("imm.no_instructions; vscalar.no_instructions\n")
        self.assertEqual(len(data), 32)
        b = self.scs.decode_bundles(data).bundles[0]
        self.assertEqual(b.immediates.WhichOneof("inst"), "no_instructions")
        self.assertEqual(b.vector_scalar.WhichOneof("inst"), "no_instructions")

    def test_braces_and_semicolon_syntax(self):
        src = """
        # a braced multi-line TEC bundle with implicit slots
        {
            s0.integer_add dest=1 x=2 y=SREG3
            sm.sync_done x=9
            va0.vector_integer_add dest=4 x=5 y=6
        }
        """
        data = self.tec.assemble(src)
        self.assertEqual(len(data), 64)
        prog = decode_body(self.tec, data)
        self.assertEqual(len(prog.bundles), 1)
        b = prog.bundles[0]
        self.assertEqual(b.scalar_alu.scalar_alu_0.integer_add.x, 2)
        self.assertEqual(b.scalar_misc.sync_done.x, 9)
        op = b.vector_alu_0.vector_integer_add
        self.assertEqual((op.dest, op.x, op.y_src, op.y_vreg), (4, 5, 0, 6))

    def test_vector_y_shorthand_and_envelope_predicates(self):
        data = self.tec.assemble("va0.vector_integer_add dest=1 x=2 y=3\n")
        op = self.tec.decode_bundles(data).bundles[0].vector_alu_0.vector_integer_add
        self.assertEqual((op.dest, op.x, op.y_src, op.y_vreg), (1, 2, 0, 3))
        data = self.tec.assemble("va0.vector_integer_add dest=1 x=2 y=LANE_ID\n")
        op = self.tec.decode_bundles(data).bundles[0].vector_alu_0.vector_integer_add
        self.assertEqual((op.y_src, op.y_vreg), (1, 0))
        data = self.scs.assemble(
            "s0.integer_add dest=1 x=2 y=SREG3 pred=P1 pred_inv=true\n"
        )
        msg = self.scs.decode_bundles(data).bundles[0].scalar_alu.scalar_alu_0
        self.assertEqual(msg.predication, 1)
        self.assertTrue(msg.predication_inversion)
        self.assertEqual(msg.integer_add.y, 3)

    def test_representative_fields_every_slot_every_root(self):
        for p, rt in self.rts.items():
            for slot in rt.slot_info:
                kind = rt.slot_info[slot][2]
                if slot in ("imm", "vscalar"):
                    continue
                cands = [
                    od for od in rt.op_by_slot[kind]
                    if od.fields and od.opcode in rt.supported[slot]
                ]
                if not cands:
                    continue
                od = max(cands, key=lambda o: (len(o.fields), -o.opcode))
                assigns = _sample_assignments(od)
                src = "%s.%s %s\n" % (
                    slot, od.name,
                    " ".join("%s=%s" % kv for kv in assigns),
                )
                data = rt.assemble(src)
                b = decode_body(rt, data).bundles[0]
                bfield, subfield, _ = rt.slot_info[slot]
                msg = getattr(b, bfield)
                if subfield:
                    msg = getattr(msg, subfield)
                self.assertEqual(msg.WhichOneof("inst"), od.name)
                op = getattr(msg, od.name)
                for k, v in assigns:
                    fdef = next(f for f in od.fields if f.name == k)
                    self.assertEqual(
                        getattr(op, k), rt.parse_field_value(fdef, v),
                        (p, slot, od.name, k),
                    )

    def test_auto_slot_allocation(self):
        # Two implicit vector ALU slots fill va0 then va1.
        data = self.tec.assemble(
            "va0.vector_integer_add dest=1 x=2 y=3; "
            "vector_integer_add dest=4 x=5 y=6\n"
        )
        b = self.tec.decode_bundles(data).bundles[0]
        self.assertEqual(b.vector_alu_0.vector_integer_add.dest, 1)
        self.assertEqual(b.vector_alu_1.vector_integer_add.dest, 4)
        # Two implicit scalar ALU slots fill s0 then s1.
        data = self.scs.assemble("s0.halt; halt\n")
        b = self.scs.decode_bundles(data).bundles[0]
        self.assertEqual(b.scalar_alu.scalar_alu_0.WhichOneof("inst"), "halt")
        self.assertEqual(b.scalar_alu.scalar_alu_1.WhichOneof("inst"), "halt")

    def test_ambiguous_names_need_slot_prefix(self):
        with self.assertRaises(VfcAsmError) as cm:
            self.scs.assemble("integer_add dest=1 x=2 y=3\n")
        self.assertIn("ambiguous", str(cm.exception))
        for line in (
            "s0.integer_add dest=1 x=2 y=3",
            "misc.integer_add dest=1 x=2 y=3",
        ):
            data = self.scs.assemble(line + "\n")
            self.assertEqual(len(data), 32)
            b = self.scs.decode_bundles(data).bundles[0]
            if line.startswith("s0"):
                self.assertEqual(
                    b.scalar_alu.scalar_alu_0.integer_add.dest, 1)
            else:
                self.assertEqual(b.scalar_misc.integer_add.dest, 1)

    def test_mutual_exclusion_and_slot_errors(self):
        bad_lines = [
            "s0.halt; dma.simple_dma",
            "dma.simple_dma; stream.linear_stream",
            "s0.halt; stream.linear_stream",
            "s0.halt; s0.delay delay_count=1",
            "va0.vector_integer_add dest=1 x=2 y=3",  # not in SCS
            "s0.pop_v2s dest=1",                       # SCS scalar slot rejects
            "s0.halt_yield",                           # TAC/TEC scalar rejects
            "sm.set_other_sync_flag x=1 y=2",          # SCS misc rejects
            "s0.nope",
            "zz.halt",
            "s0.integer_add bogus=1",
            "s0.set_tag y=NOT_AN_ENUM",
        ]
        # The first 8 are tested against a root where the issue is relevant.
        rt_for = [
            self.scs, self.scs, self.scs, self.scs,
            self.scs, self.scs, self.tac, self.scs,
            self.scs, self.scs, self.scs, self.scs,
        ]
        for rt, line in zip(rt_for, bad_lines):
            with self.subTest(line=line):
                with self.assertRaises(VfcAsmError):
                    rt.assemble(line + "\n")
        # TEC vector ALU slot 1 rejects opcode 83 while va0 accepts it.
        od83 = next(o for o in self.tec.op_by_slot["SparseCoreTecVectorAlu"]
                    if o.opcode == 83)
        with self.assertRaises(VfcAsmError):
            self.tec.assemble("va1.%s\n" % od83.name)
        self.assertTrue(slot_accepts_opcode("tec", "va0", 83))

    def test_raw_directive(self):
        for p, rt in self.rts.items():
            halt = bytes.fromhex(_known_halt_images()[p])
            text = ".raw " + halt.hex() + "\n"
            self.assertEqual(rt.assemble(text), halt)
            bad = ".raw " + halt.hex()[:-2] + "\n"
            with self.assertRaises(VfcAsmError):
                rt.assemble(bad)

    def test_proto_format_and_cli(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "halt.s")
            with open(src, "w", encoding="utf-8") as f:
                f.write("s0.halt\n")
            known = _known_halt_images()
            for p in ("scs", "tac", "tec"):
                out = os.path.join(d, p + ".bin")
                rc = vfcasm.main(["--program", p, src, "-o", out])
                self.assertEqual(rc, 0)
                with open(out, "rb") as f:
                    self.assertEqual(f.read().hex(), known[p])
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = vfcasm.main(["--program", p, src])
                self.assertEqual(rc, 0)
                self.assertEqual(buf.getvalue().strip(), known[p])
                pout = os.path.join(d, p + ".proto")
                rc = vfcasm.main(["--program", p, src, "--format", "proto", "-o", pout])
                self.assertEqual(rc, 0)
                rt = self.rts[p]
                prog = rt.Program()
                with open(pout, "rb") as f:
                    prog.ParseFromString(f.read())
                self.assertEqual(len(prog.bundles), 1)
                self.assertEqual(
                    prog.bundles[0].scalar_alu.scalar_alu_0.WhichOneof("inst"),
                    "halt",
                )
            # Default root is SCS.
            out = os.path.join(d, "default.bin")
            self.assertEqual(vfcasm.main([src, "-o", out]), 0)
            with open(out, "rb") as f:
                self.assertEqual(f.read().hex(), known["scs"])

    def test_list_ops_counts(self):
        for args, expected in (
            (["--list-ops"], 416),
            (["--program", "scs", "--list-ops"], 209),
            (["--program", "tac", "--list-ops"], 209),
            (["--program", "tec", "--list-ops"], 413),
            (["--program", "tec", "--list-ops", "vectoralu"], 148),
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = vfcasm.main(args)
            self.assertEqual(rc, 0, args)
            lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
            self.assertEqual(len(lines), expected, args)

    def test_multi_bundle_encode_decode_sizes(self):
        for p, rt in self.rts.items():
            data = rt.assemble("s0.halt\ns0.halt\n")
            self.assertEqual(len(data), 2 * rt.record_bytes)
            with self.assertRaises(ValueError):
                decode_body(rt, data[:-1])
            prog = decode_body(rt, data)
            self.assertEqual(len(prog.bundles), 2)
            self.assertEqual(encode_body(rt, prog), data)


if __name__ == "__main__":
    unittest.main()
