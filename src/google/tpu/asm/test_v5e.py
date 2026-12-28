#!/usr/bin/env python3
"""Tests for the TPU v5e VXC/VFC software emulator.

All images used here are assembled with the real libtpu encoders and decoded
through libtpu's native DecodeProgram before execution, so the tests exercise
the actual wire-decoded protobuf messages rather than hand-built stand-ins.
"""
import hashlib
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ISA_DIR = os.path.normpath(os.path.join(HERE, "..", "isa"))
EMU_DIR = os.path.normpath(os.path.join(HERE, "..", "emu"))
for p in (HERE, ISA_DIR, EMU_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from v5e import (  # noqa: E402
    DEFAULT_CHALLENGE,
    SparseMemory,
    UnsupportedInstruction,
    V5EEmulator,
    expected_sha256_digest,
    run_sha256_vxc,
)
from vxcasm import VxcRuntime  # noqa: E402
from vfcasm import VfcRuntime  # noqa: E402


class V5EEmulatorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vxc = VxcRuntime()
        cls.scs = VfcRuntime(program="scs")
        cls.tac = VfcRuntime(program="tac")
        cls.tec = VfcRuntime(program="tec")

    def _run_vxc(self, emu, text):
        return emu.run_vxc_image(self.vxc.assemble(text))

    def _run_vfc(self, emu, program, text):
        rt = {"scs": self.scs, "tac": self.tac, "tec": self.tec}[program]
        return emu.run_vfc_image(program, rt.assemble(text))

    # --------------------------------------------------------------- memory
    def test_sparse_memory_cross_page(self):
        mem = SparseMemory()
        self.assertEqual(mem.read_u32(0x12345678), 0)
        mem.write_u32(0x12345678, 0xCAFEBABE)
        self.assertEqual(mem.read_u32(0x12345678), 0xCAFEBABE)
        mem.write_bytes(0x1FFE, b"abcd")
        self.assertEqual(mem.read_bytes(0x1FFE, 4), b"abcd")
        self.assertEqual(mem.read_bytes(0x1FFE, 8), b"abcd\0\0\0\0")
        mem.write_u64(0x4000, 0x0123456789ABCDEF)
        self.assertEqual(mem.read_u64(0x4000), 0x0123456789ABCDEF)

    # ---------------------------------------------------------- VXC SHA-256
    def test_vxc_sha256_kernel_default(self):
        raw = bytes.fromhex(DEFAULT_CHALLENGE)
        use_le = raw[-1] >= 0x80
        for lanes, base in ((1, 0), (8, 0), (8, 0x1234)):
            digs = run_sha256_vxc(lanes=lanes, base_nonce=base)
            self.assertEqual(len(digs), lanes)
            for lane, got in enumerate(digs):
                want = expected_sha256_digest(raw, base + lane, use_le)
                self.assertEqual(got, want, (lanes, base, lane))

    def test_vxc_sha256_execution_is_vliw_snapshot(self):
        # 3360 ALU ops in the checked-in listing; every bundle is 64 bytes.
        emu = V5EEmulator(lanes=8)
        emu.vreg[31] = [0] * 8
        with open(os.path.join(HERE, "sha256_vxc.s"), "r", encoding="utf-8") as fh:
            self._run_vxc(emu, fh.read())
        self.assertEqual(emu.bundles_executed, 1125)
        self.assertEqual(emu.instructions_executed, 3360)
        self.assertEqual(emu.coverage[("vxc", "vector_alu", "lane_id")], 1)

        # Two slots in one bundle read the pre-bundle register file.
        emu = V5EEmulator(lanes=2)
        emu.vreg[2] = [10, 20]
        self._run_vxc(emu, """
            va0.vector_move dest=1 y_src=VECTOR_Y_VREG y_vreg=2;
            va1.vector_integer_add dest=2 x=2 y_src=VECTOR_Y_INT_ONE
        """)
        self.assertEqual(emu.vreg[1], [10, 20])
        self.assertEqual(emu.vreg[2], [11, 21])

    # ------------------------------------------------------- VXC scalar/ALU
    def test_vxc_scalar_control_and_alu(self):
        emu = V5EEmulator()
        self._run_vxc(emu, """
            s0.move_y dest=1 y=SCALAR_Y_ONE; va0.vector_integer_add dest=1 x=0 y_src=VECTOR_Y_INT_ONE
            s0.integer_add dest=1 y=SCALAR_Y_TWO x=1
            s0.convert_int32_to_float32 dest=2 y=SCALAR_Y_ONE
            s0.convert_float32_to_int32 dest=3 y=2
            s0.logical_shift_left_x_by_y_places dest=4 y=SCALAR_Y_TWO x=1
            s0.halt
        """)
        self.assertTrue(emu.halted)
        self.assertEqual(emu.vreg[1], [1] * emu.lanes)
        self.assertEqual(emu.sreg[1], 3)
        self.assertEqual(emu.sreg[2], 0x3F800000)
        self.assertEqual(emu.sreg[3], 1)
        self.assertEqual(emu.sreg[4], 12)
        self.assertEqual(emu.instructions_executed, 7)

    def test_vxc_predication_and_delay(self):
        emu = V5EEmulator()
        self._run_vxc(emu, """
            s0.move_y dest=1 y=SCALAR_Y_ONE
            s0.set_tag y=SCALAR_Y_ONE; s1.delay delay_count=5; va0.vector_move dest=2 y_src=VECTOR_Y_INT_ONE
            s0.move_y dest=3 y=SCALAR_Y_TWO pred=NEVER
            s0.move_y dest=4 y=SCALAR_Y_TWO pred=p0
            s0.compare_integer_eq pdst=0 y=SCALAR_Y_ONE x=1
            s0.move_y dest=5 y=SCALAR_Y_TWO pred=p0
        """)
        self.assertEqual(emu.sreg[1], 1)
        self.assertEqual(emu.special["tag"], 1)
        self.assertEqual(emu.cycles, 5)
        self.assertEqual(emu.vreg[2], [1] * emu.lanes)
        self.assertEqual(emu.sreg[3], 0)
        self.assertEqual(emu.sreg[4], 0)
        self.assertTrue(emu.preg[0])
        self.assertEqual(emu.sreg[5], 2)

    def test_vxc_vector_alu_and_comparisons(self):
        emu = V5EEmulator(lanes=4)
        emu.vreg[0] = [10, 0xFFFFFFFF, 0x80000000, 7]
        self._run_vxc(emu, """
            va0.vector_integer_subtract dest=1 x=0 y_src=VECTOR_Y_INT_ONE
            va0.vector_integer_multiply dest=2 x=0 y_src=VECTOR_Y_IMM1_IMM0; imm imm_0=3 imm_1=0
            va1.vector_arithmetic_shift_right dest=3 x=0 y_src=VECTOR_Y_INT_ONE
            va2.vector_population_count dest=4 x=0
            va3.vector_integer_gt dest=5 x=0 y_src=VECTOR_Y_INT_ONE
            va0.vector_float_add dest=6 x=0 y_src=VECTOR_Y_FLOAT_ONE
            va1.vector_convert_int32_to_f32 dest=7 x=0
            va2.vector_convert_f32_to_int32 dest=8 x=7
        """)
        self.assertEqual(emu.vreg[1], [9, 0xFFFFFFFE, 0x7FFFFFFF, 6])
        self.assertEqual(emu.vreg[2], [30, 0xFFFFFFFD, 0x80000000, 21])
        self.assertEqual(emu.vreg[3], [5, 0xFFFFFFFF, 0xC0000000, 3])
        self.assertEqual(emu.vreg[4], [2, 32, 1, 3])
        self.assertEqual(emu.vreg[5], [1, 0, 0, 1])
        self.assertEqual(emu.vreg[8], [10, 0xFFFFFFFF, 0x80000000, 7])

    def test_vxc_masks_select_and_memory_roundtrip(self):
        emu = V5EEmulator(lanes=2)
        emu.vreg[0] = [1, 2]
        emu.vreg[1] = [10, 20]
        emu.vmsk[3] = 0b01
        self._run_vxc(emu, """
            va0.vector_select_vmsk3 dest=2 x=0 y_src=VECTOR_Y_VREG y_vreg=1
            va1.vector_select_not_vmsk3 dest=3 x=0 y_src=VECTOR_Y_VREG y_vreg=1
            vl2.vmsk_move destination=4 first_operand=3
        """)
        self.assertEqual(emu.vreg[2], [1, 20])
        self.assertEqual(emu.vreg[3], [10, 2])
        self.assertEqual(emu.vmsk[4], 0b01)

        emu = V5EEmulator(lanes=2)
        emu.memory.write_bytes(16, b"".join(i.to_bytes(4, "little") for i in (10, 11)))
        self._run_vxc(emu, """
            vscalar vs0=16; vl0.vector_load dest_vreg=2 stride=VECTOR_STRIDE_ONE sublane_mask=SUBLANE_MASK_ALL_ONES offset=VECTOR_OFFSET_ZERO
            vscalar vs0=24; vstore.vector_store source_vreg=2 stride=VECTOR_STRIDE_ONE sublane_mask=SUBLANE_MASK_ALL_ONES offset=VECTOR_OFFSET_ZERO
        """)
        self.assertEqual(emu.vreg[2], [10, 11])
        self.assertEqual(emu.memory.read_u32(24), 10)
        self.assertEqual(emu.memory.read_u32(28), 11)

    # ---------------------------------------------- VFC SCS / TAC / TEC
    def test_vfc_scs_and_tac_scalar_misc_sync(self):
        src = """
            s0.move_y dest=1 y=SCALAR_Y_ONE; s1.move_y dest=2 y=SCALAR_Y_TWO
            sm.set_sync_flag x=1 y=2
            sm.set_sync_done x=1 y=2
            sm.sync_done x=1
            sm.read_sync_flag y=1 dest=3
            sm.read_sync_done y=1 dest=4
            sm.integer_add x=1 y=2 dest=5
            s1.scalar_store_x_to_smem_y x=5 y=SCALAR_Y_HEX_10
            s1.scalar_load_smem_y dest=6 y=SCALAR_Y_HEX_10
        """
        for program, rt in (("scs", self.scs), ("tac", self.tac)):
            emu = V5EEmulator()
            emu.run_vfc_image(program, rt.assemble(src))
            self.assertEqual(emu.sreg[1], 1, program)
            self.assertEqual(emu.sreg[2], 2, program)
            self.assertEqual(emu.sreg[3], 2, program)
            self.assertEqual(emu.sreg[4], 1, program)
            self.assertEqual(emu.sreg[5], 3, program)
            self.assertEqual(emu.sreg[6], 3, program)
            self.assertEqual(emu.sync_flags[1][:2], [2, True], program)

    def test_vfc_tac_roundtrip_decode(self):
        src = "s0.integer_add dest=2 y=SCALAR_Y_ONE x=1\n"
        raw = self.tac.assemble(src)
        self.assertEqual(len(raw), 64)
        emu = V5EEmulator()
        emu.sreg[1] = 41
        emu.run_vfc_image("tac", raw)
        self.assertEqual(emu.sreg[2], 42)

    def test_vfc_tec_vector_alu_masks_and_memory(self):
        emu = V5EEmulator(lanes=4)
        emu.vreg[0] = [10, 11, 12, 13]
        emu.vmsk[0] = 0b0101
        self._run_vfc(emu, "tec", """
            va0.vector_integer_add dest=1 x=0 y_src=SPARSECORE_VECTOR_Y_INT_ONE
            va0.vector_integer_subtract dest=2 x=1 y_src=SPARSECORE_VECTOR_Y_VREG y_vreg=0
            va1.vector_unsigned_gt dest=3 x=1 y_src=SPARSECORE_VECTOR_Y_VREG y_vreg=0
            va2.vector_select_vmsk0 dest=4 x=0 y_src=SPARSECORE_VECTOR_Y_VREG y_vreg=1
            va0.vector_population_count dest=5 x=3
            { va0.vmsk_move dest=1 x_vmask=0; va1.vmsk_negate dest=2 x_vmask=0; va2.vmsk_or dest=3 x_vmask=1 y_vmask=2 }
        """)
        self.assertEqual(emu.vreg[1], [11, 12, 13, 14])
        self.assertEqual(emu.vreg[2], [1, 1, 1, 1])
        self.assertEqual(emu.vreg[3], [1, 1, 1, 1])
        self.assertEqual(emu.vreg[4], [10, 12, 12, 14])
        self.assertEqual(emu.vreg[5], [1, 1, 1, 1])
        self.assertEqual(emu.vmsk[1], 0b0101)
        self.assertEqual(emu.vmsk[2], (~0b0101) & 0xF)
        self.assertEqual(emu.vmsk[3], 0b1111)

        emu = V5EEmulator(lanes=2)
        emu.memory.write_bytes(16, b"".join(i.to_bytes(4, "little") for i in (10, 11)))
        self._run_vfc(emu, "tec", """
            vscalar vs0=16; vl0.tile_spmem_load dest=2 base_address=SPARSECORE_VECTOR_BASE_VS0 offset=SPARSECORE_VECTOR_OFFSET_ZERO stride=SPARSECORE_VECTOR_STRIDE_ONE mask=SPARSECORE_VECTOR_MASK_VMSK0
            vscalar vs0=24; vstore.tile_spmem_store source=2 base_address=SPARSECORE_VECTOR_BASE_VS0 offset=SPARSECORE_VECTOR_OFFSET_ZERO stride=SPARSECORE_VECTOR_STRIDE_ONE mask=SPARSECORE_VECTOR_MASK_ALL_ONES
        """)
        self.assertEqual(emu.vreg[2], [10, 11])
        self.assertEqual(emu.memory.read_u32(24), 10)
        self.assertEqual(emu.memory.read_u32(28), 11)

    def test_vfc_dma_simple_and_sync(self):
        emu = V5EEmulator()
        emu.memory.write_bytes(16, bytes(range(16)))
        self._run_vfc(emu, "scs", """
            dma.simple_dma dma_sreg_source_offset=16 dma_length=SCALAR_Y_HEX_10 dest_sync_flags=SCALAR_Y_ONE
        """)
        self.assertEqual(emu.memory.read_bytes(0, 16), bytes(range(16)))
        self.assertEqual(emu.sync_flags[1][1], True)
        self.assertEqual(emu.dma_ops[-1]["bytes"], 16)

    def test_vfc_tec_eup_and_sync(self):
        emu = V5EEmulator(lanes=4)
        emu.vreg[4] = [0x40800000, 0x40800000, 0x40800000, 0x40800000]  # 4.0
        self._run_vfc(emu, "tec", """
            va0.reciprocal_sqrt x=4
            vr0.eup_result dest_one=7
        """)
        # 1/sqrt(4) = 0.5
        self.assertEqual(emu.sreg[7], 0x3F000000)

    def test_unsupported_branch_and_skip_mode(self):
        raw = self.vxc.assemble("s0.branch_absolute")
        emu = V5EEmulator()
        with self.assertRaises(UnsupportedInstruction) as cm:
            emu.run_vxc_image(raw)
        self.assertIn("branch_absolute", str(cm.exception))

        emu = V5EEmulator(skip_unsupported=True)
        emu.run_vxc_image(raw)
        self.assertEqual(emu.unsupported_ops, [("vxc", "scalar", "branch_absolute")])

    def test_cli_sha256(self):
        import contextlib
        import io
        from v5e import main

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = main([
                "--isa", "vxc", "--run", os.path.join(HERE, "sha256_vxc.s"),
                "--sha256", "--lanes", "2", "--base-nonce", "0x20",
            ])
        self.assertEqual(rc, 0)
        self.assertIn("sha256 OK", out.getvalue())


if __name__ == "__main__":
    unittest.main()
