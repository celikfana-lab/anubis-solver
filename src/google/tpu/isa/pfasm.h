/*
 * pfasm — assembler for the v5e TensorCoreSequencer 64-byte instruction word.
 *
 * What is VERIFIED on silicon (see ISA_HANDOFF_V5E.md):
 *   - a word is 64 bytes, byte 63 is 0x55
 *   - byte 37 is the packed opcode byte (0x48 shl, 0x40 xor, 0x28 mul,
 *     0x58 sra), and patching it changes the computation accordingly
 *   - bytes 53..54 are a little-endian u16 immediate, stored as value << 6
 *   - bytes 34..36 carry the operand/selector bits; the encoding is NOT
 *     decoded yet, so callers may either keep the template's bits or set them
 *     explicitly with PFASM_OPERANDS()
 *
 * The word encoder uses the captured, known-good record for the ALU form
 * (from a compiled `(iota + n) << 13` module, record 413) as the template:
 *
 *   003c000f00f000000f00003c0000780000f00000003c000000f0000000c003000000
 *   3f0047483800000000000000000000000000004003000000000f00007855
 *
 * The proto emitter is the long-term path: the ISA is the proto
 * `platforms_deepsea::jellyfish::isa.Program` (bundle fields below), and
 * libtpu exports `tpu::EncodeProgram<EncoderDf|EncoderJf, Program>` to turn it
 * into these words. That closes the loop once the operand bits are known.
 *
 * MIT, same license as the rest of anubis-solver.
 */
#ifndef PFASM_H
#define PFASM_H

/* The assembler's name. Yes, really; South Park S15E07 "T.M.I." */
#define PFASM_TOOL_NAME \
    "CartmanMadeCarolKillHerSelfMaybeBecuaseHerHusbandWasTalkingToAn14YearOld"

#include <stddef.h>
#include <stdint.h>

/* platforms_deepsea::jellyfish::isa.VectorAluOpcode (subset) */
enum {
    PFASM_ADD = 0,
    PFASM_SUB = 1,
    PFASM_AND = 2,
    PFASM_OR = 3,
    PFASM_XOR = 4,
    PFASM_FADD = 5,
    PFASM_FSUB = 6,
    PFASM_FMUL = 7,
    PFASM_FMAX = 8,
    PFASM_FMIN = 9,
    PFASM_SHL = 10,
    PFASM_SHR = 11,
    PFASM_SRA = 12,
    PFASM_CONVERT_INT_TO_FLOAT = 14,
    PFASM_CONVERT_FLOAT_TO_INT = 15,
    PFASM_SELECT_VMSK0 = 16,
    PFASM_SELECT_VMSK7 = 23,
    PFASM_MOVE = 31,
    PFASM_EQ = 32,
    PFASM_NEE = 33,
    PFASM_GT = 34,
    PFASM_GE = 35,
    PFASM_LT = 36,
    PFASM_LE = 37,
    PFASM_ADD_CARRY = 38
};

/* VectorAluYEncoding (subset) */
enum {
    PFASM_Y_VREG = 0,
    PFASM_Y_ONE = 1,
    PFASM_Y_NEG_ONE = 2,
    PFASM_Y_ZERO = 3,
    PFASM_Y_IMM1_IMM0 = 26,
    PFASM_Y_IMM3_IMM2 = 27,
    PFASM_Y_IMM5_IMM4 = 28
};

/* Bundle.vector_alu_0/1 proto field numbers, for the proto emitter. */
#define PFASM_BUNDLE_VALU0 13
#define PFASM_BUNDLE_VALU1 14
#define PFASM_BUNDLE_IMM0 20
#define PFASM_BUNDLE_IMM1 21
#define PFASM_BUNDLE_IMM2 22
#define PFASM_BUNDLE_IMM3 23
#define PFASM_BUNDLE_IMM4 24
#define PFASM_BUNDLE_IMM5 25

#define PFASM_VALU_INSN 1 /* VectorAluInstruction.opcode */
#define PFASM_VALU_PRED 5
#define PFASM_VALU_Y_ENC 7
#define PFASM_VALU_CONSUMES_VREG 10
#define PFASM_VALU_CONSUMES_SREG 11
#define PFASM_VALU_PRODUCES 12
#define PFASM_VALU_X 13
#define PFASM_VALU_Y_REG 14
#define PFASM_VALU_DEST 15

typedef struct {
    int op;         /* PFASM_* opcode */
    int dest;       /* VREG 0..31 */
    int x;          /* VREG 0..31, the x operand */
    int y_reg;      /* VREG 0..31, used when y_enc == PFASM_Y_VREG */
    int y_enc;      /* PFASM_Y_*, or -1 to keep the template */
    unsigned imm;   /* 16-bit immediate; stored << 6 in the word */
    int has_imm;    /* 0 => force the immediate field to zero */
    int has_operand_bits;
    unsigned operand_bits; /* 24-bit value for bytes 34..36 */
    int valu;       /* 0 or 1: which vector ALU slot (proto emitter only) */
} pfasm_insn;

/* The packed opcode byte observed for an op, or -1 when not yet measured. */
int pfasm_opcode_byte(int op);

/* Encode one instruction into a 64-byte word. */
void pfasm_encode_word(const pfasm_insn *in, uint8_t out[64]);

/* Human-readable dump of the verified fields of a word. */
void pfasm_disasm_word(const uint8_t in[64], char *buf, size_t buflen);

/* Append a Program proto (field 1 = repeated Bundle) for n instructions.
 * Returns the number of bytes written; *out is malloc'd and must be freed. */
size_t pfasm_program_proto(const pfasm_insn *ins, size_t n, uint8_t **out);

/* Convenience: assemble n words into a contiguous, malloc'd image. */
uint8_t *pfasm_words(const pfasm_insn *ins, size_t n, size_t *len_out);

#endif /* PFASM_H */
