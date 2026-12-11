/*
 * pfasm — assembler for the v5e TensorCoreSequencer 64-byte instruction word.
 *
 * What is VERIFIED on silicon (see ISA_HANDOFF_V5E.md):
 *   - a word is 64 bytes, byte 63 is 0x55 (constant on all 4,624 records)
 *   - byte 37 is the packed opcode byte; the encoded value is (enum - 2) << 3,
 *     where enum is the `oneof inst` field number of
 *     `asic_sw.deepsea.vxc.isa.TensorCoreVectorAlu`
 *   - bytes 53..54 are a little-endian u16 immediate, stored as value << 6
 *   - byte 34's high nibble selects the x operand
 *   - bytes 34..36's remaining bits (dest, y source, bank/lane control) are NOT
 *     decoded yet, so the encoder keeps the template's bits unless the caller
 *     overrides them (`operand_bits`, or `x=` and `bits=` in assembly text)
 *
 * The opcode table comes from `pf_opcodes_gen.h`, generated from the protobuf
 * descriptors carved out of libtpu.so and validated 8/8 against the silicon
 * (LIBTPU_RS.md). Only enums 5..33 fit in byte 37 alone; larger opcodes need
 * the spill byte, which is still unknown, and the assembler refuses them.
 *
 * The word encoder uses the captured, known-good ALU record for its template
 * (from a compiled `(iota + n) << 13` module, record 413):
 *
 *   003c000f00f000000f00003c0000780000f00000003c000000f0000000c003000000
 *   3f0047483800000000000000000000000000004003000000000f00007855
 *
 * Two ways to reach hardware:
 *   1. splice — take a real executable body and replace records in place.
 *      Proven on silicon (patch, --load, read back the output). Length preserving.
 *   2. proto  — emit `asic_sw.deepsea.vxc.isa.TensorCoreProgram` and let
 *      libtpu's own encoder turn it into words. Field numbers are the recovered
 *      schema, so no bit layout is needed; it needs a runtime to load.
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

/* `asic_sw.deepsea.vxc.isa.TensorCoreVectorAlu` opcode enums (field numbers of
 * `oneof inst`). The eight with silicon-verified encodings first. */
enum {
    PFASM_ADD = 5,
    PFASM_SUB = 6,
    PFASM_MUL = 7,
    PFASM_AND = 8,
    PFASM_OR = 9,
    PFASM_XOR = 10,
    PFASM_SHL = 11,
    PFASM_SHR = 12,
    PFASM_SRA = 13,
    PFASM_POPC = 14,
    PFASM_CLZ = 15,
    PFASM_MOVE = 35,
    PFASM_SUBLANE_ROTATE = 36,
    PFASM_SUBLANE_PERMUTE = 37,
    PFASM_LANE_ID = 38,
    PFASM_SELECT_VMSK0 = 39,
    PFASM_EQ = 110,
    PFASM_NE = 111,
    PFASM_GT = 112,
    PFASM_GE = 113,
    PFASM_LT = 114,
    PFASM_LE = 115,
    PFASM_ADD_CARRY = 116,
};

/* Ops whose 64-byte encoding has been observed on silicon. */
#define PFASM_VERIFIED_OPS 8

/* Highest enum whose opcode fits in byte 37 on its own. */
#define PFASM_OPCODE_MAX 33

typedef struct {
    int op;                 /* opcode enum, e.g. PFASM_ADD */
    int dest;               /* VREG 0..31 — recorded, not yet encoded */
    int x;                  /* VREG 0..31, high nibble of byte 34 */
    int y_reg;              /* VREG 0..31 — recorded, not yet encoded */
    int y_enc;              /* y source selector — recorded, not yet encoded */
    unsigned sub;           /* 3-bit field packed under the opcode in byte 37 */
    int has_sub;            /* 0 => keep the template's low 3 bits (0) */
    unsigned imm;           /* 16-bit immediate, stored << 6 */
    int has_imm;            /* 0 => keep the template's immediate */
    int has_immraw;         /* 1 => write bytes 53..54 verbatim (immraw) */
    unsigned immraw;
    int has_x;              /* 0 => keep the template's x nibble */
    int has_operand_bits;   /* 1 => bytes 34..36 come from operand_bits */
    unsigned operand_bits;  /* 24-bit value for bytes 34..36 */
    int valu;               /* 0 or 1: which vector ALU slot (proto emitter) */
} pfasm_insn;

void pfasm_insn_init(pfasm_insn *in);

/* Opcode table lookups. pfasm_opcode_from_name accepts either the proto name
 * ("vector_integer_add") or the short alias ("add"). */
int pfasm_opcode_from_name(const char *name);
const char *pfasm_opcode_name(int op);   /* proto name, or NULL */
const char *pfasm_opcode_alias(int op);  /* short name, or NULL */

/* The packed byte 37 value for an opcode, or -1 if it is not encodable yet. */
int pfasm_opcode_byte(int op);
/* Inverse: opcode enum from a byte 37 value, or -1. */
int pfasm_opcode_enum(int byte);

/* Override the 64-byte template that unset fields are copied from.
 * `hex` is 128 hex characters. Returns 0, or -1 on a malformed string. */
int pfasm_set_template_hex(const char *hex);

/* Encode one instruction into a 64-byte word from the template.
 * Returns 0, or -1 when the opcode is not encodable. */
int pfasm_encode_word(const pfasm_insn *in, uint8_t out[64]);

/* Decode the verified fields of a word into human-readable text.
 * Returns 0, or -1 when the word is not a valid 64-byte record. */
int pfasm_disasm_word(const uint8_t in[64], char *buf, size_t buflen);

/* Assemble assembly text into consecutive 64-byte words.
 * Syntax, one instruction per line, `#` starts a comment:
 *
 *     xor                       # opcode only, everything else from the template
 *     shl imm=13                # set the immediate
 *     add 5                     # positional form of imm=
 *     xor x=3                   # set the x operand nibble
 *     shr imm=13                # immediate value (written as value << 6)
 *     shr immraw=0x0431         # the raw 16-bit field at bytes 53..54, for the
 *                               # records whose low six bits are not the value
 *     shr f3=1                  # the 3 bits under the opcode in byte 37
 *     sra bits=0x471838         # set bytes 34..36 verbatim
 *
 * `*out` is malloc'd; *n receives the word count. On error returns -1 and sets
 * *err_line (1-based) and *err_msg. */
int pfasm_assemble(const char *text, uint8_t **out, size_t *n,
                   int *err_line, const char **err_msg);

/* Replace n records of an existing body starting at record `at`, in place.
 * The body must be a whole number of 64-byte records and the range must fit.
 * This is the path that has been proven on silicon. */
int pfasm_splice_program(uint8_t *body, size_t len, size_t at,
                         const uint8_t *words, size_t n);

/* Emit an `asic_sw.deepsea.vxc.isa.TensorCoreProgram` proto (repeated bundles,
 * field 1) using the recovered field numbers. *out is malloc'd. */
size_t pfasm_program_proto(const pfasm_insn *ins, size_t n, uint8_t **out);

/* Convenience: assemble n words into a contiguous, malloc'd image. */
uint8_t *pfasm_words(const pfasm_insn *ins, size_t n, size_t *len_out);

/* File helpers. pfasm_read_file mallocs; returns 0 on success. */
int pfasm_read_file(const char *path, uint8_t **data, size_t *len);
int pfasm_write_file(const char *path, const uint8_t *data, size_t len);

/* Self-test: opcode table, encoder round trip, text assembler, and (optionally)
 * parity against donor bodies produced by the XLA compiler.
 * `donor_body` is an optional raw 64-byte-record body for parity. Returns 0 on success. */
int pfasm_selftest(const char *donor_body);

#endif /* PFASM_H */
