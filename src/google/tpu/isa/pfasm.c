/*
 * pfasm — assembler for the v5e TensorCoreSequencer 64-byte instruction word.
 * See pfasm.h and ISA_HANDOFF_V5E.md. MIT.
 */
#include "pfasm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The captured, silicon-validated ALU record (compiled `(iota + n) << 13`). */
static const char ALU_TEMPLATE_HEX[] =
    "003c000f00f000000f00003c0000780000f00000003c000000f0000000c003000000"
    "3f0047483800000000000000000000000000004003000000000f00007855";

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int load_template(uint8_t out[64])
{
    size_t n = strlen(ALU_TEMPLATE_HEX);
    if (n != 128) return -1;
    for (size_t i = 0; i < 64; i++) {
        int hi = hexval((unsigned char)ALU_TEMPLATE_HEX[2 * i]);
        int lo = hexval((unsigned char)ALU_TEMPLATE_HEX[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

int pfasm_opcode_byte(int op)
{
    /* Measured on a v5e1 by compiling one StableHLO op at a time and diffing
     * the executable body (record 413). Every value is opcode << 3:
     * add 0x18, mul 0x28, and 0x30, or 0x38, xor 0x40, shl 0x48, shr 0x50,
     * sra 0x58. `sub` is lowered by XLA to `add` with a negated immediate, so
     * it has no distinct byte here. */
    switch (op) {
    case PFASM_ADD: return 0x18;
    case PFASM_FMUL: return 0x28;
    case PFASM_AND: return 0x30;
    case PFASM_OR: return 0x38;
    case PFASM_XOR: return 0x40;
    case PFASM_SHL: return 0x48;
    case PFASM_SHR: return 0x50;
    case PFASM_SRA: return 0x58;
    default: return -1; /* not measured yet */
    }
}

static const char *op_name(int op)
{
    switch (op) {
    case PFASM_ADD: return "add";
    case PFASM_SUB: return "sub";
    case PFASM_AND: return "and";
    case PFASM_OR: return "or";
    case PFASM_XOR: return "xor";
    case PFASM_FADD: return "fadd";
    case PFASM_FSUB: return "fsub";
    case PFASM_FMUL: return "fmul";
    case PFASM_FMAX: return "fmax";
    case PFASM_FMIN: return "fmin";
    case PFASM_SHL: return "shl";
    case PFASM_SHR: return "shr";
    case PFASM_SRA: return "sra";
    case PFASM_MOVE: return "move";
    case PFASM_EQ: return "eq";
    case PFASM_NEE: return "ne";
    case PFASM_GT: return "gt";
    case PFASM_GE: return "ge";
    case PFASM_LT: return "lt";
    case PFASM_LE: return "le";
    case PFASM_ADD_CARRY: return "addc";
    default: return "?";
    }
}

void pfasm_encode_word(const pfasm_insn *in, uint8_t out[64])
{
    if (load_template(out) != 0) {
        memset(out, 0, 64);
        return;
    }
    if (in->has_operand_bits) {
        out[34] = (uint8_t)(in->operand_bits & 0xff);
        out[35] = (uint8_t)((in->operand_bits >> 8) & 0xff);
        out[36] = (uint8_t)((in->operand_bits >> 16) & 0xff);
    }
    int code = pfasm_opcode_byte(in->op);
    if (code >= 0) out[37] = (uint8_t)code;
    unsigned imm = in->has_imm ? (in->imm & 0xffffu) : 0u;
    unsigned field = (imm << 6) & 0xffffu;
    out[53] = (uint8_t)(field & 0xff);
    out[54] = (uint8_t)((field >> 8) & 0xff);
    out[63] = 0x55;
}

void pfasm_disasm_word(const uint8_t in[64], char *buf, size_t buflen)
{
    unsigned imm = (unsigned)in[53] | ((unsigned)in[54] << 8);
    const char *name = "?";
    switch (in[37]) {
    case 0x18: name = "add"; break;
    case 0x28: name = "mul"; break;
    case 0x30: name = "and"; break;
    case 0x38: name = "or"; break;
    case 0x40: name = "xor"; break;
    case 0x48: name = "shl"; break;
    case 0x50: name = "shr"; break;
    case 0x58: name = "sra"; break;
    }
    snprintf(buf, buflen,
             "%s op=0x%02x imm=%u (field=0x%04x) ops=%02x%02x%02x chk=0x%02x",
             name, in[37], imm >> 6, imm, in[36], in[35], in[34], in[63]);
}

/* ------------------------------------------------------------------ proto */

struct buf {
    uint8_t *p;
    size_t len, cap;
};

static int b_reserve(struct buf *b, size_t extra)
{
    if (b->len + extra <= b->cap) return 0;
    size_t cap = b->cap ? b->cap : 64;
    while (cap < b->len + extra) cap *= 2;
    uint8_t *p = realloc(b->p, cap);
    if (p == NULL) return -1;
    b->p = p;
    b->cap = cap;
    return 0;
}

static int b_bytes(struct buf *b, const void *src, size_t n)
{
    if (b_reserve(b, n) != 0) return -1;
    memcpy(b->p + b->len, src, n);
    b->len += n;
    return 0;
}

static int b_varint(struct buf *b, uint64_t v)
{
    uint8_t tmp[10];
    size_t n = 0;
    do {
        uint8_t c = (uint8_t)(v & 0x7f);
        v >>= 7;
        if (v) c |= 0x80;
        tmp[n++] = c;
    } while (v);
    return b_bytes(b, tmp, n);
}

static int b_tag(struct buf *b, unsigned field, unsigned wire)
{
    return b_varint(b, ((uint64_t)field << 3) | wire);
}

/* proto3: scalar fields equal to 0 are the default and are omitted. */
static int b_field_varint(struct buf *b, unsigned field, uint64_t v)
{
    if (v == 0) return 0;
    if (b_tag(b, field, 0) != 0) return -1;
    return b_varint(b, v);
}

static int b_field_msg(struct buf *b, unsigned field, const struct buf *m)
{
    if (b_tag(b, field, 2) != 0) return -1;
    if (b_varint(b, m->len) != 0) return -1;
    return b_bytes(b, m->p, m->len);
}

size_t pfasm_program_proto(const pfasm_insn *ins, size_t n, uint8_t **out)
{
    struct buf program = {0};
    *out = NULL;
    for (size_t i = 0; i < n; i++) {
        struct buf alu = {0}, bundle = {0};
        /* VectorAluInstruction */
        if (b_field_varint(&alu, PFASM_VALU_INSN, (uint64_t)ins[i].op) != 0) goto fail;
        if (b_field_varint(&alu, PFASM_VALU_X, (uint64_t)ins[i].x) != 0) goto fail;
        if (b_field_varint(&alu, PFASM_VALU_Y_ENC, (uint64_t)ins[i].y_enc) != 0) goto fail;
        if (b_field_varint(&alu, PFASM_VALU_Y_REG, (uint64_t)ins[i].y_reg) != 0) goto fail;
        if (b_field_varint(&alu, PFASM_VALU_DEST, (uint64_t)ins[i].dest) != 0) goto fail;
        if (ins[i].has_imm) {
            if (b_field_varint(&alu, PFASM_VALU_CONSUMES_SREG, 0) != 0) goto fail;
        }
        /* Bundle: one vector ALU slot plus the immediate bundle fields. */
        unsigned slot = ins[i].valu ? PFASM_BUNDLE_VALU1 : PFASM_BUNDLE_VALU0;
        if (b_field_msg(&bundle, slot, &alu) != 0) goto fail;
        if (ins[i].has_imm) {
            uint32_t imm = ins[i].imm & 0xffffu;
            if (b_field_varint(&bundle, PFASM_BUNDLE_IMM0, imm & 0xffffu) != 0) goto fail;
        }
        if (b_field_msg(&program, 1, &bundle) != 0) goto fail;
        free(alu.p);
        free(bundle.p);
        continue;
    fail:
        free(alu.p);
        free(bundle.p);
        free(program.p);
        return 0;
    }
    *out = program.p;
    return program.len;
}

uint8_t *pfasm_words(const pfasm_insn *ins, size_t n, size_t *len_out)
{
    uint8_t *p = malloc(n * 64);
    if (p == NULL) return NULL;
    for (size_t i = 0; i < n; i++) pfasm_encode_word(&ins[i], p + i * 64);
    if (len_out) *len_out = n * 64;
    return p;
}

/* -------------------------------------------------------------------- CLI */

static int selftest(void)
{
    int fails = 0;
    printf("%s\n\n", PFASM_TOOL_NAME);
    uint8_t w[64];
    char line[160];

#define CHECK(cond, msg)                                                    \
    do {                                                                    \
        if (!(cond)) {                                                      \
            printf("FAIL %s\n", msg);                                       \
            fails++;                                                        \
        } else {                                                            \
            printf("ok   %s\n", msg);                                       \
        }                                                                   \
    } while (0)

    pfasm_insn x = {.op = PFASM_XOR, .has_imm = 1, .imm = 13, .y_enc = PFASM_Y_IMM1_IMM0};
    pfasm_encode_word(&x, w);
    CHECK(w[37] == 0x40, "xor opcode byte 0x40");
    CHECK(w[53] == 0x40 && w[54] == 0x03, "imm 13 -> 0x0340 at bytes 53..54");
    CHECK(w[63] == 0x55, "check byte 0x55");
    pfasm_disasm_word(w, line, sizeof line);
    CHECK(strstr(line, "xor") != NULL, "disasm names xor");

    pfasm_insn m = {.op = PFASM_FMUL, .has_imm = 0};
    pfasm_encode_word(&m, w);
    CHECK(w[37] == 0x28, "mul opcode byte 0x28");
    CHECK(w[53] == 0 && w[54] == 0, "no immediate -> zero field");

    pfasm_insn s = {.op = PFASM_SHL, .has_imm = 1, .imm = 7};
    pfasm_encode_word(&s, w);
    CHECK(w[37] == 0x48, "shl opcode byte 0x48");
    CHECK(w[53] == 0xc0 && w[54] == 0x01, "imm 7 -> 0x01c0");

    pfasm_insn a = {.op = PFASM_SRA, .has_imm = 1, .imm = 13};
    pfasm_encode_word(&a, w);
    CHECK(w[37] == 0x58, "sra opcode byte 0x58");

    uint8_t *proto = NULL;
    size_t plen = pfasm_program_proto(&x, 1, &proto);
    CHECK(plen > 4 && proto[0] == 0x0a, "Program starts with field 1 (bundles)");
    free(proto);

    /* unknown op leaves the template opcode */
    pfasm_insn ops[8] = {
        {.op = PFASM_ADD, .has_imm = 1, .imm = 13},
        {.op = PFASM_FMUL, .has_imm = 1, .imm = 13},
        {.op = PFASM_AND, .has_imm = 1, .imm = 13},
        {.op = PFASM_OR, .has_imm = 1, .imm = 13},
        {.op = PFASM_XOR, .has_imm = 1, .imm = 13},
        {.op = PFASM_SHL, .has_imm = 1, .imm = 13},
        {.op = PFASM_SHR, .has_imm = 1, .imm = 13},
        {.op = PFASM_SRA, .has_imm = 1, .imm = 13},
    };
    const int want[8] = {0x18, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50, 0x58};
    for (int i = 0; i < 8; i++) {
        pfasm_encode_word(&ops[i], w);
        if (w[37] != want[i]) {
            printf("FAIL opcode %#x != %#x\n", w[37], want[i]);
            fails++;
        }
    }
    if (!fails) printf("ok   all eight measured opcodes\n");
    const char *names[8] = {"add","mul","and","or","xor","shl","shr","sra"};
    for (int i = 0; i < 8; i++) {
        char line[160];
        pfasm_disasm_word((pfasm_encode_word(&ops[i], w), w), line, sizeof line);
        if (strncmp(line, names[i], strlen(names[i])) != 0) {
            printf("FAIL disasm %s got %s\n", names[i], line);
            fails++;
        }
    }
    if (!fails) printf("ok   disassembler names all eight\n");

    pfasm_insn u = {.op = PFASM_SUB};
    pfasm_encode_word(&u, w);
    CHECK(w[37] == 0x48, "unknown op keeps template opcode (caller must check)");

    printf("\nopcode table + selftest, %d failed\n", fails);
    return fails ? 1 : 0;
}

static int op_from_name(const char *s)
{
    for (int op = 0; op <= 40; op++)
        if (strcmp(s, op_name(op)) == 0) return op;
    return -1;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--selftest") == 0) return selftest();

    if (argc >= 2 && strcmp(argv[1], "--emit") == 0) {
        /* stdin lines: "op [imm] [dest x y]" ; writes 64-byte words */
        pfasm_insn *ins = NULL;
        size_t n = 0, cap = 0;
        char line[160];
        while (fgets(line, sizeof line, stdin)) {
            char name[32];
            unsigned imm = 0;
            int dest = 0, xs = 0, ys = 0;
            int got = sscanf(line, "%31s %u %d %d %d", name, &imm, &dest, &xs, &ys);
            if (got < 1) continue;
            int op = op_from_name(name);
            if (op < 0) {
                fprintf(stderr, "pfasm: unknown op '%s'\n", name);
                return 2;
            }
            if (n == cap) {
                cap = cap ? cap * 2 : 16;
                ins = realloc(ins, cap * sizeof *ins);
                if (!ins) return 1;
            }
            ins[n] = (pfasm_insn){.op = op, .dest = dest, .x = xs, .y_reg = ys,
                                  .y_enc = got >= 2 ? PFASM_Y_IMM1_IMM0 : PFASM_Y_VREG,
                                  .imm = imm, .has_imm = got >= 2};
            n++;
        }
        size_t len = 0;
        uint8_t *img = pfasm_words(ins, n, &len);
        if (!img) return 1;
        fwrite(img, 1, len, stdout);
        free(img);
        free(ins);
        return 0;
    }

    if (argc >= 3 && strcmp(argv[1], "--disasm") == 0) {
        FILE *f = fopen(argv[2], "rb");
        uint8_t w[64];
        size_t i = 0;
        char line[160];
        if (f == NULL) { perror(argv[2]); return 1; }
        while (fread(w, 1, 64, f) == 64) {
            pfasm_disasm_word(w, line, sizeof line);
            printf("%4zu: %s\n", i++, line);
        }
        fclose(f);
        return 0;
    }
    fprintf(stderr,
            "%s\n"
            "usage: %s --selftest\n"
            "       %s --disasm words.bin\n"
            "       %s --emit < instructions > words.bin\n"
            "  instruction: 'xor 13' | 'fmul' | 'shl 7 1 2 3'\n",
            PFASM_TOOL_NAME, argv[0], argv[0], argv[0]);
    return 2;
}
