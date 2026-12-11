/*
 * pfasm — assembler for the v5e TensorCoreSequencer 64-byte instruction word.
 * See pfasm.h and ISA_HANDOFF_V5E.md. MIT.
 */
#define _POSIX_C_SOURCE 200809L

#include "pfasm.h"
#include "pf_opcodes_gen.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The captured, silicon-validated ALU record (compiled `(iota + n) << 13`). */
/* Set from the command line with --template-hex; the default is the captured,
 * silicon-validated ALU record below. A probe hands in the record it is about to
 * replace, so that only the fields it asks for change. */
static uint8_t g_template[64];
static int g_have_template;

static const char ALU_TEMPLATE_HEX[] =
    "003c000f00f000000f00003c0000780000f00000003c000000f0000000c003000000"
    "3f0047483800000000000000000000000000004003000000000f00007855";

#define PFASM_RECORD 64
#define PFASM_MAGIC 0x55
#define PFASM_OPCODE_OFF 37
#define PFASM_X_OFF 34
#define PFASM_IMM_OFF 53
#define PFASM_OPCODE_BIAS 2

/* ---------------------------------------------------------------- template */

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int load_template(uint8_t out[PFASM_RECORD])
{
    if (g_have_template) {
        memcpy(out, g_template, PFASM_RECORD);
        return 0;
    }
    size_t n = strlen(ALU_TEMPLATE_HEX);
    if (n != 2 * PFASM_RECORD) return -1;
    for (size_t i = 0; i < PFASM_RECORD; i++) {
        int hi = hexval((unsigned char)ALU_TEMPLATE_HEX[2 * i]);
        int lo = hexval((unsigned char)ALU_TEMPLATE_HEX[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* ------------------------------------------------------------ opcode table */

static const pf_opcode *op_entry(int op)
{
    for (size_t i = 0; i < PF_OPCODE_ALU_COUNT; i++)
        if (pf_opcodes_alu[i].op == op) return &pf_opcodes_alu[i];
    return NULL;
}

int pfasm_opcode_byte(int op)
{
    if (op < 0 || op > PFASM_OPCODE_MAX) return -1; /* spill byte unknown */
    return ((op - PFASM_OPCODE_BIAS) << 3) & 0xff;
}

int pfasm_opcode_enum(int byte)
{
    int op = ((int)(byte >> 3)) + PFASM_OPCODE_BIAS;
    return op_entry(op) != NULL ? op : -1;
}

int pfasm_opcode_from_name(const char *name)
{
    if (name == NULL) return -1;
    for (size_t i = 0; i < PF_OPCODE_ALU_COUNT; i++) {
        const pf_opcode *e = &pf_opcodes_alu[i];
        if (strcmp(e->mnemonic, name) == 0) return e->op;
        if (e->alias != NULL && strcmp(e->alias, name) == 0) return e->op;
    }
    return -1;
}

const char *pfasm_opcode_name(int op)
{
    const pf_opcode *e = op_entry(op);
    return e != NULL ? e->mnemonic : NULL;
}

const char *pfasm_opcode_alias(int op)
{
    const pf_opcode *e = op_entry(op);
    return e != NULL ? e->alias : NULL;
}

/* ---------------------------------------------------------------- encoding */

void pfasm_insn_init(pfasm_insn *in)
{
    if (in != NULL) memset(in, 0, sizeof(*in));
}

int pfasm_encode_word(const pfasm_insn *in, uint8_t out[PFASM_RECORD])
{
    if (in == NULL || load_template(out) != 0) return -1;

    if (in->has_operand_bits) {
        out[PFASM_X_OFF] = (uint8_t)(in->operand_bits & 0xff);
        out[PFASM_X_OFF + 1] = (uint8_t)((in->operand_bits >> 8) & 0xff);
        out[PFASM_X_OFF + 2] = (uint8_t)((in->operand_bits >> 16) & 0xff);
    } else if (in->has_x) {
        /* high nibble of byte 34 is the x operand; keep the low nibble */
        out[PFASM_X_OFF] = (uint8_t)((out[PFASM_X_OFF] & 0x0f) |
                                     ((unsigned)(in->x & 0x0f) << 4));
    }

    int code = pfasm_opcode_byte(in->op);
    if (code < 0) return -1;
    /* byte 37 = ((op - 2) << 3) | sub; the low three bits are a separate field
     * (observed 0..7 on real records, e.g. xor 0x41, shr 0x51, sub 0x22). */
    /* f3 is part of byte 37: default to the template's low three bits. */
    {
        unsigned sub = in->has_sub ? (in->sub & 0x7u)
                                   : (unsigned)(out[PFASM_OPCODE_OFF] & 0x07);
        code = (code & 0xf8) | (int)sub;
    }
    out[PFASM_OPCODE_OFF] = (uint8_t)code;

    if (in->has_immraw) {
        out[PFASM_IMM_OFF] = (uint8_t)(in->immraw & 0xff);
        out[PFASM_IMM_OFF + 1] = (uint8_t)((in->immraw >> 8) & 0xff);
    }
    /* Unset fields are copied from the template, including the immediate. */
    else if (in->has_imm) {
        unsigned field = ((in->imm & 0xffffu) << 6) & 0xffffu;
        out[PFASM_IMM_OFF] = (uint8_t)(field & 0xff);
        out[PFASM_IMM_OFF + 1] = (uint8_t)((field >> 8) & 0xff);
    }
    out[PFASM_RECORD - 1] = PFASM_MAGIC;
    return 0;
}

int pfasm_disasm_word(const uint8_t in[PFASM_RECORD], char *buf, size_t buflen)
{
    if (in == NULL || buf == NULL || buflen == 0) return -1;

    int op = pfasm_opcode_enum(in[PFASM_OPCODE_OFF]);
    const char *alias = op > 0 ? pfasm_opcode_alias(op) : NULL;
    const char *name = op > 0 ? pfasm_opcode_name(op) : NULL;

    unsigned imm_field = (unsigned)in[PFASM_IMM_OFF] |
                         ((unsigned)in[PFASM_IMM_OFF + 1] << 8);
    unsigned x = (unsigned)(in[PFASM_X_OFF] >> 4) & 0x0f;
    unsigned sub = (unsigned)in[PFASM_OPCODE_OFF] & 0x07u;

    char left[64];
    if (op < 0)
        snprintf(left, sizeof(left), "?.%d", ((int)in[PFASM_OPCODE_OFF] >> 3) + 2);
    else if (alias != NULL && name != NULL && strcmp(alias, name) != 0)
        snprintf(left, sizeof(left), "%s/%s", alias, name);
    else
        snprintf(left, sizeof(left), "%s", name != NULL ? name : "?");

    snprintf(buf, buflen,
             "%-38s op=%3d byte37=0x%02x f3=%u imm=%u (field=0x%04x) x=%u "
             "ops=%02x%02x%02x chk=0x%02x",
             left, op, in[PFASM_OPCODE_OFF], sub, imm_field >> 6, imm_field, x,
             in[PFASM_X_OFF + 2], in[PFASM_X_OFF + 1], in[PFASM_X_OFF],
             in[PFASM_RECORD - 1]);
    return 0;
}

/* ------------------------------------------------------------- text parser */

struct asm_ctx {
    uint8_t *words;
    size_t n, cap;
    int line;
    const char *msg;
};

static int push_word(struct asm_ctx *c, const uint8_t *w)
{
    if (c->n == c->cap) {
        size_t cap = c->cap ? c->cap * 2 : 16;
        uint8_t *p = realloc(c->words, cap * PFASM_RECORD);
        if (p == NULL) {
            c->msg = "out of memory";
            return -1;
        }
        c->words = p;
        c->cap = cap;
    }
    memcpy(c->words + c->n * PFASM_RECORD, w, PFASM_RECORD);
    c->n++;
    return 0;
}

static int parse_u32(const char *s, unsigned *out)
{
    char *end = NULL;
    if (s == NULL || *s == '\0') return -1;
    unsigned long v = strtoul(s, &end, 0);
    if (end == NULL || *end != '\0') return -1;
    *out = (unsigned)v;
    return 0;
}

/* `.raw <128 hex>`: a record the assembler cannot express yet, emitted as-is.
   A listing of a real kernel needs this for the slots (load/store/scalar) whose
   encoding is still unknown; it keeps the file complete and verifiable. */
static int parse_raw(const char *line, uint8_t out[PFASM_RECORD], struct asm_ctx *c)
{
    const char *hex = line;
    while (*hex == ' ' || *hex == '\t') hex++;
    size_t n = strlen(hex);
    while (n > 0 && (hex[n - 1] == ' ' || hex[n - 1] == '\t' || hex[n - 1] == '\r')) n--;
    if (n != 2 * PFASM_RECORD) {
        c->msg = ".raw wants exactly 128 hex characters";
        return -1;
    }
    for (size_t i = 0; i < PFASM_RECORD; i++) {
        int hi = hexval((unsigned char)hex[2 * i]);
        int lo = hexval((unsigned char)hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            c->msg = ".raw: bad hex";
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int parse_insn(char *line, pfasm_insn *in, struct asm_ctx *c)
{
    pfasm_insn_init(in);

    char *save = NULL;
    char *tok = strtok_r(line, " \t,", &save);
    if (tok == NULL) return 0; /* blank */

    in->op = -1;
    int positional_seen = 0;
    /* A mnemonic is optional: `op=13 imm=5` addresses an opcode numerically,
     * which is what a probe needs when it wants an arbitrary enum. */
    if (strchr(tok, '=') == NULL) {
        in->op = pfasm_opcode_from_name(tok);
        if (in->op < 0) {
            c->msg = "unknown mnemonic";
            return -1;
        }
        tok = strtok_r(NULL, " \t,", &save);
    }

    while (tok != NULL) {
        char *eq = strchr(tok, '=');
        if (eq != NULL) {
            *eq = '\0';
            const char *key = tok;
            const char *val = eq + 1;
            unsigned v;
            if (strcmp(key, "op") == 0) {
                if (parse_u32(val, &v) != 0) { c->msg = "bad op"; return -1; }
                in->op = (int)v;
            } else if (strcmp(key, "imm") == 0) {
                if (parse_u32(val, &v) != 0) { c->msg = "bad imm"; return -1; }
                in->imm = v & 0xffffu;
                in->has_imm = 1;
            } else if (strcmp(key, "immraw") == 0) {
                if (parse_u32(val, &v) != 0 || v > 0xffffu) {
                    c->msg = "bad immraw";
                    return -1;
                }
                in->immraw = v;
                in->has_immraw = 1;
            } else if (strcmp(key, "x") == 0) {
                if (parse_u32(val, &v) != 0 || v > 15) { c->msg = "bad x"; return -1; }
                in->x = (int)v;
                in->has_x = 1;
            } else if (strcmp(key, "dest") == 0 || strcmp(key, "y") == 0) {
                if (parse_u32(val, &v) != 0 || v > 31) { c->msg = "bad register"; return -1; }
                if (key[0] == 'd') in->dest = (int)v; else in->y_reg = (int)v;
            } else if (strcmp(key, "yenc") == 0) {
                if (parse_u32(val, &v) != 0) { c->msg = "bad yenc"; return -1; }
                in->y_enc = (int)v;
            } else if (strcmp(key, "f3") == 0) {
                if (parse_u32(val, &v) != 0 || v > 7) { c->msg = "bad f3"; return -1; }
                in->sub = v;
                in->has_sub = 1;
            } else if (strcmp(key, "bits") == 0) {
                if (parse_u32(val, &v) != 0 || v > 0xffffffu) {
                    c->msg = "bad bits";
                    return -1;
                }
                in->operand_bits = v;
                in->has_operand_bits = 1;
            } else {
                c->msg = "unknown key (want op=, imm=, x=, f3=, dest=, y=, yenc=, bits=)";
                return -1;
            }
        } else if (!positional_seen) {
            unsigned v;
            if (parse_u32(tok, &v) != 0) { c->msg = "bad positional immediate"; return -1; }
            in->imm = v & 0xffffu;
            in->has_imm = 1;
            positional_seen = 1;
        } else {
            c->msg = "trailing tokens";
            return -1;
        }
        tok = strtok_r(NULL, " \t,", &save);
    }

    if (in->op < 0) {
        c->msg = "no opcode (give a mnemonic or op=)";
        return -1;
    }
    return 1;
}

int pfasm_assemble(const char *text, uint8_t **out, size_t *n,
                   int *err_line, const char **err_msg)
{
    struct asm_ctx c;
    memset(&c, 0, sizeof(c));

    if (err_line != NULL) *err_line = 0;
    if (err_msg != NULL) *err_msg = NULL;

    char *copy = strdup(text != NULL ? text : "");
    if (copy == NULL) return -1;

    int rc = 0;
    char *cursor = copy;
    c.line = 0;
    while (cursor != NULL) {
        char *nl = strchr(cursor, '\n');
        if (nl != NULL) *nl = '\0';
        c.line++;

        char *hash = strchr(cursor, '#');
        if (hash != NULL) *hash = '\0';

        while (*cursor == ' ' || *cursor == '\t') cursor++;
        if (strncmp(cursor, ".template", 9) == 0) {
            char tmp[256];
            const char *hex = cursor + 9;
            size_t len;
            while (*hex == ' ' || *hex == '\t') hex++;
            len = strlen(hex);
            while (len > 0 && (hex[len - 1] == ' ' || hex[len - 1] == '\t' ||
                               hex[len - 1] == '\r')) len--;
            if (len + 1 > sizeof(tmp)) len = sizeof(tmp) - 1;
            memcpy(tmp, hex, len);
            tmp[len] = '\0';
            if (pfasm_set_template_hex(tmp) != 0) {
                if (err_line != NULL) *err_line = c.line;
                if (err_msg != NULL) *err_msg = ".template wants 128 hex characters";
                rc = -1;
                break;
            }
            cursor = nl != NULL ? nl + 1 : NULL;
            continue;
        }
        if (strncmp(cursor, ".raw", 4) == 0) {
            uint8_t raw[PFASM_RECORD];
            if (parse_raw(cursor + 4, raw, &c) != 0) {
                if (err_line != NULL) *err_line = c.line;
                if (err_msg != NULL) *err_msg = c.msg != NULL ? c.msg : ".raw";
                rc = -1;
                break;
            }
            if (push_word(&c, raw) != 0) { rc = -1; break; }
            cursor = nl != NULL ? nl + 1 : NULL;
            continue;
        }

        pfasm_insn in;
        int r = parse_insn(cursor, &in, &c);
        if (r < 0) {
            if (err_line != NULL) *err_line = c.line;
            if (err_msg != NULL) *err_msg = c.msg != NULL ? c.msg : "parse error";
            rc = -1;
            break;
        }
        if (r > 0) {
            uint8_t w[PFASM_RECORD];
            if (pfasm_encode_word(&in, w) != 0) {
                if (err_line != NULL) *err_line = c.line;
                if (err_msg != NULL) {
                    *err_msg = in.op > PFASM_OPCODE_MAX
                                   ? "opcode does not fit byte 37 yet (spill byte unknown)"
                                   : "encode error";
                }
                rc = -1;
                break;
            }
            if (push_word(&c, w) != 0) {
                rc = -1;
                break;
            }
        }
        cursor = nl != NULL ? nl + 1 : NULL;
    }

    free(copy);
    if (rc != 0) {
        free(c.words);
        return -1;
    }
    *out = c.words;
    *n = c.n;
    return 0;
}

/* ------------------------------------------------------------- splice path */

int pfasm_splice_program(uint8_t *body, size_t len, size_t at,
                         const uint8_t *words, size_t n)
{
    if (body == NULL || words == NULL) return -1;
    if (len % PFASM_RECORD != 0) return -1;
    if (at + n > len / PFASM_RECORD) return -1;
    memcpy(body + at * PFASM_RECORD, words, n * PFASM_RECORD);
    return 0;
}

/* ------------------------------------------------------------- proto path */

struct pbuf {
    uint8_t *p;
    size_t len, cap;
};

static int pb_reserve(struct pbuf *b, size_t extra)
{
    if (b->len + extra <= b->cap) return 0;
    size_t cap = b->cap ? b->cap : 128;
    while (cap < b->len + extra) cap *= 2;
    uint8_t *p = realloc(b->p, cap);
    if (p == NULL) return -1;
    b->p = p;
    b->cap = cap;
    return 0;
}

static int pb_varint(struct pbuf *b, unsigned long long v)
{
    if (pb_reserve(b, 10) != 0) return -1;
    while (v >= 0x80) {
        b->p[b->len++] = (uint8_t)((v & 0x7f) | 0x80);
        v >>= 7;
    }
    b->p[b->len++] = (uint8_t)v;
    return 0;
}

static int pb_tag(struct pbuf *b, unsigned field, unsigned wire)
{
    return pb_varint(b, ((unsigned long long)field << 3) | wire);
}

static int pb_uint(struct pbuf *b, unsigned field, unsigned long long v)
{
    if (pb_tag(b, field, 0) != 0) return -1;
    return pb_varint(b, v);
}

static int pb_bytes(struct pbuf *b, unsigned field, const uint8_t *data, size_t len)
{
    size_t start;
    if (pb_tag(b, field, 2) != 0) return -1;
    if (pb_varint(b, len) != 0) return -1;
    start = b->len;
    if (pb_reserve(b, len) != 0) return -1;
    memcpy(b->p + start, data, len);
    b->len += len;
    return 0;
}

/* Field numbers from the recovered `asic_sw.deepsea.vxc.isa` schema. */
#define PB_BUNDLE_VECTOR_ALU_0 1
#define PB_BUNDLE_IMMEDIATES 15
#define PB_VALU_PREDICATION 1
#define PB_VALU_LATENCY 2
#define PB_VALU_BIT_WIDTH 4

/* VectorIntegerAdd & friends: dest = 1, x = 2, y_src = 3, y_vreg = 4. */
#define PB_OP_DEST 1
#define PB_OP_X 2
#define PB_OP_Y_SRC 3
#define PB_OP_Y_VREG 4

static int emit_valu_op(struct pbuf *op, const pfasm_insn *in)
{
    if (in->dest) {
        if (pb_uint(op, PB_OP_DEST, (unsigned)in->dest) != 0) return -1;
    }
    if (pb_uint(op, PB_OP_X, (unsigned)in->x) != 0) return -1;
    if (in->y_enc >= 0) {
        if (pb_uint(op, PB_OP_Y_SRC, (unsigned)in->y_enc) != 0) return -1;
    }
    if (in->y_reg) {
        if (pb_uint(op, PB_OP_Y_VREG, (unsigned)in->y_reg) != 0) return -1;
    }
    return 0;
}

size_t pfasm_program_proto(const pfasm_insn *ins, size_t n, uint8_t **out)
{
    struct pbuf prog;
    memset(&prog, 0, sizeof(prog));

    for (size_t i = 0; i < n; i++) {
        const pfasm_insn *in = &ins[i];
        if (pfasm_opcode_byte(in->op) < 0) {
            free(prog.p);
            return 0;
        }

        struct pbuf op;
        struct pbuf valu;
        struct pbuf bundle;
        struct pbuf imm;
        memset(&op, 0, sizeof(op));
        memset(&valu, 0, sizeof(valu));
        memset(&bundle, 0, sizeof(bundle));
        memset(&imm, 0, sizeof(imm));

        /* TensorCoreBundle.vector_alu_N = { <op oneof> = {dest,x,y_src,y_vreg} } */
        int ok = emit_valu_op(&op, in) == 0 &&
                 pb_bytes(&valu, (unsigned)in->op, op.p, op.len) == 0 &&
                 pb_bytes(&bundle, in->valu ? 2 : PB_BUNDLE_VECTOR_ALU_0,
                          valu.p, valu.len) == 0;

        /* TensorCoreImmediates.imm_0 .. imm_5 = 1..6, latency = 7 */
        if (ok && in->has_imm) {
            ok = pb_uint(&imm, 1, in->imm) == 0 &&
                 pb_bytes(&bundle, PB_BUNDLE_IMMEDIATES, imm.p, imm.len) == 0;
        }
        if (ok) ok = pb_bytes(&prog, 1, bundle.p, bundle.len) == 0;

        free(op.p);
        free(valu.p);
        free(bundle.p);
        free(imm.p);

        if (!ok) {
            free(prog.p);
            return 0;
        }
    }

    /* An empty program still needs one bundle to be well-formed. */
    if (n == 0) {
        uint8_t empty[1] = {0};
        if (pb_bytes(&prog, 1, empty, 0) != 0) {
            free(prog.p);
            return 0;
        }
    }

    *out = prog.p;
    return prog.len;
}

/* ------------------------------------------------------------------ images */

uint8_t *pfasm_words(const pfasm_insn *ins, size_t n, size_t *len_out)
{
    uint8_t *p = malloc(n * PFASM_RECORD);
    if (p == NULL) return NULL;
    for (size_t i = 0; i < n; i++) {
        if (pfasm_encode_word(&ins[i], p + i * PFASM_RECORD) != 0) {
            free(p);
            return NULL;
        }
    }
    if (len_out != NULL) *len_out = n * PFASM_RECORD;
    return p;
}

/* -------------------------------------------------------------- file utils */

int pfasm_read_file(const char *path, uint8_t **data, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long size = ftell(f);
    if (size < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
    uint8_t *p = malloc((size_t)size + (size ? 0u : 1u));
    if (p == NULL) { fclose(f); return -1; }
    if (size > 0 && fread(p, 1, (size_t)size, f) != (size_t)size) {
        free(p);
        fclose(f);
        return -1;
    }
    fclose(f);
    *data = p;
    *len = (size_t)size;
    return 0;
}

int pfasm_write_file(const char *path, const uint8_t *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) return -1;
    int rc = 0;
    if (len > 0 && fwrite(data, 1, len, f) != len) rc = -1;
    if (fclose(f) != 0) rc = -1;
    return rc;
}

/* --------------------------------------------------------------- selftest */

struct expect {
    int op;
    unsigned char byte37;
    const char *alias;
};

static int check(int cond, const char *what)
{
    if (!cond) fprintf(stderr, "FAIL  %s\n", what);
    return cond ? 0 : 1;
}

/* Re-encode a donor record and require the exact same 64 bytes. */
static int parity_record(const uint8_t *rec, int *encodable)
{
    int op = pfasm_opcode_enum(rec[PFASM_OPCODE_OFF]);
    *encodable = op > 0 && op <= PFASM_OPCODE_MAX;
    if (!*encodable) return 0;

    pfasm_insn in;
    pfasm_insn_init(&in);
    in.op = op;
    in.imm = ((unsigned)rec[PFASM_IMM_OFF] | ((unsigned)rec[PFASM_IMM_OFF + 1] << 8)) >> 6;
    in.has_imm = 1;
    in.sub = (unsigned)rec[PFASM_OPCODE_OFF] & 0x07u;
    in.has_sub = 1;
    in.operand_bits = (unsigned)rec[PFASM_X_OFF] |
                      ((unsigned)rec[PFASM_X_OFF + 1] << 8) |
                      ((unsigned)rec[PFASM_X_OFF + 2] << 16);
    in.has_operand_bits = 1;

    uint8_t out[PFASM_RECORD];
    if (pfasm_encode_word(&in, out) != 0) return -1;
    return memcmp(out, rec, PFASM_RECORD) == 0 ? 1 : -1;
}

static int selftest_donor(const char *path)
{
    uint8_t *body = NULL;
    size_t len = 0;
    if (pfasm_read_file(path, &body, &len) != 0) {
        fprintf(stderr, "FAIL  cannot read %s\n", path);
        return 1;
    }
    if (check(len % PFASM_RECORD == 0, "donor body is a whole number of records")) {
        free(body);
        return 1;
    }

    uint8_t tmpl[PFASM_RECORD];
    load_template(tmpl);

    size_t records = len / PFASM_RECORD;
    size_t encodable = 0, shaped = 0, matched = 0, other_frame = 0;
    for (size_t i = 0; i < records; i++) {
        const uint8_t *rec = body + i * PFASM_RECORD;
        int is_encodable = 0;
        int r = parity_record(rec, &is_encodable);
        if (!is_encodable) continue;
        encodable++;

        /* Does this record share the template's filler bytes? Only then can the
         * encoder reproduce the whole 64-byte word; the other records belong to
         * a different program frame. */
        int same_shape = 1;
        for (int k = 0; k < PFASM_RECORD; k++) {
            if (k >= PFASM_X_OFF && k <= PFASM_OPCODE_OFF) continue;
            if (k == PFASM_IMM_OFF || k == PFASM_IMM_OFF + 1) continue;
            if (k == PFASM_RECORD - 1) continue;
            if (rec[k] != tmpl[k]) { same_shape = 0; break; }
        }
        if (!same_shape) { other_frame++; continue; }
        shaped++;
        if (r == 1) matched++;
        else {
            char line[256];
            pfasm_disasm_word(rec, line, sizeof(line));
            fprintf(stderr, "    mismatch at record %zu: %s\n", i, line);
        }
    }

    printf("  donor %s\n", path);
    printf("    %zu records, %zu with an encodable alu opcode\n",
           records, encodable);
    printf("    %zu share this frame -> %zu re-encoded byte-exact\n",
           shaped, matched);
    printf("    %zu use a different frame (bytes 0..33 differ; needs another "
           "donor template)\n", other_frame);
    free(body);
    return check(shaped > 0, "the donor has records this template can express") +
           check(matched == shaped, "every template-shaped record re-encodes byte-exactly");
}

int pfasm_set_template_hex(const char *hex)
{
    size_t n = hex != NULL ? strlen(hex) : 0;
    if (n != 2 * PFASM_RECORD) return -1;
    for (size_t i = 0; i < PFASM_RECORD; i++) {
        int hi = hexval((unsigned char)hex[2 * i]);
        int lo = hexval((unsigned char)hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        g_template[i] = (uint8_t)((hi << 4) | lo);
    }
    g_have_template = 1;
    return 0;
}

int pfasm_selftest(const char *donor_body)
{
    int fails = 0;
    uint8_t tmpl[PFASM_RECORD];

    printf("%s\n", PFASM_TOOL_NAME);
    printf("selftest\n");

    /* 1. the template is a valid, self-consistent record */
    fails += check(load_template(tmpl) == 0, "template loads");
    fails += check(tmpl[PFASM_RECORD - 1] == PFASM_MAGIC, "template ends in 0x55");
    fails += check(tmpl[PFASM_OPCODE_OFF] == 0x48,
                   "template byte 37 is 0x48 (shl, the compiled (iota+n)<<13)");

    /* 2. the eight silicon-verified opcode bytes */
    static const struct expect expect[] = {
        {PFASM_ADD, 0x18, "add"}, {PFASM_MUL, 0x28, "mul"},
        {PFASM_AND, 0x30, "and"}, {PFASM_OR, 0x38, "or"},
        {PFASM_XOR, 0x40, "xor"}, {PFASM_SHL, 0x48, "shl"},
        {PFASM_SHR, 0x50, "shr"}, {PFASM_SRA, 0x58, "sra"},
    };
    for (size_t i = 0; i < sizeof(expect) / sizeof(expect[0]); i++) {
        const struct expect *e = &expect[i];
        char what[96];
        snprintf(what, sizeof(what), "%s -> byte37 0x%02x", e->alias, e->byte37);
        fails += check(pfasm_opcode_byte(e->op) == e->byte37, what);
        fails += check(pfasm_opcode_enum(e->byte37) == e->op, "  and the inverse");
        fails += check(pfasm_opcode_from_name(e->alias) == e->op, "  by short name");
        fails += check(pfasm_opcode_from_name(pfasm_opcode_name(e->op)) == e->op,
                       "  by proto name");
    }

    /* 3. the table came through completely */
    fails += check(PF_OPCODE_ALU_COUNT == 131, "131 vector-alu opcodes in the table");
    fails += check(pfasm_opcode_from_name("sublane_permute") == 37,
                   "sublane_permute is 37");
    fails += check(pfasm_opcode_from_name("permute") == 37,
                   "and its short alias");
    fails += check(pfasm_opcode_from_name("nonsense") == -1, "unknown name is rejected");
    fails += check(pfasm_opcode_byte(PFASM_EQ) == -1,
                   "opcodes above 33 are refused (spill byte unknown)");

    /* 4. encode -> decode round trip */
    pfasm_insn in;
    pfasm_insn_init(&in);
    in.op = PFASM_SHL;
    in.imm = 13;
    in.has_imm = 1;
    in.x = 3;
    in.has_x = 1;
    uint8_t w[PFASM_RECORD];
    fails += check(pfasm_encode_word(&in, w) == 0, "encode shl imm=13 x=3");
    fails += check(w[PFASM_OPCODE_OFF] == 0x48, "  byte37");
    fails += check(((unsigned)w[PFASM_IMM_OFF] | ((unsigned)w[PFASM_IMM_OFF + 1] << 8))
                   == ((13u << 6) & 0xffffu), "  immediate stored << 6");
    fails += check((w[PFASM_X_OFF] >> 4) == 3, "  x in the high nibble of byte 34");
    fails += check(w[PFASM_RECORD - 1] == PFASM_MAGIC, "  check byte");

    char text[160];
    fails += check(pfasm_disasm_word(w, text, sizeof(text)) == 0, "disassemble it");
    fails += check(strstr(text, "shl") != NULL, "  and it says shl");
    fails += check(strstr(text, "vector_logical_shift_left") != NULL,
                   "  with the proto name too");

    /* 5. the text assembler */
    static const char src[] =
        "# a three-instruction program\n"
        "xor imm=0x1234\n"
        "shl 13\n"
        "sra x=5\n";
    uint8_t *words = NULL;
    size_t n = 0;
    int err_line = 0;
    const char *err = NULL;
    fails += check(pfasm_assemble(src, &words, &n, &err_line, &err) == 0,
                   "assemble three lines");
    fails += check(n == 3, "  three words");
    if (n == 3) {
        fails += check(words[0 * PFASM_RECORD + PFASM_OPCODE_OFF] == 0x40, "  xor byte37");
        fails += check(words[1 * PFASM_RECORD + PFASM_OPCODE_OFF] == 0x48, "  shl byte37");
        fails += check(words[2 * PFASM_RECORD + PFASM_OPCODE_OFF] == 0x58, "  sra byte37");
        fails += check((words[2 * PFASM_RECORD + PFASM_X_OFF] >> 4) == 5, "  sra x=5");
    }
    free(words);

    words = NULL;
    fails += check(pfasm_assemble("bogus_op\n", &words, &n, &err_line, &err) == -1,
                   "unknown mnemonic fails");
    fails += check(err_line == 1, "  and reports line 1");
    free(words);

    words = NULL;
    fails += check(pfasm_assemble("vector_int_equal imm=1\n", &words, &n,
                                  &err_line, &err) == -1,
                   "an opcode that does not fit byte 37 fails");
    free(words);

    /* 6. the proto emitter produces a non-empty proto */
    pfasm_insn three[3];
    for (int i = 0; i < 3; i++) {
        pfasm_insn_init(&three[i]);
        three[i].op = PFASM_ADD;
        three[i].imm = (unsigned)(i + 1);
        three[i].has_imm = 1;
        three[i].x = i;
        three[i].y_reg = 1;
        three[i].y_enc = 0;
    }
    uint8_t *proto = NULL;
    size_t proto_len = pfasm_program_proto(three, 3, &proto);
    fails += check(proto_len > 0, "proto emits bytes");
    fails += check(proto_len > 0 && proto[0] == 0x0a, "  field 1, length-delimited");
    free(proto);

    /* 7. parity against a body produced by the real compiler, if given */
    if (donor_body != NULL) fails += selftest_donor(donor_body);

    printf("%s\n", fails == 0 ? "selftest: ok" : "selftest: FAILED");
    return fails == 0 ? 0 : 1;
}

/* ------------------------------------------------------------------- usage */

static void usage(FILE *f)
{
    fprintf(f,
        "%s -- assembler for the v5e 64-byte TensorCore instruction word\n"
        "\n"
        "  --opcodes                 list every vector-alu opcode\n"
        "  --asm FILE                assemble text to raw 64-byte words\n"
        "  --asm FILE --hex          the same, as hex on stdout\n"
        "  --asm FILE --program BODY --at N --out FILE\n"
        "                            splice the words into a real program body\n"
        "  --disasm FILE             name the ALU records of a raw body\n"
        "  --selftest [--donor BODY] run the checks\n"
        "\n"
        "Assembly text: one instruction per line, '#' starts a comment.\n"
        "  XOR  |  xor imm=0x1234  |  shl 13  |  sra x=5  |  add bits=0x471838\n"
        "\n"
        "Known-unknown: bytes 34..36 carry dest, the y source and lane control;\n"
        "only the x nibble of byte 34 is decoded. Everything else is kept from\n"
        "the silicon-validated template, so a word is only meaningful inside a\n"
        "program body taken from the same compiler shape (see PATCHING.md).\n",
        PFASM_TOOL_NAME);
}

static int cmd_opcodes(void)
{
    printf("%-38s %4s %6s  %s\n", "proto mnemonic", "op", "byte37", "alias");
    for (size_t i = 0; i < PF_OPCODE_ALU_COUNT; i++) {
        const pf_opcode *e = &pf_opcodes_alu[i];
        char byte[12];
        int b = pfasm_opcode_byte(e->op);
        if (b < 0) snprintf(byte, sizeof(byte), "  --  ");
        else snprintf(byte, sizeof(byte), "0x%02x", (unsigned)b);
        printf("%-38s %4d %6s  %s\n", e->mnemonic, e->op, byte,
               e->alias != NULL ? e->alias : "");
    }
    printf("\n%d opcodes; %d fit byte 37 (op <= %d)\n",
           PF_OPCODE_ALU_COUNT, PFASM_OPCODE_MAX - PFASM_OPCODE_BIAS + 1,
           PFASM_OPCODE_MAX);
    return 0;
}

static int cmd_disasm(const char *path)
{
    uint8_t *body = NULL;
    size_t len = 0, records;
    if (pfasm_read_file(path, &body, &len) != 0) {
        fprintf(stderr, "cannot read %s\n", path);
        return 1;
    }
    if (len % PFASM_RECORD != 0) {
        fprintf(stderr, "%s: %zu bytes is not a multiple of %d\n",
                path, len, PFASM_RECORD);
        free(body);
        return 1;
    }
    records = len / PFASM_RECORD;
    size_t alu = 0;
    for (size_t i = 0; i < records; i++) {
        char line[256];
        pfasm_disasm_word(body + i * PFASM_RECORD, line, sizeof(line));
        if (pfasm_opcode_enum(body[i * PFASM_RECORD + PFASM_OPCODE_OFF]) > 0) alu++;
        printf("%5zu  %s\n", i, line);
    }
    printf("\n%zu records, %zu carry a vector-alu op\n", records, alu);
    free(body);
    return 0;
}

int main(int argc, char **argv)
{
    const char *asm_path = NULL, *prog_path = NULL, *out_path = NULL;
    const char *disasm_path = NULL, *donor = NULL, *tmpl_hex = NULL;
    size_t at = 0;
    int hex = 0, selftest = 0, opcodes = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--asm") == 0 && i + 1 < argc) asm_path = argv[++i];
        else if (strcmp(argv[i], "--program") == 0 && i + 1 < argc) prog_path = argv[++i];
        else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) out_path = argv[++i];
        else if (strcmp(argv[i], "--at") == 0 && i + 1 < argc) at = strtoul(argv[++i], NULL, 0);
        else if (strcmp(argv[i], "--disasm") == 0 && i + 1 < argc) disasm_path = argv[++i];
        else if (strcmp(argv[i], "--donor") == 0 && i + 1 < argc) donor = argv[++i];
        else if (strcmp(argv[i], "--template-hex") == 0 && i + 1 < argc) tmpl_hex = argv[++i];
        else if (strcmp(argv[i], "--hex") == 0) hex = 1;
        else if (strcmp(argv[i], "--selftest") == 0) selftest = 1;
        else if (strcmp(argv[i], "--opcodes") == 0) opcodes = 1;
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(stdout);
            return 0;
        } else {
            fprintf(stderr, "unknown argument %s\n\n", argv[i]);
            usage(stderr);
            return 2;
        }
    }

    if (tmpl_hex != NULL && pfasm_set_template_hex(tmpl_hex) != 0) {
        fprintf(stderr, "--template-hex: expected %d hex characters\n", 2 * PFASM_RECORD);
        return 2;
    }
    if (selftest) return pfasm_selftest(donor);
    if (opcodes) return cmd_opcodes();
    if (disasm_path != NULL) return cmd_disasm(disasm_path);

    if (asm_path == NULL) {
        usage(stderr);
        return 2;
    }

    uint8_t *src = NULL;
    size_t src_len = 0;
    if (pfasm_read_file(asm_path, &src, &src_len) != 0) {
        fprintf(stderr, "cannot read %s\n", asm_path);
        return 1;
    }
    char *text = malloc(src_len + 1);
    if (text == NULL) { free(src); return 1; }
    memcpy(text, src, src_len);
    text[src_len] = '\0';
    free(src);

    uint8_t *words = NULL;
    size_t n = 0;
    int err_line = 0;
    const char *err = NULL;
    if (pfasm_assemble(text, &words, &n, &err_line, &err) != 0) {
        fprintf(stderr, "%s:%d: %s\n", asm_path, err_line, err != NULL ? err : "error");
        free(text);
        return 1;
    }
    free(text);

    if (hex) {
        for (size_t i = 0; i < n; i++) {
            for (int k = 0; k < PFASM_RECORD; k++)
                printf("%02x", words[i * PFASM_RECORD + k]);
            printf("\n");
        }
        free(words);
        return 0;
    }

    if (prog_path != NULL) {
        uint8_t *body = NULL;
        size_t len = 0;
        if (pfasm_read_file(prog_path, &body, &len) != 0) {
            fprintf(stderr, "cannot read %s\n", prog_path);
            free(words);
            return 1;
        }
        if (pfasm_splice_program(body, len, at, words, n) != 0) {
            fprintf(stderr, "cannot splice %zu words at record %zu of %s "
                            "(%zu bytes, %zu records)\n",
                    n, at, prog_path, len, len / PFASM_RECORD);
            free(body);
            free(words);
            return 1;
        }
        const char *dest = out_path != NULL ? out_path : prog_path;
        if (pfasm_write_file(dest, body, len) != 0) {
            fprintf(stderr, "cannot write %s\n", dest);
            free(body);
            free(words);
            return 1;
        }
        printf("spliced %zu words at record %zu -> %s (%zu bytes)\n", n, at, dest, len);
        free(body);
        free(words);
        return 0;
    }

    const char *dest = out_path != NULL ? out_path : "out.bin";
    if (pfasm_write_file(dest, words, n * PFASM_RECORD) != 0) {
        fprintf(stderr, "cannot write %s\n", dest);
        free(words);
        return 1;
    }
    printf("%zu words -> %s\n", n, dest);
    free(words);
    return 0;
}
