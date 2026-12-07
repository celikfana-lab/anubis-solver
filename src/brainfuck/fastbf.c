/*
 * fastbf: a small, fast 8-bit-cell Brainfuck engine, with the Anubis nonce
 * search built in.
 *
 *   fastbf sha256.b                     # stdin: 68-byte message, stdout: raw digest
 *   fastbf --anubis <64-byte hex> --difficulty <bits> [--start N] [--count N]
 *
 * The Anubis `sha256` tier hashes randomData (64 bytes) || nonce (uint32).  If
 * the last randomData byte is >= 128 the nonce is little-endian, otherwise
 * big-endian, which is what Anubis's own wasm oracle does.  A digest is valid
 * when it starts with `difficulty` zero bits.
 *
 * MIT, like the rest of the original code in this repository.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define TAPE_CELLS (1u << 21)   /* 2 MiB, the program touches ~1.3 k cells */

enum op {
    OP_ADD = 1,   /* '+' arg */
    OP_SUB,       /* '-' arg */
    OP_RIGHT,     /* '>' arg */
    OP_LEFT,      /* '<' arg */
    OP_OUTPUT,    /* '.' */
    OP_INPUT,     /* ',' */
    OP_JUMP_Z,    /* '[' arg = index after the matching ']' */
    OP_JUMP_NZ,   /* ']' arg = index after the matching '[' */
};

struct token {
    uint8_t op;
    int32_t arg;
};

static struct token *prog;
static size_t prog_len, prog_cap;

static void die(const char *what)
{
    fprintf(stderr, "fastbf: %s\n", what);
    exit(1);
}

static void push(uint8_t op, int32_t arg)
{
    if (prog_len == prog_cap) {
        prog_cap = prog_cap ? prog_cap * 2 : 65536;
        prog = realloc(prog, prog_cap * sizeof(*prog));
        if (!prog)
            die("out of memory");
    }
    prog[prog_len].op = op;
    prog[prog_len].arg = arg;
    prog_len++;
}

static void compile(const char *src, size_t n)
{
    int32_t *stack = NULL;
    size_t sp = 0, scap = 0;

    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)src[i];
        size_t start;

        switch (c) {
        case '+': case '-': case '>': case '<': {
            uint8_t op = c == '+' ? OP_ADD : c == '-' ? OP_SUB
                        : c == '>' ? OP_RIGHT : OP_LEFT;
            size_t j = i + 1;
            while (j < n && src[j] == (char)c)
                j++;
            push(op, (int32_t)(j - i));
            i = j - 1;
            break;
        }
        case '.':
            push(OP_OUTPUT, 0);
            break;
        case ',':
            push(OP_INPUT, 0);
            break;
        case '[':
            if (sp == scap) {
                scap = scap ? scap * 2 : 256;
                stack = realloc(stack, scap * sizeof(*stack));
                if (!stack)
                    die("out of memory");
            }
            stack[sp++] = (int32_t)prog_len;
            push(OP_JUMP_Z, 0);
            break;
        case ']':
            if (!sp)
                die("unmatched ']'");
            start = (size_t)stack[--sp];
            prog[start].arg = (int32_t)prog_len;    /* after this ']' */
            push(OP_JUMP_NZ, (int32_t)start);
            break;
        default:
            break;              /* comments are free */
        }
    }
    if (sp)
        die("unmatched '['");
    free(stack);
}

struct result {
    uint8_t out[256];
    size_t out_len;
    uint64_t ops;
    double seconds;
};

/* Run once.  `in` is consumed from the start; `out` is cleared. */
static struct result run_once(const uint8_t *in, size_t in_len, size_t max_out)
{
    static uint8_t *tape;
    struct result r;
    size_t in_pos = 0, out_pos = 0, ip = 0, p = 0;
    uint64_t ops = 0;
    struct timespec t0, t1;

    if (!tape) {
        tape = calloc(TAPE_CELLS, 1);
        if (!tape)
            die("out of memory (tape)");
    } else {
        memset(tape, 0, TAPE_CELLS);
    }
    clock_gettime(CLOCK_MONOTONIC, &t0);

    while (ip < prog_len) {
        const struct token *t = &prog[ip];
        switch (t->op) {
        case OP_ADD:
            tape[p] = (uint8_t)(tape[p] + t->arg);
            ops += (uint64_t)t->arg;
            break;
        case OP_SUB:
            tape[p] = (uint8_t)(tape[p] - t->arg);
            ops += (uint64_t)t->arg;
            break;
        case OP_RIGHT:
            p += (size_t)t->arg;
            if (p >= TAPE_CELLS)
                die("tape overflow");
            ops += (uint64_t)t->arg;
            break;
        case OP_LEFT:
            if ((size_t)t->arg > p)
                die("tape underflow");
            p -= (size_t)t->arg;
            ops += (uint64_t)t->arg;
            break;
        case OP_OUTPUT:
            if (out_pos < max_out)
                r.out[out_pos] = tape[p];
            out_pos++;
            break;
        case OP_INPUT:
            tape[p] = in_pos < in_len ? in[in_pos] : 0;
            if (in_pos < in_len)
                in_pos++;
            break;
        case OP_JUMP_Z:
            if (!tape[p])
                ip = (size_t)t->arg;
            break;
        case OP_JUMP_NZ:
            if (tape[p])
                ip = (size_t)t->arg;
            break;
        default:
            die("bad opcode");
        }
        ip++;
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    r.out_len = out_pos < max_out ? out_pos : max_out;
    r.ops = ops;
    r.seconds = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    return r;
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t parse_hex(const char *s, uint8_t *out, size_t want)
{
    size_t n = 0;
    while (s[0]) {
        int hi = hexval((unsigned char)s[0]);
        int lo;
        if (hi < 0)
            return 0;
        if (!s[1])
            return 0;
        lo = hexval((unsigned char)s[1]);
        if (lo < 0)
            return 0;
        if (n >= want)
            return 0;
        out[n++] = (uint8_t)(hi << 4 | lo);
        s += 2;
    }
    return n;
}

static void hex_print(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        printf("%02x", p[i]);
}

static unsigned leading_zero_bits(const uint8_t *p, size_t n)
{
    unsigned bits = 0;
    for (size_t i = 0; i < n; i++) {
        if (p[i] == 0) {
            bits += 8;
            continue;
        }
        for (int b = 7; b >= 0; b--) {
            if (p[i] & (1u << b))
                return bits;
            bits++;
        }
    }
    return bits;
}

static uint8_t *read_all(FILE *f, size_t *len)
{
    size_t cap = 1 << 20, n = 0;
    uint8_t *buf = malloc(cap);
    if (!buf)
        die("out of memory");
    for (;;) {
        size_t got;
        if (n == cap) {
            cap *= 2;
            buf = realloc(buf, cap);
            if (!buf)
                die("out of memory");
        }
        got = fread(buf + n, 1, cap - n, f);
        n += got;
        if (got == 0)
            break;
    }
    *len = n;
    return buf;
}

static void usage(void)
{
    fprintf(stderr,
        "usage: fastbf [--stats] [--repeat N] PROG.b\n"
        "       fastbf --anubis HEX64 --difficulty BITS [--start N] [--count N]\n"
        "              [--stats] [--quiet] PROG.b\n");
}

int main(int argc, char **argv)
{
    const char *path = NULL, *anubis_hex = NULL;
    unsigned difficulty = 0;
    uint32_t start_nonce = 0, count = 1u << 24, hashes = 0;
    int stats = 0, quiet = 0, anubis = 0, repeat = 1;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--stats")) {
            stats = 1;
        } else if (!strcmp(argv[i], "--quiet")) {
            quiet = 1;
        } else if (!strcmp(argv[i], "--repeat") && i + 1 < argc) {
            repeat = atoi(argv[++i]);
            if (repeat < 1)
                repeat = 1;
        } else if (!strcmp(argv[i], "--anubis") && i + 1 < argc) {
            anubis_hex = argv[++i];
            anubis = 1;
        } else if (!strcmp(argv[i], "--difficulty") && i + 1 < argc) {
            difficulty = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (!strcmp(argv[i], "--start") && i + 1 < argc) {
            start_nonce = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (!strcmp(argv[i], "--count") && i + 1 < argc) {
            count = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            usage();
            return 0;
        } else if (argv[i][0] == '-' && argv[i][1]) {
            fprintf(stderr, "fastbf: unknown option %s\n", argv[i]);
            return 2;
        } else if (!path) {
            path = argv[i];
        } else {
            usage();
            return 2;
        }
    }
    if (!path) {
        usage();
        return 2;
    }

    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "fastbf: %s: %s\n", path, strerror(errno));
        return 1;
    }
    size_t src_len;
    uint8_t *src = read_all(f, &src_len);
    fclose(f);
    compile((const char *)src, src_len);
    free(src);

    if (!anubis) {
        size_t in_len;
        uint8_t *in = read_all(stdin, &in_len);
        uint64_t total_ops = 0;
        double total_s = 0;
        struct result r;
        for (int k = 0; k < repeat; k++) {
            r = run_once(in, in_len, sizeof(r.out));
            total_ops += r.ops;
            total_s += r.seconds;
        }
        fwrite(r.out, 1, r.out_len, stdout);
        if (stats) {
            fprintf(stderr,
                    "fastbf: %zu tokens, %.1f MB program, %" PRIu64 " ops/hash, "
                    "%.3f ms/hash, %.1f Mops/s\n",
                    prog_len, (double)src_len / 1e6, total_ops / (uint64_t)repeat,
                    total_s * 1e3 / repeat, (double)total_ops / total_s / 1e6);
        }
        free(in);
        free(prog);
        return 0;
    }

    uint8_t data[64];
    size_t dlen = parse_hex(anubis_hex, data, sizeof(data));
    if (dlen != 64) {
        fprintf(stderr, "fastbf: --anubis needs exactly 64 hex bytes\n");
        return 2;
    }
    if (difficulty > 256) {
        fprintf(stderr, "fastbf: difficulty must be <= 256\n");
        return 2;
    }

    uint8_t in[68];
    memcpy(in, data, 64);
    int little = data[63] >= 128;
    uint64_t total_ops = 0;
    double total_s = 0;
    struct result r;

    for (uint32_t i = 0; i < count; i++) {
        uint32_t nonce = start_nonce + i;
        if (little) {
            in[64] = (uint8_t)nonce; in[65] = (uint8_t)(nonce >> 8);
            in[66] = (uint8_t)(nonce >> 16); in[67] = (uint8_t)(nonce >> 24);
        } else {
            in[64] = (uint8_t)(nonce >> 24); in[65] = (uint8_t)(nonce >> 16);
            in[66] = (uint8_t)(nonce >> 8); in[67] = (uint8_t)nonce;
        }
        r = run_once(in, sizeof(in), sizeof(r.out));
        total_ops += r.ops;
        total_s += r.seconds;
        hashes++;
        if (r.out_len < 32) {
            fprintf(stderr, "fastbf: program produced %zu bytes, want 32\n", r.out_len);
            return 1;
        }
        if (leading_zero_bits(r.out, 32) >= difficulty) {
            printf("nonce %" PRIu32 "\n", nonce);
            hex_print(r.out, 32);
            printf("\n");
            if (stats && !quiet)
                fprintf(stderr,
                        "fastbf: %" PRIu32 " hashes, %.1f ms/hash, %.1f Mops/s, "
                        "difficulty %u\n",
                        hashes, total_s * 1e3 / hashes,
                        (double)total_ops / total_s / 1e6, difficulty);
            free(prog);
            return 0;
        }
    }
    if (stats && !quiet)
        fprintf(stderr,
                "fastbf: %" PRIu32 " hashes, %.1f ms/hash, %.1f Mops/s, no hit\n",
                hashes, total_s * 1e3 / hashes,
                (double)total_ops / total_s / 1e6);
    free(prog);
    return 1;
}
