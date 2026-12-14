/*
 * simdna — execute a DNA strand-displacement threshold circuit.
 *
 * The circuit is the gate netlist produced by gen_dna.py.  Each wire is the
 * signal strand for one 20-nt DNA domain; a bit is dual-rail (T/F).  A gate
 * with threshold k releases its output signal when at least k inputs are
 * present.  Lanes are independent test tubes: one 64-bit word carries 64
 * candidate molecules through the circuit at once, which is how the Anubis
 * nonce search gets its DNA-style parallelism in silico.
 *
 * Build: cc -O2 -Wall -Wextra -o simdna simdna.c
 *
 *   simdna hash  sha256.dna                  # 68 bytes stdin -> 32-byte hex
 *   simdna anubis sha256.dna --data HEX64 --difficulty BITS \
 *          [--start N] [--count N] [--quiet]
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAGIC "DNA1"
#define N_INPUT_BYTES 68
#define N_INPUT_WIRES (2 + N_INPUT_BYTES * 8 * 2)
#define MAX_LANES 64

typedef struct {
    uint32_t n_gates;
    uint32_t n_outputs;
    uint32_t n_input_bytes;
    uint32_t record_size;
    unsigned char *gates;
    uint32_t *outputs;
    uint32_t n_wires;
} circuit;

static void die(const char *msg) {
    fprintf(stderr, "simdna: %s\n", msg);
    exit(2);
}

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int load_circuit(const char *path, circuit *c) {
    FILE *fh = fopen(path, "rb");
    if (!fh) {
        fprintf(stderr, "simdna: cannot open %s: %s\n", path, strerror(errno));
        return -1;
    }
    unsigned char hdr[20];
    if (fread(hdr, 1, sizeof hdr, fh) != sizeof hdr || memcmp(hdr, MAGIC, 4) != 0) {
        fprintf(stderr, "simdna: %s is not a DNA1 circuit\n", path);
        fclose(fh);
        return -1;
    }
    c->n_input_bytes = rd32(hdr + 4);
    c->n_gates = rd32(hdr + 8);
    c->n_outputs = rd32(hdr + 12);
    c->record_size = rd32(hdr + 16);
    if (c->n_input_bytes != N_INPUT_BYTES || c->record_size != 16 ||
        c->n_outputs != 256 || c->n_gates == 0 || c->n_gates > 100000000u) {
        fprintf(stderr, "simdna: incompatible circuit header\n");
        fclose(fh);
        return -1;
    }
    size_t gate_bytes = (size_t)c->n_gates * c->record_size;
    c->gates = malloc(gate_bytes);
    c->outputs = malloc((size_t)c->n_outputs * 4);
    if (!c->gates || !c->outputs) die("out of memory");
    if (fread(c->gates, 1, gate_bytes, fh) != gate_bytes ||
        fread(c->outputs, 4, c->n_outputs, fh) != c->n_outputs) {
        fprintf(stderr, "simdna: truncated circuit\n");
        fclose(fh);
        return -1;
    }
    fclose(fh);
    for (uint32_t i = 0; i < c->n_outputs; i++) {
        c->outputs[i] = rd32((const unsigned char *)&c->outputs[i]);
    }
    c->n_wires = N_INPUT_WIRES + c->n_gates;
    return 0;
}

static void unload_circuit(circuit *c) {
    free(c->gates);
    free(c->outputs);
}

/* Evaluate one batch of 1..64 messages.  msgs is lane-major: msgs[l*68 ..]. */
static void eval_batch(const circuit *c, uint64_t *w, const unsigned char *msgs,
                       int lanes, unsigned char *digests) {
    memset(w, 0, (size_t)c->n_wires * sizeof *w);
    uint64_t mask = lanes == 64 ? ~(uint64_t)0 : ((UINT64_C(1) << lanes) - 1);
    w[0] = 0;      /* constant false */
    w[1] = mask;   /* constant true */
    for (int j = 0; j < N_INPUT_BYTES; j++) {
        for (int b = 0; b < 8; b++) {
            uint64_t m = 0;
            for (int l = 0; l < lanes; l++) {
                if (msgs[l * N_INPUT_BYTES + j] & (1u << b)) m |= UINT64_C(1) << l;
            }
            uint32_t pair = 2 + (uint32_t)(j * 8 + b) * 2;
            w[pair] = m;
            w[pair + 1] = mask & ~m;
        }
    }
    uint32_t base = N_INPUT_WIRES;
    const unsigned char *g = c->gates;
    for (uint32_t i = 0; i < c->n_gates; i++, g += c->record_size) {
        unsigned threshold = g[0];
        unsigned n = g[1];
        uint32_t in0, in1 = 0, in2 = 0;
        memcpy(&in0, g + 4, 4);
        memcpy(&in1, g + 8, 4);
        memcpy(&in2, g + 12, 4);
        uint64_t a = w[in0], out;
        if (n == 1) {
            out = a;
        } else if (n == 2) {
            uint64_t b = w[in1];
            out = threshold == 1 ? (a | b) : (a & b);
        } else if (n == 3) {
            uint64_t b = w[in1], d = w[in2];
            if (threshold == 1) out = a | b | d;
            else if (threshold == 2) out = (a & b) | (a & d) | (b & d);
            else out = a & b & d;
        } else {
            die("gate with unsupported fan-in");
            return;
        }
        w[base + i] = out;
    }
    memset(digests, 0, (size_t)lanes * 32);
    for (uint32_t o = 0; o < c->n_outputs; o++) {
        uint64_t v = w[c->outputs[o]];
        for (int l = 0; l < lanes; l++) {
            if ((v >> l) & 1) digests[l * 32 + o / 8] |= (unsigned char)(1u << (7 - (o % 8)));
        }
    }
}

static uint32_t read_stdin_message(unsigned char msg[N_INPUT_BYTES]) {
    size_t n = fread(msg, 1, N_INPUT_BYTES, stdin);
    if (n != N_INPUT_BYTES) {
        fprintf(stderr, "simdna: expected %d message bytes on stdin, got %zu\n",
                N_INPUT_BYTES, n);
        exit(2);
    }
    return 0;
}

static void print_hex(const unsigned char *d, int n) {
    for (int i = 0; i < n; i++) printf("%02x", d[i]);
    printf("\n");
}

static int leading_zero_bits(const unsigned char *d) {
    int bits = 0;
    for (int i = 0; i < 32; i++) {
        unsigned char x = d[i];
        if (x == 0) { bits += 8; continue; }
        for (int b = 7; b >= 0; b--) {
            if (x & (1u << b)) return bits;
            bits++;
        }
    }
    return bits;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex64(const char *s, unsigned char out[64]) {
    if (strlen(s) != 128) return -1;
    for (int i = 0; i < 64; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 0;
}

static uint32_t parse_u32(const char *s, int *ok) {
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno || !end || *end || v > 0xffffffffULL) { *ok = 0; return 0; }
    *ok = 1;
    return (uint32_t)v;
}

static int cmd_hash(const char *path) {
    circuit c;
    if (load_circuit(path, &c) != 0) return 2;
    uint64_t *w = malloc((size_t)c.n_wires * sizeof *w);
    if (!w) die("out of memory");
    unsigned char msg[N_INPUT_BYTES];
    read_stdin_message(msg);
    unsigned char digest[32];
    eval_batch(&c, w, msg, 1, digest);
    print_hex(digest, 32);
    free(w);
    unload_circuit(&c);
    return 0;
}

static int cmd_anubis(const char *path, int argc, char **argv) {
    const char *data_hex = NULL;
    int difficulty = -1;
    uint64_t start = 0, count = 0;
    int have_count = 0;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--data") && i + 1 < argc) data_hex = argv[++i];
        else if (!strcmp(argv[i], "--difficulty") && i + 1 < argc) {
            int ok; difficulty = (int)parse_u32(argv[++i], &ok);
            if (!ok || difficulty < 1 || difficulty > 256) {
                fprintf(stderr, "simdna: --difficulty must be 1..256\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--start") && i + 1 < argc) {
            int ok; start = parse_u32(argv[++i], &ok);
            if (!ok) { fprintf(stderr, "simdna: bad --start\n"); return 2; }
        } else if (!strcmp(argv[i], "--count") && i + 1 < argc) {
            int ok; count = parse_u32(argv[++i], &ok);
            if (!ok) { fprintf(stderr, "simdna: bad --count\n"); return 2; }
            have_count = 1;
        } else if (!strcmp(argv[i], "--quiet")) {
            /* accepted for parity with fastbf; simdna prints only the hit */
        } else {
            fprintf(stderr, "simdna: unknown option %s\n", argv[i]);
            return 2;
        }
    }
    if (!data_hex) { fprintf(stderr, "simdna: --data is required\n"); return 2; }
    if (difficulty < 0) { fprintf(stderr, "simdna: --difficulty is required\n"); return 2; }
    unsigned char data[64];
    if (parse_hex64(data_hex, data) != 0) {
        fprintf(stderr, "simdna: --data must be 64 bytes of hex\n");
        return 2;
    }
    circuit c;
    if (load_circuit(path, &c) != 0) return 2;
    uint64_t *w = malloc((size_t)c.n_wires * sizeof *w);
    if (!w) die("out of memory");

    uint64_t max_nonce = UINT64_C(1) << 32;
    if (start >= max_nonce) { free(w); unload_circuit(&c); return 1; }
    if (!have_count) count = max_nonce - start;
    if (count > max_nonce - start) count = max_nonce - start;
    int little = data[63] >= 0x80;

    unsigned char msgs[MAX_LANES * N_INPUT_BYTES];
    unsigned char digests[MAX_LANES * 32];
    uint64_t nonce = start, end = start + count;
    int rc = 1;
    while (nonce < end) {
        int lanes = (int)((end - nonce) < 64 ? (end - nonce) : 64);
        for (int l = 0; l < lanes; l++) {
            uint64_t n = nonce + (uint64_t)l;
            unsigned char *m = msgs + l * N_INPUT_BYTES;
            memcpy(m, data, 64);
            for (int k = 0; k < 4; k++) {
                m[64 + k] = (unsigned char)(little ? (n >> (8 * k)) : (n >> (8 * (3 - k))));
            }
        }
        eval_batch(&c, w, msgs, lanes, digests);
        for (int l = 0; l < lanes; l++) {
            if (leading_zero_bits(digests + l * 32) >= difficulty) {
                printf("nonce %llu\n", (unsigned long long)(nonce + (uint64_t)l));
                print_hex(digests + l * 32, 32);
                rc = 0;
                goto done;
            }
        }
        nonce += (uint64_t)lanes;
    }
done:
    free(w);
    unload_circuit(&c);
    return rc;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s hash CIRCUIT\n"
                        "       %s anubis CIRCUIT --data HEX64 --difficulty BITS [--start N] [--count N]\n",
                argv[0], argv[0]);
        return 2;
    }
    if (!strcmp(argv[1], "hash")) return cmd_hash(argv[2]);
    if (!strcmp(argv[1], "anubis")) return cmd_anubis(argv[2], argc - 3, argv + 3);
    fprintf(stderr, "simdna: unknown command %s\n", argv[1]);
    return 2;
}
