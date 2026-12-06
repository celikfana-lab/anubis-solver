/*
 * fast20.c — a fast Malbolge20 engine for x86-64.
 *
 * The reference interpreter (3rd_party/malbolge20-interpreter) recomputes the
 * crazy operation with ten pow() calls per instruction and fills every block
 * cell by cell.  This engine keeps the same memory model and the same
 * instruction cycle, but:
 *
 *   - the crazy op is ten base-9 table lookups (no floating point),
 *   - the source image is mmap()ed instead of read with getc(),
 *   - memory blocks are allocated on first touch,
 *   - the address is one 20-trit integer, so C/D increment is a single add.
 *
 * It is a native engine, not a tracing JIT: Malbolge rewrites the cell it
 * executes and jumps are data-dependent, so a trace would need a guard per
 * cell.  The next step is exactly that and is described in README.md.
 *
 *   ./fast20 prog.mb            run it
 *   ./fast20 --stats prog.mb    print instructions executed and time
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define VALS   3486784401ull          /* 3^20 */
#define BLOCK  59049u                 /* 3^10 */
#define NBLOCK 59049u

static const char XLAT1[] =
    "+b(29e*j1VMEKLyC})8&m#~W>qxdRp0wkrUo[D7,XTcA\"lI"
    ".v%{gJh4G\\-=O@5`_3i<?Z';FNQuY]szf$!BS/|t:Pn6^Ha";
static const char XLAT2[] =
    "5z]&gqtyfr$(we4{WP)H-Zn,[%\\3dL+Q;>U!pJS72FhOA1C"
    "B6v^=I_0/8|jsb9m<.TVac`uY*MK'X~xDl}REokN:#?G\"i@";

static const uint32_t P9[10] = {1u, 9u, 81u, 729u, 6561u,
                                 59049u, 531441u, 4782969u, 43046721u, 387420489u};
static const uint8_t O9[9][9] = {
    {4,3,3,1,0,0,1,0,0}, {4,3,5,1,0,2,1,0,2}, {5,5,4,2,2,1,2,2,1},
    {4,3,3,1,0,0,7,6,6}, {4,3,5,1,0,2,7,6,8}, {5,5,4,2,2,1,8,8,7},
    {7,6,6,7,6,6,4,3,3}, {7,6,8,7,6,8,4,3,5}, {8,8,7,8,8,7,5,5,4},
};

static inline uint32_t crazy(uint32_t x, uint32_t y){
    uint32_t r = 0;
    for(int j = 0; j < 10; j++){
        r += (uint32_t)O9[(y / P9[j]) % 9][(x / P9[j]) % 9] * P9[j];
    }
    return r;
}

typedef struct {
    const uint8_t *src;
    size_t srclen;
    uint32_t *blocks[NBLOCK];
    uint32_t init[NBLOCK][2];
    size_t file_blocks;      /* complete blocks inside the mapped file */
    size_t tail;             /* bytes in the partially loaded boundary block */
    uint32_t boundary;       /* block index whose contents hold the file tail */
    int init_ready;
    unsigned long long steps;
    int stats;
    long trace;
} VM;

static uint32_t P3[20];
static void p3_init(void){
    uint32_t v = 1;
    for(int i = 0; i < 20; i++){ P3[i] = v; v *= 3u; }
}

static void die(const char *msg){
    fprintf(stderr, "fast20: %s\n", msg);
    exit(1);
}

static uint32_t *get_block(VM *vm, uint32_t id);

/* Fill the block that contains the end of the file, then derive the lazy
   initializers for every later block exactly as make_init_mem() does. */
static void prepare_init(VM *vm){
    if(vm->init_ready) return;
    vm->init_ready = 1;

    uint32_t B = (uint32_t)vm->file_blocks;
    uint32_t *b = get_block(vm, B);   /* already filled: source tail + recurrence */

    if(B + 1 < NBLOCK){
        vm->init[B + 1][0] = crazy(b[BLOCK - 1], b[BLOCK - 2]);
        vm->init[B + 1][1] = crazy(vm->init[B + 1][0], b[BLOCK - 1]);
    }
    static const int num0[3][3] = {{0,1,2},{0,1,1},{0,2,2}};
    static const int num1[3][3] = {{1,0,0},{1,0,2},{2,1,2}};
    for(uint32_t k = B + 2; k < NBLOCK; k++){
        uint32_t t0 = vm->init[k-1][0], t1 = vm->init[k-1][1];
        uint32_t n0 = 0, n1 = 0;
        for(int j = 0; j < 20; j++){
            int x = (int)(t0 % 3), y = (int)(t1 % 3);
            n0 += (uint32_t)num0[x][y] * P3[j];
            n1 += (uint32_t)num1[x][y] * P3[j];
            t0 /= 3; t1 /= 3;
        }
        vm->init[k][0] = n0; vm->init[k][1] = n1;
    }
}

static uint32_t *get_block(VM *vm, uint32_t id){
    if(vm->blocks[id]) return vm->blocks[id];
    uint32_t *b = malloc(BLOCK * sizeof(uint32_t));
    if(!b) die("out of memory");
    vm->blocks[id] = b;

    if(id < vm->file_blocks){
        const uint8_t *s = vm->src + (size_t)id * BLOCK;
        for(uint32_t i = 0; i < BLOCK; i++) b[i] = s[i];
    } else if(id == vm->file_blocks){
        const uint8_t *s = vm->src + (size_t)id * BLOCK;
        uint32_t n = (uint32_t)vm->tail;
        for(uint32_t i = 0; i < n; i++) b[i] = s[i];
        uint32_t prev_last = 0, prev_last2 = 0;
        if(id > 0){
            uint32_t *p = get_block(vm, id - 1);
            prev_last = p[BLOCK - 1];
            prev_last2 = p[BLOCK - 2];
        }
        if(n == 0){
            b[0] = crazy(prev_last, prev_last2);
            b[1] = crazy(b[0], prev_last);
        } else if(n == 1){
            b[1] = crazy(b[0], prev_last);
        }
        uint32_t from = n < 2 ? 2u : n;
        for(uint32_t i = from; i < BLOCK; i++) b[i] = crazy(b[i-1], b[i-2]);
    } else {
        prepare_init(vm);
        b[0] = vm->init[id][0];
        b[1] = vm->init[id][1];
        for(uint32_t i = 2; i < BLOCK; i++) b[i] = crazy(b[i-1], b[i-2]);
    }
    return b;
}

static inline uint32_t get_cell(VM *vm, uint64_t a){
    return get_block(vm, (uint32_t)(a / BLOCK))[(uint32_t)(a % BLOCK)];
}
static inline void set_cell(VM *vm, uint64_t a, uint32_t v){
    get_block(vm, (uint32_t)(a / BLOCK))[(uint32_t)(a % BLOCK)] = v;
}

int main(int argc, char **argv){
    const char *path = NULL;
    int stats = 0;
    long trace = 0; long trace_at = 0;
    for(int i = 1; i < argc; i++){
        if(!strcmp(argv[i], "--stats")) stats = 1;
        else if(!strcmp(argv[i], "--trace")) trace = (i + 1 < argc) ? atol(argv[++i]) : 1000;
        else if(!strcmp(argv[i], "--trace-at")) trace_at = (i + 1 < argc) ? atol(argv[++i]) : 0;
        else if(!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")){
            fprintf(stderr, "usage: %s [--stats] prog.mb\n", argv[0]);
            return 1;
        } else path = argv[i];
    }
    if(!path){ fprintf(stderr, "usage: %s [--stats] prog.mb\n", argv[0]); return 1; }

    int fd = open(path, O_RDONLY);
    if(fd < 0){ perror(path); return 1; }
    struct stat st;
    if(fstat(fd, &st) < 0){ perror("fstat"); return 1; }
    size_t len = (size_t)st.st_size;
    const uint8_t *src = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    if(src == MAP_FAILED){ perror("mmap"); return 1; }

    p3_init();
    VM *vm = calloc(1, sizeof *vm);
    if(!vm) die("out of memory");
    vm->src = src;
    vm->srclen = len;
    vm->file_blocks = len / BLOCK;
    vm->tail = len % BLOCK;
    vm->stats = stats;
    vm->trace = trace;

    if(len >= 2) prepare_init(vm);

    uint32_t a = 0;
    uint64_t c = 0, d = 0;
    uint32_t cid = 0, coff = 0, did = 0, doff = 0;
    uint32_t *cblk = get_block(vm, 0);
    uint32_t *dblk = get_block(vm, 0);
    unsigned cmod = 0;           /* c % 94, kept incrementally */
    unsigned long long steps = 0;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    for(;;){
        uint32_t cell = cblk[coff];
        if(cell < 33 || cell > 126){
            fprintf(stderr, "fast20: entering the infinite loop at %llu (cell %u) step %llu\n",
                    (unsigned long long)c, cell, steps);
            return 1;
        }
        unsigned idx = (unsigned)(cell - 33) + cmod;
        if(idx >= 94) idx -= 94;
        char ins = XLAT1[idx];
        if(trace_at > 0 && steps >= (unsigned long long)trace_at && steps < (unsigned long long)trace_at + 24)
            fprintf(stderr, "T %llu c=%llu d=%llu a=%u cell=%u ins=%c\n",
                    steps, (unsigned long long)c, (unsigned long long)d, a, cell, ins);
        if(vm->trace > 0 && steps < (unsigned long long)vm->trace)
            fprintf(stderr, "T %llu c=%llu d=%llu a=%u cell=%u ins=%c\n",
                    steps, (unsigned long long)c, (unsigned long long)d, a, cell, ins);
        switch(ins){
        case 'j':
            d = dblk[doff];
            did = (uint32_t)(d / BLOCK); doff = (uint32_t)(d % BLOCK);
            dblk = get_block(vm, did);
            break;
        case 'i':
            c = dblk[doff];
            cid = (uint32_t)(c / BLOCK); coff = (uint32_t)(c % BLOCK);
            cblk = get_block(vm, cid);
            cmod = (unsigned)(c % 94);
            break;
        case '*': {
            uint32_t v = dblk[doff];
            v = v / 3 + (v % 3) * 1162261467u;
            dblk[doff] = v; a = v;
            break; }
        case 'p': {
            uint32_t v = crazy(a, dblk[doff]);
            dblk[doff] = v; a = v;
            break; }
        case '<':
            putchar((int)(a & 0xff));
            break;
        case '/': {
            int ch = getchar();
            a = (ch == EOF) ? 59049u : (uint32_t)ch;
            break; }
        case 'v':
            goto done;
        default:
            break;
        }
        /* replacement uses the cell currently at C (a JMP may have moved it) */
        {
            uint32_t v = cblk[coff];
            if(trace_at > 0 && steps >= (unsigned long long)trace_at && steps < (unsigned long long)trace_at + 24)
                fprintf(stderr, "R %llu c=%llu cell=%u\n", steps, (unsigned long long)c, v);
            cblk[coff] = (uint32_t)(unsigned char)XLAT2[v - 33];
        }
        /* increment C and D, carrying at the 10-trit block boundary */
        if(++coff == BLOCK){
            coff = 0;
            if(++cid == NBLOCK){ cid = 0; cmod = 0; }   /* 3^20 is not a multiple of 94 */
            else if(++cmod == 94) cmod = 0;
            c = (uint64_t)cid * BLOCK;
            cblk = get_block(vm, cid);
        } else {
            c++;
            if(++cmod == 94) cmod = 0;
        }
        if(++doff == BLOCK){ doff = 0; if(++did == NBLOCK) did = 0; d = (uint64_t)did * BLOCK; dblk = get_block(vm, did); }
        else d++;
        steps++;
    }
done:
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if(stats){
        double s = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
        fprintf(stderr, "fast20: %llu instructions in %.3f s (%.2f M/s)\n",
                steps, s, steps / s / 1e6);
    }
    return 0;
}
