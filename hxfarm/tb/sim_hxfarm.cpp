// sim_hxfarm.cpp — Verilator harness for hxfarm.
//
// Reads tb/vec_hxfarm.hex (tools/gen_vectors.c), pushes every challenge through
// the two input streams while draining results, then checks each result against
// the C reference: status, nonce and the full 32-byte tag.
//
// Build/run:  make vsim SIM_CORES=64 VSIM_JOBS=64
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "Vhxfarm.h"
#include "verilated.h"

static const int STRIDE  = 2062;   // words per case in the vector file
static const int JOB_W   = 13;     // 416 bits
static const int PROG_W  = 32;     // 1024 bits
static const int RES_W   = 13;     // 400 bits

struct Case {
    uint64_t keys[4];
    uint32_t ninstr;
    uint64_t base;
    uint32_t diff;
    uint32_t tries;
    uint32_t hit;
    uint64_t nonce;
    uint64_t tag[4];
};

struct Res {
    uint32_t id;
    uint64_t nonce;
    uint64_t tag[4];
    uint32_t tries;
    uint32_t lz;
    uint32_t status;
};

static uint64_t bits(VlWide<RES_W> const& w, int lo, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; i++) {
        int b = lo + i;
        v |= (uint64_t)((w[b / 32] >> (b % 32)) & 1u) << i;
    }
    return v;
}

static void putw(VlWide<JOB_W>& w, int lo, int n, uint64_t v) {
    for (int i = 0; i < n; i++) {
        int b = lo + i;
        uint32_t bit = (uint32_t)((v >> i) & 1u);
        w[b / 32] = (w[b / 32] & ~(1u << (b % 32))) | (bit << (b % 32));
    }
}

static void putw_prog(VlWide<PROG_W>& w, int lo, int n, uint64_t v) {
    for (int i = 0; i < n; i++) {
        int b = lo + i;
        uint32_t bit = (uint32_t)((v >> i) & 1u);
        w[b / 32] = (w[b / 32] & ~(1u << (b % 32))) | (bit << (b % 32));
    }
}

int main(int argc, char** argv) {
    const char* vec = (argc > 1) ? argv[1] : "tb/vec_hxfarm.hex";
    long njobs = (argc > 2) ? std::atol(argv[2]) : 64;
    long max_cycles = (argc > 3) ? std::atol(argv[3]) : 40000000L;

    std::ifstream f(vec);
    if (!f) {
        std::fprintf(stderr, "cannot open %s\n", vec);
        return 2;
    }
    std::vector<uint64_t> mem;
    {
        std::string line;
        while (std::getline(f, line)) {
            if (line.empty()) continue;
            mem.push_back(std::strtoull(line.c_str(), nullptr, 16));
        }
    }
    long ncases = (long)mem.size() / STRIDE;
    if (ncases < njobs) {
        std::fprintf(stderr, "%s holds %ld cases, asked for %ld\n", vec, ncases, njobs);
        return 2;
    }

    std::vector<Case> cases((size_t)njobs);
    for (long c = 0; c < njobs; c++) {
        const uint64_t* m = &mem[(size_t)c * STRIDE];
        Case& k = cases[(size_t)c];
        for (int i = 0; i < 4; i++) k.keys[i] = m[i];
        k.ninstr = (uint32_t)m[4];
        k.base   = m[5];
        k.diff   = (uint32_t)m[6];
        k.tries  = (uint32_t)m[7];
        k.hit    = (uint32_t)m[8];
        k.nonce  = m[9];
        for (int i = 0; i < 4; i++) k.tag[i] = m[10 + i];
    }

    Verilated::commandArgs(argc, argv);
    auto* top = new Vhxfarm;

    auto step = [&] {
        top->clk = 0; top->eval();
        top->clk = 1; top->eval();
    };

    top->clk = 0; top->rst_n = 0;
    top->job_wr = 0; top->prog_wr = 0; top->res_rd = 0;
    for (int i = 0; i < 4; i++) step();
    top->rst_n = 1;
    step();

    long    job = 0, beat = 0;
    bool    desc_done = false;
    std::vector<Res> out;
    long    cyc = 0;

    for (; cyc < max_cycles && (long)out.size() < njobs; cyc++) {
        // results
        top->res_rd = 0;
        if (!top->res_empty) {
            Res r;
            r.id     = (uint32_t)bits(top->res_dout, 0, 32);
            r.nonce  = bits(top->res_dout, 32, 64);
            for (int i = 0; i < 4; i++) r.tag[i] = bits(top->res_dout, 96 + 64 * i, 64);
            r.tries  = (uint32_t)bits(top->res_dout, 352, 32);
            r.lz     = (uint32_t)bits(top->res_dout, 384, 8);
            r.status = (uint32_t)bits(top->res_dout, 392, 1);
            out.push_back(r);
            top->res_rd = 1;
        }

        // pushes
        top->job_wr = 0;
        top->prog_wr = 0;
        if (job < njobs) {
            const Case& k = cases[(size_t)job];
            uint32_t nbeats = (k.ninstr + 7) / 8;
            if (!desc_done) {
                if (!top->job_full) {
                    VlWide<JOB_W> w;
                    for (int i = 0; i < JOB_W; i++) w[i] = 0;
                    putw(w, 0, 32, (uint64_t)job);
                    putw(w, 32, 64, k.base);
                    putw(w, 96, 32, k.tries);
                    putw(w, 128, 8, k.diff);
                    putw(w, 136, 16, k.ninstr);
                    for (int i = 0; i < 4; i++) putw(w, 152 + 64 * i, 64, k.keys[i]);
                    for (int i = 0; i < JOB_W; i++) top->job_din[i] = w[i];
                    top->job_wr = 1;
                    desc_done = true;
                }
            } else if (beat < nbeats) {
                if (!top->prog_full) {
                    VlWide<PROG_W> w;
                    for (int i = 0; i < PROG_W; i++) w[i] = 0;
                    const uint64_t* m = &mem[(size_t)job * STRIDE];
                    for (int j = 0; j < 8; j++) {
                        long idx = beat * 8 + j;
                        if (idx >= (long)k.ninstr) break;
                        uint64_t op  = m[14 + 4 * idx + 0] & 0xffffffffull;
                        uint64_t dst = m[14 + 4 * idx + 1] & 0xffffffffull;
                        uint64_t src = m[14 + 4 * idx + 2] & 0xffffffffull;
                        uint64_t imm = m[14 + 4 * idx + 3] & 0xffffffffull;
                        putw_prog(w, 128 * j + 96, 32, op);
                        putw_prog(w, 128 * j + 64, 32, dst);
                        putw_prog(w, 128 * j + 32, 32, src);
                        putw_prog(w, 128 * j + 0, 32, imm);
                    }
                    for (int i = 0; i < PROG_W; i++) top->prog_din[i] = w[i];
                    top->prog_wr = 1;
                    beat++;
                    if (beat == (long)nbeats) {
                        job++;
                        beat = 0;
                        desc_done = false;
                    }
                }
            }
        }

        step();
    }

    int errors = 0;
    std::vector<int> seen((size_t)njobs, 0);
    for (const auto& r : out) {
        if (r.id >= (uint32_t)njobs || seen[r.id]) {
            std::printf("FAIL result for unknown/duplicate job %u\n", r.id);
            errors++;
            continue;
        }
        seen[r.id] = 1;
        const Case& k = cases[r.id];
        if (r.status != k.hit) {
            std::printf("FAIL job %u: status %u, wanted %u (%u tries)\n",
                        r.id, r.status, k.hit, r.tries);
            errors++;
            continue;
        }
        if (r.status == 1) {
            bool bad = (r.nonce != k.nonce) || r.lz < k.diff;
            for (int i = 0; i < 4; i++)
                if (r.tag[i] != k.tag[i]) bad = true;
            if (bad) {
                std::printf("FAIL job %u: nonce %llx tag %016llx%016llx%016llx%016llx "
                            "lz %u (wanted %llx %016llx%016llx%016llx%016llx)\n",
                            r.id, (unsigned long long)r.nonce,
                            (unsigned long long)r.tag[3], (unsigned long long)r.tag[2],
                            (unsigned long long)r.tag[1], (unsigned long long)r.tag[0],
                            r.lz,
                            (unsigned long long)k.nonce,
                            (unsigned long long)k.tag[3], (unsigned long long)k.tag[2],
                            (unsigned long long)k.tag[1], (unsigned long long)k.tag[0]);
                errors++;
            }
        }
    }

    for (long c = 0; c < njobs; c++)
        if (!seen[(size_t)c]) {
            std::printf("FAIL job %ld: no result in %ld cycles\n", c, cyc);
            errors++;
        }

    std::printf("%s  %zu/%ld challenges, %ld cycles\n",
                errors ? "FAIL" : "PASS", out.size(), njobs, cyc);

    top->final();
    delete top;
    return errors ? 1 : 0;
}
