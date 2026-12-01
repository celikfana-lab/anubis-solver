// crowdsec_bench.cpp — cycle-accurate benchmark of the CrowdSec RTL scanner.
//
// Drives crowdsec_pow directly (no PCIe/vfio-user), counts clock cycles until
// the nonce is found, and reports cycles/candidate.  The wall time is Verilator
// simulation speed, not hardware speed; the 1 GHz column is the useful number.
#include "Vcrowdsec_pow.h"
#include "verilated.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <chrono>

static void tick(Vcrowdsec_pow *t)
{
    t->clk = 1; t->eval();
    t->clk = 0; t->eval();
}

static void set_salt_byte(Vcrowdsec_pow *t, int pos, uint8_t v)
{
    int word = pos / 4;
    int shift = 8 * (pos % 4);
    t->salt[word] = (t->salt[word] & ~(0xffu << shift)) | ((uint32_t)v << shift);
}

int main(int argc, char **argv)
{
    const char *salt = "deadbeefcafebabe0011223344556677";
    int diff = 12;
    uint32_t start = 0;
    uint32_t max_tries = 100000;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--salt") && i + 1 < argc)
            salt = argv[++i];
        else if (!strcmp(argv[i], "--diff") && i + 1 < argc)
            diff = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--start") && i + 1 < argc)
            start = (uint32_t)strtoul(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--max") && i + 1 < argc)
            max_tries = (uint32_t)strtoul(argv[++i], NULL, 0);
    }

    size_t slen = strlen(salt);
    if (slen > 44) {
        fprintf(stderr, "salt too long (max 44)\n");
        return 2;
    }

    Verilated::commandArgs(argc, argv);
    Vcrowdsec_pow *t = new Vcrowdsec_pow;

    t->clk = 0; t->rst_n = 0; t->start = 0;
    t->salt_len = (uint8_t)slen;
    t->difficulty = (uint8_t)diff;
    t->nonce_start = start;
    t->max_tries = max_tries;
    for (int i = 0; i < 11; i++)
        t->salt[i] = 0;
    for (size_t i = 0; i < slen; i++)
        set_salt_byte(t, (int)i, (uint8_t)salt[i]);

    for (int i = 0; i < 8; i++)
        tick(t);
    t->rst_n = 1;
    tick(t);
    t->start = 1;
    tick(t);
    t->start = 0;

    auto t0 = std::chrono::steady_clock::now();
    uint64_t cycles = 0;
    while (!t->done && cycles < 200000000ULL) {
        tick(t);
        cycles++;
    }
    double ms = std::chrono::duration<double, std::milli>(
                    std::chrono::steady_clock::now() - t0).count();

    uint32_t hashes = t->hashes;
    printf("salt=\"%s\" diff=%d start=%u\n", salt, diff, start);
    printf("found=%d nonce=%u hashes=%u\n",
           (int)t->found, (unsigned)t->found_nonce, hashes);
    printf("cycles=%llu cycles/hash=%.2f\n",
           (unsigned long long)cycles, hashes ? (double)cycles / hashes : 0.0);
    printf("sim_wall=%.2f ms sim_rate=%.3f Mhash/s\n",
           ms, ms > 0 ? hashes / ms / 1000.0 : 0.0);
    if (hashes)
        printf("at 1 GHz: %.2f Mhash/s   at 200 MHz: %.2f Mhash/s\n",
               1000.0 / ((double)cycles / hashes),
               200.0 / ((double)cycles / hashes));
    printf("digest=");
    for (int i = 0; i < 32; i++) {
        int bit = 248 - 8*i;
        int word = bit / 32;
        int off = bit % 32;
        printf("%02x", (unsigned)((t->found_digest[word] >> off) & 0xff));
    }
    printf("\n");

    delete t;
    return t ? 0 : 1;
}
