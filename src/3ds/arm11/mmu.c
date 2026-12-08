/* mmu.c - a flat 1:1 ARM11 MMU map for the two regions this port uses.
 *
 * The 3DS boots with the MMU off. Enabling it is what makes the D-cache
 * useful, and the D-cache is what makes the software SHA fallback and the
 * framebuffer copies bearable. Everything is identity-mapped, so the address
 * in the FIRM section, the linker script and the C pointers are the same.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <stdint.h>

static uint32_t l1[4096] __attribute__((aligned(16384)));
static uint32_t l2_axi[256] __attribute__((aligned(1024)));

#define SEC_NORMAL 0x11C0Eu /* TEX=1,C=1,B=1,S=1,AP=full,section */
#define SEC_DEV    0x10C06u /* TEX=0,C=0,B=1,S=1,AP=full,section */
#define PAGE_NORMAL 0x3Eu   /* TEX=0,C=1,B=1,AP=full,small page */
#define PAGE_DEV    0x36u   /* TEX=0,C=0,B=1,AP=full,small page */

void mmu_setup(void) {
    uint32_t i;

    for (i = 0; i < 4096; i++) {
        l1[i] = 0;
    }
    for (i = 0; i < 256; i++) {
        l2_axi[i] = 0;
    }

    /* IO_COMMON: 0x10100000..0x104FFFFF, device. Covers AES/SHA, the LCD/PDC
     * at 0x10202000, HID at 0x10146000 and the GPU at 0x10400000. */
    for (i = 0; i < 4; i++) {
        l1[(0x10100000u >> 20) + i] = (0x10100000u + i * 0x100000u) | SEC_DEV;
    }

    /* VRAM: 0x18000000..0x187FFFFF, device so a framebuffer write is visible
     * to the PDC before the next scanline. */
    for (i = 0; i < 8; i++) {
        l1[(0x18000000u >> 20) + i] = (0x18000000u + i * 0x100000u) | SEC_DEV;
    }

    /* FCRAM: 0x20000000..0x2FFFFFFF, normal write-back. */
    for (i = 0; i < 256; i++) {
        l1[(0x20000000u >> 20) + i] = (0x20000000u + i * 0x100000u) | SEC_NORMAL;
    }

    /* AXI WRAM (0x1FF80000) and DSP RAM (0x1FF00000) share one 1 MiB
     * section, so it needs pages: code/data cached, the 0x1FFFF000 mailbox
     * uncached. */
    for (i = 0; i < 256; i++) {
        l2_axi[i] = (0x1FF00000u + i * 0x1000u) | PAGE_NORMAL;
    }
    l2_axi[255] = 0x1FFFF000u | PAGE_DEV;
    l1[0x1FF] = (uint32_t)l2_axi | 0x11u;

    __asm__ volatile("mcr p15, 0, %0, c8, c7, 0" : : "r"(0) : "memory");
    __asm__ volatile("mcr p15, 0, %0, c7, c7, 0" : : "r"(0) : "memory");
    __asm__ volatile("mcr p15, 0, %0, c7, c10, 4" : : "r"(0) : "memory");
}

void mmu_enable(void) {
    uint32_t ttbr = (uint32_t)l1 | 0x12u; /* shared page-table walks */
    uint32_t dacr = 1;                    /* domain 0 client */

    __asm__ volatile(
        "mcr p15, 0, %0, c2, c0, 0\n"
        "mcr p15, 0, %0, c2, c0, 1\n"
        "mcr p15, 0, %1, c3, c0, 0\n"
        "mcr p15, 0, %2, c1, c0, 0\n"
        "mcr p15, 0, %3, c7, c5, 4\n"
        "mcr p15, 0, %3, c7, c10, 4\n"
        :
        : "r"(ttbr), "r"(dacr),
          "r"(0x00C01805u), "r"(0)
        : "memory");
}
