@ start.s - ARM9 entry for the bare-metal 3DS port.
@
@ The ARM9 is the CPU boot9strap lands on. It does not touch the LCD (the
@ ARM9 cannot reach the GPU external registers); its whole job is the odd-
@ nonce software worker and the mailbox in AXI WRAM. Caches and the MPU are
@ switched off so the code runs from AHB RAM without a page table to set up.
@
@ Part of anubis-solver; MIT, see LICENSE.

.syntax unified
.arm

.section .text.start, "ax", %progbits
.global _start
.type _start, %function

_start:
    msr cpsr_c, #0xD3           @ SVC mode, IRQ/FIQ off

    mov r0, #0
    mcr p15, 0, r0, c7, c7, 0   @ invalidate I- and D-cache
    mcr p15, 0, r0, c7, c10, 4
    mcr p15, 0, r0, c7, c5, 4

    mrc p15, 0, r0, c1, c0, 0
    ldr r1, =0x00071005         @ MPU, D-cache, I-cache, TCMs
    bic r0, r0, r1
    mcr p15, 0, r0, c1, c0, 0

    ldr r0, =__bss_start
    ldr r1, =__bss_end
    mov r2, #0
1:
    cmp r0, r1
    strlo r2, [r0], #4
    blo 1b

    ldr sp, =__stack_top

    @ MPU regions and access permissions. These are the region bases/sizes
    @ GodMode9 uses: bootrom 64K, DTCM 16K, ITCM 32K, ARM9 RAM 2M, IO 2M,
    @ FCRAM 256M, DSP/AXI 1M, VRAM 8M. Only the ARM9 RAM and the IO/AXI
    @ regions are touched here, but the full set keeps a stray access from
    @ faulting while the caches are on.
    ldr r0, =0x11111115
    ldr r1, =0x00505005
    mcr p15, 0, r0, c5, c0, 2   @ data access permissions
    mcr p15, 0, r1, c5, c0, 3   @ instruction access permissions

    ldr r0, =mpu_regions
    ldmia r0, {r0-r7}
    mcr p15, 0, r0, c6, c0, 0
    mcr p15, 0, r1, c6, c1, 0
    mcr p15, 0, r2, c6, c2, 0
    mcr p15, 0, r3, c6, c3, 0
    mcr p15, 0, r4, c6, c4, 0
    mcr p15, 0, r5, c6, c5, 0
    mcr p15, 0, r6, c6, c6, 0
    mcr p15, 0, r7, c6, c7, 0

    @ Regions 3 (ARM9 RAM) and 5 (FCRAM) cacheable; 3/5/7 write-buffered.
    @ The AXI mailbox (region 6) stays uncached, which is what makes the
    @ ARM9 <-> ARM11 page coherent.
    mov r0, #0x28
    mcr p15, 0, r0, c2, c0, 0   @ data cacheable
    mcr p15, 0, r0, c2, c0, 1   @ instruction cacheable
    mov r0, #0xA8
    mcr p15, 0, r0, c3, c0, 0   @ write buffer

    mrc p15, 0, r0, c1, c0, 0
    ldr r1, =0x00001005         @ MPU + D-cache + I-cache
    orr r0, r0, r1
    mcr p15, 0, r0, c1, c0, 0

    bl main

2:
    b 2b

.size _start, . - _start

.align 4
mpu_regions:
    .word 0xFFFF001F @ 0xFFFF0000 64K  bootrom
    .word 0x3000801B @ 0x30008000 16K  DTCM
    .word 0x01FF801D @ 0x01FF8000 32K  ITCM
    .word 0x08000029 @ 0x08000000 2M   ARM9 RAM
    .word 0x10000029 @ 0x10000000 2M   IO
    .word 0x20000037 @ 0x20000000 256M FCRAM
    .word 0x1FF00027 @ 0x1FF00000 1M   DSP / AXI WRAM
    .word 0x1800002D @ 0x18000000 8M   VRAM
