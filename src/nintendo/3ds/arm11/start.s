@ start.s - ARM11 entry for the bare-metal 3DS port.
@
@ boot9strap starts the FIRM's ARM11 section at this address with caches and
@ MMU off. The install is identity-mapped, so only the stack, the caches and
@ the mailbox need care. No libctru, no kernel, no exception handlers: a
@ fault here is a hang, which is the honest behaviour for a payload.
@
@ Part of anubis-solver; MIT, see LICENSE.

.syntax unified
.arm

.section .text.start, "ax", %progbits
.global _start
.type _start, %function

_start:
    cpsid aif, #0x13            @ SVC mode, interrupts off

    mov r0, #0
    mcr p15, 0, r0, c7, c7, 0   @ invalidate I- and D-cache
    mcr p15, 0, r0, c7, c10, 4  @ data synchronization barrier
    mcr p15, 0, r0, c7, c5, 4   @ flush prefetch buffer
    mrc p15, 0, r0, c1, c0, 0
    bic r0, r0, #0x1            @ MMU off while the tables are built
    mcr p15, 0, r0, c1, c0, 0

    @ Clear .bss (the FIRM only copies .text/.data).
    ldr r0, =__bss_start
    ldr r1, =__bss_end
    mov r2, #0
1:
    cmp r0, r1
    strlo r2, [r0], #4
    blo 1b

    ldr sp, =__stack_top
    bl time_init
    bl mmu_setup
    bl mmu_enable
    bl main

2:
    wfi
    b 2b

.size _start, . - _start
