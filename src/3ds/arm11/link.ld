OUTPUT_FORMAT("elf32-littlearm")
OUTPUT_ARCH(arm)
ENTRY(_start)

MEMORY
{
    AXI (RWX) : ORIGIN = 0x1FF80000, LENGTH = 0x7F000
}

SECTIONS
{
    .text : ALIGN(4) {
        KEEP(*(.text.start))
        *(.text*)
        *(.rodata*)
        . = ALIGN(4);
    } > AXI

    .data : ALIGN(4) {
        *(.data*)
        . = ALIGN(4);
    } > AXI

    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss*)
        *(COMMON)
        . = ALIGN(4);
        __bss_end = .;
    } > AXI

    __stack_top = 0x1FFFE000;

    /DISCARD/ : {
        *(.ARM.exidx*)
        *(.ARM.extab*)
        *(.comment*)
    }
}
