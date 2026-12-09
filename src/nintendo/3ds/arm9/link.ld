OUTPUT_FORMAT("elf32-littlearm")
OUTPUT_ARCH(arm)
ENTRY(_start)

MEMORY
{
    /* 512 KiB of ARM9 AHB RAM. 0x08080000-0x0809FFFF is the boot9/boot11
     * mirror and must not be written, so the image stays below it. */
    RAM (RWX) : ORIGIN = 0x08006000, LENGTH = 0x7A000
}

SECTIONS
{
    .text : ALIGN(4) {
        KEEP(*(.text.start))
        *(.text*)
        *(.rodata*)
        . = ALIGN(4);
    } > RAM

    .data : ALIGN(4) {
        *(.data*)
        . = ALIGN(4);
    } > RAM

    .bss (NOLOAD) : ALIGN(4) {
        __bss_start = .;
        *(.bss*)
        *(COMMON)
        . = ALIGN(4);
        __bss_end = .;
    } > RAM

    __stack_top = 0x0807F000;

    /DISCARD/ : {
        *(.ARM.exidx*)
        *(.ARM.extab*)
        *(.comment*)
    }
}
