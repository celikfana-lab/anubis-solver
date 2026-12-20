// hello.s - a minimal Turing (SM75) HASS kernel.
// Writes the bytes "HELLO\0\0\0" to the pointer passed as the kernel's
// only argument.  Launch it with one block of one thread.
.kernel hello_kernel
.regs 8
.param 8

start:
    // Load the 64-bit output pointer from kernel parameter c[0][0x160].
    [B------:R-:W-:Y:S15] MOV R2, c[0x0][0x160] ;
    [B------:R-:W-:Y:S15] MOV R3, c[0x0][0x164] ;

    // "HELL" in little-endian, then "O\0\0\0".
    [B------:R-:W-:Y:S15] MOV R4, 0x4c4c4548 ;
    [B------:R-:W-:Y:S15] MOV R5, 0x0000004f ;

    // Store one 64-bit word through the pointer.
    [B------:R-:W-:Y:S15] STG.E.64.SYS [R2], R4 ;

    [B------:R-:W-:Y:S15] EXIT ;
