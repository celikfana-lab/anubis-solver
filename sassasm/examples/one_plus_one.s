// one_plus_one.s - compute 1 + 1 on the integer pipe and store 2.
// Kernel argument 0 is a uint32_t* output pointer.
.kernel one_plus_one
.regs 8
.param 8

start:
    [B------:R-:W-:Y:S15] MOV R2, c[0x0][0x160] ;
    [B------:R-:W-:Y:S15] MOV R3, c[0x0][0x164] ;

    // R4 = 0 + 1, then R4 = R4 + 1.
    [B------:R-:W-:Y:S15] IADD3 R4, RZ, 0x1, RZ ;
    [B------:R-:W-:Y:S15] IADD3 R4, R4, 0x1, RZ ;

    // Store the low 32 bits of R4 to out[0].
    [B------:R-:W-:Y:S15] STG.E.SYS [R2], R4 ;

    [B------:R-:W-:Y:S15] EXIT ;
