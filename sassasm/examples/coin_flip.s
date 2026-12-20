// coin_flip.s - the classic heads/tails guessing game, implemented in HASS.
//
// Kernel arguments:
//   c[0x0][0x160] : uint32_t *out  (out[0] = coin, out[1] = guess was right)
//   c[0x0][0x168] : uint32_t guess (0 = tails, 1 = heads)
//
// The coin is:
//   bit = (uint32_t)((SR_CLOCKLO ^ SR_TID.X) * 0x9e3779b9) >> 31
//
// Launch with one block of one thread for a single coin flip.
.kernel coin_flip
.regs 16
.param 8
.param 4

start:
    // Read the free-running clock and the thread id into scoreboards 0 and 1.
    [B------:R-:W0:Y:S01] S2R R0, SR_CLOCKLO ;
    [B------:R-:W1:Y:S01] S2R R1, SR_TID.X ;

    // Odd 32-bit multiplier (golden-ratio constant).
    [B------:R-:W-:Y:S15] MOV R3, 0x9e3779b9 ;

    // Wait for both S2R results, then mix clock and thread id.
    [B01----:R-:W-:Y:S15] LOP3.LUT R2, R0, R1, RZ, 0x3c, !PT ;

    // Multiply and take bit 31: result R5 is 0 (tails) or 1 (heads).
    [B------:R-:W-:Y:S15] IMAD R4, R2, R3, RZ ;
    [B------:R-:W-:Y:S15] SHF.R.U32.HI R5, R4, 0x1f, RZ ;

    // Load the output pointer and the player's guess (0 = tails, 1 = heads).
    [B------:R-:W-:Y:S15] MOV R6, c[0x0][0x160] ;
    [B------:R-:W-:Y:S15] MOV R7, c[0x0][0x164] ;
    [B------:R-:W-:Y:S15] MOV R8, c[0x0][0x168] ;

    // R9 = (coin == guess) ? 1 : 0.
    [B------:R-:W-:Y:S15] MOV R9, 0x0 ;
    [B------:R-:W-:Y:S15] ISETP.EQ.U32.AND P0, PT, R5, R8, PT ;
    [B------:R-:W-:Y:S15] @P0 MOV R9, 0x1 ;

    // out[0] = coin, out[1] = win flag.
    [B------:R-:W-:Y:S15] STG.E.SYS [R6], R5 ;
    [B------:R-:W-:Y:S15] STG.E.SYS [R6+0x4], R9 ;

    [B------:R-:W-:Y:S15] EXIT ;
