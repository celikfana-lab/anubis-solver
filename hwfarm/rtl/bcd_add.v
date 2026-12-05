// bcd_add.v — add a compile-time constant to a packed-digit counter.
//
// The Anubis nonce is a *decimal* string; the CrowdSec nonce is a *base36*
// string. Keeping the counter in packed digits means the ASCII bytes are a
// constant-offset register read instead of a binary->text conversion on the
// critical path.
//
//   decimal: DIGIT_BITS=4, DIGITS=8, RADIX=10  (32 bits, 8 digits)
//   base36:  DIGIT_BITS=6, DIGITS=5, RADIX=36  (30 bits, 5 digits)
//
// INC_BCD is the addend already encoded in the same radix (digit 0 = least
// significant). Carry propagates in that radix, so 0x00000099 + 1 -> 0x00000100
// at RADIX=10, and a base36 0x...zz + 1 rolls the same way.
`timescale 1ns/1ps
module bcd_add #(
    parameter [31:0]  INC_BCD    = 32'h0000_0001,
    parameter integer DIGITS     = 8,
    parameter integer DIGIT_BITS = 4,
    parameter integer RADIX      = 10
)(
    input  wire [DIGITS*DIGIT_BITS-1:0] a,
    output wire [DIGITS*DIGIT_BITS-1:0] y
);

    wire [DIGITS:0] carry;
    assign carry[0] = 1'b0;

    genvar i;
    generate
        for (i = 0; i < DIGITS; i = i + 1) begin : g_digit
            wire [7:0] t = {4'b0, a[DIGIT_BITS*i +: DIGIT_BITS]}
                         + {4'b0, INC_BCD[DIGIT_BITS*i +: DIGIT_BITS]}
                         + {7'b0, carry[i]};
            assign y[DIGIT_BITS*i +: DIGIT_BITS] =
                (t >= RADIX) ? (t - RADIX) : t[DIGIT_BITS-1:0];
            assign carry[i+1] = (t >= RADIX);
        end
    endgenerate

endmodule
