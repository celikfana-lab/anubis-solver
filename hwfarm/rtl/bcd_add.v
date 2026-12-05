// bcd_add.v — add a compile-time constant to an 8-digit packed-BCD counter.
//
// The Anubis nonce is a *decimal string*. Keeping the counter in packed BCD
// means the ASCII bytes are a constant-offset register read instead of a
// binary->decimal conversion on the critical path.
//
// INC_BCD is the addend already encoded as packed BCD (one decimal digit per
// nibble, digit 0 = least significant). Carry propagates in decimal, so
// 0x00000099 + 0x00000001 -> 0x00000100.
`timescale 1ns/1ps
module bcd_add #(
    parameter [31:0] INC_BCD = 32'h0000_0001,
    parameter integer DIGITS = 8
)(
    input  wire [4*DIGITS-1:0] a,
    output wire [4*DIGITS-1:0] y
);

    wire [DIGITS:0] carry;
    assign carry[0] = 1'b0;

    genvar i;
    generate
        for (i = 0; i < DIGITS; i = i + 1) begin : g_digit
            wire [4:0] t = {1'b0, a[4*i +: 4]}
                         + {1'b0, INC_BCD[4*i +: 4]}
                         + {4'b0, carry[i]};
            assign y[4*i +: 4]  = (t > 5'd9) ? (t - 5'd10) : t[3:0];
            assign carry[i+1]  = (t > 5'd9);
        end
    endgenerate

endmodule
