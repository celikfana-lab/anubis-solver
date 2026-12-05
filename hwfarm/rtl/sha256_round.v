// sha256_round.v — one pipelined SHA-256 compression round.
//
// Holds the rolling 16-word message schedule window and the 8-word working
// state in registers, so a chain of 64 of these accepts one new block per
// clock. The K constant is a parameter so every stage folds to logic.
`timescale 1ns/1ps
module sha256_round #(
    parameter [31:0] K = 32'h0000_0000
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         v_in,
    input  wire [255:0] h_in,     // {a,b,c,d,e,f,g,h}, a in [255:224]
    input  wire [511:0] w_in,     // {W[t], W[t+1], ... W[t+15]}, W[t] in [511:480]
    output reg          v_out,
    output reg  [255:0] h_out,
    output reg  [511:0] w_out
);

    // ---- message schedule ------------------------------------------------
    wire [31:0] wt  = w_in[511:480];   // W[t]
    wire [31:0] w1  = w_in[479:448];   // W[t+1]
    wire [31:0] w9  = w_in[223:192];   // W[t+9]
    wire [31:0] w14 = w_in[63:32];     // W[t+14]

    function [31:0] rotr;
        input [31:0] x;
        input integer n;
        begin rotr = (x >> n) | (x << (32 - n)); end
    endfunction

    function [31:0] bsig0;  // sigma0
        input [31:0] x;
        begin bsig0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); end
    endfunction

    function [31:0] bsig1;  // sigma1
        input [31:0] x;
        begin bsig1 = rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); end
    endfunction

    function [31:0] ssig0;  // Sigma0
        input [31:0] x;
        begin ssig0 = rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); end
    endfunction

    function [31:0] ssig1;  // Sigma1
        input [31:0] x;
        begin ssig1 = rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); end
    endfunction

    wire [31:0] w16 = bsig1(w14) + w9 + bsig0(w1) + wt;

    // ---- working state ---------------------------------------------------
    wire [31:0] a = h_in[255:224];
    wire [31:0] b = h_in[223:192];
    wire [31:0] c = h_in[191:160];
    wire [31:0] d = h_in[159:128];
    wire [31:0] e = h_in[127:96];
    wire [31:0] f = h_in[95:64];
    wire [31:0] g = h_in[63:32];
    wire [31:0] h = h_in[31:0];

    wire [31:0] ch  = (e & f) ^ (~e & g);
    wire [31:0] maj = (a & b) ^ (a & c) ^ (b & c);

    wire [31:0] t1 = h + ssig1(e) + ch + K + wt;
    wire [31:0] t2 = ssig0(a) + maj;

    wire [255:0] h_next = {t1 + t2, a, b, c, d + t1, e, f, g};
    wire [511:0] w_next = {w_in[479:0], w16};

    always @(posedge clk) begin
        if (!rst_n) begin
            v_out <= 1'b0;
            // h_out/w_out are don't-care while v_out is low; leaving them
            // unreset keeps 768 flops per stage off the reset net.
        end else begin
            v_out <= v_in;
            h_out <= h_next;
            w_out <= w_next;
        end
    end

endmodule
