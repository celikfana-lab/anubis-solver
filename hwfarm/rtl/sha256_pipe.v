// sha256_pipe.v — fully pipelined SHA-256 block compressor.
//
// Throughput: one 512-bit block per clock (latency 64 clocks).
// `in_midstate` is the chaining value entering this block, so blocks can be
// chained across invocations for messages longer than 64 bytes.
//
// The compression function is H_out = H_in + rounds(H_in, block); the input
// chaining value is added back at the output. HOLD_MID selects how:
//   HOLD_MID = 0  carry H_in down the pipeline (fully general, +256 flops/stage)
//   HOLD_MID = 1  reuse the live in_midstate (saves 16k flops/lane; the caller
//                 must keep in_midstate constant while in_valid is asserted,
//                 which is exactly what a PoW lane does for a whole challenge)
`timescale 1ns/1ps
module sha256_pipe #(
    parameter integer HOLD_MID = 0
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         in_valid,
    input  wire [255:0] in_midstate,
    input  wire [511:0] in_block,
    output wire         out_valid,
    output wire [255:0] out_digest
);

    // Round constants, selected by a constant index -> pure logic.
    function [31:0] sha256_k;
        input integer i;
        begin
            case (i)
                 0: sha256_k = 32'h428a2f98;  1: sha256_k = 32'h71374491;
                 2: sha256_k = 32'hb5c0fbcf;  3: sha256_k = 32'he9b5dba5;
                 4: sha256_k = 32'h3956c25b;  5: sha256_k = 32'h59f111f1;
                 6: sha256_k = 32'h923f82a4;  7: sha256_k = 32'hab1c5ed5;
                 8: sha256_k = 32'hd807aa98;  9: sha256_k = 32'h12835b01;
                10: sha256_k = 32'h243185be; 11: sha256_k = 32'h550c7dc3;
                12: sha256_k = 32'h72be5d74; 13: sha256_k = 32'h80deb1fe;
                14: sha256_k = 32'h9bdc06a7; 15: sha256_k = 32'hc19bf174;
                16: sha256_k = 32'he49b69c1; 17: sha256_k = 32'hefbe4786;
                18: sha256_k = 32'h0fc19dc6; 19: sha256_k = 32'h240ca1cc;
                20: sha256_k = 32'h2de92c6f; 21: sha256_k = 32'h4a7484aa;
                22: sha256_k = 32'h5cb0a9dc; 23: sha256_k = 32'h76f988da;
                24: sha256_k = 32'h983e5152; 25: sha256_k = 32'ha831c66d;
                26: sha256_k = 32'hb00327c8; 27: sha256_k = 32'hbf597fc7;
                28: sha256_k = 32'hc6e00bf3; 29: sha256_k = 32'hd5a79147;
                30: sha256_k = 32'h06ca6351; 31: sha256_k = 32'h14292967;
                32: sha256_k = 32'h27b70a85; 33: sha256_k = 32'h2e1b2138;
                34: sha256_k = 32'h4d2c6dfc; 35: sha256_k = 32'h53380d13;
                36: sha256_k = 32'h650a7354; 37: sha256_k = 32'h766a0abb;
                38: sha256_k = 32'h81c2c92e; 39: sha256_k = 32'h92722c85;
                40: sha256_k = 32'ha2bfe8a1; 41: sha256_k = 32'ha81a664b;
                42: sha256_k = 32'hc24b8b70; 43: sha256_k = 32'hc76c51a3;
                44: sha256_k = 32'hd192e819; 45: sha256_k = 32'hd6990624;
                46: sha256_k = 32'hf40e3585; 47: sha256_k = 32'h106aa070;
                48: sha256_k = 32'h19a4c116; 49: sha256_k = 32'h1e376c08;
                50: sha256_k = 32'h2748774c; 51: sha256_k = 32'h34b0bcb5;
                52: sha256_k = 32'h391c0cb3; 53: sha256_k = 32'h4ed8aa4a;
                54: sha256_k = 32'h5b9cca4f; 55: sha256_k = 32'h682e6ff3;
                56: sha256_k = 32'h748f82ee; 57: sha256_k = 32'h78a5636f;
                58: sha256_k = 32'h84c87814; 59: sha256_k = 32'h8cc70208;
                60: sha256_k = 32'h90befffa; 61: sha256_k = 32'ha4506ceb;
                62: sha256_k = 32'hbef9a3f7; 63: sha256_k = 32'hc67178f2;
                default: sha256_k = 32'h00000000;
            endcase
        end
    endfunction

    wire [255:0] h [0:64];
    wire [511:0] w [0:64];
    wire [64:0]  v;

    assign h[0] = in_midstate;
    assign w[0] = in_block;
    assign v[0] = in_valid;

    genvar i;
    generate
        for (i = 0; i < 64; i = i + 1) begin : g_round
            sha256_round #(.K(sha256_k(i))) u_round (
                .clk   (clk),
                .rst_n (rst_n),
                .v_in  (v[i]),
                .h_in  (h[i]),
                .w_in  (w[i]),
                .v_out (v[i+1]),
                .h_out (h[i+1]),
                .w_out (w[i+1])
            );
        end
    endgenerate

    assign out_valid = v[64];

    // SHA-256 adds the chaining value per 32-bit word (mod 2^32). A single
    // 256-bit add would carry across word boundaries and is wrong.
    wire [255:0] digest;
    genvar wi;

    generate
        if (HOLD_MID) begin : g_hold
            // Challenge midstate is constant for the whole search.
            for (wi = 0; wi < 8; wi = wi + 1) begin : g_w
                assign digest[32*wi +: 32] =
                    h[64][32*wi +: 32] + in_midstate[32*wi +: 32];
            end
        end else begin : g_carry
            // General chaining: delay the midstate by exactly the pipeline
            // latency (64 cycles), so it lines up with h[64].
            reg [255:0] midq [0:63];
            integer k;
            always @(posedge clk) begin
                midq[0] <= in_midstate;
                for (k = 1; k <= 63; k = k + 1) midq[k] <= midq[k-1];
            end
            for (wi = 0; wi < 8; wi = wi + 1) begin : g_w
                assign digest[32*wi +: 32] =
                    h[64][32*wi +: 32] + midq[63][32*wi +: 32];
            end
        end
    endgenerate

    assign out_digest = digest;

endmodule
