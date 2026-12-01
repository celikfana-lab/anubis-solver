// crowdsec_pow.v — CrowdSec AppSec nonce scanner.
//
// The browser's pow-worker.js searches for the first base36 nonce n such that
//
//     SHA256(salt || base36(n))
//
// has `difficulty` leading zero bits.  The salt is ASCII (32 hex chars from
// the server), the nonce is at most 7 chars for a 32-bit search, so the whole
// message fits one 64-byte SHA-256 block.  That is the entire hot loop.
//
// This block formats the candidate into the block, hashes it with the same
// sha256_core used everywhere else, and compares the leading bits.  It is the
// hardware equivalent of solve() in pow-worker.js, one lane.
`timescale 1ns/1ps
module crowdsec_pow #(
    parameter integer MAX_SALT = 44
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [8*MAX_SALT-1:0] salt,   // byte k at [8k +: 8]
    input  wire [5:0]   salt_len,
    input  wire [5:0]   difficulty,
    input  wire [31:0]  nonce_start,
    input  wire [31:0]  max_tries,
    output reg          busy,
    output reg          done,
    output reg          found,
    output reg  [31:0]  found_nonce,
    output reg  [255:0] found_digest,
    output reg  [31:0]  hashes
);
    localparam [255:0] IV = 256'h6a09e667_bb67ae85_3c6ef372_a54ff53a_510e527f_9b05688c_1f83d9ab_5be0cd19;

    reg  [31:0] nonce;
    reg  [31:0] tries;
    reg  [5:0]  slen_r;
    reg  [5:0]  diff_r;
    reg  [31:0] max_r;

    // base36 digits of the current nonce, least-significant first
    reg  [5:0]  digit [0:10];
    reg  [3:0]  dlen;
    integer     j;
    reg  [63:0] v;

    always @(*) begin
        v    = {32'd0, nonce};
        dlen = 4'd1;
        for (j = 0; j < 11; j = j + 1) begin
            digit[j] = v % 64'd36;
            v        = v / 64'd36;
            if (v != 64'd0)
                dlen = j[3:0] + 4'd2;
        end
    end

    wire [65:0] digits;
    genvar gd;
    generate
        for (gd = 0; gd < 11; gd = gd + 1) begin : pack_digits
            assign digits[6*gd +: 6] = digit[gd];
        end
    endgenerate

    wire [31:0] msglen = {26'd0, slen_r} + {28'd0, dlen};
    wire [31:0] bitlen = msglen << 3;

    // One byte of the padded message: salt, base36 nonce, 0x80, zeros, length.
    function [7:0] msg_byte(input [9:0] pos, input [8*MAX_SALT-1:0] salt_i,
                            input [5:0] slen, input [65:0] digs,
                            input [3:0] dlen_i, input [31:0] bitlen_i);
        reg [3:0] idx;
        reg [5:0] code;
        begin
            if (pos < {4'd0, slen}) begin
                msg_byte = salt_i[8*pos +: 8];
            end else if (pos < {4'd0, slen} + {6'd0, dlen_i}) begin
                idx = dlen_i - 4'd1 - (pos[3:0] - slen[3:0]);
                code = digs[6*idx +: 6];
                msg_byte = (code < 6'd10) ? (8'd48 + code) : (8'd87 + code);
            end else if (pos == {4'd0, slen} + {6'd0, dlen_i}) begin
                msg_byte = 8'h80;
            end else if (pos >= 10'd60) begin
                msg_byte = bitlen_i >> (8 * (10'd63 - pos));
            end else begin
                msg_byte = 8'h00;
            end
        end
    endfunction

    reg [511:0] block_c;
    integer     wi;
    always @(*) begin
        for (wi = 0; wi < 16; wi = wi + 1)
            block_c[511 - 32*wi -: 32] = {
                msg_byte(4*wi + 0, salt, slen_r, digits, dlen, bitlen),
                msg_byte(4*wi + 1, salt, slen_r, digits, dlen, bitlen),
                msg_byte(4*wi + 2, salt, slen_r, digits, dlen, bitlen),
                msg_byte(4*wi + 3, salt, slen_r, digits, dlen, bitlen)
            };
    end

    reg         core_start;
    wire [255:0] core_digest;
    wire        core_done, core_busy;

    sha256_core core (
        .clk(clk), .rst_n(rst_n), .start(core_start),
        .midstate(IV), .block(block_c),
        .digest(core_digest), .done(core_done), .busy(core_busy)
    );

    function [7:0] lz_of(input [255:0] d);
        integer i;
        reg stop;
        begin
            lz_of = 8'd0;
            stop  = 1'b0;
            for (i = 0; i < 256; i = i + 1)
                if (!stop) begin
                    if (!d[255 - i]) lz_of = lz_of + 8'd1;
                    else             stop  = 1'b1;
                end
        end
    endfunction

    localparam [1:0] S_IDLE = 2'd0, S_RUN = 2'd1, S_CHK = 2'd2;
    reg [1:0] st;

    always @(posedge clk) begin
        if (!rst_n) begin
            st <= S_IDLE; busy <= 1'b0; done <= 1'b0; found <= 1'b0;
            found_nonce <= 32'd0; found_digest <= 256'd0; hashes <= 32'd0;
            core_start <= 1'b0; nonce <= 32'd0; tries <= 32'd0;
            slen_r <= 6'd0; diff_r <= 6'd0; max_r <= 32'd0;
        end else begin
            core_start <= 1'b0;
            case (st)
                S_IDLE: if (start) begin
                    slen_r <= salt_len;
                    diff_r <= difficulty;
                    max_r  <= (max_tries == 32'd0) ? 32'd1 : max_tries;
                    nonce  <= nonce_start;
                    tries  <= 32'd0;
                    hashes <= 32'd0;
                    busy   <= 1'b1;
                    done   <= 1'b0;
                    found  <= 1'b0;
                    found_nonce  <= 32'd0;
                    found_digest <= 256'd0;
                    core_start <= 1'b1;
                    st <= S_RUN;
                end
                S_RUN: begin
                    if (core_done)
                        st <= S_CHK;
                end
                S_CHK: begin
                    if (lz_of(core_digest) >= {2'd0, diff_r}) begin
                        found        <= 1'b1;
                        found_nonce  <= nonce;
                        found_digest <= core_digest;
                        hashes       <= tries + 32'd1;
                        done         <= 1'b1;
                        busy         <= 1'b0;
                        st           <= S_IDLE;
                    end else if (tries + 32'd1 >= max_r) begin
                        hashes <= tries + 32'd1;
                        done   <= 1'b1;
                        busy   <= 1'b0;
                        st     <= S_IDLE;
                    end else begin
                        nonce      <= nonce + 32'd1;
                        tries      <= tries + 32'd1;
                        core_start <= 1'b1;
                        st         <= S_RUN;
                    end
                end
                default: st <= S_IDLE;
            endcase
        end
    end
endmodule
