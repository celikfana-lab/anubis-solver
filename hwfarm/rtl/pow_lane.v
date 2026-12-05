// pow_lane.v — one pipelined nonce-search lane with four protocol modes.
//
// Owns a packed-digit counter (decimal or base36) plus a binary counter for
// go-away, and a 64-deep shadow of the pipeline so an arriving digest is
// paired with the nonce that produced it. Feeds one candidate block per
// clock while active.
//
// The lane walks base + LANE_ID, base + LANE_ID + STRIDE, ... so LANES lanes
// cover a contiguous range with no overlap. For text modes the digits are
// zero-padded, which is legal for Anubis (raw nonce string hashed) and
// CrowdSec (server hashes the submitted string). mCaptcha uses the decimal
// path with a canonical band: the host starts at 10^(w-1), so the fixed-width
// rendering has no leading zero.
`timescale 1ns/1ps
module pow_lane #(
    parameter integer LANE_ID    = 0,
    parameter integer LANE_COUNT = 1
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [255:0] midstate,
    input  wire [511:0] tail,          // nonce byte positions must be zero
    input  wire [6:0]   difficulty,    // nibbles (Anubis) or bits (others)
    input  wire [5:0]   nonce_off,     // byte offset of the nonce field
    input  wire [3:0]   nonce_digits,  // 1..8
    input  wire [31:0]  bcd_base,      // job nonce base, mode's digit encoding
    input  wire [31:0]  max_iters,
    input  wire [1:0]   mode,          // MODE_* in farm_defs.vh
    input  wire [127:0] target,        // mCaptcha u128 target
    output wire         hit,
    output wire [31:0]  hit_nonce,
    output wire [255:0] hit_digest,
    output wire [31:0]  iters,
    output wire         done
);
    `include "farm_defs.vh"

    localparam [31:0] LANE_DEC   = to_bcd(LANE_ID);
    localparam [29:0] LANE_B36   = to_b36(LANE_ID);
    localparam [31:0] STRIDE_DEC = to_bcd(LANE_COUNT);
    localparam [29:0] STRIDE_B36 = to_b36(LANE_COUNT);
    localparam [31:0] LANE_BIN   = LANE_ID;
    localparam [31:0] STRIDE_BIN = LANE_COUNT;

    reg [31:0] dec_nonce;
    reg [29:0] b36_nonce;
    reg [31:0] bin_nonce;
    reg [31:0] iters_r;
    reg        active;

    wire feed      = active && (iters_r != max_iters);

    // ---- nonce counters --------------------------------------------------
    wire [31:0] dec_load, dec_next;
    wire [29:0] b36_load, b36_next;
    wire [31:0] bin_load = bcd_base + LANE_BIN;
    wire [31:0] bin_next = bin_nonce + STRIDE_BIN;

    bcd_add #(.INC_BCD(LANE_DEC), .DIGITS(8), .DIGIT_BITS(4), .RADIX(10))
        u_dec_load (.a(bcd_base), .y(dec_load));
    bcd_add #(.INC_BCD(LANE_B36), .DIGITS(5), .DIGIT_BITS(6), .RADIX(36))
        u_b36_load (.a(bcd_base[29:0]), .y(b36_load));
    bcd_add #(.INC_BCD(STRIDE_DEC), .DIGITS(8), .DIGIT_BITS(4), .RADIX(10))
        u_dec_step (.a(dec_nonce), .y(dec_next));
    bcd_add #(.INC_BCD(STRIDE_B36), .DIGITS(5), .DIGIT_BITS(6), .RADIX(36))
        u_b36_step (.a(b36_nonce), .y(b36_next));

    wire [31:0] cur_nonce  = (mode == MODE_GOAWAY) ? bin_nonce
                          : (mode == MODE_CROWDSEC) ? {2'b0, b36_nonce} : dec_nonce;

    // ---- ASCII rendering of the decimal or base36 nonce ------------------
    // ascii_d[k] is the character for digit k (0 = least significant).
    wire [63:0] ascii_d;
    genvar di;
    generate
        for (di = 0; di < 8; di = di + 1) begin : g_asc
            wire [3:0] d10 = dec_nonce[4*di +: 4];
            wire [5:0] d36 = (b36_nonce >> (6*di)) & 6'h3f;
            assign ascii_d[8*di +: 8] =
                (mode == MODE_CROWDSEC)
                    ? ((d36 < 6'd10) ? (8'h30 + {2'b0, d36})
                                     : (8'h61 + {2'b0, d36} - 8'd10))
                    : (8'h30 + {4'd0, d10});
        end
    endgenerate

    // field is the nonce text left-aligned at byte 0, most significant digit
    // first, exactly `nonce_digits` bytes long.
    reg [63:0] field;
    integer jj, idx;
    always @* begin
        field = 64'd0;
        for (jj = 0; jj < 8; jj = jj + 1) begin
            idx = nonce_digits - 1 - jj;
            if (idx < 0) idx = 0;
            // field's most significant byte is the first character of the
            // nonce text, matching the block's big-endian byte order
            if (jj < nonce_digits)
                field[8*(7-jj) +: 8] = ascii_d[8*idx +: 8];
        end
    end

    // ---- binary LE64 nonce for go-away -----------------------------------
    function [63:0] bswap64;
        input [63:0] v;
        begin
            bswap64 = {v[7:0],   v[15:8],  v[23:16], v[31:24],
                       v[39:32], v[47:40], v[55:48], v[63:56]};
        end
    endfunction

    wire [63:0] bin_field = bswap64({32'd0, bin_nonce});
    wire [63:0] cur_field = (mode == MODE_GOAWAY) ? bin_field : field;

    // Place the field at `nonce_off`. Byte 0 is the most significant byte of
    // the block, so the field starts left-aligned and walks right. The
    // template has those bytes zeroed, so an OR is a byte-granular insert.
    function [511:0] shr8;
        input [511:0] v;
        input [8:0]   n;
        begin shr8 = v >> (n * 8); end
    endfunction

    wire [511:0] fld     = {cur_field, 448'd0};
    wire [511:0] patched = tail | shr8(fld, {3'd0, nonce_off});

    // ---- hash pipeline ---------------------------------------------------
    wire         out_valid;
    wire [255:0] out_digest;

    sha256_pipe #(.HOLD_MID(1)) u_pipe (
        .clk         (clk),
        .rst_n       (rst_n),
        .in_valid    (feed),
        .in_midstate (midstate),
        .in_block    (patched),
        .out_valid   (out_valid),
        .out_digest  (out_digest)
    );

    // Shadow pipeline: carry the nonce that produced each digest.
    // Cleared on start so a previous job's in-flight blocks cannot leak in.
    // 64 stages, not 65: m_v[0] rises on the cycle after the feed, exactly
    // like the pipeline's v[1], and m_v[63] lands with h[64].
    reg [63:0] m_v;
    reg [31:0] m_n [0:63];
    integer mi;
    always @(posedge clk) begin
        if (!rst_n) begin
            m_v <= 64'd0;
        end else if (start) begin
            m_v <= 64'd0;
        end else begin
            m_v[0] <= feed;
            m_n[0] <= cur_nonce;
            for (mi = 1; mi <= 63; mi = mi + 1) begin
                m_v[mi] <= m_v[mi-1];
                m_n[mi] <= m_n[mi-1];
            end
        end
    end

    // ---- hit test --------------------------------------------------------
    // Anubis counts hex nibbles (4 zero bits each); CrowdSec and go-away
    // count bits; mCaptcha compares the top 128 bits against a u128 target.
    wire [9:0]   sh   = (mode == MODE_ANUBIS) ? (difficulty * 10'd4)
                                              : difficulty;
    wire [9:0]   nsh  = 10'd256 - sh;
    wire [256:0] one  = 257'd1 << nsh;
    wire [256:0] sel  = ~(one - 257'd1);             // top `sh` bits set
    wire         ok_mask   = ((out_digest & sel[255:0]) == 256'd0);
    wire         ok_target = (out_digest[255:128] >= target);
    wire         ok        = (mode == MODE_MCAPTCHA) ? ok_target : ok_mask;

    assign hit        = m_v[63] && ok;
    assign hit_nonce  = m_n[63];
    assign hit_digest = out_digest;
    assign iters      = iters_r;
    assign done       = (iters_r == max_iters);

    always @(posedge clk) begin
        if (!rst_n) begin
            dec_nonce <= 32'd0;
            b36_nonce <= 32'd0;
            bin_nonce <= 32'd0;
            iters_r   <= 32'd0;
            active    <= 1'b0;
        end else begin
            if (start) begin
                dec_nonce <= dec_load;
                b36_nonce <= b36_load;
                bin_nonce <= bin_load;
                iters_r   <= 32'd0;
                active    <= 1'b1;
            end else if (feed) begin
                dec_nonce <= dec_next;
                b36_nonce <= b36_next;
                bin_nonce <= bin_next;
                iters_r   <= iters_r + 32'd1;
            end
            if (hit) active <= 1'b0;
        end
    end

endmodule
