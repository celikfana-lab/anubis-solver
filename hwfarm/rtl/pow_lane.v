// pow_lane.v — one pipelined nonce-search lane.
//
// Owns a packed-BCD decimal counter and a 64-deep shadow of the pipeline so an
// arriving digest is paired with the nonce that produced it. Feeds one
// candidate block per clock while active.
//
// The lane walks base + LANE_ID, base + LANE_ID + STRIDE, ... so LANES lanes
// cover a contiguous range with no overlap.
`timescale 1ns/1ps
module pow_lane #(
    parameter [31:0] STRIDE_BCD = 32'h0000_0001,  // packed BCD of the lane count
    parameter [31:0] LANE_BCD   = 32'h0000_0000   // packed BCD of this lane's id
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [255:0] midstate,
    input  wire [511:0] tail,          // nonce byte positions must be zero
    input  wire [6:0]   difficulty,    // leading zero nibbles
    input  wire [5:0]   nonce_off,     // byte offset of the nonce field
    input  wire [3:0]   nonce_digits,  // 1..8
    input  wire [31:0]  bcd_base,      // job nonce base, packed BCD
    input  wire [31:0]  max_iters,
    output wire         hit,
    output wire [31:0]  hit_nonce,
    output wire [255:0] hit_digest,
    output wire [31:0]  iters,
    output wire         done
);

    reg [31:0] bcd_nonce;
    reg [31:0] iters_r;
    reg        active;

    wire feed = active && (iters_r != max_iters);

    // ---- nonce counter ---------------------------------------------------
    wire [31:0] load_bcd, next_bcd;
    bcd_add #(.INC_BCD(LANE_BCD)) u_load (.a(bcd_base),  .y(load_bcd));
    bcd_add #(.INC_BCD(STRIDE_BCD)) u_step (.a(bcd_nonce), .y(next_bcd));

    // ---- ASCII rendering of the decimal nonce ----------------------------
    // ascii_d[k] is the character for decimal digit k (0 = least significant).
    wire [63:0] ascii_d;
    genvar di;
    generate
        for (di = 0; di < 8; di = di + 1) begin : g_asc
            assign ascii_d[8*di +: 8] = 8'h30 + {4'h0, bcd_nonce[4*di +: 4]};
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

    // Place the field at `nonce_off`. Byte 0 is the most significant byte of
    // the block, so the field starts left-aligned and walks right. The
    // template has those bytes zeroed, so an OR is a byte-granular insert.
    function [511:0] shr8;
        input [511:0] v;
        input [8:0]   n;
        begin shr8 = v >> (n * 8); end
    endfunction

    wire [511:0] fld     = {field, 448'd0};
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
            m_n[0] <= bcd_nonce;
            for (mi = 1; mi <= 63; mi = mi + 1) begin
                m_v[mi] <= m_v[mi-1];
                m_n[mi] <= m_n[mi-1];
            end
        end
    end

    // ---- hit test --------------------------------------------------------
    // difficulty counts hex nibbles, i.e. 4 zero bits each. The proof is a
    // run of zeros in the *most significant* nibbles of the digest.
    wire [9:0]   sh   = difficulty * 10'd4;          // 0..256
    wire [9:0]   nsh  = 10'd256 - sh;
    wire [256:0] one  = 257'd1 << nsh;
    wire [256:0] sel  = ~(one - 257'd1);             // top `sh` bits set
    wire         ok   = ((out_digest & sel[255:0]) == 256'd0);

    assign hit        = m_v[63] && ok;
    assign hit_nonce  = m_n[63];
    assign hit_digest = out_digest;
    assign iters      = iters_r;
    assign done       = (iters_r == max_iters);

    always @(posedge clk) begin
        if (!rst_n) begin
            bcd_nonce <= 32'd0;
            iters_r   <= 32'd0;
            active    <= 1'b0;
        end else begin
            if (start) begin
                bcd_nonce <= load_bcd;
                iters_r   <= 32'd0;
                active    <= 1'b1;
            end else if (feed) begin
                bcd_nonce <= next_bcd;
                iters_r   <= iters_r + 32'd1;
            end
            if (hit) active <= 1'b0;
        end
    end

endmodule
