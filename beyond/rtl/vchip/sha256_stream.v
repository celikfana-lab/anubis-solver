// sha256_stream.v — SHA-256 over (challenge || nonce), byte-at-a-time front end.
//
// The host writes an arbitrary challenge (0..256 bytes) and a 64-bit nonce
// through BAR0. This block feeds those bytes, plus the 0x80 pad and the
// big-endian bit length, through `sha256_core` and exposes the digest in the
// card's tag convention (byte k at [8k +: 8]).
//
// It is the "one hash" primitive a host test can compare against hashlib:
//
//     digest = SHA256(challenge || le64(nonce))
//
// One block takes 64 cycles in the core; the padding logic adds a handful of
// cycles per 4-byte word.  A 32-byte challenge therefore finishes in ~400
// cycles, which keeps the PCIe self-test interactive.
`timescale 1ns/1ps
module sha256_stream (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire [31:0] clen,          // challenge length in bytes (0..256)
    input  wire [63:0] nonce,         // appended little-endian
    output wire [5:0]  ch_addr,       // challenge RAM word index (combinational)
    input  wire [31:0] ch_rdata,      // challenge RAM word
    output reg  [255:0] tag,          // byte k at [8k +: 8]
    output reg         done,
    output reg         busy
);
    localparam [2:0] S_IDLE = 3'd0, S_ASM = 3'd2,
                     S_COMP = 3'd3, S_WAIT = 3'd4, S_TAG = 3'd5;

    localparam [255:0] IV = 256'h6a09e667_bb67ae85_3c6ef372_a54ff53a_510e527f_9b05688c_1f83d9ab_5be0cd19;

    reg [2:0]   st;
    reg [31:0]  clen_r;
    reg [63:0]  nonce_r;
    reg [31:0]  msg_len;      // clen + 8
    reg [2:0]   nblocks;      // 1..5
    reg [2:0]   b;
    reg [4:0]   w;
    reg [511:0] block;
    reg [255:0] mid;
    reg         core_start;
    wire [255:0] core_digest;
    wire         core_done, core_busy;

    wire [9:0] pos_base = {7'd0, b} * 10'd64 + {5'd0, w} * 10'd4;
    wire [9:0] padded_len = {7'd0, nblocks} * 10'd64;
    assign ch_addr = pos_base[7:2];

    // Byte at padded-message position `pos`: challenge then nonce then pad.
    function [7:0] msg_byte(input [9:0] pos, input [31:0] rdata,
                            input [31:0] clen_i, input [31:0] mlen_i,
                            input [63:0] nonce_i, input [2:0] nb_i);
        reg [63:0] lenbits;
        reg [9:0]  plen;
        begin
            lenbits = {55'd0, mlen_i} << 3;
            plen    = {7'd0, nb_i} * 10'd64;
            if (pos < clen_i[9:0])
                msg_byte = rdata >> (8 * pos[1:0]);
            else if (pos < mlen_i[9:0])
                msg_byte = nonce_i >> (8 * (pos - clen_i[9:0]));
            else if (pos == mlen_i[9:0])
                msg_byte = 8'h80;
            else if (pos >= plen - 10'd8)
                msg_byte = lenbits >> (8 * (plen - 10'd1 - pos));
            else
                msg_byte = 8'h00;
        end
    endfunction

    wire [31:0] asm_word = {msg_byte(pos_base,                    ch_rdata, clen_r, msg_len, nonce_r, nblocks),
                            msg_byte(pos_base + 10'd1, ch_rdata, clen_r, msg_len, nonce_r, nblocks),
                            msg_byte(pos_base + 10'd2, ch_rdata, clen_r, msg_len, nonce_r, nblocks),
                            msg_byte(pos_base + 10'd3, ch_rdata, clen_r, msg_len, nonce_r, nblocks)};

    sha256_core core (
        .clk(clk), .rst_n(rst_n), .start(core_start),
        .midstate(mid), .block(block),
        .digest(core_digest), .done(core_done), .busy(core_busy)
    );

    integer k;

    always @(posedge clk) begin
        if (!rst_n) begin
            st         <= S_IDLE;
            clen_r     <= 32'd0;
            nonce_r    <= 64'd0;
            msg_len    <= 32'd0;
            nblocks    <= 3'd1;
            b          <= 3'd0;
            w          <= 5'd0;
            block      <= 512'd0;
            mid        <= IV;
            core_start <= 1'b0;
            tag        <= 256'd0;
            done       <= 1'b0;
            busy       <= 1'b0;
        end else begin
            core_start <= 1'b0;
            done       <= 1'b0;

            case (st)
                S_IDLE: if (start) begin
                    clen_r  <= clen;
                    nonce_r <= nonce;
                    msg_len <= clen + 32'd8;
                    // ceil((clen + 8 + 1) / 64)
                    nblocks <= (clen + 32'd8 + 32'd9 + 32'd63) >> 6;
                    b       <= 3'd0;
                    w       <= 5'd0;
                    block   <= 512'd0;
                    mid     <= IV;
                    busy    <= 1'b1;
                    done    <= 1'b0;
                    tag     <= 256'd0;
                    st      <= S_ASM;
                end

                S_ASM: begin
                    block[511 - 32*w -: 32] <= asm_word;
                    if (w == 5'd15) begin
                        st <= S_COMP;
                    end else begin
                        w  <= w + 5'd1;
                        st <= S_ASM;
                    end
                end

                S_COMP: begin
                    core_start <= 1'b1;
                    st         <= S_WAIT;
                end

                S_WAIT: begin
                    if (core_done) begin
                        mid <= core_digest;
                        if (b + 3'd1 == nblocks) begin
                            st <= S_TAG;
                        end else begin
                            b     <= b + 3'd1;
                            w     <= 5'd0;
                            block <= 512'd0;
                            st    <= S_ASM;
                        end
                    end
                end

                S_TAG: begin
                    for (k = 0; k < 32; k = k + 1)
                        tag[8*k +: 8] <= mid[255 - 8*k -: 8];
                    busy <= 1'b0;
                    done <= 1'b1;
                    st   <= S_IDLE;
                end

                default: st <= S_IDLE;
            endcase
        end
    end
endmodule
