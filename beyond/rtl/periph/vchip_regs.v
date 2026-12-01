// vchip_regs.v — BAR0 for the virtual PCIe chip (AXI4-Lite slave).
//
// This is a superset of axil_regs.v.  The low 0x100 bytes are the original
// Anubis BAR0 contract (ID/CTRL/STATUS/NONCE/CHALLENGE/RESULT and the secret
// call).  Above it are the registers that turn the card into something a host
// can *program*:
//
//   0x000 R  ID              0xA0B15C01
//   0x004 RW CTRL            [0] start, [1] abort, [3:2] algo
//                            0 sha256, 1 hashx, 2 argon2id
//   0x008 R  STATUS          [0] busy, [1] done, [2] hit, [15:8] lz
//   0x00C RW NONCE_LO
//   0x010 RW NONCE_HI
//   0x014 RW CH_LEN          challenge length, bytes (0..256)
//   0x018 W  CH_DATA         word at CH_INDEX, index auto-increments
//   0x01C RW CH_INDEX
//   0x020 RW DIFFICULTY      required leading zero bits
//   0x024 R  HASHES          work done by the active engine
//   0x028 R  HIT_NONCE_LO
//   0x02C R  HIT_NONCE_HI
//   0x040 R  RESULT0..7      32-byte tag, byte k at 8*k
//
//   0x100 RW PGM_ADDR        HashX program dword index (0..2047)
//   0x104 W  PGM_DATA        program dword at PGM_ADDR, index auto-increments
//   0x108 RW PGM_NINSTR      instruction count (<=512)
//   0x10C RW KEYS[0..7]      four 64-bit keys, little-endian halves
//   0x12C RW HX_TRIES        nonces each HashX lane will try
//
//   0x060..0x0F3 R EASTER EGG (unchanged)
//   0x0FC R  EGG signature 0xDEED5EED
//
// The program window is a register pair, not a BAR window: the host writes
// 32 bits at a time and the chip assembles 128-bit instructions.  An 8 KiB
// HashX program is 2048 writes, about 2 ms of MMIO.
`timescale 1ns/1ps
module vchip_regs #(
    parameter [1:0] ALT_MODE = 2'd0
) (
    input  wire        clk,
    input  wire        rst_n,

    // AXI4-Lite slave
    input  wire [31:0] s_axil_awaddr,
    input  wire        s_axil_awvalid,
    output reg         s_axil_awready,
    input  wire [31:0] s_axil_wdata,
    input  wire [3:0]  s_axil_wstrb,
    input  wire        s_axil_wvalid,
    output reg         s_axil_wready,
    output reg  [1:0]  s_axil_bresp,
    output reg         s_axil_bvalid,
    input  wire        s_axil_bready,
    input  wire [31:0] s_axil_araddr,
    input  wire        s_axil_arvalid,
    output reg         s_axil_arready,
    output reg  [31:0] s_axil_rdata,
    output reg  [1:0]  s_axil_rresp,
    output reg         s_axil_rvalid,
    input  wire        s_axil_rready,

    // ---- job control ------------------------------------------------------
    output reg         start_pulse,
    output reg  [1:0]  algo,
    output wire [63:0] nonce,
    output reg  [31:0] challenge_len,
    output reg         challenge_we,
    output reg  [9:0]  challenge_addr,
    output reg  [31:0] challenge_wdata,
    output reg  [7:0]  difficulty,

    // ---- HashX program load ----------------------------------------------
    output reg         pgm_we,
    output reg  [8:0]  pgm_waddr,
    output reg  [127:0] pgm_wdata,
    output reg  [31:0] pgm_ninstr,
    output reg  [255:0] keys,
    output reg  [31:0] hx_tries,

    // ---- status -----------------------------------------------------------
    input  wire        busy,
    input  wire        done,
    input  wire        hit,
    input  wire [7:0]  lz,
    input  wire [255:0] tag,
    input  wire [31:0] hashes,
    input  wire [63:0] hit_nonce
);
    localparam [31:0] ID = 32'hA0B1_5C01;

    assign nonce = {nonce_hi, nonce_lo};

    reg [31:0] ctrl;
    reg [31:0] ch_index;
    reg [31:0] nonce_lo, nonce_hi;
    reg [31:0] pgm_addr;
    reg [127:0] pgm_stage;
    reg        aw_have;
    reg [31:0] aw_addr;
    reg        w_have;
    reg [31:0] w_data;
    reg        b_pending;

    wire [31:0] addr  = aw_have ? aw_addr : s_axil_awaddr;
    wire [8:0]  wword = addr[8:2];
    wire [8:0]  rword = s_axil_araddr[8:2];

    wire [31:0] tag_word = tag[s_axil_araddr[4:2] * 32 +: 32];
    wire        is_result = (s_axil_araddr >= 32'h40) && (s_axil_araddr < 32'h60);

    // ---- the secret call (unchanged) -------------------------------------
    wire [31:0] egg_rdata;
    wire        egg_hit;
    deepseek_egg #(.ALT_MODE(ALT_MODE)) u_egg (
        .clk   (clk),
        .rst_n (rst_n),
        .addr  (s_axil_araddr),
        .rdata (egg_rdata),
        .hit   (egg_hit)
    );

    reg [31:0] rdata;
    always @(*) begin
        if (egg_hit)
            rdata = egg_rdata;
        else case (rword)
            9'h00:   rdata = ID;
            9'h01:   rdata = ctrl;
            9'h02:   rdata = {16'd0, lz, 5'd0, hit, done, busy};
            9'h03:   rdata = nonce_lo;
            9'h04:   rdata = nonce_hi;
            9'h05:   rdata = challenge_len;
            9'h06:   rdata = 32'd0;
            9'h07:   rdata = ch_index;
            9'h08:   rdata = {24'd0, difficulty};
            9'h09:   rdata = hashes;
            9'h0A:   rdata = hit_nonce[31:0];
            9'h0B:   rdata = hit_nonce[63:32];
            9'h40:   rdata = pgm_addr;
            9'h41:   rdata = 32'd0;
            9'h42:   rdata = pgm_ninstr;
            9'h43:   rdata = keys[31:0];
            9'h44:   rdata = keys[63:32];
            9'h45:   rdata = keys[95:64];
            9'h46:   rdata = keys[127:96];
            9'h47:   rdata = keys[159:128];
            9'h48:   rdata = keys[191:160];
            9'h49:   rdata = keys[223:192];
            9'h4A:   rdata = keys[255:224];
            9'h4B:   rdata = hx_tries;
            default: rdata = 32'hDEAD_0000;
        endcase
    end

    // assemble a 128-bit instruction from four dword writes: {op,dst,src,imm}
    wire [127:0] stage_next =
        (pgm_addr[1:0] == 2'd0) ? {w_data, pgm_stage[95:0]} :
        (pgm_addr[1:0] == 2'd1) ? {pgm_stage[127:96], w_data, pgm_stage[63:0]} :
        (pgm_addr[1:0] == 2'd2) ? {pgm_stage[127:64], w_data, pgm_stage[31:0]} :
                                  {pgm_stage[127:32], w_data};

    always @(posedge clk) begin
        if (!rst_n) begin
            s_axil_awready <= 1'b0; s_axil_wready <= 1'b0;
            s_axil_bvalid <= 1'b0;  s_axil_bresp <= 2'b00;
            s_axil_arready <= 1'b0; s_axil_rvalid <= 1'b0;
            s_axil_rdata <= 32'd0;  s_axil_rresp <= 2'b00;
            aw_have <= 1'b0; w_have <= 1'b0; b_pending <= 1'b0;
            ctrl <= 32'd0; ch_index <= 32'd0;
            nonce_lo <= 32'd0; nonce_hi <= 32'd0; challenge_len <= 32'd0;
            start_pulse <= 1'b0; algo <= 2'd0;
            challenge_we <= 1'b0; challenge_addr <= 10'd0; challenge_wdata <= 32'd0;
            difficulty <= 8'd0;
            pgm_we <= 1'b0; pgm_waddr <= 9'd0; pgm_wdata <= 128'd0;
            pgm_ninstr <= 32'd0; keys <= 256'd0; hx_tries <= 32'd0;
            pgm_addr <= 32'd0; pgm_stage <= 128'd0;
        end else begin
            start_pulse  <= 1'b0;
            challenge_we <= 1'b0;
            pgm_we       <= 1'b0;

            s_axil_awready <= !aw_have && !b_pending;
            s_axil_wready  <= !w_have  && !b_pending;
            if (s_axil_awvalid && s_axil_awready) begin
                aw_have <= 1'b1; aw_addr <= s_axil_awaddr;
            end
            if (s_axil_wvalid && s_axil_wready) begin
                w_have <= 1'b1; w_data <= s_axil_wdata;
            end

            if (aw_have && w_have && !b_pending) begin
                aw_have <= 1'b0; w_have <= 1'b0;
                b_pending <= 1'b1; s_axil_bvalid <= 1'b1;
                case (wword)
                    9'h01: begin
                        ctrl <= w_data;
                        if (w_data[0]) start_pulse <= 1'b1;
                        algo <= w_data[3:2];
                    end
                    9'h03: nonce_lo  <= w_data;
                    9'h04: nonce_hi  <= w_data;
                    9'h05: challenge_len <= (w_data > 32'd256) ? 32'd256 : w_data;
                    9'h06: begin
                        challenge_we    <= 1'b1;
                        challenge_addr  <= ch_index[9:0];
                        challenge_wdata <= w_data;
                        ch_index        <= ch_index + 32'd1;
                    end
                    9'h07: ch_index <= w_data;
                    9'h08: difficulty <= w_data[7:0];
                    9'h40: pgm_addr <= w_data[10:0];
                    9'h41: begin
                        pgm_stage <= stage_next;
                        if (pgm_addr[1:0] == 2'd3) begin
                            pgm_we    <= 1'b1;
                            pgm_waddr <= pgm_addr[10:2];
                            pgm_wdata <= stage_next;
                        end
                        pgm_addr <= pgm_addr + 32'd1;
                    end
                    9'h42: pgm_ninstr <= (w_data > 32'd512) ? 32'd512 : w_data;
                    9'h43: keys[31:0]   <= w_data;
                    9'h44: keys[63:32]  <= w_data;
                    9'h45: keys[95:64]  <= w_data;
                    9'h46: keys[127:96] <= w_data;
                    9'h47: keys[159:128] <= w_data;
                    9'h48: keys[191:160] <= w_data;
                    9'h49: keys[223:192] <= w_data;
                    9'h4A: keys[255:224] <= w_data;
                    9'h4B: hx_tries <= w_data;
                    default: ;
                endcase
            end

            if (s_axil_bvalid && s_axil_bready) begin
                s_axil_bvalid <= 1'b0; b_pending <= 1'b0;
            end

            // ---- read channel ---------------------------------------------
            s_axil_arready <= !s_axil_rvalid;
            if (s_axil_arvalid && s_axil_arready) begin
                s_axil_rvalid <= 1'b1;
                s_axil_rresp  <= 2'b00;
                s_axil_rdata  <= is_result ? tag_word : rdata;
            end else if (s_axil_rvalid && s_axil_rready) begin
                s_axil_rvalid <= 1'b0;
            end
        end
    end
endmodule
