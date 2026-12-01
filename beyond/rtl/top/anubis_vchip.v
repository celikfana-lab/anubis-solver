// anubis_vchip.v — the real RTL chip behind a virtual PCIe BAR.
//
// This top is the bridge between the verified datapaths and the host software
// in card/: one BAR0 register file drives all three Anubis machines, and a
// tag/status block makes each run observable the same way the QEMU stand-in
// was.  It is the design the Verilator vfio-user device (sim/vchip_main.cpp)
// instantiates, so a guest Linux driver reaches actual RTL through a normal
// PCI device.
//
// Algorithms (CTRL[3:2]):
//   0  sha256  : tag = SHA256(challenge || le64(nonce))          -- test path
//   1  hashx   : HashX program loaded through PGM_* / KEYS      -- "chip code"
//   2  argon2id: tag = Argon2id(password=challenge, salt=nonce) -- beyond's core
//
// DIFFICULTY is the leading-zero-bit target.  done/hit/lz are latched when the
// engine finishes; writing CTRL.start clears them and starts the next job.
`timescale 1ns/1ps
module anubis_vchip #(
    parameter integer M_COST   = 64,
    parameter integer NHX      = 4,
    parameter integer MAXI     = 512,
    parameter integer CLK_HZ   = 50_000_000,
    parameter integer BAUD     = 115_200,
    parameter [1:0]   ALT_MODE = 2'd0
) (
    input  wire        clk,
    input  wire        rst_n,

    // AXI4-Lite slave: the virtual PCIe BAR0
    input  wire [31:0] s_axil_awaddr,
    input  wire        s_axil_awvalid,
    output wire        s_axil_awready,
    input  wire [31:0] s_axil_wdata,
    input  wire [3:0]  s_axil_wstrb,
    input  wire        s_axil_wvalid,
    output wire        s_axil_wready,
    output wire [1:0]  s_axil_bresp,
    output wire        s_axil_bvalid,
    input  wire        s_axil_bready,
    input  wire [31:0] s_axil_araddr,
    input  wire        s_axil_arvalid,
    output wire        s_axil_arready,
    output wire [31:0] s_axil_rdata,
    output wire [1:0]  s_axil_rresp,
    output wire        s_axil_rvalid,
    input  wire        s_axil_rready,

    // console
    output wire        uart_tx,

    // observability
    output wire        busy,
    output wire        done,
    output wire        hit,
    output wire [7:0]  lz
);
    localparam [1:0] A_SHA = 2'd0, A_HX = 2'd1, A_A2 = 2'd2, A_CS = 2'd3;

    // ---- BAR0 -------------------------------------------------------------
    wire        start_pulse;
    wire [1:0]  algo;
    wire [63:0] nonce;
    wire [31:0] challenge_len;
    wire        challenge_we;
    wire [9:0]  challenge_addr;
    wire [31:0] challenge_wdata;
    wire [7:0]  difficulty;
    wire        pgm_we;
    wire [8:0]  pgm_waddr;
    wire [127:0] pgm_wdata;
    wire [31:0] pgm_ninstr;
    wire [255:0] keys;
    wire [31:0] hx_tries;

    // ---- challenge RAM (256 bytes) ---------------------------------------
    reg [31:0] ch_ram [0:63];
    always @(posedge clk)
        if (challenge_we)
            ch_ram[challenge_addr[5:0]] <= challenge_wdata;

    // ---- SHA-256: one hash over challenge || nonce -----------------------
    wire        sha_start = start_pulse && (algo == A_SHA);
    wire [5:0]  sha_ch_addr;
    wire [31:0] sha_ch_rdata = ch_ram[sha_ch_addr];
    wire [255:0] sha_tag;
    wire        sha_done, sha_busy;

    sha256_stream sha (
        .clk(clk), .rst_n(rst_n), .start(sha_start),
        .clen(challenge_len), .nonce(nonce),
        .ch_addr(sha_ch_addr), .ch_rdata(sha_ch_rdata),
        .tag(sha_tag), .done(sha_done), .busy(sha_busy));

    // ---- Argon2id ---------------------------------------------------------
    wire        a2_start = start_pulse && (algo == A_A2);
    wire [31:0] a2_paddr;
    wire [31:0] a2_pword = ch_ram[a2_paddr[7:2]];
    wire [7:0]  a2_pbyte = a2_pword >> (8 * a2_paddr[1:0]);
    wire [255:0] a2_tag;
    wire        a2_done, a2_busy;

    argon2_engine #(.M_COST(M_COST), .T_COST(32'd2), .TAGLEN(32'd32),
                    .VERSION(32'h13), .TYPE_ID(32'd2))
    a2 (
        .clk(clk), .rst_n(rst_n), .start(a2_start), .plen(challenge_len),
        .p_addr(a2_paddr), .p_byte(a2_pbyte), .salt(nonce),
        .tag_out(a2_tag), .done(a2_done), .busy(a2_busy));

    // ---- HashX pool: the program is the code the chip runs ---------------
    wire        hx_start = start_pulse && (algo == A_HX);
    wire        hx_hit, hx_busy, hx_all_done;
    wire [63:0] hx_hit_nonce;
    wire [255:0] hx_hit_tag;
    wire [7:0]  hx_hit_lz;
    wire [31:0] hx_hashes;

    hashx_pool #(.NLANE(NHX), .MAXI(MAXI)) hx (
        .clk(clk), .rst_n(rst_n),
        .prog_we(pgm_we), .prog_waddr(pgm_waddr), .prog_wdata(pgm_wdata),
        .start(hx_start), .keys(keys), .ninstr(pgm_ninstr),
        .difficulty(difficulty), .nonce_base(nonce), .tries_per_lane(hx_tries),
        .hit(hx_hit), .hit_nonce(hx_hit_nonce), .hit_tag(hx_hit_tag),
        .hit_lz(hx_hit_lz), .busy(hx_busy), .all_done(hx_all_done),
        .hashes_done(hx_hashes));

    // ---- CrowdSec PoW: salt || base36(nonce) ----------------------------
    wire [351:0] cs_salt;
    genvar gs;
    generate
        for (gs = 0; gs < 44; gs = gs + 1) begin : cs_salt_bytes
            assign cs_salt[8*gs +: 8] = ch_ram[gs/4] >> (8 * (gs % 4));
        end
    endgenerate

    wire        cs_start = start_pulse && (algo == A_CS);
    wire [5:0]  cs_slen  = (challenge_len > 32'd44) ? 6'd44 : challenge_len[5:0];
    wire        cs_busy, cs_done, cs_found;
    wire [31:0] cs_nonce, cs_hashes;
    wire [255:0] cs_digest;

    crowdsec_pow #(.MAX_SALT(44)) cs (
        .clk(clk), .rst_n(rst_n), .start(cs_start),
        .salt(cs_salt), .salt_len(cs_slen), .difficulty(difficulty),
        .nonce_start(nonce[31:0]), .max_tries(hx_tries),
        .busy(cs_busy), .done(cs_done), .found(cs_found),
        .found_nonce(cs_nonce), .found_digest(cs_digest),
        .hashes(cs_hashes));

    // sha256_core digest is big-endian; tags are byte k at [8k +: 8].
    wire [255:0] cs_tag;
    genvar gt;
    generate
        for (gt = 0; gt < 32; gt = gt + 1) begin : cs_tag_bytes
            assign cs_tag[8*gt +: 8] = cs_digest[255 - 8*gt -: 8];
        end
    endgenerate

    // ---- leading zero bits, MSB of byte 0 first --------------------------
    function [7:0] lz_of(input [255:0] t);
        integer a, b;
        reg     stop;
        begin
            lz_of = 8'd0;
            stop  = 1'b0;
            for (a = 0; a < 32; a = a + 1)
                for (b = 7; b >= 0; b = b - 1)
                    if (!stop) begin
                        if (!t[8*a + b]) lz_of = lz_of + 8'd1;
                        else             stop  = 1'b1;
                    end
        end
    endfunction

    // ---- result latch -----------------------------------------------------
    reg [255:0] tag_r;
    reg [1:0]   algo_r;
    reg [31:0]  diff_r, hashes_r;
    reg [63:0]  nonce_r, hit_nonce_r;
    reg         busy_r, done_r, hit_r;
    reg [7:0]   lz_r;
    reg         hit_pulse;

    task finish_job(input [255:0] t, input [31:0] hs, input [63:0] hn);
        begin
            tag_r       <= t;
            lz_r        <= lz_of(t);
            hashes_r    <= hs;
            hit_nonce_r <= hn;
            hit_r       <= (lz_of(t) >= diff_r);
            hit_pulse   <= (lz_of(t) >= diff_r);
            done_r      <= 1'b1;
            busy_r      <= 1'b0;
        end
    endtask

    always @(posedge clk) begin
        if (!rst_n) begin
            tag_r <= 256'd0; algo_r <= 2'd0; diff_r <= 32'd0;
            hashes_r <= 32'd0; nonce_r <= 64'd0; hit_nonce_r <= 64'd0;
            busy_r <= 1'b0; done_r <= 1'b0; hit_r <= 1'b0; lz_r <= 8'd0;
            hit_pulse <= 1'b0;
        end else begin
            hit_pulse <= 1'b0;

            if (start_pulse) begin
                nonce_r   <= nonce;
                diff_r    <= {24'd0, difficulty};
                algo_r    <= algo;
                tag_r     <= 256'd0;
                lz_r      <= 8'd0;
                hashes_r  <= 32'd0;
                hit_nonce_r <= 64'd0;
                hit_r     <= 1'b0;
                done_r    <= 1'b0;
                busy_r    <= 1'b1;
            end else if (busy_r) begin
                case (algo_r)
                    A_SHA: if (sha_done)
                        finish_job(sha_tag, 32'd1, nonce_r);
                    A_A2:  if (a2_done)
                        finish_job(a2_tag, 32'd1, nonce_r);
                    A_CS: if (cs_done) begin
                        if (cs_found)
                            finish_job(cs_tag, cs_hashes, {32'd0, cs_nonce});
                        else begin
                            tag_r       <= 256'd0;
                            lz_r        <= 8'd0;
                            hashes_r    <= cs_hashes;
                            hit_nonce_r <= 64'd0;
                            hit_r       <= 1'b0;
                            hit_pulse   <= 1'b0;
                            done_r      <= 1'b1;
                            busy_r      <= 1'b0;
                        end
                    end
                    A_HX: begin
                        if (hx_hit)
                            finish_job(hx_hit_tag, hx_hashes, hx_hit_nonce);
                        else if (hx_all_done) begin
                            /* search exhausted without a hit: do not let a
                             * zero tag be mistaken for 256 leading zeros */
                            tag_r       <= 256'd0;
                            lz_r        <= 8'd0;
                            hashes_r    <= hx_hashes;
                            hit_nonce_r <= 64'd0;
                            hit_r       <= 1'b0;
                            hit_pulse   <= 1'b0;
                            done_r      <= 1'b1;
                            busy_r      <= 1'b0;
                        end
                    end
                    default: ;
                endcase
            end
        end
    end

    assign busy = busy_r;
    assign done = done_r;
    assign hit  = hit_r;
    assign lz   = lz_r;

    // ---- BAR0 + console ---------------------------------------------------
    vchip_regs #(.ALT_MODE(ALT_MODE)) regs (
        .clk(clk), .rst_n(rst_n),
        .s_axil_awaddr(s_axil_awaddr), .s_axil_awvalid(s_axil_awvalid),
        .s_axil_awready(s_axil_awready),
        .s_axil_wdata(s_axil_wdata), .s_axil_wstrb(s_axil_wstrb),
        .s_axil_wvalid(s_axil_wvalid), .s_axil_wready(s_axil_wready),
        .s_axil_bresp(s_axil_bresp), .s_axil_bvalid(s_axil_bvalid),
        .s_axil_bready(s_axil_bready),
        .s_axil_araddr(s_axil_araddr), .s_axil_arvalid(s_axil_arvalid),
        .s_axil_arready(s_axil_arready),
        .s_axil_rdata(s_axil_rdata), .s_axil_rresp(s_axil_rresp),
        .s_axil_rvalid(s_axil_rvalid), .s_axil_rready(s_axil_rready),
        .start_pulse(start_pulse), .algo(algo), .nonce(nonce),
        .challenge_len(challenge_len), .challenge_we(challenge_we),
        .challenge_addr(challenge_addr), .challenge_wdata(challenge_wdata),
        .difficulty(difficulty),
        .pgm_we(pgm_we), .pgm_waddr(pgm_waddr), .pgm_wdata(pgm_wdata),
        .pgm_ninstr(pgm_ninstr), .keys(keys), .hx_tries(hx_tries),
        .busy(busy_r), .done(done_r), .hit(hit_r), .lz(lz_r),
        .tag(tag_r), .hashes(hashes_r), .hit_nonce(hit_nonce_r));

    uart_log #(.CLK_HZ(CLK_HZ), .BAUD(BAUD)) console (
        .clk(clk), .rst_n(rst_n),
        .ev_start(start_pulse), .ev_hit(hit_pulse),
        .nonce(nonce_r), .lz(lz_r), .tx(uart_tx));
endmodule
