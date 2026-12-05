// hxfarm.v — 512 HashX cores, one challenge each, behind one router.
//
// HashX has no fixed datapath to replicate: a challenge *generates* a program of
// up to 512 instructions, and each core must own its own copy because each core
// is solving a different challenge. So this chip is 512 small interpreters, each
// with an 8 KiB program store, and one router that does the bookkeeping:
//
//   +------------------------------------------------------------------+
//   | router                                                           |
//   |  - pop a job descriptor from job_*                               |
//   |  - pick the lowest-numbered free core                            |
//   |  - stream the program into that core, 8 instructions per cycle   |
//   |  - pulse start, remember job_id                                  |
//   |  - when a core says done, push {job_id, nonce, tag, lz, tries}   |
//   |    on res_* and free the core                                    |
//   +------------------------------------------------------------------+
//
// Two streams feed it: `job_*` carries 416-bit descriptors, `prog_*` carries
// 1024-bit program beats (eight instructions, a 64-byte line). Jobs are
// dispatched in order, so the program beats for the job currently being loaded
// are always at the head of the program queue — no per-job buffering is needed.
//
// A core is *not* faster than an interpreter: 512 instructions, one per cycle,
// so ~571 cycles per hash (PRF + program + finalisation). Throughput is
// cores / 571 per cycle; there is nothing to pipeline inside a hash, because
// every instruction depends on the register file the previous one wrote.

`timescale 1ns/1ps
module hxfarm #(
    parameter integer N_CORES        = 512,
    parameter integer JOBFIFO_DEPTH  = 64,
    parameter integer PROGFIFO_DEPTH = 64,
    parameter integer RESFIFO_DEPTH  = 64,
    parameter integer JOBW           = 416,
    parameter integer PROGW          = 1024,
    parameter integer RESW           = 400
)(
    input  wire            clk,
    input  wire            rst_n,

    // challenge queue in
    input  wire            job_wr,
    input  wire [JOBW-1:0] job_din,
    output wire            job_full,

    // program beats in: eight instructions per beat, for the queued jobs in order
    input  wire            prog_wr,
    input  wire [PROGW-1:0] prog_din,
    output wire            prog_full,

    // result queue out
    input  wire            res_rd,
    output wire [RESW-1:0] res_dout,
    output wire            res_empty,

    // monitoring
    output wire [15:0]     cores_busy
);
    `include "hxfarm_defs.vh"

    localparam integer CW = (N_CORES <= 1) ? 1 : $clog2(N_CORES);

    // ---- queues ----------------------------------------------------------
    wire [JOBW-1:0]  job_head;
    wire             job_empty, job_pop;

    fifo_sync #(.WIDTH(JOBW), .DEPTH(JOBFIFO_DEPTH)) u_jobq (
        .clk(clk), .rst_n(rst_n), .wr_en(job_wr), .din(job_din),
        .rd_en(job_pop), .dout(job_head), .full(job_full), .empty(job_empty));

    wire [PROGW-1:0] prog_head;
    wire             prog_empty, prog_pop;

    fifo_sync #(.WIDTH(PROGW), .DEPTH(PROGFIFO_DEPTH)) u_progq (
        .clk(clk), .rst_n(rst_n), .wr_en(prog_wr), .din(prog_din),
        .rd_en(prog_pop), .dout(prog_head), .full(prog_full), .empty(prog_empty));

    wire [RESW-1:0]  res_din;
    wire             res_full, res_wr;

    fifo_sync #(.WIDTH(RESW), .DEPTH(RESFIFO_DEPTH)) u_resq (
        .clk(clk), .rst_n(rst_n), .wr_en(res_wr), .din(res_din),
        .rd_en(res_rd), .dout(res_dout), .full(res_full), .empty(res_empty));

    // ---- job descriptor fields (layout in hxfarm_defs.vh) ----------------
    wire [31:0]  j_id     = job_head[31:0];
    wire [63:0]  j_base   = job_head[95:32];
    wire [31:0]  j_tries  = job_head[127:96];
    wire [7:0]   j_diff   = job_head[135:128];
    wire [15:0]  j_ninstr = job_head[151:136];
    wire [255:0] j_keys   = job_head[407:152];

    wire [6:0]   nb    = (j_ninstr + 16'd7) >> 3;          // 1..64 beats
    wire [6:0]   nb_e  = (nb == 7'd0) ? 7'd1 : nb;         // a job is never empty
    wire [15:0]  rem   = j_ninstr - (({9'd0, nb_e} - 16'd1) << 3);
    wire [7:0]   lmask = (nb == 7'd0) ? 8'h00 : (8'hFF >> (8 - rem[3:0]));

    // Dispatch-time fields must be registered: popping the descriptor moves the
    // FIFO head, so job_head is no longer this job by the time a core starts.
    reg  [255:0] c_keys;
    reg  [15:0]  c_ninstr;
    reg  [7:0]   c_diff;
    reg  [63:0]  c_base;
    reg  [31:0]  c_tries;

    // ---- per-core wires --------------------------------------------------
    wire [N_CORES-1:0]      done_v, hit_v, busy_v;
    wire [N_CORES*64-1:0]   nonce_v;
    wire [N_CORES*256-1:0]  tag_v;
    wire [N_CORES*8-1:0]    lz_v;
    wire [N_CORES*32-1:0]   tries_v;

    reg  [N_CORES-1:0]      alloc, start_v, ack_v;
    reg  [31:0]             jid [0:N_CORES-1];

    reg  [CW-1:0]           cur;
    reg  [6:0]              beat, n_beats;
    reg  [7:0]              last_mask;
    reg  [1:0]              st;

    localparam [1:0] S_IDLE = 2'd0, S_LOAD = 2'd1;

    // ---- free-core pick (lowest index) -----------------------------------
    reg                 free_found;
    reg  [CW-1:0]       free_idx;
    integer             i;

    always @(*) begin
        free_found = 1'b0;
        free_idx   = {CW{1'b0}};
        for (i = N_CORES - 1; i >= 0; i = i - 1)
            if (!alloc[i]) begin
                free_idx   = i[CW-1:0];
                free_found = 1'b1;
            end
    end

    // ---- finished-core pick (lowest index) -------------------------------
    reg                 have_res;
    reg  [CW-1:0]       pick_res;

    always @(*) begin
        have_res = 1'b0;
        pick_res = {CW{1'b0}};
        for (i = N_CORES - 1; i >= 0; i = i - 1)
            if (done_v[i] && alloc[i]) begin
                pick_res = i[CW-1:0];
                have_res = 1'b1;
            end
    end

    // ---- router ----------------------------------------------------------
    wire load_now = (st == S_LOAD) && !prog_empty;
    wire will_dispatch = (st == S_IDLE) && !(have_res && !res_full) &&
                         !job_empty && free_found;

    assign job_pop  = will_dispatch;
    assign prog_pop = load_now;
    assign res_wr   = (st == S_IDLE) && have_res && !res_full;

    assign res_din  = {7'b0,
                       hit_v[pick_res],
                       lz_v[pick_res*8 +: 8],
                       tries_v[pick_res*32 +: 32],
                       tag_v[pick_res*256 +: 256],
                       nonce_v[pick_res*64 +: 64],
                       jid[pick_res]};

    // program write to the core currently being loaded
    wire ld_we = load_now;

    always @(posedge clk) begin
        if (!rst_n) begin
            st        <= S_IDLE;
            c_keys    <= 256'd0;
            c_ninstr  <= 16'd0;
            c_diff    <= 8'd0;
            c_base    <= 64'd0;
            c_tries   <= 32'd0;
            alloc     <= {N_CORES{1'b0}};
            start_v   <= {N_CORES{1'b0}};
            ack_v     <= {N_CORES{1'b0}};
            cur       <= {CW{1'b0}};
            beat      <= 7'd0;
            n_beats   <= 7'd0;
            last_mask <= 8'hFF;
        end else begin
            start_v <= {N_CORES{1'b0}};
            ack_v   <= {N_CORES{1'b0}};

            if (res_wr) begin
                ack_v[pick_res]   <= 1'b1;
                alloc[pick_res]   <= 1'b0;
            end

            case (st)
                S_IDLE: begin
                    if (will_dispatch) begin
                        cur                <= free_idx;
                        n_beats            <= nb_e;
                        last_mask          <= lmask;
                        beat               <= 7'd0;
                        jid[free_idx]      <= j_id;
                        c_keys             <= j_keys;
                        c_ninstr           <= j_ninstr;
                        c_diff             <= j_diff;
                        c_base             <= j_base;
                        c_tries            <= j_tries;
                        alloc[free_idx]    <= 1'b1;
                        st                 <= S_LOAD;
                    end
                end
                S_LOAD: begin
                    if (load_now) begin
                        if (beat + 7'd1 == n_beats) begin
                            start_v[cur] <= 1'b1;
                            st           <= S_IDLE;
                        end else begin
                            beat <= beat + 7'd1;
                        end
                    end
                end
                default: st <= S_IDLE;
            endcase
        end
    end

    // ---- the 512 cores ---------------------------------------------------
    genvar g;
    generate
        for (g = 0; g < N_CORES; g = g + 1) begin : core
            localparam [CW-1:0] GI = g;

            hx_core u_core (
                .clk         (clk),
                .rst_n       (rst_n),
                .ld_we       (ld_we && (cur == GI)),
                .ld_addr     (beat[5:0]),
                .ld_data     (prog_head),
                .ld_mask     (beat + 7'd1 == n_beats ? last_mask : 8'hFF),
                .keys        (c_keys),
                .ninstr      ({16'd0, c_ninstr}),
                .difficulty  (c_diff),
                .nonce_start (c_base),
                .max_tries   (c_tries),
                .start       (start_v[g]),
                .ack         (ack_v[g]),
                .done        (done_v[g]),
                .hit         (hit_v[g]),
                .hit_nonce   (nonce_v[g*64 +: 64]),
                .hit_tag     (tag_v[g*256 +: 256]),
                .hit_lz      (lz_v[g*8 +: 8]),
                .tries       (tries_v[g*32 +: 32]),
                .busy        (busy_v[g]));
        end
    endgenerate

    // ---- monitoring ------------------------------------------------------
    function [15:0] count_set(input [N_CORES-1:0] v);
        integer k;
        begin
            count_set = 16'd0;
            for (k = 0; k < N_CORES; k = k + 1)
                count_set = count_set + {15'd0, v[k]};
        end
    endfunction

    assign cores_busy = count_set(alloc);
endmodule
