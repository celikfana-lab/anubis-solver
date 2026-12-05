// anubis_farm.v — N independent Anubis solvers fed by a job queue.
//
// With N_CORES = 1024 every core holds its own challenge, so the chip is
// working on 1024 different Anubis challenges at the same instant. Jobs are
// consumed from `job_*` (AXI4-Stream style) and results leave on `res_*`.
`timescale 1ns/1ps
module anubis_farm #(
    parameter integer N_CORES       = 1024,
    parameter integer LANES         = 4,
    parameter integer JOBFIFO_DEPTH = 64,
    parameter integer RESFIFO_DEPTH = 64,
    parameter integer JOBW          = 1024,
    parameter integer RESW          = 368
)(
    input  wire            clk,
    input  wire            rst_n,

    // challenge queue in
    input  wire            job_wr,
    input  wire [JOBW-1:0] job_din,
    output wire            job_full,

    // result queue out
    input  wire            res_rd,
    output wire [RESW-1:0] res_dout,
    output wire            res_empty,

    // monitoring
    output wire [15:0]     cores_busy
);
    `include "farm_defs.vh"

    // ---- job queue -------------------------------------------------------
    wire [JOBW-1:0] job_head;
    wire            job_empty, job_pop;

    fifo_sync #(.WIDTH(JOBW), .DEPTH(JOBFIFO_DEPTH)) u_jobq (
        .clk   (clk),
        .rst_n (rst_n),
        .wr_en (job_wr),
        .din   (job_din),
        .rd_en (job_pop),
        .dout  (job_head),
        .full  (job_full),
        .empty (job_empty)
    );

    // ---- cores -----------------------------------------------------------
    wire [N_CORES-1:0] busy;
    wire [N_CORES-1:0] start_v;
    wire [N_CORES-1:0] res_valid_v;
    wire [N_CORES-1:0] res_ready_v;
    wire [RESW-1:0]    res_data [0:N_CORES-1];

    genvar gi;
    generate
        for (gi = 0; gi < N_CORES; gi = gi + 1) begin : g_core
            solver_core #(.LANES(LANES), .JOBW(JOBW), .RESW(RESW)) u_core (
                .clk       (clk),
                .rst_n     (rst_n),
                .start     (start_v[gi]),
                .job       (job_head),
                .res_ready (res_ready_v[gi]),
                .res_valid (res_valid_v[gi]),
                .res       (res_data[gi]),
                .busy      (busy[gi])
            );
        end
    endgenerate

    // ---- dispatch: lowest free core takes the head of the queue ----------
    reg [N_CORES-1:0] grant;
    reg               gfound;
    integer gi2;
    always @* begin
        grant  = {N_CORES{1'b0}};
        gfound = 1'b0;
        for (gi2 = 0; gi2 < N_CORES; gi2 = gi2 + 1) begin
            if (!busy[gi2] && !gfound) begin
                grant[gi2] = 1'b1;
                gfound     = 1'b1;
            end
        end
    end

    wire job_avail = !job_empty;
    assign start_v  = grant & {N_CORES{job_avail}};
    assign job_pop  = |start_v;

    // ---- result collection: lowest reporting core wins -------------------
    reg [N_CORES-1:0] rgrant;
    reg               rfound;
    integer gi3;
    always @* begin
        rgrant = {N_CORES{1'b0}};
        rfound = 1'b0;
        for (gi3 = 0; gi3 < N_CORES; gi3 = gi3 + 1) begin
            if (res_valid_v[gi3] && !rfound) begin
                rgrant[gi3] = 1'b1;
                rfound      = 1'b1;
            end
        end
    end

    wire [RESW-1:0] res_sel;
    reg [RESW-1:0]  res_mux;
    integer gi4;
    always @* begin
        res_mux = {RESW{1'b0}};
        for (gi4 = 0; gi4 < N_CORES; gi4 = gi4 + 1)
            if (rgrant[gi4]) res_mux = res_data[gi4];
    end
    assign res_sel = res_mux;

    wire res_full;
    wire res_push = rfound && !res_full;

    genvar gj;
    generate
        for (gj = 0; gj < N_CORES; gj = gj + 1) begin : g_ack
            assign res_ready_v[gj] = res_push && rgrant[gj];
        end
    endgenerate

    fifo_sync #(.WIDTH(RESW), .DEPTH(RESFIFO_DEPTH)) u_resq (
        .clk   (clk),
        .rst_n (rst_n),
        .wr_en (res_push),
        .din   (res_sel),
        .rd_en (res_rd),
        .dout  (res_dout),
        .full  (res_full),
        .empty (res_empty)
    );

    // ---- busy counter ----------------------------------------------------
    integer gi5;
    reg [15:0] bcount;
    always @* begin
        bcount = 16'd0;
        for (gi5 = 0; gi5 < N_CORES; gi5 = gi5 + 1)
            bcount = bcount + {15'd0, busy[gi5]};
    end
    assign cores_busy = bcount;

endmodule
