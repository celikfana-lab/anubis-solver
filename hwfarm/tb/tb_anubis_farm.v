// tb_anubis_farm.v — the four protocols on independent cores.
//
// Each core gets its own challenge and its own midstate, exactly as the
// 1024-core part does. Results must match the Python reference in
// tb/vec_jobs.vh:
//   JOB0-2  Anubis, zero-padded decimal, nibble rule
//   JOB3    Anubis exhaustion case
//   JOB4    CrowdSec, zero-padded base36, bit rule
//   JOB5    go-away, raw LE64 nonce, bit rule
//   JOB6    mCaptcha, canonical decimal band + u128 target
`timescale 1ns/1ps
module tb_anubis_farm;

    localparam integer JOBW = 1024;
    localparam integer RESW = 368;
    parameter integer N_CORES = 4;
    parameter integer LANES   = 2;

    `include "vec_jobs.vh"

    reg          clk = 0;
    reg          rst_n = 0;

    reg          job_wr = 0;
    reg  [JOBW-1:0] job_din;
    wire         job_full;

    reg          res_rd = 0;
    wire [RESW-1:0] res_dout;
    wire         res_empty;

    wire [15:0]  cores_busy;

    anubis_farm #(
        .N_CORES       (N_CORES),
        .LANES         (LANES),
        .JOBFIFO_DEPTH (8),
        .RESFIFO_DEPTH (8)
    ) dut (
        .clk        (clk),
        .rst_n      (rst_n),
        .job_wr     (job_wr),
        .job_din    (job_din),
        .job_full   (job_full),
        .res_rd     (res_rd),
        .res_dout   (res_dout),
        .res_empty  (res_empty),
        .cores_busy (cores_busy)
    );

    always #5 clk = ~clk;

    function [JOBW-1:0] mkjob;
        input [31:0]  id;
        input [255:0] mid;
        input [511:0] tail;
        input [6:0]   diff;
        input [5:0]   off;
        input [3:0]   dig;
        input [31:0]  base;
        input [31:0]  iters;
        input [1:0]   mode;
        input [127:0] target;
        begin
            mkjob = {13'd0, target, mode, iters, base, dig, off, diff,
                     tail, mid, id};
        end
    endfunction

    task automatic push_job(input [JOBW-1:0] j);
        begin
            while (job_full) @(negedge clk);
            @(negedge clk);
            job_din = j;
            job_wr  = 1'b1;
            @(negedge clk);
            job_wr  = 1'b0;
        end
    endtask

    localparam integer NJOBS = 7;

    reg [31:0]  got_nonce  [0:NJOBS-1];
    reg [255:0] got_digest [0:NJOBS-1];
    reg         got_status [0:NJOBS-1];
    reg [1:0]   got_mode   [0:NJOBS-1];
    reg [31:0]  got_iters  [0:NJOBS-1];
    reg [31:0]  exp_nonce  [0:NJOBS-1];
    reg [255:0] exp_digest [0:NJOBS-1];
    reg         exp_status [0:NJOBS-1];
    reg [1:0]   exp_mode   [0:NJOBS-1];
    reg [31:0]  rid;
    integer     nr, cyc, i, errors;

    initial begin
        if ($test$plusargs("dump")) begin
            $dumpfile("build/tb_anubis_farm.vcd");
            $dumpvars(0, tb_anubis_farm);
        end

        errors = 0;
        nr = 0;
        for (i = 0; i < NJOBS; i = i + 1) begin
            got_nonce[i]  = 32'd0;
            got_digest[i] = 256'd0;
            got_status[i] = 1'b0;
            got_mode[i]   = 2'd0;
            got_iters[i]  = 32'd0;
        end

        exp_nonce[0] = JOB0_NONCE; exp_digest[0] = JOB0_DIGEST;
        exp_status[0] = 1'b1; exp_mode[0] = JOB0_MODE;
        exp_nonce[1] = JOB1_NONCE; exp_digest[1] = JOB1_DIGEST;
        exp_status[1] = 1'b1; exp_mode[1] = JOB1_MODE;
        exp_nonce[2] = JOB2_NONCE; exp_digest[2] = JOB2_DIGEST;
        exp_status[2] = 1'b1; exp_mode[2] = JOB2_MODE;
        exp_nonce[3] = 32'd0; exp_digest[3] = 256'd0;
        exp_status[3] = 1'b0; exp_mode[3] = 2'd0;
        exp_nonce[4] = JOB4_NONCE; exp_digest[4] = JOB4_DIGEST;
        exp_status[4] = 1'b1; exp_mode[4] = JOB4_MODE;
        exp_nonce[5] = JOB5_NONCE; exp_digest[5] = JOB5_DIGEST;
        exp_status[5] = 1'b1; exp_mode[5] = JOB5_MODE;
        exp_nonce[6] = JOB6_NONCE; exp_digest[6] = JOB6_DIGEST;
        exp_status[6] = 1'b1; exp_mode[6] = JOB6_MODE;

        repeat (3) @(posedge clk);
        rst_n = 1;

        push_job(mkjob(32'd0, JOB0_MID, JOB0_TAIL, JOB0_DIFF, JOB0_OFF,
                       JOB0_DIG, JOB0_BASE, JOB0_ITERS, JOB0_MODE, JOB0_TARGET));
        push_job(mkjob(32'd1, JOB1_MID, JOB1_TAIL, JOB1_DIFF, JOB1_OFF,
                       JOB1_DIG, JOB1_BASE, JOB1_ITERS, JOB1_MODE, JOB1_TARGET));
        push_job(mkjob(32'd2, JOB2_MID, JOB2_TAIL, JOB2_DIFF, JOB2_OFF,
                       JOB2_DIG, JOB2_BASE, JOB2_ITERS, JOB2_MODE, JOB2_TARGET));
        // JOB3: difficulty 8 nibbles with only 32 attempts -> must exhaust
        push_job(mkjob(32'd3, JOB0_MID, JOB0_TAIL, 7'd8, JOB0_OFF,
                       JOB0_DIG, 32'd0, 32'd32, 2'd0, 128'd0));
        push_job(mkjob(32'd4, JOB4_MID, JOB4_TAIL, JOB4_DIFF, JOB4_OFF,
                       JOB4_DIG, JOB4_BASE, JOB4_ITERS, JOB4_MODE, JOB4_TARGET));
        push_job(mkjob(32'd5, JOB5_MID, JOB5_TAIL, JOB5_DIFF, JOB5_OFF,
                       JOB5_DIG, JOB5_BASE, JOB5_ITERS, JOB5_MODE, JOB5_TARGET));
        push_job(mkjob(32'd6, JOB6_MID, JOB6_TAIL, JOB6_DIFF, JOB6_OFF,
                       JOB6_DIG, JOB6_BASE, JOB6_ITERS, JOB6_MODE, JOB6_TARGET));

        for (cyc = 0; cyc < 60000 && nr < NJOBS; cyc = cyc + 1) begin
            @(negedge clk);
            if (!res_empty && !res_rd) begin
                rid = res_dout[31:0];
                got_nonce[rid]  = res_dout[63:32];
                got_digest[rid] = res_dout[319:64];
                got_iters[rid]  = res_dout[351:320];
                got_status[rid] = res_dout[358];
                got_mode[rid]   = res_dout[361:360];
                res_rd = 1'b1;
                nr = nr + 1;
                $display("result job=%0d mode=%0d status=%0d nonce=%08h iters=%0d",
                         rid, res_dout[361:360], res_dout[358],
                         res_dout[63:32], res_dout[351:320]);
            end else begin
                res_rd = 1'b0;
            end
        end

        if (nr != NJOBS) begin
            errors = errors + 1;
            $display("FAIL only %0d/%0d results arrived", nr, NJOBS);
        end

        for (i = 0; i < NJOBS; i = i + 1) begin
            if (exp_status[i] == 1'b1) begin
                if (got_status[i] !== 1'b1 || got_nonce[i] !== exp_nonce[i] ||
                    got_digest[i] !== exp_digest[i] || got_mode[i] !== exp_mode[i]) begin
                    errors = errors + 1;
                    $display("FAIL job%0d status=%0d mode=%0d nonce=%08h (want %08h) digest=%064h",
                             i, got_status[i], got_mode[i], got_nonce[i],
                             exp_nonce[i], got_digest[i]);
                end else
                    $display("ok   job%0d mode=%0d nonce=%08h digest=%064h",
                             i, got_mode[i], got_nonce[i], got_digest[i]);
            end else begin
                if (got_status[i] !== 1'b0 || got_mode[i] !== exp_mode[i]) begin
                    errors = errors + 1;
                    $display("FAIL job%0d status=%0d mode=%0d, wanted exhaustion mode %0d",
                             i, got_status[i], got_mode[i], exp_mode[i]);
                end else
                    $display("ok   job%0d exhausted after %0d attempts", i, got_iters[i]);
            end
        end

        if (errors == 0) $display("PASS tb_anubis_farm");
        else             $display("FAIL tb_anubis_farm (%0d errors)", errors);
        $finish;
    end

endmodule
