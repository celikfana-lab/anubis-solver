// tb_anubis_farm.v — three real challenges on four independent cores.
//
// Each core gets its own challenge and its own midstate, exactly as the
// 1024-core part does. Results must match the Python reference in
// tb/vec_jobs.vh: the first valid nonce (as a zero-padded decimal string,
// submitted packed as BCD) and the full digest.
`timescale 1ns/1ps
module tb_anubis_farm;

    localparam integer JOBW = 896;
    localparam integer RESW = 360;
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
        begin
            mkjob = {15'd0, iters, base, dig, off, diff, tail, mid, id};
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

    reg [31:0]  got_nonce  [0:3];
    reg [255:0] got_digest [0:3];
    reg         got_status [0:3];
    reg [31:0]  got_iters  [0:3];
    reg [31:0]  rid;
    integer     nr, cyc, i, errors;

    initial begin
        if ($test$plusargs("dump")) begin
            $dumpfile("build/tb_anubis_farm.vcd");
            $dumpvars(0, tb_anubis_farm);
        end

        errors = 0;
        nr = 0;
        for (i = 0; i < 4; i = i + 1) begin
            got_nonce[i]  = 32'd0;
            got_digest[i] = 256'd0;
            got_status[i] = 1'b0;
            got_iters[i]  = 32'd0;
        end

        repeat (3) @(posedge clk);
        rst_n = 1;

        push_job(mkjob(32'd0, JOB0_MID, JOB0_TAIL, JOB0_DIFF, JOB0_OFF, JOB0_DIG, 32'd0, JOB0_ITERS));
        push_job(mkjob(32'd1, JOB1_MID, JOB1_TAIL, JOB1_DIFF, JOB1_OFF, JOB1_DIG, 32'd0, JOB1_ITERS));
        push_job(mkjob(32'd2, JOB2_MID, JOB2_TAIL, JOB2_DIFF, JOB2_OFF, JOB2_DIG, 32'd0, JOB2_ITERS));
        // job 3: difficulty 8 nibbles with only 32 attempts -> must exhaust
        push_job(mkjob(32'd3, JOB0_MID, JOB0_TAIL, 7'd8, JOB0_OFF, JOB0_DIG, 32'd0, 32'd32));

        for (cyc = 0; cyc < 60000 && nr < 4; cyc = cyc + 1) begin
            @(negedge clk);
            if (!res_empty && !res_rd) begin
                rid = res_dout[31:0];
                got_nonce[rid]  = res_dout[63:32];
                got_digest[rid] = res_dout[319:64];
                got_iters[rid]  = res_dout[351:320];
                got_status[rid] = res_dout[358];
                res_rd = 1'b1;
                nr = nr + 1;
                $display("result job=%0d status=%0d nonce_bcd=%08h iters=%0d",
                         rid, res_dout[358], res_dout[63:32], res_dout[351:320]);
            end else begin
                res_rd = 1'b0;
            end
        end

        if (nr != 4) begin
            errors = errors + 1;
            $display("FAIL only %0d/4 results arrived", nr);
        end

        if (got_status[0] !== 1'b1 || got_nonce[0] !== JOB0_NONCE || got_digest[0] !== JOB0_DIGEST) begin
            errors = errors + 1;
            $display("FAIL job0 status=%0d nonce=%08h (want %08h) digest=%064h",
                     got_status[0], got_nonce[0], JOB0_NONCE, got_digest[0]);
        end else $display("ok   job0 nonce=%08h digest=%064h", got_nonce[0], got_digest[0]);

        if (got_status[1] !== 1'b1 || got_nonce[1] !== JOB1_NONCE || got_digest[1] !== JOB1_DIGEST) begin
            errors = errors + 1;
            $display("FAIL job1 status=%0d nonce=%08h (want %08h) digest=%064h",
                     got_status[1], got_nonce[1], JOB1_NONCE, got_digest[1]);
        end else $display("ok   job1 nonce=%08h digest=%064h", got_nonce[1], got_digest[1]);

        if (got_status[2] !== 1'b1 || got_nonce[2] !== JOB2_NONCE || got_digest[2] !== JOB2_DIGEST) begin
            errors = errors + 1;
            $display("FAIL job2 status=%0d nonce=%08h (want %08h) digest=%064h",
                     got_status[2], got_nonce[2], JOB2_NONCE, got_digest[2]);
        end else $display("ok   job2 nonce=%08h digest=%064h", got_nonce[2], got_digest[2]);

        // job 3 must report exhaustion, not a hit
        if (got_status[3] !== 1'b0) begin
            errors = errors + 1;
            $display("FAIL job3 status=%0d, wanted exhaustion", got_status[3]);
        end else $display("ok   job3 exhausted after %0d attempts", got_iters[3]);

        if (errors == 0) $display("PASS tb_anubis_farm");
        else             $display("FAIL tb_anubis_farm (%0d errors)", errors);
        $finish;
    end

endmodule
