`timescale 1ns/1ps
// tb_hxfarm.v — the farm, checked against the C HashX reference.
//
// Reads tb/vec_hxfarm.hex (tools/gen_vectors.c), pushes NJOBS challenges, then
// checks every result: status, nonce, leading-zero count and the full 32-byte
// tag. A job whose range has no solution must come back status=0 rather than
// with a plausible-looking nonce.
//
// The vectors were built by walking the same nonce sequence the hardware walks
// (base, base+1, ...) with the same leading-zero rule, so an "ok" here means
// the RTL agreed with src/hashx/hashx.c on the answer and the whole digest.
module tb_hxfarm;
    parameter integer N_CORES = 2;
    parameter integer NJOBS   = 3;

    localparam integer STRIDE  = 2062;   // words per case
    localparam integer MAXCASE = 512;

    reg clk = 0, rst_n = 0;
    always #5 clk = ~clk;

    reg          job_wr   = 0;
    reg  [415:0] job_din  = 0;
    wire         job_full;

    reg           prog_wr  = 0;
    reg  [1023:0] prog_din = 0;
    wire          prog_full;

    reg          res_rd = 0;
    wire [399:0] res_dout;
    wire         res_empty;
    wire [15:0]  cores_busy;

    hxfarm #(.N_CORES(N_CORES)) dut (
        .clk       (clk),
        .rst_n     (rst_n),
        .job_wr    (job_wr),
        .job_din   (job_din),
        .job_full  (job_full),
        .prog_wr   (prog_wr),
        .prog_din  (prog_din),
        .prog_full (prog_full),
        .res_rd    (res_rd),
        .res_dout  (res_dout),
        .res_empty (res_empty),
        .cores_busy(cores_busy));

    reg [63:0] mem [0:MAXCASE*STRIDE-1];
    initial $readmemh("tb/vec_hxfarm.hex", mem);

    integer    c, b, j, idx, base, nres, errs, guard;
    reg [255:0] keys_v, r_tag, expect_tag;
    reg [31:0]  ninstr, tries_max, r_id, r_tries;
    reg [63:0]  nbase, r_nonce, expect_nonce;
    reg [7:0]   diff, r_lz;
    reg [15:0]  ninstr16;
    reg [1023:0] beat;
    reg [127:0]  instr;
    reg          r_status, expect_hit;
    reg          seen [0:255];

    task fail;
        input [8*64-1:0] msg;
        begin
            $display("FAIL %0s", msg);
            errs = errs + 1;
        end
    endtask

    initial begin
        errs = 0; nres = 0; guard = 0;
        for (c = 0; c < 256; c = c + 1) seen[c] = 1'b0;

        repeat (3) @(negedge clk);
        rst_n = 1;
        @(negedge clk);

        // ---- push NJOBS challenges ------------------------------------
        for (c = 0; c < NJOBS; c = c + 1) begin
            base      = c * STRIDE;
            keys_v    = {mem[base+3], mem[base+2], mem[base+1], mem[base+0]};
            ninstr    = mem[base+4][31:0];
            nbase     = mem[base+5];
            diff      = mem[base+6][7:0];
            tries_max = mem[base+7][31:0];
            ninstr16  = ninstr[15:0];

            while (job_full) @(negedge clk);
            job_din = {8'b0, keys_v, ninstr16, diff, tries_max, nbase, c[31:0]};
            job_wr  = 1'b1;
            @(negedge clk);
            job_wr  = 1'b0;

            for (b = 0; b < (ninstr + 7) / 8; b = b + 1) begin
                beat = 1024'd0;
                for (j = 0; j < 8; j = j + 1) begin
                    idx = 8*b + j;
                    if (idx < ninstr) begin
                        instr = {mem[base+14+4*idx][31:0],
                                 mem[base+15+4*idx][31:0],
                                 mem[base+16+4*idx][31:0],
                                 mem[base+17+4*idx][31:0]};
                        beat[128*j +: 128] = instr;
                    end
                end

                while (prog_full) @(negedge clk);
                prog_din = beat;
                prog_wr  = 1'b1;
                @(negedge clk);
                prog_wr  = 1'b0;
            end
        end

        // ---- collect and check ---------------------------------------
        while (nres < NJOBS) begin
            @(negedge clk);
            guard = guard + 1;
            if (guard > 4000000) begin
                fail("timed out waiting for results");
                nres = NJOBS;
            end else if (!res_empty) begin
                r_id     = res_dout[31:0];
                r_nonce  = res_dout[95:32];
                r_tag    = res_dout[351:96];
                r_tries  = res_dout[383:352];
                r_lz     = res_dout[391:384];
                r_status = res_dout[392];
                res_rd   = 1'b1;

                base       = r_id * STRIDE;
                expect_hit = mem[base+8][0];
                expect_nonce = mem[base+9];
                expect_tag = {mem[base+13], mem[base+12],
                              mem[base+11], mem[base+10]};

                if (r_id >= NJOBS || seen[r_id]) begin
                    $display("FAIL result for unknown/duplicate job %0d", r_id);
                    errs = errs + 1;
                end else if (r_status !== expect_hit) begin
                    $display("FAIL job %0d: status %0d, wanted %0d (%0d tries)",
                             r_id, r_status, expect_hit, r_tries);
                    errs = errs + 1;
                end else if (r_status == 1'b1 &&
                             (r_nonce !== expect_nonce || r_tag !== expect_tag)) begin
                    $display("FAIL job %0d: nonce %016x tag %064x (wanted %016x %064x)",
                             r_id, r_nonce, r_tag, expect_nonce, expect_tag);
                    errs = errs + 1;
                end else if (r_status == 1'b1 && r_lz < mem[base+6][7:0]) begin
                    $display("FAIL job %0d: lz %0d below difficulty %0d",
                             r_id, r_lz, mem[base+6][7:0]);
                    errs = errs + 1;
                end else if (r_status == 1'b1) begin
                    seen[r_id] = 1'b1;
                    nres = nres + 1;
                    $display("ok   job %0d  nonce %016x  %0d tries  lz %0d",
                             r_id, r_nonce, r_tries, r_lz);
                end else begin
                    seen[r_id] = 1'b1;
                    nres = nres + 1;
                    $display("ok   job %0d  exhausted after %0d tries", r_id, r_tries);
                end
            end else begin
                res_rd = 1'b0;
            end
        end

        if (errs == 0)
            $display("PASS tb_hxfarm (%0d cores x %0d challenges)", N_CORES, NJOBS);
        else
            $display("FAIL tb_hxfarm: %0d error(s)", errs);

        $finish;
    end

    // bounded run: a hung router should not leave the simulator alive forever
    initial begin
        #2000000000;
        $display("FAIL tb_hxfarm: global timeout");
        $finish;
    end
endmodule
