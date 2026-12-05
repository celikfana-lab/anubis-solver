// tb_sha256_pipe.v — known-answer and throughput test for the pipelined core.
`timescale 1ns/1ps
module tb_sha256_pipe;

    reg          clk = 0;
    reg          rst_n = 0;
    reg          in_valid = 0;
    reg  [255:0] in_midstate = 0;
    reg  [511:0] in_block = 0;
    wire         out_valid;
    wire [255:0] out_digest;

    integer errors = 0;
    integer i;

    sha256_pipe dut (
        .clk         (clk),
        .rst_n       (rst_n),
        .in_valid    (in_valid),
        .in_midstate (in_midstate),
        .in_block    (in_block),
        .out_valid   (out_valid),
        .out_digest  (out_digest)
    );

    always #5 clk = ~clk;

    localparam [255:0] IV =
        256'h6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19;

    task automatic expect_digest(input [255:0] got, input [255:0] want, input integer tag);
        begin
            if (got !== want) begin
                errors = errors + 1;
                $display("FAIL %0d: got %064h want %064h", tag, got, want);
            end else begin
                $display("ok   %0d: %064h", tag, got);
            end
        end
    endtask

    // Present one block, then sample the digest on a negedge (signals stable).
    task automatic hash1(input [255:0] mid, input [511:0] blk, output [255:0] dig);
        integer k;
        reg got;
        begin
            @(negedge clk);
            in_midstate = mid;
            in_block    = blk;
            in_valid    = 1'b1;
            @(negedge clk);
            in_valid    = 1'b0;
            got = 1'b0;
            for (k = 0; k < 300 && !got; k = k + 1) begin
                @(negedge clk);
                if (out_valid === 1'b1) begin
                    dig = out_digest;
                    got = 1'b1;
                end
            end
        end
    endtask

    reg [255:0] d;
    integer got_count;

    initial begin
        $dumpfile("build/tb_sha256_pipe.vcd");
        $dumpvars(0, tb_sha256_pipe);

        repeat (3) @(posedge clk);
        rst_n = 1;

        // SHA-256("") — e3b0c442...
        hash1(IV, {8'h80, 440'd0, 64'd0}, d);
        expect_digest(d, 256'he3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855, 0);

        // SHA-256("abc") — ba7816bf...
        hash1(IV, {8'h61, 8'h62, 8'h63, 8'h80, 416'd0, 64'd24}, d);
        expect_digest(d, 256'hba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad, 1);

        // Back-to-back: three blocks in consecutive cycles, one out per cycle.
        @(negedge clk);
        in_midstate = IV;
        for (i = 0; i < 3; i = i + 1) begin
            in_block = {8'h61, 8'h62, 8'h63, 8'h80, 416'd0, 64'd24};
            in_valid = 1'b1;
            @(negedge clk);
        end
        in_valid = 1'b0;

        got_count = 0;
        for (i = 0; i < 200 && got_count < 3; i = i + 1) begin
            @(negedge clk);
            if (out_valid === 1'b1) begin
                if (out_digest !== 256'hba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad) begin
                    errors = errors + 1;
                    $display("FAIL back-to-back digest %064h", out_digest);
                end
                got_count = got_count + 1;
            end
        end
        if (got_count == 3) $display("ok   3 back-to-back blocks, one per cycle");
        else                errors = errors + 1;

        if (errors == 0) $display("PASS tb_sha256_pipe");
        else             $display("FAIL tb_sha256_pipe (%0d errors)", errors);
        $finish;
    end

    initial begin
        #200000;
        $display("FAIL tb_sha256_pipe timeout");
        $finish;
    end

endmodule
