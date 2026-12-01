`timescale 1ns/1ps
// tb_crowdsec.v — CrowdSec PoW scanner against the Node pow-worker reference.
//
// salt  = "deadbeefcafebabe0011223344556677"
// diff  = 12
// reference: nonce 20072 ("fhk"), digest 0003039c... (14 leading zeros)
module tb_crowdsec;
    reg clk = 0, rst_n = 0, start = 0;
    always #5 clk = ~clk;

    reg  [8*44-1:0] salt = 0;
    reg  [5:0]      salt_len = 0;
    reg  [5:0]      difficulty = 0;
    reg  [31:0]     nonce_start = 0;
    reg  [31:0]     max_tries = 0;
    wire            busy, done, found;
    wire [31:0]     found_nonce, hashes;
    wire [255:0]    found_digest;

    crowdsec_pow #(.MAX_SALT(44)) dut (
        .clk(clk), .rst_n(rst_n), .start(start),
        .salt(salt), .salt_len(salt_len), .difficulty(difficulty),
        .nonce_start(nonce_start), .max_tries(max_tries),
        .busy(busy), .done(done), .found(found),
        .found_nonce(found_nonce), .found_digest(found_digest),
        .hashes(hashes));

    integer k, guard;
    reg [7:0] s [0:31];

    initial begin
        s[0]="d"; s[1]="e"; s[2]="a"; s[3]="d";
        s[4]="b"; s[5]="e"; s[6]="e"; s[7]="f";
        s[8]="c"; s[9]="a"; s[10]="f"; s[11]="e";
        s[12]="b"; s[13]="a"; s[14]="b"; s[15]="e";
        s[16]="0"; s[17]="0"; s[18]="1"; s[19]="1";
        s[20]="2"; s[21]="2"; s[22]="3"; s[23]="3";
        s[24]="4"; s[25]="4"; s[26]="5"; s[27]="5";
        s[28]="6"; s[29]="6"; s[30]="7"; s[31]="7";
        for (k = 0; k < 32; k = k + 1)
            salt[8*k +: 8] = s[k];
    end

    initial begin
        repeat (4) @(negedge clk);
        rst_n = 1;
        salt_len   = 6'd32;
        difficulty = 6'd12;
        nonce_start = 32'd0;
        max_tries  = 32'd100000;
        repeat (2) @(negedge clk);
        start = 1;
        @(negedge clk);
        start = 0;

        guard = 0;
        while (!done && guard < 20000000) begin
            @(negedge clk);
            guard = guard + 1;
        end

        $display("done=%0d found=%0d nonce=%0d hashes=%0d lz=%0d",
                 done, found, found_nonce, hashes,
                 dut.lz_of(found_digest));
        $display("digest=%064x", found_digest);
        if (!done) $display("FAIL: timeout");
        else if (!found) $display("FAIL: no nonce found");
        else if (found_nonce !== 32'd20072) $display("FAIL: wrong nonce");
        else if (found_digest[255:128] !== 128'h0003039cf61c52de39921461b7f497b8)
            $display("FAIL: wrong digest");
        else if (dut.lz_of(found_digest) < 12)
            $display("FAIL: insufficient leading zeros");
        else
            $display("PASS: CrowdSec PoW nonce matches the JS worker");
        $finish;
    end
endmodule
