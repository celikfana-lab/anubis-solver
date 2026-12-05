// tb_bcd.v — decimal counter behaviour (carries must ripple in base 10).
`timescale 1ns/1ps
module tb_bcd;

    integer errors = 0;

    reg  [31:0] a;
    wire [31:0] y1, y2, y9;

    bcd_add #(.INC_BCD(32'h0000_0001)) u1 (.a(a), .y(y1));
    bcd_add #(.INC_BCD(32'h0000_0002)) u2 (.a(a), .y(y2));
    bcd_add #(.INC_BCD(32'h0000_0009)) u9 (.a(a), .y(y9));

    task automatic chk(input [31:0] got, input [31:0] want, input [255:0] tag);
        begin
            if (got !== want) begin
                errors = errors + 1;
                $display("FAIL %0d: got %08h want %08h", tag, got, want);
            end else begin
                $display("ok   %0d: %08h", tag, got);
            end
        end
    endtask

    initial begin
        #1;
        // packed BCD: 0x0000_0009 + 1 = 0x0000_0010
        a = 32'h0000_0009;  #1; chk(y1, 32'h0000_0010, 0);
        // 0x0000_0099 + 2 = 0x0000_0101
        a = 32'h0000_0099;  #1; chk(y2, 32'h0000_0101, 1);
        // 0x0000_0999 + 9 = 0x0000_1008
        a = 32'h0000_0999;  #1; chk(y9, 32'h0000_1008, 2);
        // 0x0009_9999 + 9 = 0x0010_0008
        a = 32'h0009_9999;  #1; chk(y9, 32'h0010_0008, 3);
        // 0x9999_9999 + 1 = 0x0000_0000 (mod 10^8)
        a = 32'h9999_9999;  #1; chk(y1, 32'h0000_0000, 4);
        // no carry: 0x1234_5000 + 1
        a = 32'h1234_5000;  #1; chk(y1, 32'h1234_5001, 5);
        // lane stride (+2) across a digit boundary: 19 + 2 = 21
        a = 32'h0000_0019;  #1; chk(y2, 32'h0000_0021, 6);

        if (errors == 0) $display("PASS tb_bcd");
        else             $display("FAIL tb_bcd (%0d errors)", errors);
        $finish;
    end

endmodule
