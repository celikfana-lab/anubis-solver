`timescale 1ns/1ps
// tb_vchip.v — drive the virtual PCIe chip's BAR0 like a host would.
//
//   +TEST=sha   default: SHA256("hello anubis" || le64(nonce))
//   +TEST=hashx : load the first test program and run one HashX hash
module tb_vchip;
    reg clk = 0, rst_n = 0;
    always #5 clk = ~clk;

    reg  [31:0] awaddr = 0; reg awvalid = 0; wire awready;
    reg  [31:0] wdata = 0;  reg wvalid = 0;  wire wready;
    wire [1:0]  bresp;      wire bvalid;     reg bready = 0;
    reg  [31:0] araddr = 0; reg arvalid = 0; wire arready;
    wire [31:0] rdata;      wire [1:0] rresp; wire rvalid; reg rready = 0;
    wire        uart_tx;

    reg          chk_start = 0;
    wire [8:0]   chk_addr;
    wire [127:0] chk_data = dut.hx.prog[chk_addr];
    wire [255:0] chk_tag;
    wire         chk_done, chk_busy;
    hashx_top chk (.clk(clk), .rst_n(rst_n), .start(chk_start),
                   .keys(dut.keys), .nonce(64'd0), .ninstr(32'd512),
                   .prog_addr(chk_addr), .prog_data(chk_data),
                   .tag(chk_tag), .done(chk_done), .busy(chk_busy));

    anubis_vchip #(.M_COST(64), .NHX(1)) dut (
        .clk(clk), .rst_n(rst_n),
        .s_axil_awaddr(awaddr), .s_axil_awvalid(awvalid),
        .s_axil_awready(awready),
        .s_axil_wdata(wdata), .s_axil_wstrb(4'hF), .s_axil_wvalid(wvalid),
        .s_axil_wready(wready),
        .s_axil_bresp(bresp), .s_axil_bvalid(bvalid), .s_axil_bready(bready),
        .s_axil_araddr(araddr), .s_axil_arvalid(arvalid),
        .s_axil_arready(arready),
        .s_axil_rdata(rdata), .s_axil_rresp(rresp), .s_axil_rvalid(rvalid),
        .s_axil_rready(rready),
        .uart_tx(uart_tx));

    task write_reg(input [31:0] a, input [31:0] d);
        begin
            @(negedge clk);
            awaddr = a; awvalid = 1; wdata = d; wvalid = 1; bready = 1;
            @(negedge clk);
            awvalid = 0; wvalid = 0;
            while (!bvalid) @(negedge clk);
            @(negedge clk);
            bready = 0;
        end
    endtask

    reg [31:0] rd;
    task read_reg(input [31:0] a, output [31:0] d);
        begin
            @(negedge clk);
            araddr = a; arvalid = 1; rready = 1;
            @(negedge clk);
            arvalid = 0;
            while (!rvalid) @(negedge clk);
            d = rdata;
            @(negedge clk);
            rready = 0;
        end
    endtask

    task start_job(input [1:0] alg, input [31:0] len, input [7:0] diff);
        begin
            write_reg(32'h014, len);
            write_reg(32'h008 + 32'h18, diff);   // 0x020 DIFFICULTY
            write_reg(32'h004, ({30'd0, alg} << 2) | 32'd1);
        end
    endtask

    task wait_done;
        reg [31:0] s;
        integer t;
        begin
            s = 0;
            for (t = 0; t < 2000000 && !(s & 2); t = t + 1)
                read_reg(32'h008, s);
            if (!(s & 2)) begin
                $display("FAIL: timeout, status=%08x", s);
                $finish;
            end
        end
    endtask


    reg [63:0] hxv [0:10289];
    integer i;
    reg [31:0] tagw [0:7];
    reg [31:0] status;

    initial begin
        repeat (4) @(negedge clk);
        rst_n = 1;
        repeat (4) @(negedge clk);

        read_reg(32'h000, status);
        $display("ID=%08x", status);
        if (status !== 32'hA0B15C01) $display("FAIL: bad ID");

        if ($test$plusargs("argon2")) begin
            write_reg(32'h01C, 0);
            write_reg(32'h018, 32'h73736170); // "pass"
            write_reg(32'h018, 32'h64726f77); // "word"
            write_reg(32'h00C, 1);
            write_reg(32'h010, 0);
            start_job(2'd2, 32'd8, 8'd0);
            wait_done;
            for (i = 0; i < 8; i = i + 1) read_reg(32'h40 + 4*i, tagw[i]);
            $write("ARGON2 TAG ");
            for (i = 0; i < 8; i = i + 1)
                $write("%02x%02x%02x%02x",
                       tagw[i][7:0], tagw[i][15:8], tagw[i][23:16], tagw[i][31:24]);
            $write("\nEXPECT     4840377d7116bcd5917146b6adada7a195f6c84b3e52856a50f7b1bf25629669\n");
            if (tagw[0] === 32'h7d374048 && tagw[7] === 32'h69966225)
                $display("PASS: argon2id on the chip matches the reference");
            else
                $display("FAIL: argon2 tag mismatch");
        end else if ($test$plusargs("hashx")) begin
            $readmemh("vectors/hx_vectors.hex", hxv);
            write_reg(32'h100, 0);
            for (i = 0; i < 2048; i = i + 1)
                write_reg(32'h104, hxv[6 + i][31:0]);
            write_reg(32'h108, 512);
            for (i = 0; i < 4; i = i + 1) begin
                write_reg(32'h10C + 8*i, hxv[i][31:0]);
                write_reg(32'h110 + 8*i, hxv[i][63:32]);
            end
            write_reg(32'h12C, 1);        // one try per lane
            write_reg(32'h00C, 0);
            write_reg(32'h010, 0);
            start_job(2'd1, 32'd0, 8'd0);
            wait_done;
            @(negedge clk); chk_start = 1;
            @(negedge clk); chk_start = 0;
            i = 0; while (!chk_done && i < 3000) begin @(negedge clk); i = i + 1; end
            if ($test$plusargs("dbg"))
                $display("REF   TAG %064x done=%b busy=%b i=%0d",
                         chk_tag, chk_done, chk_busy, i);
            for (i = 0; i < 8; i = i + 1) read_reg(32'h40 + 4*i, tagw[i]);
            if ($test$plusargs("dbg")) begin
                $display("POOLTAG=%064x LANETAG=%064x TOP_TAG=%064x HN=%0d HASHES=%0d",
                         dut.hx.hit_tag, dut.hx.lane[0].u_lane.hit_tag, dut.tag_r,
                         dut.hx_hit_nonce, dut.hx_hashes);
                $display("KEYS=%064x NINSTR=%0d NONCE=%0d TRIES=%0d",
                         dut.keys, dut.regs.pgm_ninstr, dut.regs.nonce, dut.regs.hx_tries);
                $display("PROG0=%032x PROG1=%032x PROG511=%032x",
                         dut.hx.prog[0], dut.hx.prog[1], dut.hx.prog[511]);
            end
            $write("HASHX TAG ");
            for (i = 0; i < 8; i = i + 1)
                $write("%02x%02x%02x%02x",
                       tagw[i][7:0], tagw[i][15:8], tagw[i][23:16], tagw[i][31:24]);
            $write("\nEXPECT     ");
            for (i = 0; i < 4; i = i + 1)
                $write("%016x", hxv[2054+i]);
            $write("\n");
            if ({tagw[1],tagw[0]} !== hxv[2054] ||
                {tagw[3],tagw[2]} !== hxv[2055] ||
                {tagw[5],tagw[4]} !== hxv[2056] ||
                {tagw[7],tagw[6]} !== hxv[2057])
                $display("FAIL: hashx tag mismatch");
            else
                $display("PASS: hashx program ran on the chip");
        end else begin
            // SHA256("hello anubis" || le64(0x0123456789abcdef))
            write_reg(32'h01C, 0);
            write_reg(32'h018, 32'h6c6c6568); // "hell"
            write_reg(32'h018, 32'h6e61206f); // "o an"
            write_reg(32'h018, 32'h73696275);  // "ubis"
            write_reg(32'h00C, 32'h89ABCDEF);
            write_reg(32'h010, 32'h01234567);
            start_job(2'd0, 32'd12, 8'd0);
            wait_done;
            for (i = 0; i < 8; i = i + 1) read_reg(32'h40 + 4*i, tagw[i]);
            $write("SHA TAG ");
            for (i = 0; i < 8; i = i + 1)
                $write("%02x%02x%02x%02x",
                       tagw[i][7:0], tagw[i][15:8], tagw[i][23:16], tagw[i][31:24]);
            $write("\nEXPECT  2793cb961005ddab986fb8cc103078be7e6ef02acd26623c1a9b601fd0962c44\n");
            if (tagw[0] === 32'h96cb9327 && tagw[7] === 32'h442c96d0)
                $display("PASS: sha256 on the chip matches hashlib");
            else
                $display("FAIL: sha256 tag mismatch");
        end
        $finish;
    end

    initial begin
        #200000000;
        $display("FAIL: global timeout");
        $finish;
    end
endmodule
