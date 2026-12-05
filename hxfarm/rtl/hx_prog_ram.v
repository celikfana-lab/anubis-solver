// hx_prog_ram.v — one HashX core's program store: 512 x 128 bits.
//
// The interpreter fetches one instruction per cycle (pc -> prog_addr), but a
// challenge's program arrives 8 KiB at a time. Eight banks of 64 words lets the
// router write eight instructions per cycle while the interpreter still reads
// one: the read address picks the bank with prog_addr[2:0] and the word with
// prog_addr[8:3], so bank b holds instruction addresses 8k+b.
//
// This is the piece that makes "512 cores" expensive: 8 KiB per core, 4 MiB for
// 512 of them. It is also the reason a HashX core cannot be a fixed datapath
// like the SHA-256 lane in hwfarm/ — the program differs per challenge.

`timescale 1ns/1ps
module hx_prog_ram (
    input  wire          clk,

    // router load port: eight instructions per beat
    input  wire          ld_we,
    input  wire [5:0]    ld_addr,      // beat index, 0..63
    input  wire [1023:0] ld_data,      // instruction j in [128*j +: 128]
    input  wire [7:0]    ld_mask,      // which of the eight words to write

    // interpreter fetch port
    input  wire [8:0]    rd_addr,
    output wire [127:0]  rd_data
);
    wire [1023:0] bank_data;

    genvar b;
    generate
        for (b = 0; b < 8; b = b + 1) begin : bank
            reg [127:0] mem [0:63];

            always @(posedge clk)
                if (ld_we && ld_mask[b]) mem[ld_addr] <= ld_data[128*b +: 128];

            assign bank_data[128*b +: 128] = mem[rd_addr[8:3]];
        end
    endgenerate

    assign rd_data = bank_data[128*rd_addr[2:0] +: 128];
endmodule
