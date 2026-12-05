// hx_core.v — one HashX core: its own program store plus the interpreter that
// walks a nonce range.
//
// This is the "core" of hxfarm/: not a fixed datapath (HashX has no such thing)
// but a small machine —
//
//     hx_prog_ram (512 x 128b)  <- the router loads it, 8 instr/cycle
//            |
//            v
//     anubis_hashx_solve        PRF -> interpreter -> finalise -> leading zeros
//            |
//            v
//     done / hit / nonce / tag
//
// `anubis_hashx_solve` (beyond/rtl/hashx) leaves `done` asserted until the next
// start, so the router would see it twice. The latch here turns it into a
// one-shot: set on the rising edge, cleared by `ack`.
//
// The job parameters that the search reads *every* hash (ninstr, difficulty,
// max_tries) are registered on `start`, because the router reuses one parameter
// bus for all 512 cores and moves on to the next job while this one runs.

`timescale 1ns/1ps
module hx_core (
    input  wire          clk,
    input  wire          rst_n,

    // program load (router): one beat = eight instructions
    input  wire          ld_we,
    input  wire [5:0]    ld_addr,
    input  wire [1023:0] ld_data,
    input  wire [7:0]    ld_mask,

    // job parameters, shared by every core; sampled on start
    input  wire [255:0]  keys,
    input  wire [31:0]   ninstr,
    input  wire [7:0]    difficulty,
    input  wire [63:0]   nonce_start,
    input  wire [31:0]   max_tries,

    // control
    input  wire          start,
    input  wire          ack,

    // result
    output reg           done,        // one-shot, cleared by ack
    output wire          hit,
    output wire [63:0]   hit_nonce,
    output wire [255:0]  hit_tag,
    output wire [7:0]    hit_lz,
    output wire [31:0]   tries,
    output wire          busy
);
    // ---- program store ---------------------------------------------------
    wire [8:0]   fetch_addr;
    wire [127:0] fetch_data;

    hx_prog_ram u_ram (
        .clk     (clk),
        .ld_we   (ld_we),
        .ld_addr (ld_addr),
        .ld_data (ld_data),
        .ld_mask (ld_mask),
        .rd_addr (fetch_addr),
        .rd_data (fetch_data));

    // ---- job parameters, latched at start --------------------------------
    // All of them, including the keys: hashx_top re-samples `keys` on every
    // nonce, so a shared bus would hand it the *next* job's keys mid-search.
    reg [255:0] keys_r;
    reg [31:0]  ninstr_r, tries_max_r;
    reg [7:0]   diff_r;

    // ---- the search ------------------------------------------------------
    wire sol_done, sol_busy;
    reg  sol_done_d;

    anubis_hashx_solve #(.STRIDE(64'd1)) u_solve (
        .clk        (clk),
        .rst_n      (rst_n),
        .start      (start),
        .keys       (keys_r),
        .ninstr     (ninstr_r),
        .difficulty (diff_r),
        .nonce_start(nonce_start),
        .max_tries  (tries_max_r),
        .prog_addr  (fetch_addr),
        .prog_data  (fetch_data),
        .hit        (hit),
        .hit_nonce  (hit_nonce),
        .hit_tag    (hit_tag),
        .hit_lz     (hit_lz),
        .busy       (busy),
        .done       (sol_done),
        .tries      (tries));

    always @(posedge clk) begin
        if (!rst_n) begin
            keys_r      <= 256'd0;
            ninstr_r    <= 32'd0;
            tries_max_r <= 32'd0;
            diff_r      <= 8'd0;
            done        <= 1'b0;
            sol_done_d  <= 1'b0;
        end else begin
            if (start) begin
                keys_r      <= keys;
                ninstr_r    <= ninstr;
                tries_max_r <= max_tries;
                diff_r      <= difficulty;
            end

            sol_done_d <= sol_done;

            if (ack)                  done <= 1'b0;
            else if (sol_done & ~sol_done_d) done <= 1'b1;
        end
    end
endmodule
