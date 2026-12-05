// solver_core.v — one independent Anubis challenge solver.
//
// Owns LANES pipelined lanes. One core = one challenge at a time, so a farm of
// N cores keeps N challenges in flight simultaneously. The core reports the
// first valid nonce, or that its nonce range was exhausted.
`timescale 1ns/1ps
module solver_core #(
    parameter integer LANES = 4,
    parameter integer JOBW  = 1024,
    parameter integer RESW  = 368
)(
    input  wire          clk,
    input  wire          rst_n,
    input  wire          start,
    input  wire [JOBW-1:0] job,
    input  wire          res_ready,
    output reg           res_valid,
    output wire [RESW-1:0] res,
    output reg           busy
);
    `include "farm_defs.vh"

    // ---- job fields ------------------------------------------------------
    wire [31:0]  job_id   = job[31:0];
    wire [255:0] midstate = job[287:32];
    wire [511:0] tail     = job[799:288];
    wire [6:0]   diff     = job[806:800];
    wire [5:0]   off      = job[812:807];
    wire [3:0]   digits   = job[816:813];
    wire [31:0]  bcd_base = job[848:817];
    wire [31:0]  max_it   = job[880:849];
    wire [1:0]   mode     = job[882:881];
    wire [127:0] target   = job[1010:883];

    // Latched copy so the lanes keep their context for the whole search.
    reg [255:0] l_mid;
    reg [511:0] l_tail;
    reg [6:0]   l_diff;
    reg [5:0]   l_off;
    reg [3:0]   l_dig;
    reg [31:0]  l_base, l_max;
    reg [1:0]   l_mode;
    reg [127:0] l_target;

    // During the start cycle the lanes must see the incoming job, not the
    // (still stale) latched copy.
    wire [255:0] cur_mid  = start ? midstate : l_mid;
    wire [511:0] cur_tail = start ? tail     : l_tail;
    wire [6:0]   cur_diff = start ? diff     : l_diff;
    wire [5:0]   cur_off  = start ? off      : l_off;
    wire [3:0]   cur_dig  = start ? digits   : l_dig;
    wire [31:0]  cur_base = start ? bcd_base : l_base;
    wire [31:0]  cur_max  = start ? max_it   : l_max;
    wire [1:0]   cur_mode = start ? mode     : l_mode;
    wire [127:0] cur_targ = start ? target   : l_target;

    // ---- lanes -----------------------------------------------------------
    wire [LANES-1:0]  hit_v, done_v;
    wire [31:0]       lane_nonce  [0:LANES-1];
    wire [255:0]      lane_digest [0:LANES-1];
    wire [31:0]       lane_iters  [0:LANES-1];

    genvar gi;
    generate
        for (gi = 0; gi < LANES; gi = gi + 1) begin : g_lane
            pow_lane #(
                .LANE_ID    (gi),
                .LANE_COUNT (LANES)
            ) u_lane (
                .clk          (clk),
                .rst_n        (rst_n),
                .start        (start),
                .midstate     (cur_mid),
                .tail         (cur_tail),
                .difficulty   (cur_diff),
                .nonce_off    (cur_off),
                .nonce_digits (cur_dig),
                .bcd_base     (cur_base),
                .max_iters    (cur_max),
                .mode         (cur_mode),
                .target       (cur_targ),
                .hit          (hit_v[gi]),
                .hit_nonce    (lane_nonce[gi]),
                .hit_digest   (lane_digest[gi]),
                .iters        (lane_iters[gi]),
                .done         (done_v[gi])
            );
        end
    endgenerate

    // Lowest-index lane wins when several hit in the same cycle. Nonces are
    // scanned in increasing order, so the lowest lane is the smallest nonce.
    reg [31:0]  sel_nonce;
    reg [255:0] sel_digest;
    reg [31:0]  sel_iters;
    reg [5:0]   sel_lane;
    integer si;
    always @* begin
        sel_nonce  = 32'd0;
        sel_digest = 256'd0;
        sel_iters  = 32'd0;
        sel_lane   = 6'd0;
        for (si = LANES - 1; si >= 0; si = si - 1) begin
            if (hit_v[si]) begin
                sel_nonce  = lane_nonce[si];
                sel_digest = lane_digest[si];
                sel_iters  = lane_iters[si];
                sel_lane   = si[5:0];
            end
        end
    end

    // ---- control ---------------------------------------------------------
    localparam [1:0] IDLE = 2'd0, RUN = 2'd1, DRAIN = 2'd2, REP = 2'd3;
    reg [1:0]  state;
    reg [5:0]  dcount;
    reg [31:0] r_job, r_nonce, r_iters;
    reg [255:0] r_digest;
    reg [5:0]  r_lane;
    reg        r_status;
    reg [1:0]  r_mode;

    // [367:362] spare, [361:360] mode, [359] spare, [358] status
    assign res = {6'd0, r_mode, 1'b0, r_status, r_lane, r_iters,
                  r_digest, r_nonce, r_job};

    always @(posedge clk) begin
        if (!rst_n) begin
            state     <= IDLE;
            res_valid <= 1'b0;
            busy      <= 1'b0;
            dcount    <= 6'd0;
            r_job     <= 32'd0;
            r_nonce   <= 32'd0;
            r_iters   <= 32'd0;
            r_digest  <= 256'd0;
            r_lane    <= 6'd0;
            r_status  <= 1'b0;
            r_mode    <= 2'd0;
        end else begin
            case (state)
                IDLE: begin
                    res_valid <= 1'b0;
                    if (start) begin
                        l_mid  <= midstate;
                        l_tail <= tail;
                        l_diff <= diff;
                        l_off  <= off;
                        l_dig  <= digits;
                        l_base <= bcd_base;
                        l_max  <= max_it;
                        l_mode <= mode;
                        l_target <= target;
                        r_job  <= job_id;
                        busy   <= 1'b1;
                        state  <= RUN;
                    end
                end

                RUN: begin
                    if (|hit_v) begin
                        r_nonce  <= sel_nonce;
                        r_digest <= sel_digest;
                        r_iters  <= sel_iters;
                        r_lane   <= sel_lane;
                        r_status <= 1'b1;
                        r_mode   <= cur_mode;
                        state    <= REP;
                    end else if (&done_v) begin
                        dcount <= 6'd0;
                        state  <= DRAIN;
                    end
                end

                // The last candidate was fed one cycle before `done_v`; give
                // the pipeline 64 cycles to flush before declaring defeat.
                DRAIN: begin
                    if (|hit_v) begin
                        r_nonce  <= sel_nonce;
                        r_digest <= sel_digest;
                        r_iters  <= sel_iters;
                        r_lane   <= sel_lane;
                        r_status <= 1'b1;
                        r_mode   <= cur_mode;
                        state    <= REP;
                    end else if (dcount == 6'd63) begin
                        r_nonce  <= 32'd0;
                        r_digest <= 256'd0;
                        r_iters  <= l_max;
                        r_lane   <= 6'd0;
                        r_status <= 1'b0;
                        r_mode   <= l_mode;
                        state    <= REP;
                    end else begin
                        dcount <= dcount + 6'd1;
                    end
                end

                REP: begin
                    res_valid <= 1'b1;
                    if (res_ready) begin
                        res_valid <= 1'b0;
                        busy      <= 1'b0;
                        state     <= IDLE;
                    end
                end

                default: state <= IDLE;
            endcase
        end
    end

endmodule
