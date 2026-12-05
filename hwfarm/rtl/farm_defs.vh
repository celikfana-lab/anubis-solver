// farm_defs.vh — shared job/result layouts and digit helpers.
//
// Included *inside* module bodies (no include guard on purpose: the
// declarations are module-scoped, so each module gets its own copy).
//
// One core runs one job, and any core can run any of the four protocols:
//
//   MODE_ANUBIS     sha256(raw challenge || zero-padded decimal nonce),
//                   hit on `difficulty` leading zero hex nibbles
//   MODE_CROWDSEC   sha256(salt ascii || zero-padded base36 nonce),
//                   hit on `difficulty` leading zero bits
//   MODE_GOAWAY     sha256(challenge bytes || nonce_le64), hit on
//                   `difficulty` leading zero bits
//   MODE_MCAPTCHA   sha256(salt || u64_le(len) || string || canonical
//                   decimal band), hit when digest[0..16] as a big-endian
//                   u128 is >= `target`
//
// Job descriptor (JOBW = 1024 bits), little-endian field order:
//   [31:0]     job_id
//   [287:32]   midstate      chaining value entering the variable tail block
//   [799:288]  tail          512-bit block, nonce field zeroed
//   [806:800]  difficulty    nibbles (Anubis) or bits (CrowdSec/go-away)
//   [812:807]  nonce_off     byte offset of the nonce field inside tail
//   [816:813]  nonce_digits  fixed field width (1..8)
//   [848:817]  bcd_base      starting nonce, packed in the mode's radix
//                            (decimal 4-bit digits, base36 6-bit digits)
//   [880:849]  max_iters     attempts per lane before giving up
//   [882:881]  mode          0 Anubis, 1 CrowdSec, 2 go-away, 3 mCaptcha
//   [1010:883] target        mCaptcha u128 target, big-endian
//   [1023:1011] spare
//
// Result (RESW = 368 bits):
//   [31:0]    job_id
//   [63:32]   nonce         packed digit counter (text modes) or binary
//   [319:64]  digest
//   [351:320] iters
//   [357:352] lane
//   [358]     status        1 = found, 0 = range exhausted
//   [359]     spare
//   [361:360] mode          copied from the job
//   [367:362] spare

localparam [1:0] MODE_ANUBIS   = 2'd0;
localparam [1:0] MODE_CROWDSEC = 2'd1;
localparam [1:0] MODE_GOAWAY   = 2'd2;
localparam [1:0] MODE_MCAPTCHA = 2'd3;

// Binary constant -> 8 decimal digits packed as BCD nibbles.
function [31:0] to_bcd;
    input integer v;
    integer t;
    begin
        t = v;
        to_bcd = 32'h0000_0000;
        to_bcd[3:0]   = t % 10; t = t / 10;
        to_bcd[7:4]   = t % 10; t = t / 10;
        to_bcd[11:8]  = t % 10; t = t / 10;
        to_bcd[15:12] = t % 10; t = t / 10;
        to_bcd[19:16] = t % 10; t = t / 10;
        to_bcd[23:20] = t % 10; t = t / 10;
        to_bcd[27:24] = t % 10; t = t / 10;
        to_bcd[31:28] = t % 10;
    end
endfunction

// Binary constant -> 5 base36 digits packed in 6-bit fields (0..35).
// 36^5 - 1 = 60,466,175, which covers every difficulty the AppSec gate
// issues (18/20/22 bits) with room to spare.
function [29:0] to_b36;
    input integer v;
    integer t;
    begin
        t = v;
        to_b36 = 30'h0000_0000;
        to_b36[5:0]   = t % 36; t = t / 36;
        to_b36[11:6]  = t % 36; t = t / 36;
        to_b36[17:12] = t % 36; t = t / 36;
        to_b36[23:18] = t % 36; t = t / 36;
        to_b36[29:24] = t % 36;
    end
endfunction
