// farm_defs.vh — shared job/result layouts.
//
// Included *inside* module bodies (no include guard on purpose: the
// declarations are module-scoped, so each module gets its own copy).
//
// Job descriptor (JOBW = 896 bits), little-endian field order:
//   [31:0]    job_id
//   [287:32]  midstate      chaining value entering the variable tail block
//   [799:288] tail          512-bit block, nonce field zeroed
//   [806:800] difficulty    required leading zero hex nibbles (0..64)
//   [812:807] nonce_off     byte offset of the nonce field inside tail
//   [816:813] nonce_digits  fixed decimal width (1..8)
//   [848:817] bcd_base      starting nonce, packed BCD
//   [880:849] max_iters     attempts per lane before giving up
//
// Result (RESW = 360 bits):
//   [31:0]    job_id
//   [63:32]   nonce         packed BCD (submit as the zero-padded decimal)
//   [319:64]  digest
//   [351:320] iters
//   [357:352] lane
//   [358]     status        1 = found, 0 = range exhausted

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
