// hxfarm_defs.vh — the two stream layouts, in one place.
//
// Job descriptor (JOBW = 416 bits, 8 spare at the top):
//
//   [ 31:  0] job_id
//   [ 95: 32] nonce_base      first nonce the core tries
//   [127: 96] max_tries       attempts before the core reports "exhausted"
//   [135:128] difficulty      leading zero bits required
//   [151:136] ninstr          1..512 instructions in the program
//   [407:152] keys            k0 in [215:152], k3 in [407:344]
//
// Program beats (PROGW = 1024 bits, eight instructions per beat, one per bank):
//
//   instruction j of the beat in [128*j +: 128] = {op[31:0], dst[31:0],
//                                                   src[31:0], imm32}
//   which is exactly hashx_exec's port: op at the top, imm32 at the bottom.
//
// Result (RESW = 400 bits):
//
//   [ 31:  0] job_id
//   [ 95: 32] nonce           the nonce that hit (or the last one tried)
//   [351: 96] tag             32-byte digest, byte k at [8k +: 8]
//   [383:352] tries           attempts made
//   [391:384] lz              leading zero bits of the tag
//   [392:392] status          1 = hit, 0 = range exhausted
//
// The layouts are duplicated as slices in hxfarm.v and as byte offsets in
// tb/sim_hxfarm.cpp; keep all three in step.
