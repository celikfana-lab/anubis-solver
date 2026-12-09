/* iop_client.h - EE side of the IOP worker (see iop_sha256.h for the protocol).
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stdint.h>

#include "iop_sha256.h"

/* Load the embedded IRX and hook the result command. 0 on success, -1 when the
 * module could not be loaded (the solver then just runs on the EE). */
int iop_sha_init(void);

/* True when the module loaded. */
int iop_sha_ready(void);

/* Hand the IOP a nonce range. Non-blocking: the answer arrives later. */
void iop_sha_start(const uint8_t *raw, int len, int use_le, int bits,
                   uint32_t start, uint32_t count);

/* 1 and *out filled when a result arrived since the last call, else 0. */
int iop_sha_poll(iop_sha_res_t *out);

/* Why iop_sha_init() failed, for the boot notice. */
const char *iop_sha_error(void);
