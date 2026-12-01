/* anubis_chip.h — small userspace API for the Anubis card.
 *
 * The driver exposes /dev/anubis_pci; this wraps the ioctls so a host program
 * can submit SHA-256 / Argon2id jobs and load HashX programs without knowing
 * the BAR0 layout.
 */
#ifndef ANUBIS_CHIP_H
#define ANUBIS_CHIP_H

#include <stdint.h>
#include "anubis_pci.h"

struct anubis_chip {
    int fd;
};

int  anubis_open(struct anubis_chip *c, const char *path);
void anubis_close(struct anubis_chip *c);

int anubis_id(struct anubis_chip *c, uint32_t *id);
int anubis_run(struct anubis_chip *c, const struct anubis_job *job,
               struct anubis_result *res);
int anubis_load_program(struct anubis_chip *c,
                        const struct anubis_program *prog);
int anubis_reg_read(struct anubis_chip *c, uint32_t off, uint32_t *val);
int anubis_reg_write(struct anubis_chip *c, uint32_t off, uint32_t val);

static inline int anubis_hit(const struct anubis_result *r)
{
    return !!(r->status & ANUBIS_STATUS_HIT);
}
static inline unsigned anubis_lz(const struct anubis_result *r)
{
    return (r->status >> ANUBIS_STATUS_LZ_SHIFT) & ANUBIS_STATUS_LZ_MASK;
}

#endif
