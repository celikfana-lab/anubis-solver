// SPDX-License-Identifier: MIT
#include "anubis_chip.h"

#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <errno.h>

int anubis_open(struct anubis_chip *c, const char *path)
{
    c->fd = open(path ? path : "/dev/anubis_pci", O_RDWR);
    return c->fd < 0 ? -errno : 0;
}

void anubis_close(struct anubis_chip *c)
{
    if (c->fd >= 0)
        close(c->fd);
    c->fd = -1;
}

int anubis_id(struct anubis_chip *c, uint32_t *id)
{
    if (ioctl(c->fd, ANUBIS_IOC_GET_ID, id) < 0)
        return -errno;
    return 0;
}

int anubis_run(struct anubis_chip *c, const struct anubis_job *job,
               struct anubis_result *res)
{
    /* The driver returns the result in the same buffer the job came from. */
    unsigned char buf[sizeof(struct anubis_job)];
    memset(buf, 0, sizeof(buf));
    memcpy(buf, job, sizeof(*job));
    if (ioctl(c->fd, ANUBIS_IOC_RUN, buf) < 0)
        return -errno;
    memcpy(res, buf, sizeof(*res));
    return 0;
}

int anubis_load_program(struct anubis_chip *c,
                        const struct anubis_program *prog)
{
    if (ioctl(c->fd, ANUBIS_IOC_LOAD_PROGRAM, prog) < 0)
        return -errno;
    return 0;
}

int anubis_reg_read(struct anubis_chip *c, uint32_t off, uint32_t *val)
{
    struct anubis_reg r = { .offset = off };
    if (ioctl(c->fd, ANUBIS_IOC_REG_READ, &r) < 0)
        return -errno;
    *val = r.value;
    return 0;
}

int anubis_reg_write(struct anubis_chip *c, uint32_t off, uint32_t val)
{
    struct anubis_reg r = { .offset = off, .value = val };
    if (ioctl(c->fd, ANUBIS_IOC_REG_WRITE, &r) < 0)
        return -errno;
    return 0;
}
