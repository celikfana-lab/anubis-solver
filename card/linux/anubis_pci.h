/* anubis_pci.h — the BAR0 contract shared by the RTL, the QEMU model, the
 * kernel driver and the userspace SDK.
 *
 * Mirrors beyond/rtl/periph/vchip_regs.v.  The low 0x100 bytes are the
 * original Anubis register file; 0x100+ carries the HashX program loader that
 * lets a host write code for the chip.
 */
#ifndef ANUBIS_PCI_H
#define ANUBIS_PCI_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint8_t  __u8;
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

#define ANUBIS_VENDOR_ID  0x1B36
#define ANUBIS_DEVICE_ID  0x0A0B

#define ANUBIS_BAR_SIZE   0x200

/* ---- low BAR0: job control and result ---------------------------------- */
#define ANUBIS_REG_ID           0x000
#define ANUBIS_REG_CTRL         0x004
#define ANUBIS_REG_STATUS       0x008
#define ANUBIS_REG_NONCE_LO     0x00C
#define ANUBIS_REG_NONCE_HI     0x010
#define ANUBIS_REG_CH_LEN       0x014
#define ANUBIS_REG_CH_DATA      0x018   /* write word at CH_INDEX, then CH_INDEX++ */
#define ANUBIS_REG_CH_INDEX     0x01C
#define ANUBIS_REG_DIFF         0x020
#define ANUBIS_REG_HASHES       0x024
#define ANUBIS_REG_HIT_NONCE_LO 0x028
#define ANUBIS_REG_HIT_NONCE_HI 0x02C
#define ANUBIS_REG_RESULT(i)    (0x040 + 4 * (i))   /* 8 words, 32-byte tag */

/* ---- HashX program loader ---------------------------------------------- */
#define ANUBIS_REG_PGM_ADDR     0x100
#define ANUBIS_REG_PGM_DATA     0x104
#define ANUBIS_REG_PGM_NINSTR   0x108
#define ANUBIS_REG_KEY(i)       (0x10C + 4 * (i))   /* 8 dwords = 4 x u64 */
#define ANUBIS_REG_HX_TRIES     0x12C

#define ANUBIS_ID               0xA0B15C01

#define ANUBIS_CTRL_START       0x1
#define ANUBIS_CTRL_ABORT       0x2
#define ANUBIS_CTRL_ALGO_SHIFT  2
#define ANUBIS_CTRL_ALGO_MASK   0x3

#define ANUBIS_STATUS_BUSY      0x1
#define ANUBIS_STATUS_DONE      (1 << 1)
#define ANUBIS_STATUS_HIT       (1 << 2)
#define ANUBIS_STATUS_LZ_SHIFT  8
#define ANUBIS_STATUS_LZ_MASK   0xFF

#define ANUBIS_ALGO_SHA256      0
#define ANUBIS_ALGO_HASHX       1
#define ANUBIS_ALGO_ARGON2ID    2
#define ANUBIS_ALGO_CROWDSEC    3

#define ANUBIS_CH_BYTES         256
#define ANUBIS_PGM_DWORDS       2048   /* 8 KiB of HashX program */
#define ANUBIS_MAX_KEYS         4

/* ---- userspace interface ------------------------------------------------ */
#define ANUBIS_IOC_MAGIC 'A'

struct anubis_job {
    __u32 algo;                 /* ANUBIS_ALGO_* */
    __u32 challenge_len;        /* bytes, <= ANUBIS_CH_BYTES; CrowdSec salt <= 44 */
    __u64 nonce;                /* salt for Argon2id, nonce base for HashX/CrowdSec */
    __u32 max_tries;            /* CrowdSec nonce budget (0 = one try) */
    __u8  difficulty;           /* leading zero bits required */
    __u8  pad[3];
    __u8  challenge[ANUBIS_CH_BYTES];
};

struct anubis_result {
    __u32 status;               /* raw STATUS register */
    __u32 hashes;               /* work reported by the engine */
    __u64 hit_nonce;
    __u8  tag[32];
};

struct anubis_program {
    __u32 ninstr;               /* <= 512 */
    __u32 tries;                /* nonces per HashX lane */
    __u64 keys[ANUBIS_MAX_KEYS];
    __u32 words[ANUBIS_PGM_DWORDS];   /* four dwords per instruction */
};

struct anubis_reg {
    __u32 offset;
    __u32 value;
};

#define ANUBIS_IOC_RUN          _IOWR(ANUBIS_IOC_MAGIC, 1, struct anubis_job)
#define ANUBIS_IOC_LOAD_PROGRAM _IOW(ANUBIS_IOC_MAGIC, 2, struct anubis_program)
#define ANUBIS_IOC_GET_ID       _IOR(ANUBIS_IOC_MAGIC, 3, __u32)
#define ANUBIS_IOC_REG_READ     _IOWR(ANUBIS_IOC_MAGIC, 4, struct anubis_reg)
#define ANUBIS_IOC_REG_WRITE    _IOW(ANUBIS_IOC_MAGIC, 5, struct anubis_reg)

#endif /* ANUBIS_PCI_H */
