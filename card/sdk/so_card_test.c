/* so_card_test.c — exercise the card client inside libanubis_solver.so.
 *
 * Run inside the vfio-user VM after the driver is loaded.  It first asks the
 * .so whether the card is there, then runs a CrowdSec PoW through both the
 * card's own API and the high-level anubis_crowdsec_pow() path.
 */
#include <stdio.h>
#include <string.h>
#include "anubis-solver.h"

#define SALT "deadbeefcafebabe0011223344556677"
#define DIFF 12

static const uint8_t SHA_TAG[32] = {
    0x27,0x93,0xcb,0x96,0x10,0x05,0xdd,0xab,
    0x98,0x6f,0xb8,0xcc,0x10,0x30,0x78,0xbe,
    0x7e,0x6e,0xf0,0x2a,0xcd,0x26,0x62,0x3c,
    0x1a,0x9b,0x60,0x1f,0xd0,0x96,0x2c,0x44
};

int main(void)
{
    char nonce[64] = {0};
    char tag[65] = {0};
    uint8_t ctag[32];
    uint32_t cn = 0;
    double ms = 0.0;
    int rc;

    printf("CARD available=%d\n", anubis_card_available());

    rc = anubis_card_run(ANUBIS_CARD_ALGO_SHA256, "hello anubis", 12,
                         0x0123456789abcdefULL, 0, 0, NULL, ctag,
                         NULL, NULL);
    printf("CARD sha rc=%d match=%d\n", rc,
           memcmp(ctag, SHA_TAG, 32) == 0);
    if (rc != ANUBIS_OK || memcmp(ctag, SHA_TAG, 32) != 0)
        return 1;

    rc = anubis_card_crowdsec_pow(SALT, DIFF, 0, 100000, &cn, ctag, &ms);
    printf("CARD direct rc=%d nonce=%u ms=%.3f\n", rc, cn, ms);

    memset(nonce, 0, sizeof nonce);
    memset(tag, 0, sizeof tag);
    ms = 0.0;
    rc = anubis_crowdsec_pow(SALT, DIFF, 1, 0.0, nonce, sizeof nonce, tag, &ms);
    printf("CARD highlevel rc=%d nonce=%s tag=%s ms=%.3f\n",
           rc, nonce, tag, ms);

    if (!anubis_card_available())
        return 2;
    if (rc != ANUBIS_OK || strcmp(nonce, "fhk") != 0)
        return 1;
    if (strncmp(tag, "0003039cf61c52de3", 17) != 0)
        return 1;
    printf("CARD PASS\n");
    return 0;
}
