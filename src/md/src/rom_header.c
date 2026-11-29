/* rom_header.c - the Mega Drive ROM header.
 *
 * Copied from SGDK's project template so the title and serial are this port's
 * rather than "SAMPLE PROGRAM". `make` in this directory owns the rest.
 *
 * Part of anubis-solver; MIT + attribution, see LICENSE.
 */
#include <genesis.h>

__attribute__((externally_visible))
const ROMHeader rom_header = {
    "SEGA MEGA DRIVE ",
    "(C)SGDK 2026    ",
    "ANUBIS SHA256 SOLVER                            ",
    "ANUBIS SHA256 SOLVER                            ",
    "GM 00000000-00",
    0x000,
    "JD              ",
    0x00000000,
    0x000FFFFF,
    0xE0FF0000,
    0xE0FFFFFF,
    "RA",
    0xF820,
    0x00200000,
    0x0020FFFF,
    "            ",
    "PROOF OF WORK ON A 7.6 MHZ 68000       ",
    "JUE             "
};
