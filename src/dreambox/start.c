/* start.c - the raw PowerPC / Linux entry point.
 *
 * The kernel enters here with a valid stack and no libc. main() is a normal
 * C function; its return value becomes the process exit status.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "platform.h"

extern int main(void);

void _start(void) {
    platform_exit(main());
}
