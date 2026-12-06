/* Native-build shim: the Malbolge20 INPUT instruction reports EOF as 59049,
   while C's getchar() uses -1. The subset source is compiled unchanged except
   for this wrapper, so the same file runs on both targets. */
#include <stdio.h>
static int mb_getchar(void){ int c = getc(stdin); return (c == EOF) ? 59049 : c; }
#define getchar() mb_getchar()
