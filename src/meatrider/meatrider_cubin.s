/* Embedded sm_75 SASS for the meatrider kernel (compiled from meatrider.ptx
 * with ptxas -arch=sm_75).  The build no longer needs a driver-side PTX JIT,
 * and the loader no longer dlopen()s libcuda. */
        .section .rodata
        .global anubis_meatrider_cubin_start
        .global anubis_meatrider_cubin_end
        .type   anubis_meatrider_cubin_start, @object
anubis_meatrider_cubin_start:
        .incbin "src/meatrider/meatrider_sm75.cubin"
anubis_meatrider_cubin_end:
