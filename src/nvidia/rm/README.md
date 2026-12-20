# Direct NVIDIA runtime (no libcuda)

This directory replaces the CUDA driver library for the `sm_75` (Turing) SASS
path used by `libanubis_solver.so`.

- `anubis_nv.c` / `anubis_nv.h` — the CUDA driver-API subset the PTX loader and
  meatrider tier call: contexts, device memory, H2D/D2H copies, module/function
  loading, kernel launch and CUDA events.
- `mc/` — the vendored `libmc` user-space RM/UVM client (MIT, see `LICENSE` and
  `NOTICE`) with the Turing backend and the cubin launcher added for this tree.
- `third_party/nvidia/` — the NVIDIA 620.70.10 user-mode ABI headers the client
  compiles against. `extra/class/cla0c0.h` is the Mesa NVK copy needed because
  the driver source tree omits that one class header.

The build targets the NVIDIA **620.70.10** ABI (`mc_nv_config.h`). Kernel
completion uses the QMD `RELEASE0` semaphore, and CB0 is invalidated on every
launch, so launches are synchronous without `libcuda.so`.

For a T4 running driver 580.82.07, build a test copy against the matching 580
headers and config:

```sh
make NV_RM_SDK=/tmp/ogkm-580 \
     NV_RM_CONFIG=/tmp/mc_nv_config_580.h \
     NV_RM_EXTRA=/tmp/nv_extra \
     BUILD=build-t4
```

where `mc_nv_config_580.h` sets `MC_NVIDIA_DRIVER_VERSION "580.82.07"` and
`MC_NV_HAVE_CHANNEL_HANDLE_VASPACE 0`.

`src/meatrider/meatrider_sm75.cubin` is `meatrider.ptx` assembled with
`ptxas -arch=sm_75` and embedded via `meatrider_cubin.s`; the meatrider loader
uses the same direct runtime instead of JIT-compiling PTX through libcuda.
