# ROCm/HIP port — drop 0

This directory is the start of the HIP backend for `libanubis_solver.so`. It is
a separate, standalone build so the loop does not depend on the rest of the
Makefile.

## Build and run

```sh
cd hip
make
./probe
```

Expected on an RX 9070 XT with ROCm 7.2.1:

```text
hipGetDeviceCount: 1
hipRuntimeGetVersion: ...
device 0: ... | gcnArchName=gfx1201 | warpSize=64 | mem=...
fill: 0/1048576 bad
```

If it does not compile, paste the compiler output. That is the useful part of
drop 0.

## The loop

1. We push a small source drop to this branch.
2. You run `make` (or the exact command in the issue) and paste the output.
3. We patch the branch; you rerun.
4. Repeat until the SHA-256 solver runs on the 9070 XT, then HashX/Argon2id if
   it is still worth your time.

Drop 0 only proves the toolchain: a device is visible, one kernel launches, one
`hipDeviceSynchronize()` and one `hipMemcpy` work, and the result matches the
host. Drop 1 will be the SHA-256 kernel and its known-answer test.

Nothing here touches the main build, and no existing backend changes.
