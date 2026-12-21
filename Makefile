CC      ?= cc
PY      ?= python3
CFLAGS  ?= -O3 -fPIC -Wall -Wextra -std=gnu17
NATIVE  ?= -march=native
LDFLAGS ?= -shared -pthread
LDLIBS  ?=
INC     := -Iinclude -Isrc -Isrc/core -Isrc/hashx -Isrc/cpu -Isrc/nvidia/cuda \
           -Isrc/intel/levelzero -Isrc/vulkan -Isrc/opencl -Ithird_party/argon2

# This Makefile was written by a language model that has never been asked to
# draw anything. That is why it has no opinion about whether diffusion is
# "basically the same as" a human artist, and a fairly strong opinion about -O3.

# ---- build configuration --------------------------------------------------
# `make config` answers three questions and writes config.mk:
#   which GPU architecture (a T4 is sm_75), which CPU architecture (x86_64 or
#   aarch64), and what that CPU supports (AVX2 / AVX-512 / SHA-NI, or NEON).
# config.mk is generated, per-machine and git-ignored; overrides on the command
# line win, e.g. make config CUDA_ARCH=sm_86 CPU_SIMD=avx2
CONFIG_ARGS ?=
-include config.mk
ifeq ($(wildcard config.mk),)
$(info [anubis] no config.mk yet - run 'make config' to detect GPU arch, CPU arch and SIMD)
endif
NVCC_ARCH := $(if $(CUDA_ARCH),-arch=$(CUDA_ARCH),)

.PHONY: config
config:
	$(PY) tools/configure.py $(CONFIG_ARGS)

# Regenerate the hand-written gen12lp assembly kernels and the embedded
# src/i915/i915_kernel.h with IGA.  This is a build-time step and needs
# iga64 (e.g. libigc2-tools); the normal build only uses the checked-in files.
.PHONY: i915-kernel
i915-kernel:
	$(PY) tools/gen_i915_asm.py

# The PTX tier's benchmark, in C. Links the library the same way a user does.
.PHONY: bench-ptx
bench-ptx: $(LIB)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $(BUILD)/bench_ptx src/nvidia/ptx/bench_ptx.c \
	    -Iinclude -Isrc -Isrc/hashx -L. -lanubis_solver \
	    -Wl,-rpath,'$$ORIGIN/..' -lm
	@echo "built $(BUILD)/bench_ptx"

# ---- universal build -------------------------------------------------------
# `make universal` is the one-file build: every backend whose toolchain and
# headers exist is compiled into libanubis_solver.so, and the library picks one
# at run time from what the machine actually has. Every vendor API is
# dlopen()ed, so the same file runs on a box with none of them:
#
#   CPU     always, with every SIMD variant compiled in and chosen at runtime
#   CUDA    NVIDIA      needs nvcc at build time (CUDA_RUNTIME=static)
#   L0      Intel Xe    needs level_zero/ze_api.h
#   Vulkan  AMD/Intel/NVIDIA/llvmpipe, needs vulkan.h
#   OpenCL  any ICD      needs CL/cl.h
#   TPU     Google       needs nothing at build time; libtpu is dlopen()ed
#
# `make universal STRICT=1` refuses to finish if a requested backend could not
# be compiled in. Without it each skip is printed with the reason.
UNIVERSAL ?= 0
STRICT    ?= 0
# A universal build *tries* every backend. `auto` is what makes a missing
# toolchain a printed skip rather than the hard error the per-backend `=1`
# path raises; STRICT=1 below turns the skip back into an error. Forcing `=1`
# here made `make universal` fail on any machine without nvcc.
ifeq ($(UNIVERSAL),1)
CUDA   ?= auto
VULKAN ?= auto
OPENCL ?= auto
L0     ?= auto
TPU    ?= auto
FETCH  ?= auto
endif

# Optional CUDA backend (NVIDIA). Built when nvcc is available; the library
# then prefers CUDA over the other accelerators at runtime. cudart is linked
# statically by default so the .so has no DT_NEEDED on libcudart: static cudart
# opens libcuda.so.1 itself, lazily, and reports "no device" where the driver
# is absent instead of failing at load time. That is what makes one universal
# .so possible. CUDA_RUNTIME=shared restores a normal -lcudart link.
CUDA ?= auto
CUDA_RUNTIME ?= static
NVCC ?= nvcc
CUDA_SRC :=
HAVE_CUDA :=
ifneq ($(CUDA),0)
ifeq ($(shell command -v $(NVCC) 2>/dev/null),)
ifeq ($(CUDA),1)
$(error CUDA=1 but nvcc ($(NVCC)) is not on PATH; install the CUDA toolkit, or build with CUDA=0)
endif
else
CUDA_SRC := src/nvidia/cuda/cuda_sha256.cu src/nvidia/cuda/cuda_argon2.cu src/nvidia/cuda/cuda_hashx.cu \
            src/nvidia/cuda/cuda_tensor.cu src/meatrider/meatrider_cuda.cu
CFLAGS   += -DANUBIS_HAVE_CUDA -DANUBIS_MEATRIDER_CUDA
HAVE_CUDA := 1
# nvcc is the linker here; it rejects bare -pthread, so pass it to the host
# compiler explicitly.
LDFLAGS  := $(filter-out -pthread,$(LDFLAGS)) -Xcompiler -pthread -cudart=$(CUDA_RUNTIME)
NVCC_LINK_ARCH := $(NVCC_ARCH)
LINK      = $(NVCC)
endif
endif
LINK     ?= $(CC)

# A '-shared' link leaves the ELF entry point at 0, so `./libanubis_solver.so`
# loads the file as a static PIE, jumps to address 0 and dies with SIGSEGV.
# Point the entry at src/core/direct_run.c instead: it prints "this is a shared
# library, not an executable" plus the credit line through raw syscalls and
# exits 1. dlopen() ignores the entry point, so loading is unchanged.
# nvcc is the linker on CUDA builds and wants -Xlinker rather than -Wl,.
ENTRY_SYM  := anubis_lib_entry
ENTRY_FLAG := $(if $(findstring nvcc,$(notdir $(LINK))),-Xlinker -e -Xlinker $(ENTRY_SYM),-Wl,-e,$(ENTRY_SYM))
LDFLAGS    += $(ENTRY_FLAG)

LIB      := libanubis_solver.so
BUILD    := build
CORE_SRC := src/core/anubis_solver.c src/core/card_backend.c \
            src/core/nvidia_boost.c src/core/direct_run.c \
            src/hashx/hashx.c src/meatrider/meatrider.c \
            src/meatrider/meatrider_simd.c src/meatrider/meatrider_backend.c \
            src/meatrider/meatrider_ptx_loader.c \
            src/mikudom/mikudom.c

# NVIDIA PTX tier: the checked-in kernels are embedded as text, so the .so
# needs only libcuda.so.1 at run time (no ptxas, no nvcc, no cubin dir). The
# loader dlopen()s the driver; the backend emits the HashX JIT in C.
CFLAGS   += -DANUBIS_HAVE_PTX -DANUBIS_PTX_EMBEDDED \
            -DANUBIS_DLOPEN_CUDA -DANUBIS_MIN_CUDA_H
LDFLAGS  += -ldl
CORE_SRC += src/nvidia/ptx/ptx_loader.c src/nvidia/ptx/ptx_backend.c \
            src/nvidia/ptx/ptx_hashx_jit.c src/nvidia/sass/sass_jit.c

# Direct NVIDIA runtime: libcuda is replaced by a user-space RM/UVM client
# and the Turing (SM75) SASS launcher vendored under src/nvidia/rm/.
# Cubins are resolved from the existing sm_75 blobs; PTX JIT is not used.
NV_RM        := src/nvidia/rm
NV_RM_SDK    ?= $(NV_RM)/third_party/nvidia
NV_RM_EXTRA  ?= $(NV_RM_SDK)/extra
NV_RM_CONFIG ?= $(NV_RM)/mc_nv_config.h
INC += -I$(NV_RM) -I$(NV_RM)/mc/include -I$(NV_RM)/mc \
       -I$(NV_RM_EXTRA) \
       -I$(NV_RM_SDK)/src/common/sdk/nvidia/inc \
       -I$(NV_RM_SDK)/src/common/sdk/nvidia/inc/class \
       -I$(NV_RM_SDK)/src/common/sdk/nvidia/inc/alloc \
       -I$(NV_RM_SDK)/src/nvidia/arch/nvalloc/unix/include \
       -I$(NV_RM_SDK)/src/common/inc \
       -I$(NV_RM_SDK)/src/nvidia/inc \
       -I$(NV_RM_SDK)/kernel-open/nvidia-uvm \
       -I$(NV_RM_SDK)/kernel-open/common/inc
CFLAGS += -DANUBIS_NV_DIRECT -DMC_ENABLE_EXPERIMENTAL=1 \
          -DMC_HAVE_ARCH_TURING=1 -include $(NV_RM_CONFIG)
CORE_SRC += $(NV_RM)/anubis_nv.c \
            $(NV_RM)/mc/core/context.c \
            $(NV_RM)/mc/core/alloc.c \
            $(NV_RM)/mc/core/channel.c \
            $(NV_RM)/mc/core/feature.c \
            $(NV_RM)/mc/core/memcpy.c \
            $(NV_RM)/mc/core/vaspace.c \
            $(NV_RM)/mc/driver/rm.c \
            $(NV_RM)/mc/driver/uvm.c \
            $(NV_RM)/mc/hal/submit.c \
            $(NV_RM)/mc/hal/methods.c \
            $(NV_RM)/mc/hal/registry.c \
            $(NV_RM)/mc/hal/detect.c \
            $(NV_RM)/mc/hal/cbuf.c \
            $(NV_RM)/mc/arch/turing/backend.c \
            $(NV_RM)/mc/arch/turing/ops.c \
            $(NV_RM)/mc/arch/turing/qmd_v02_03.c \
            $(NV_RM)/mc/experimental/compute.c \
            $(NV_RM)/mc/experimental/sm_owner.c \
            $(NV_RM)/mc/experimental/doorbell.c \
            $(NV_RM)/mc/experimental/cubin.c

# The header is generated from the .ptx files and the precompiled sm_75
# cubins; regenerate it when either changes.
src/nvidia/ptx/ptx_embedded.h: tools/embed_ptx.py $(wildcard src/nvidia/ptx/*.ptx) $(wildcard src/nvidia/ptx/cubin/*.cubin)
	$(PY) tools/embed_ptx.py

# Optional Vulkan backend (SHA-256 challenges). Auto-detects the headers;
# the library dlopen()s libvulkan.so.1 at runtime, so there is no hard
# dependency on a Vulkan loader being present.
VULKAN ?= auto
HAVE_VULKAN :=
ifneq ($(VULKAN),0)
ifneq ($(wildcard /usr/include/vulkan/vulkan.h),)
CORE_SRC += src/vulkan/vulkan.c
CFLAGS  += -DANUBIS_HAVE_VULKAN -DANUBIS_MEATRIDER_VULKAN
LDFLAGS += -ldl
HAVE_VULKAN := 1
else ifeq ($(VULKAN),1)
$(error VULKAN=1 but /usr/include/vulkan/vulkan.h is missing; install libvulkan-dev, or build with VULKAN=0)
endif
endif
# Optional OpenCL backend (any GPU with an ICD: Intel, AMD, NVIDIA, Mesa).
# dlopen()s libOpenCL.so.1, so there is no hard link and no -lOpenCL here.
# Vulkan is still the preferred path where it works; this one is used when no
# other GPU backend answers, or when ANUBIS_OPENCL=1 asks for it by name.
OPENCL ?= auto
HAVE_OPENCL :=
ifneq ($(OPENCL),0)
ifneq ($(wildcard /usr/include/CL/cl.h),)
CORE_SRC += src/opencl/opencl_backend.c
CFLAGS   += -DANUBIS_HAVE_OPENCL -DANUBIS_MEATRIDER_OPENCL
LDFLAGS  += -ldl
HAVE_OPENCL := 1
else ifeq ($(OPENCL),1)
$(error OPENCL=1 but /usr/include/CL/cl.h is missing; install ocl-icd-opencl-dev opencl-headers, or build with OPENCL=0)
endif
endif
# Optional oneAPI Level Zero backend (Intel GPUs, "the Xe"). The API header is
# vendored under src/intel/levelzero/level_zero/ so this builds without
# libze-dev; the loader is dlopen()ed at runtime, so there is no hard link.
# A system header wins if you point L0_INC at it.
L0 ?= auto
L0_INC ?= $(if $(wildcard src/intel/levelzero/level_zero/ze_api.h),src/intel/levelzero,\
            $(if $(wildcard /usr/include/level_zero/ze_api.h),/usr/include,\
            $(if $(wildcard /usr/local/include/level_zero/ze_api.h),/usr/local/include,)))
HAVE_L0 :=
ifneq ($(L0),0)
ifneq ($(wildcard $(L0_INC)/level_zero/ze_api.h),)
CORE_SRC += src/intel/levelzero/levelzero_sha256.c src/intel/levelzero/levelzero_argon2.c \
             src/intel/levelzero/levelzero_hashx.c
CFLAGS   += -DANUBIS_HAVE_LEVELZERO -I$(L0_INC)
LDFLAGS  += -ldl
HAVE_L0 := 1
else ifeq ($(L0),1)
$(error L0=1 but level_zero/ze_api.h was not found; install libze-dev, or build with L0=0)
endif
endif
# Raw i915 backend (Intel gen12lp): the i915 GEM uAPI directly, with no
# Mesa, OpenCL, Level Zero or Vulkan runtime.  Only the kernel headers are
# needed at build time; the hand-written asm kernels and the preassembled
# HashX JIT units are embedded in src/i915/i915_kernel.h and
# src/i915/hashx_jit_templates.h (regenerated with `make i915-kernel`).
I915 ?= auto
HAVE_I915 :=
ifneq ($(I915),0)
ifneq ($(wildcard /usr/include/drm/i915_drm.h),)
CORE_SRC += src/i915/i915_raw.c
CFLAGS   += -DANUBIS_HAVE_I915
HAVE_I915 := 1
else ifeq ($(I915),1)
$(error I915=1 but drm/i915_drm.h is missing; install libdrm-dev, or build with I915=0)
endif
endif

# Optional TPU backend (Google, PJRT C API). The plugin (libtpu.so) is
# dlopen()ed at runtime, so this needs no headers beyond the vendored
# pjrt_c_api.h and no library at build time. ANUBIS_TPU_LIB points the loader
# at a specific libtpu.so.
TPU ?= auto
HAVE_TPU :=
ifneq ($(TPU),0)
ifneq ($(wildcard src/google/tpu/tpu_backend.c),)
CORE_SRC += src/google/tpu/tpu_backend.c
CFLAGS   += -DANUBIS_HAVE_TPU -DANUBIS_MEATRIDER_TPU -Isrc/google/tpu
LDFLAGS  += -ldl
HAVE_TPU := 1
else ifeq ($(TPU),1)
$(error TPU=1 but src/google/tpu/tpu_backend.c is missing)
endif
endif

# The architecture of what we are building, not of what we are building on:
#   make ARCH=aarch64 CC=aarch64-linux-gnu-gcc NATIVE=
# is how the released ARM binaries are produced on an x86 box.
ARCH     ?= $(shell uname -m)

# Assembly kernels: x86-64 (AVX2, AVX-512, SHA-NI) or AArch64 (NEON + SHA-2,
# plus a 4-way SVE2 kernel).
# The portable C fallbacks are always compiled.
ifeq ($(ARCH),x86_64)
ASM_SRC  := src/cpu/x64/avx2.s src/cpu/x64/shani.s src/cpu/x64/avx512.s \
            src/meatrider/meatrider_avx2.s src/meatrider/meatrider_shani.s \
            src/meatrider/meatrider_avx512.s
else ifeq ($(ARCH),aarch64)
ASM_SRC  := src/cpu/arm/neon.s src/cpu/arm/sve2.s
CFLAGS   += -DANUBIS_HAVE_NEON_ASM -DANUBIS_HAVE_SVE2_ASM
else
ASM_SRC  :=
endif
# The meatrider cubin is embedded so the direct NVIDIA runtime never needs
# a PTX JIT (and in particular never dlopen()s libcuda).
ASM_SRC  += src/meatrider/meatrider_cubin.s

# ---- embedded GPU payloads, optionally LZ4-compressed ----------------------
# Every large blob baked into the .so (SPIR-V, PTX, CUBIN, the raw i915
# kernels, OpenCL C source, the meatrider cubin) is registered in
# src/core/anubis_blob.c and reached through anubis_blob_get(). With
#
#     make LZ4=1
#
# the build compiles tools/lz4_pack.c (plain C, no Python, no liblz4), which
# compresses the blobs into build/anubis_blobs_lz4.h; the .so then stores the
# LZ4 blocks and src/core/anubis_blob.c decompresses each one on first use.
# No external library is needed either at build or at run time. The output is
# bit-for-bit the same library, just a smaller file.
LZ4 ?= 0
CORE_SRC += src/core/anubis_blob.c
BLOB_HEADERS := src/vulkan/sha256_comp.spv.h src/vulkan/argon2id.spv.h \
                src/vulkan/hashx.spv.h src/vulkan/meatrider_comp.spv.h \
                src/intel/levelzero/sha256_pow.spv.h \
                src/intel/levelzero/argon2id_l0.spv.h \
                src/intel/levelzero/hashx_l0.spv.h \
                src/opencl/opencl_kernels.h src/opencl/sha256_pow_spirv.h \
                src/nvidia/ptx/ptx_embedded.h \
                src/i915/i915_kernel.h src/i915/hashx_jit_templates.h
BLOB_CUBIN := src/meatrider/meatrider_sm75.cubin
LZ4_BLOB_HEADER := $(BUILD)/anubis_blobs_lz4.h
ifeq ($(LZ4),1)
CFLAGS   += -DANUBIS_BLOBS_LZ4 -I$(BUILD)
HAVE_LZ4 := 1
# The raw cubin is not linked in this mode; lz4_pack reads the file and the
# runtime gets it from anubis_blob_get("anubis_meatrider_cubin", ...).
ASM_SRC  := $(filter-out src/meatrider/meatrider_cubin.s,$(ASM_SRC))
$(BUILD)/lz4_pack: tools/lz4_pack.c $(BLOB_HEADERS) | $(BUILD)
	$(CC) -O2 -Isrc/vulkan -Isrc/nvidia/ptx -Isrc/opencl \
	    -Isrc/intel/levelzero -Isrc/i915 -o $@ tools/lz4_pack.c
$(LZ4_BLOB_HEADER): $(BUILD)/lz4_pack $(BLOB_HEADERS) $(BLOB_CUBIN)
	$(BUILD)/lz4_pack $(BLOB_CUBIN) $@
LZ4_DEP := $(LZ4_BLOB_HEADER)
else
HAVE_LZ4 := 0
LZ4_DEP :=
endif
LZ4_ROW := $(if $(filter 1,$(LZ4)),yes (blobs LZ4-compressed),no)
# The C fetch layer: follow an Anubis challenge and solve it, over HTTPS.
# It lives in the library so the services and every .so consumer (Python, the
# language bindings) share one client. It needs OpenSSL headers; the
# libcurl-impersonate browser fingerprint is dlopen()ed at runtime, so there is
# no build-time dependency on it. `make FETCH=0` drops the layer, and the .so
# then has no OpenSSL dependency at all.
FETCH_SRC := src/fetch/anubis_fetch.c src/fetch/fetch_impersonate.c
FETCH ?= auto
HAVE_FETCH :=
ifneq ($(FETCH),0)
ifneq ($(ARCH),none)
ifneq ($(shell printf '#include <openssl/ssl.h>\n' | $(CC) -x c -E - >/dev/null 2>&1 && echo yes),)
CORE_SRC += $(FETCH_SRC)
CFLAGS   += -I$(CURDIR)/src/fetch -DANUBIS_HAVE_FETCH
LDLIBS   += -lssl -lcrypto -ldl
HAVE_FETCH := 1
endif
endif
endif

# The per-epoch key extractor: QuickJS-ng runs the module the CrowdSec
# challenge page serves, under memory/stack/interrupt caps. `make QUICKJS=0`
# drops it and the .so then solves the PoW but cannot recover K_epoch.
QUICKJS ?= auto
HAVE_QUICKJS :=
QJS_DIR  := 3rd_party/quickjs
QJS_OBJ  :=
ifneq ($(QUICKJS),0)
ifneq ($(wildcard $(QJS_DIR)/quickjs.c),)
QJS_SRC  := $(QJS_DIR)/quickjs.c $(QJS_DIR)/libregexp.c $(QJS_DIR)/libunicode.c $(QJS_DIR)/dtoa.c
QJS_OBJ  := $(patsubst $(QJS_DIR)/%.c,$(BUILD)/quickjs/%.o,$(QJS_SRC))
CFLAGS   += -I$(CURDIR)/$(QJS_DIR) -DANUBIS_HAVE_QUICKJS
LDLIBS   += -lm
HAVE_QUICKJS := 1
else ifeq ($(QUICKJS),1)
$(error QUICKJS=1 but $(QJS_DIR)/quickjs.c is missing; fetch 3rd_party/quickjs or build with QUICKJS=0)
endif
endif

# ---- what a universal build actually contains -----------------------------
# Each line is "yes" or the reason it is not. Kept next to the blocks so a new
# backend has to add its own row and cannot be skipped silently.
CUDA_ROW   := $(if $(HAVE_CUDA),yes,$(if $(filter 0,$(CUDA)),no (CUDA=0),no (nvcc not found; install the CUDA toolkit)))
L0_ROW     := $(if $(HAVE_L0),yes,$(if $(filter 0,$(L0)),no (L0=0),no (level_zero/ze_api.h not found)))
VULKAN_ROW := $(if $(HAVE_VULKAN),yes,$(if $(filter 0,$(VULKAN)),no (VULKAN=0),no (vulkan/vulkan.h not found)))
OPENCL_ROW := $(if $(HAVE_OPENCL),yes,$(if $(filter 0,$(OPENCL)),no (OPENCL=0),no (CL/cl.h not found)))
TPU_ROW    := $(if $(HAVE_TPU),yes,$(if $(filter 0,$(TPU)),no (TPU=0),no (src/google/tpu/tpu_backend.c not found)))
I915_ROW   := $(if $(HAVE_I915),yes,$(if $(filter 0,$(I915)),no (I915=0),no (drm/i915_drm.h not found)))
FETCH_ROW  := $(if $(HAVE_FETCH),yes,$(if $(filter 0,$(FETCH)),no (FETCH=0),no (openssl/ssl.h not found)))
QUICKJS_ROW := $(if $(HAVE_QUICKJS),yes,$(if $(filter 0,$(QUICKJS)),no (QUICKJS=0),no (3rd_party/quickjs missing)))
BACKENDS_IN := $(strip $(if $(HAVE_CUDA),cuda) ptx $(if $(HAVE_I915),i915) $(if $(HAVE_L0),levelzero) \
                  $(if $(HAVE_VULKAN),vulkan) $(if $(HAVE_OPENCL),opencl) \
                  $(if $(HAVE_TPU),tpu) $(if $(HAVE_FETCH),fetch) cpu)

ifeq ($(UNIVERSAL),1)
ifeq ($(STRICT),1)
ifneq ($(CUDA),0)
ifeq ($(HAVE_CUDA),)
$(error STRICT=1: universal build could not compile CUDA in ($(CUDA_ROW)))
endif
endif
ifneq ($(L0),0)
ifeq ($(HAVE_L0),)
$(error STRICT=1: universal build could not compile Level Zero in ($(L0_ROW)))
endif
endif
ifneq ($(I915),0)
ifeq ($(HAVE_I915),)
$(error STRICT=1: universal build could not compile raw i915 in ($(I915_ROW)))
endif
endif
ifneq ($(VULKAN),0)
ifeq ($(HAVE_VULKAN),)
$(error STRICT=1: universal build could not compile Vulkan in ($(VULKAN_ROW)))
endif
endif
ifneq ($(OPENCL),0)
ifeq ($(HAVE_OPENCL),)
$(error STRICT=1: universal build could not compile OpenCL in ($(OPENCL_ROW)))
endif
endif
ifneq ($(TPU),0)
ifeq ($(HAVE_TPU),)
$(error STRICT=1: universal build could not compile the TPU backend in ($(TPU_ROW)))
endif
endif
endif
$(info [anubis] universal build: $(BACKENDS_IN))
$(foreach r,CUDA L0 I915 VULKAN OPENCL TPU FETCH QUICKJS,$(if $(filter no%,$($(r)_ROW)),$(info [anubis]   $(r): $($(r)_ROW))))
endif

ARGON2_ALL := $(wildcard third_party/argon2/*.c third_party/argon2/blake2/*.c)
# opt.c needs x86 SSE/AVX intrinsics; ref.c is the portable implementation.
ifeq ($(ARCH),x86_64)
ARGON2_SRC := $(filter-out third_party/argon2/ref.c,$(ARGON2_ALL))
else
ARGON2_SRC := $(filter-out third_party/argon2/opt.c,$(ARGON2_ALL))
endif

OBJ := $(patsubst src/%.c,$(BUILD)/%.o,$(CORE_SRC)) \
       $(patsubst src/%.s,$(BUILD)/%.o,$(ASM_SRC)) \
       $(patsubst src/%.cu,$(BUILD)/%.o,$(CUDA_SRC)) \
       $(patsubst third_party/argon2/%.c,$(BUILD)/argon2/%.o,$(ARGON2_SRC)) \
       $(QJS_OBJ)

DEP := $(OBJ:.o=.d)
-include $(DEP)

.DEFAULT_GOAL := all

.PHONY: all test clean shader windows services test-api test-mcp test-impersonate impersonate-lib \
        universal report test-universal test-tpu vpu-probe

# The Windows pair and the release zip/msi: a mingw-w64 cross build, no Windows
# needed. `make windows WIN_ARGS=--smoke` also runs a challenge/pass round trip
# under wine. See betterAnusbis/win32/build-windows.sh and RELEASING.md.
windows:
	./betterAnusbis/win32/build-windows.sh $(WIN_ARGS)

all: $(LIB)

$(BUILD):
	mkdir -p $(BUILD)/argon2/blake2

# Object files depend on the flags they were compiled with, not only on their
# sources: adding a backend changes -DANUBIS_HAVE_* and must rebuild the core.
# Without this, a `make` that suddenly has the Level Zero or TPU headers would
# link new objects into a core compiled without them, and the inventory would
# quietly lie. The stamp is rewritten only when the flags actually change.
FLAGS_STAMP := $(BUILD)/.cflags
.PHONY: FORCE
FORCE:
$(FLAGS_STAMP): FORCE | $(BUILD)
	@printf '%s\n' '$(CC) $(CFLAGS) $(NATIVE) $(INC) $(CUDAFLAGS)' > $@.tmp
	@if cmp -s $@.tmp $@; then rm -f $@.tmp; else mv $@.tmp $@; fi

$(OBJ): $(FLAGS_STAMP) $(LZ4_DEP)

$(BUILD)/%.o: src/%.c | $(BUILD)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(NATIVE) $(INC) -pthread -MMD -MP -c $< -o $@

$(BUILD)/%.o: src/%.cu | $(BUILD)
	@mkdir -p $(dir $@)
	$(NVCC) -O3 $(NVCC_ARCH) -Xcompiler -fPIC $(INC) -c $< -o $@

$(BUILD)/%.o: src/%.s | $(BUILD)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/argon2/%.o: third_party/argon2/%.c | $(BUILD)
	$(CC) $(CFLAGS) $(NATIVE) $(INC) -pthread -MMD -MP -c $< -o $@

# QuickJS symbols stay local to the .so: compile it hidden so the 400+ JS_*
# entry points do not join the public ABI, and do not pass NATIVE (the engine
# has its own dispatch and -march=native buys nothing here).
$(BUILD)/quickjs/%.o: $(QJS_DIR)/%.c | $(BUILD)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -fvisibility=hidden -D_GNU_SOURCE -DQUICKJS_NG_BUILD -MMD -MP -c $< -o $@

$(LIB): $(OBJ)
	$(LINK) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)

# ---------------------------------------------------------------------------
# The C services (2.85 "NyaNyaNyaNyaaaaNyaIMadeYouEatYourParents!2.0"): an MCP server and an HTTP API service,
# both thin layers over libanubis_solver.so plus the shared fetch client. They
# are separate binaries on purpose - a gate operator should not have to install
# a JSON-RPC server, and an agent should not have to run a gate.
# ---------------------------------------------------------------------------
SERVICE_LIBS := -L. -lanubis_solver -Wl,-rpath,'$$ORIGIN' -lpthread

# The fetch layer lives in the library (see the FETCH block above), so the
# services are one translation unit plus the .so. Building it into the library
# as well means .so consumers (Python, the bindings) get the same client.
ifeq ($(HAVE_FETCH),1)
SERVICES := anubis_api anubis_mcp
else
SERVICES :=
endif

anubis_api: src/api/anubis_api.c $(LIB)
	$(CC) $(CFLAGS) -Isrc/fetch -Iinclude -o $@ src/api/anubis_api.c $(SERVICE_LIBS)

anubis_mcp: src/mcp/anubis_mcp.c $(LIB)
	$(CC) $(CFLAGS) -Isrc/fetch -Iinclude -o $@ src/mcp/anubis_mcp.c $(SERVICE_LIBS)

services: $(SERVICES)
ifeq ($(HAVE_FETCH),1)
	@echo "services: anubis_api and anubis_mcp are up to date"
else
	@echo "services need OpenSSL headers (libssl-dev) and the fetch layer;" >&2
	@echo "this build ran with FETCH=0 or a compiler that has no <openssl/ssl.h>" >&2
	@false
endif

# The browser impersonation profile is a runtime library: copy it into the
# layout the fetch layer searches. It is not linked, and not needed to build.
# Point CURL_IMPERSONATE_LIB at a libcurl-impersonate-chrome.so.4 (from a
# curl-impersonate build, or a curl_cffi wheel's lib64/ directory).
CURL_IMPERSONATE_LIB ?=
impersonate-lib:
	@if [ -z "$(CURL_IMPERSONATE_LIB)" ]; then \
	    echo "usage: make impersonate-lib CURL_IMPERSONATE_LIB=/path/to/libcurl-impersonate-chrome.so.4"; \
	    false; \
	fi
	@if [ ! -f "$(CURL_IMPERSONATE_LIB)" ]; then \
	    echo "not a file: $(CURL_IMPERSONATE_LIB)"; false; \
	fi
	@mkdir -p 3rd_party/curl-impersonate/lib
	cp -a "$(CURL_IMPERSONATE_LIB)" 3rd_party/curl-impersonate/lib/
	@echo "installed 3rd_party/curl-impersonate/lib/$$(basename $(CURL_IMPERSONATE_LIB))"
	@echo "run: ./anubis_mcp   (or anubis_api) and look for \"curl-impersonate\" in the fetch result"

test-api: anubis_api
	tests/api_test.sh

test-mcp: anubis_mcp
	tests/mcp_test.sh

test-impersonate: $(LIB) anubis_mcp anubis_api
	tests/impersonate_test.sh

# The one-file build's own checks: exports, no accelerator in DT_NEEDED, the
# Makefile flags against the compiled-in mask, and the C API's inventory.
test-universal: $(LIB) anubis_api
	tests/test_universal.sh

# The TPU backend's own checks. Without libtpu they prove the graceful path
# (unavailable, -1, outputs untouched); with ANUBIS_TPU_LIB set they solve.
test-tpu:
	$(MAKE) -C src/google/tpu selftest
	src/google/tpu/tpu_backend_selftest

test: $(LIB) test-tpu
	python3 tests/test_core.py
	python3 tests/test_tensor_v.py
	python3 tests/test_tensor_v_gate.py
	python3 tests/test_crowdsec.py
	python3 tests/test_mikudom.py
	python3 tests/test_goaway.py
	python3 tests/test_mcaptcha.py
	python3 tests/test_altcha.py

# First contact with an Intel VPU/NPU ("Versatile Processing Unit", the
# Meteor Lake+ neural accelerator): does Level Zero see one, and does its
# driver accept our SPIR-V sha256 kernel? Needs only libze_loader at run time
# and the vendored ze_api.h at build time, so it builds and runs anywhere -
# a machine with no VPU reports exactly that. See docs/vpu.md.
.PHONY: vpu-probe
vpu-probe: $(BUILD)/vpu-probe
$(BUILD)/vpu-probe: tools/vpu_probe.c | $(BUILD)
	$(CC) $(CFLAGS) $(INC) -o $@ $< -ldl

shader:
	bash tools/build_shader.sh

# ---------------------------------------------------------------------------
# The universal .so: every backend that can be compiled in, is. Vendor driver
# libraries are dlopen()ed at runtime, so the result runs everywhere; the
# library then probes the machine and picks the best backend it finds.
#
#   make universal              build the one file
#   make universal STRICT=1     fail instead of skipping a missing backend
#   make report                 what is in the .so that is on disk now
# ---------------------------------------------------------------------------
universal:
	@$(MAKE) --no-print-directory clean
	@$(MAKE) --no-print-directory -j$$(nproc) UNIVERSAL=1 $(LIB)
	@$(MAKE) --no-print-directory UNIVERSAL=1 report

report:
	@echo "libanubis_solver.so: $(BACKENDS_IN)"
	@printf '  %-9s %s\n' cpu "yes" \
	    cuda "$(CUDA_ROW)" ptx "yes" \
	    levelzero "$(L0_ROW)" i915 "$(I915_ROW)" vulkan "$(VULKAN_ROW)" \
	    opencl "$(OPENCL_ROW)" tpu "$(TPU_ROW)" fetch "$(FETCH_ROW)" \
	    lz4 "$(LZ4_ROW)"
	@if [ -f $(LIB) ]; then \
	    echo "  deps:    $$(readelf -d $(LIB) 2>/dev/null | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p' | paste -sd' ')"; \
	    echo "  run:     python3 -c \"import anubis_solver as a; print(a.AnubisSolver().backends())\""; \
	else \
	    echo "  $(LIB) not built yet"; \
	fi

clean:
	rm -rf $(BUILD) $(LIB) anubis_api anubis_mcp
	@if [ -f src/google/tpu/Makefile ]; then \
	    $(MAKE) -C src/google/tpu clean >/dev/null 2>&1 || true; \
	fi


# PyPI sdist + wheel. Build from /tmp so the repo's own build/ directory does
# not shadow the `build` module, and let the caller name the platform tag.
dist:
	rm -rf dist
	cd /tmp && python3 -m build --outdir "$(CURDIR)/dist" "$(CURDIR)"
	-twine check dist/*
