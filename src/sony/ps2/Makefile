# Anubis sha256 solver for the PlayStation 2 (ps2sdk).
#
#   make            # build anubis-solver.elf - ps2link, OPL or PCSX2 can run it
#   make hosttest   # build the scalar SHA-256 core on this machine and test it
#   make hosttest-mmi  # MMI wrapper on the host + the generated asm in a model
#   make run        # hand the ELF to a PS2 running ps2link (ps2client)
#   make clean
#
# ps2sdk is the only dependency for the ELF. Either source the usual ps2dev
# environment (PS2DEV + PS2SDK + PATH) or point the build at an install:
#
#   make PS2DEV=/usr/local/ps2dev
#
# The default below is where the kit lives on the machine this was written on.
PS2DEV ?= /usr/local/ps2dev
PS2SDK ?= $(PS2DEV)/ps2sdk
EE_TOOL_PREFIX ?= $(PS2DEV)/ee/bin/mips64r5900el-ps2-elf-
HOSTCC ?= cc

# More than the SDK default: the SHA-256 rounds are the hot loop and the EE
# has plenty of I-cache for the unrolled schedule.
EE_OPTFLAGS ?= -O3
EE_CFLAGS += -fno-strict-aliasing

# The four-lane MMI kernel is the default: it self-tests itself against the
# scalar core at boot and falls back to scalar C if the console disagrees.
# MMI=0 builds the scalar-only image.
MMI ?= 1
DEMO ?= 0
ifeq ($(DEMO),1)
EE_CFLAGS += -DPS2_DEMO_VECTOR
EE_BIN ?= anubis-solver-test.elf
else
EE_BIN ?= anubis-solver.elf
endif
ifeq ($(MMI),0)
EE_CFLAGS += -DPS2_NO_MMI
MMI_OBJS =
else
MMI_OBJS = sha256_ps2_mmi.o sha256_mmi.o
endif
EE_OBJS = main.o ui.o pad.o fmt.o sha256_ps2.o iop_client.o $(MMI_OBJS)

# The IOP worker (an R3000A module) is embedded into the ELF, so the result is
# still one file to copy to a memory card or USB stick.
IOP_DIR = iop
IOP_IRX = $(IOP_DIR)/sha256_iop.irx
IOP_HDR = iop_sha256_irx.h
EE_LIBS = -lpad -ldebug -ldraw -lpacket -ldma -lgraph -lpatches -lkernel -lc

ifeq ($(wildcard $(PS2SDK)/samples/Makefile.pref),)
all:
	@echo "ps2sdk not found at $(PS2SDK)"
	@echo "source the ps2dev environment, or: make PS2DEV=/usr/local/ps2dev"
	@exit 1
else
all: $(EE_BIN)

$(IOP_IRX): $(IOP_DIR)/sha256_iop.c $(IOP_DIR)/sha256_core.c \
            ../ps1/sha256_ps1.c ../ps1/sha256_ps1.h iop_sha256.h
	$(MAKE) -C $(IOP_DIR) PS2DEV=$(PS2DEV) PS2SDK=$(PS2SDK) \
	    PATH=$(PS2SDK)/bin:$(PS2DEV)/bin:$(PS2DEV)/iop/bin:$$PATH

$(IOP_HDR): $(IOP_IRX) ../../../tools/embed_irx.py
	python3 ../../../tools/embed_irx.py $(IOP_IRX) $(IOP_HDR)

iop_client.o: $(IOP_HDR)

run: $(EE_BIN)
	ps2client execee host:$(EE_BIN)
endif

hosttest:
	@mkdir -p build
	$(HOSTCC) -O2 -Wall -Wextra -I. sha256_ps2.c test_host.c \
	    -o build/test_host
	./build/test_host

# The MMI wrapper on the host (scalar compression stands in for the EE
# instructions), then the generated assembly executed by a 128-bit model.
hosttest-mmi:
	@mkdir -p build
	$(HOSTCC) -O2 -Wall -Wextra -I. sha256_ps2.c sha256_ps2_mmi.c \
	    test_host_mmi.c -o build/test_host_mmi
	./build/test_host_mmi
	python3 ../../../tools/test_ps2_mmi_asm.py

# A fallback image with the MMI kernel compiled out, in case the console
# does not like the generated instructions.
scalar:
	$(MAKE) clean
	$(MAKE) MMI=0 EE_BIN=anubis-solver-scalar.elf

# The four-lane MMI image under its own name (what `make` produces now).
mmi:
	$(MAKE) clean
	$(MAKE) MMI=1 EE_BIN=anubis-solver-mmi.elf

# Boots straight into a known vector, solves it and prints PASS/FAIL.
demo:
	$(MAKE) clean
	$(MAKE) DEMO=1

clean:
	rm -f anubis-solver.elf anubis-solver-scalar.elf anubis-solver-mmi.elf \
	      anubis-solver-test.elf $(EE_OBJS) $(IOP_HDR)
	rm -rf build
	$(MAKE) -C $(IOP_DIR) clean

.PHONY: all run scalar mmi demo hosttest hosttest-mmi clean

ifneq ($(wildcard $(PS2SDK)/samples/Makefile.pref),)
include $(PS2SDK)/samples/Makefile.pref
include $(PS2SDK)/samples/Makefile.eeglobal
endif
