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

# The four-lane MMI kernel is not working on hardware yet (the self-test
# faults), so the default build is the scalar core. Use MMI=1 to build the
# experimental image.
MMI ?= 0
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
EE_OBJS = main.o ui.o pad.o fmt.o sha256_ps2.o $(MMI_OBJS)
EE_LIBS = -lpad -ldebug -ldraw -lpacket -ldma -lgraph -lkernel -lc

ifeq ($(wildcard $(PS2SDK)/samples/Makefile.pref),)
all:
	@echo "ps2sdk not found at $(PS2SDK)"
	@echo "source the ps2dev environment, or: make PS2DEV=/usr/local/ps2dev"
	@exit 1
else
all: $(EE_BIN)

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
	python3 ../../tools/test_ps2_mmi_asm.py

# A fallback image with the MMI kernel compiled out, in case the console
# does not like the generated instructions. This is also the default build.
scalar:
	$(MAKE) clean
	$(MAKE) MMI=0 EE_BIN=anubis-solver-scalar.elf

# The experimental four-lane MMI image. It does not pass its self-test on the
# console yet, so it is not what `make` produces.
mmi:
	$(MAKE) clean
	$(MAKE) MMI=1 EE_BIN=anubis-solver-mmi.elf

# Boots straight into a known vector, solves it and prints PASS/FAIL.
demo:
	$(MAKE) clean
	$(MAKE) DEMO=1

clean:
	rm -f anubis-solver.elf anubis-solver-scalar.elf anubis-solver-mmi.elf \
	      anubis-solver-test.elf $(EE_OBJS)
	rm -rf build

.PHONY: all run scalar mmi demo hosttest hosttest-mmi clean

ifneq ($(wildcard $(PS2SDK)/samples/Makefile.pref),)
include $(PS2SDK)/samples/Makefile.pref
include $(PS2SDK)/samples/Makefile.eeglobal
endif
