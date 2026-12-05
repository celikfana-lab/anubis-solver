# Anubis sha256 solver for the PlayStation 2 (ps2sdk).
#
#   make            # build anubis-solver.elf - ps2link, OPL or PCSX2 can run it
#   make hosttest   # build the SHA-256 core on this machine and run its tests
#   make run        # hand the ELF to a PS2 running ps2link (ps2client)
#   make clean
#
# ps2sdk is the only dependency. Either source the usual ps2dev environment
# (PS2DEV + PS2SDK + PATH) or point the build at an install:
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

EE_BIN  = anubis-solver.elf
EE_OBJS = main.o console.o pad.o fmt.o sha256_ps2.o
EE_LIBS = -lpad -ldebug -lgraph -lkernel -lc

all: $(EE_BIN)

run: $(EE_BIN)
	ps2client execee host:$(EE_BIN)

hosttest:
	@mkdir -p build
	$(HOSTCC) -O2 -Wall -Wextra -I. sha256_ps2.c test_host.c \
	    -o build/test_host
	./build/test_host

clean:
	rm -f $(EE_BIN) $(EE_OBJS)
	rm -rf build

.PHONY: all run hosttest clean

include $(PS2SDK)/samples/Makefile.pref
include $(PS2SDK)/samples/Makefile.eeglobal
