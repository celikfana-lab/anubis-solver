# The IOP half of the Anubis solver: an IRX module that hashes a nonce range
# with the PS1 port's one-block core and answers over SIF commands.
#
#   make            # -> sha256_iop.irx (embedded into the EE ELF by the parent)
#   make clean
#
# Needs the IOP toolchain from ps2sdk (mipsel-none-elf-gcc) plus iopfixup,
# which lives in $(PS2SDK)/bin.
PS2DEV ?= /usr/local/ps2dev
PS2SDK ?= $(PS2DEV)/ps2sdk

# The core is the PS1 port's, compiled in through sha256_core.c.
IOP_BIN  = sha256_iop.irx
IOP_OBJS = sha256_iop.o sha256_core.o

# ../iop_sha256.h is shared with the EE side.
IOP_INCS := -I..

all: $(IOP_BIN)

clean:
	rm -f $(IOP_BIN) sha256_iop.notiopmod.elf sha256_iop.notiopmod.stripped.elf
	rm -rf obj

include $(PS2SDK)/samples/Makefile.pref
include $(PS2SDK)/samples/Makefile.iopglobal
