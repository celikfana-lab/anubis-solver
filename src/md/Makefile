# Makefile - Anubis sha256 solver for the Sega Mega Drive / Genesis.
#
# Builds with SGDK (the arm of the Makefile that compiles C into a ROM):
#
#     make                 -> out/rom.bin
#     make hosttest        -> the SHA-256 KATs on your PC, no SDK needed
#     make clean
#
# SGDK 2.11 ships a libmd.a built with GCC 13's LTO, while a Linux
# distribution's m68k cross compiler is usually newer (GCC 15 here). Linking
# with -flto then fails with "bytecode stream ... generated with LTO version
# 13.0". The shipped library is built with -ffat-lto-objects, so the native
# code is there too: this Makefile links that and turns the LTO plugin off.
# It also disables the cross toolchain's automatic .note.gnu.build-id section,
# which would land in the middle of the ROM image.
#
# Part of anubis-solver; MIT + attribution, see LICENSE.

GDK ?= ../../../sgdk

ifeq ($(wildcard $(GDK)/makefile.gen),)
$(error SGDK not found at '$(GDK)'. Pass GDK=/path/to/sgdk)
endif

# A native m68k-elf toolchain if one is installed, otherwise the Debian /
# Ubuntu m68k-linux-gnu cross compiler.
ifeq ($(origin PREFIX), undefined)
    PREFIX := $(shell if command -v m68k-elf-gcc >/dev/null 2>&1; \
                       then echo m68k-elf-; else echo m68k-linux-gnu-; fi)
endif

# GCC 15 warns about fixed-size ROM header fields that are exactly full.
EXTRA_FLAGS += -Wno-unterminated-string-initialization
# GCC 15's store merging turns adjacent byte stores into 32-bit stores and can
# place a char buffer at an odd stack offset; on a 68000 that is an address
# error. -mstrict-align does not stop the merge, so disable it explicitly.
EXTRA_FLAGS += -fno-store-merging -fno-tree-vectorize

include $(GDK)/makefile.gen

# SGDK's library and the ROM both want the SDK's own libgcc (68000 multilib),
# not the cross compiler's default.
LIBGCC := $(GDK)/lib/libgcc.a

# Link the fat objects without the LTO plugin (see the note at the top).
$(OUT_DIR)/rom.out: $(OUT_DIR)/sega.o $(OUT_DIR)/cmd_ $(LIBMD)
	$(CC) -fno-lto -m68000 $(GCC_B) -n -T $(GDK)/md.ld -nostdlib \
		$(OUT_DIR)/sega.o @$(OUT_DIR)/cmd_ $(LIBMD) $(LIBGCC) \
		-o $(OUT_DIR)/rom.out -Wl,--gc-sections -Wl,--build-id=none

# ------------------------------------------------------------------
# Host test: the same SHA-256 source, compiled by the host compiler.
# ------------------------------------------------------------------

HOST_CC ?= cc
HOST_CFLAGS ?= -O2 -std=c99 -Wall -Wextra -I.

.PHONY: hosttest clean-host

hosttest: host/test_host
	./host/test_host

host/test_host: host/test_host.c sha256_md.c sha256_md.h sha256_md_vectors.h
	@mkdir -p host
	$(HOST_CC) $(HOST_CFLAGS) -o $@ host/test_host.c sha256_md.c

clean: clean-host

clean-host:
	rm -f host/test_host
