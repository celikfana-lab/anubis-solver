# Anubis sha256 solver for the Dream Multimedia DM500-S.
#
#   make                # build/dreambox: static ELF32 big-endian PowerPC
#   make hosttest       # portable core KATs + the PS1 d12 vector on this PC
#   make preview        # render the three screen states to build/*.ppm
#   make clean
#
# The target is freestanding: no libc, no libgcc, no dynamic loader. Only the
# kernel's syscall ABI and the 2.6.9 vulcanfb / /proc interfaces are used.
#
# Build with a cross gcc (Debian/Ubuntu: gcc-powerpc-linux-gnu and
# binutils-powerpc-linux-gnu):
#
#   make
#
# Or with clang plus the PowerPC binutils:
#
#   make CC=clang TARGET=--target=powerpc-linux-gnu \
#        LD=/path/to/powerpc-linux-gnu-ld
#
CROSS   ?= powerpc-linux-gnu-
CC      = $(CROSS)gcc
LD      = $(CROSS)ld
HOSTCC  ?= cc
TARGET  ?=

BUILD   = build
CFLAGS  = $(TARGET) -O2 -mcpu=405 -mbig-endian -msoft-float -ffreestanding \
          -fno-builtin -fno-common -fno-stack-protector -fno-pic -fno-pie \
          -fno-asynchronous-unwind-tables -Wall -Wextra \
          -Wno-unused-parameter -I.
LDFLAGS = -EB -m elf32ppclinux -static -e _start

OBJS = $(BUILD)/start.o $(BUILD)/main.o $(BUILD)/ui.o $(BUILD)/fmt.o \
       $(BUILD)/platform.o $(BUILD)/minilib.o $(BUILD)/anubis_core.o \
       $(BUILD)/sha256_soft.o

HDR = anubis_config.h anubis_core.h fmt.h font8x8.h minilib.h palette.h \
      platform.h sha256_soft.h ui.h

all: $(BUILD)/dreambox

$(BUILD)/dreambox: $(OBJS)
	$(LD) $(LDFLAGS) $(OBJS) -o $@
	@echo "built $@"

$(BUILD)/%.o: %.c $(HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

hosttest:
	@mkdir -p $(BUILD)
	$(HOSTCC) -O2 -Wall -Wextra -I. anubis_core.c sha256_soft.c test_host.c \
	    -o $(BUILD)/test_host
	$(BUILD)/test_host

preview:
	@mkdir -p $(BUILD)
	$(HOSTCC) -O2 -Wall -Wextra -I. ui.c fmt.c anubis_core.c sha256_soft.c \
	    test_ui.c -o $(BUILD)/test_ui
	cd $(BUILD) && ./test_ui

clean:
	rm -rf $(BUILD)

.PHONY: all hosttest preview clean
