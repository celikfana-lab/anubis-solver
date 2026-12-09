# Anubis sha256 solver for the original PlayStation (PSn00bSDK).
#
#   make            # build/ps1-anubis.exe and build/ps1-anubis.bin/.cue
#   make exe        # just the PS-EXE
#   make iso        # just the CD image (needs the EXE)
#   make hosttest   # build the SHA-256 core on this machine and run its tests
#   make clean
#
# PSn00bSDK is the only dependency. Point SDK at an installed copy:
#
#   make SDK=/opt/psn00bsdk
#
# The default below is where the kit lives on the machine this was written on;
# if it is not there, the build stops with that message instead of a mystery.
SDK ?= $(abspath ../../../../../chobore/toolchain/PSn00bSDK-0.24-Linux)
NAME = ps1-anubis
BUILD = build

CC       = $(SDK)/bin/mipsel-none-elf-gcc
ELF2X    = $(SDK)/bin/elf2x
MKPSXISO = $(SDK)/bin/mkpsxiso
HOSTCC  ?= cc

ifeq ($(wildcard $(CC)),)
$(error PSn00bSDK not found at "$(SDK)"; run make SDK=/path/to/PSn00bSDK)
endif

CFLAGS = -O3 -DNDEBUG=1 -DPSN00BSDK=1 -I$(SDK)/include/libpsn00b \
         -ffreestanding -fno-builtin -nostdlib -fdata-sections \
         -ffunction-sections -fsigned-char -fno-strict-overflow \
         -msoft-float -march=r3000 -mtune=r3000 -mabi=32 -mno-mt -mno-llsc \
         -G8 -fno-pic -mno-abicalls -mgpopt -mno-extern-sdata \
         -Wall -Wextra -Wno-unused-parameter -Wno-unused-function \
         -fno-strict-aliasing

# The same link line the PSn00bSDK CMake helper emits for a GPREL PS-EXE.
LDFLAGS = -T$(SDK)/lib/libpsn00b/ldscripts/exe.ld -nostdlib \
          -Wl,-gc-sections -G8 -static

LIBS = -lgcc \
       $(SDK)/lib/libpsn00b/release/libpsxgpu_exe_gprel.a \
       $(SDK)/lib/libpsn00b/release/libpsxgte_exe_gprel.a \
       $(SDK)/lib/libpsn00b/release/libpsxspu_exe_gprel.a \
       $(SDK)/lib/libpsn00b/release/libpsxcd_exe_gprel.a \
       $(SDK)/lib/libpsn00b/release/libpsxpress_exe_gprel.a \
       $(SDK)/lib/libpsn00b/release/libpsxsio_exe_gprel.a \
       $(SDK)/lib/libpsn00b/release/libpsxetc_exe_gprel.a \
       $(SDK)/lib/libpsn00b/release/libpsxapi_exe_gprel.a \
       $(SDK)/lib/libpsn00b/release/libsmd_exe_gprel.a \
       $(SDK)/lib/libpsn00b/release/liblzp_exe_gprel.a \
       $(SDK)/lib/libpsn00b/release/libc_exe_gprel.a \
       -lgcc

OBJS = $(BUILD)/main.o $(BUILD)/ui.o $(BUILD)/pad.o $(BUILD)/spi_pad.o \
       $(BUILD)/fmt.o $(BUILD)/sha256_ps1.o

all: exe iso

exe: $(BUILD)/$(NAME).exe

$(BUILD)/$(NAME).exe: $(BUILD)/$(NAME).elf
	$(ELF2X) -q $< $@

$(BUILD)/$(NAME).elf: $(OBJS)
	$(CC) $(LDFLAGS) $(OBJS) -o $@ $(LIBS)

$(BUILD)/%.o: %.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

iso: $(BUILD)/$(NAME).bin

$(BUILD)/$(NAME).bin: $(BUILD)/$(NAME).exe iso.xml system.cnf
	$(MKPSXISO) -y -q -o $@ -c $(BUILD)/$(NAME).cue iso.xml

hosttest:
	@mkdir -p $(BUILD)
	$(HOSTCC) -O2 -Wall -Wextra -I. sha256_ps1.c test_host.c \
	    -o $(BUILD)/test_host
	$(BUILD)/test_host

clean:
	rm -rf $(BUILD)

.PHONY: all exe iso hosttest clean
