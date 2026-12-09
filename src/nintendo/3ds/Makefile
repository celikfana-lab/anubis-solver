# Anubis sha256 solver for the Nintendo 3DS, as a bare-metal FIRM.
#
#   make            # -> build/anubis-solver.firm
#   make hosttest   # the portable core + the SHA-engine model on this PC
#   make size       # section sizes and the FIRM header
#   make clean
#
# Needs devkitARM (arm-none-eabi-gcc). libctru, citro3d and picasso are not
# used: this is the same class of payload as GodMode9, with its own LCD/SHA/
# pad code.
DEVKITARM ?= /opt/devkitpro/devkitARM
CROSS     := $(DEVKITARM)/bin/arm-none-eabi-
CC        := $(CROSS)gcc
OBJCOPY   := $(CROSS)objcopy
SIZE      := $(CROSS)size
READELF   := $(CROSS)readelf
HOSTCC    ?= cc
FIRMTOOL  ?= firmtool
USE_FIRMTOOL ?= 0

BUILD := build
HOSTBUILD := build/host

COMMON := common/anubis_core.c common/sha256_soft.c common/mini.c
A9_SRC := arm9/start.s arm9/main.c
A11_SRC := arm11/start.s arm11/mmu.c arm11/hw.c arm11/main.c

INCLUDES := -Icommon -Ishared -Iarm11 -Iarm9
WARN := -Wall -Wextra -Wno-unused-parameter
BASE := -O2 -std=gnu11 -ffreestanding -fno-builtin -fno-common $(WARN) $(INCLUDES)
A9_FLAGS := $(BASE) -DANUBIS_3DS_ARM9 -mcpu=arm946e-s -march=armv5te -mtune=arm946e-s -marm -mfloat-abi=soft
A11_FLAGS := $(BASE) -mcpu=mpcore -march=armv6k -mtune=mpcore -marm -mfloat-abi=soft

A9_OBJ := $(patsubst arm9/%.s,$(BUILD)/arm9/%.o,$(patsubst arm9/%.c,$(BUILD)/arm9/%.o,$(A9_SRC)))
A11_OBJ := $(patsubst arm11/%.s,$(BUILD)/arm11/%.o,$(patsubst arm11/%.c,$(BUILD)/arm11/%.o,$(A11_SRC)))
A9_OBJ += $(patsubst common/%.c,$(BUILD)/arm9/%.o,$(COMMON)) $(BUILD)/arm9/sha256_hw.o
A11_OBJ += $(patsubst common/%.c,$(BUILD)/arm11/%.o,$(COMMON)) $(BUILD)/mascot.o

.PHONY: all hosttest size clean firmtool dist mascot

all: $(BUILD)/anubis-solver.firm

ifeq ($(USE_FIRMTOOL),1)
$(BUILD)/anubis-solver.firm: $(BUILD)/arm9.elf $(BUILD)/arm11.elf
	$(FIRMTOOL) build $@ -D $(BUILD)/arm9.elf $(BUILD)/arm11.elf \
		-A 0x08006000 0x1FF80000 -C NDMA XDMA
else
$(BUILD)/anubis-solver.firm: $(BUILD)/arm9.bin $(BUILD)/arm11.bin tools/mkfirm.py
	python3 tools/mkfirm.py --arm9 $< --arm11 $(BUILD)/arm11.bin --out $@
endif

# Luma3DS' Makefile packs its boot.firm with the same helper:
#   firmtool build boot.firm -D sysmodules.bin arm11/arm11.elf ... -C XDMA ...
# This target is the two-section version of that command. It needs firmtool
# (pip install firmtool); the default `make` does not.
.PHONY: firmtool
firmtool: $(BUILD)/arm9.elf $(BUILD)/arm11.elf
	$(FIRMTOOL) build $(BUILD)/anubis-solver-firmtool.firm \
		-D $(BUILD)/arm9.elf $(BUILD)/arm11.elf \
		-A 0x08006000 0x1FF80000 -C NDMA XDMA

# Replace the shipped image with the firmtool-built one (the Luma-style path).
dist: firmtool
	cp $(BUILD)/anubis-solver-firmtool.firm anubis-solver.firm
	sha256sum anubis-solver.firm > anubis-solver.firm.sha256
	sha256sum -c anubis-solver.firm.sha256

# The 400x240 top-screen mascot is a raw BGR8 framebuffer in PDC order.
$(BUILD)/mascot.o: assets/mascot.bin
	@mkdir -p $(@D)
	cp $< $(BUILD)/mascot.bin
	cd $(BUILD) && $(OBJCOPY) -I binary -O elf32-littlearm -B arm \
		--rename-section .data=.rodata.mascot,alloc,load,readonly,data,contents \
		mascot.bin mascot.o

mascot:
	python3 tools/make_mascot.py ../../../mascot/anti-anti-ai.png assets/mascot.bin

$(BUILD)/arm9.bin: $(BUILD)/arm9.elf
	$(OBJCOPY) -O binary $< $@

$(BUILD)/arm11.bin: $(BUILD)/arm11.elf
	$(OBJCOPY) -O binary $< $@

$(BUILD)/arm9.elf: $(A9_OBJ) arm9/link.ld
	$(CC) -nostdlib -T arm9/link.ld -Wl,--gc-sections -Wl,--no-warn-rwx-segments -Wl,-Map,$(BUILD)/arm9.map -o $@ $(A9_OBJ) -lgcc

$(BUILD)/arm11.elf: $(A11_OBJ) arm11/link.ld
	$(CC) -nostdlib -T arm11/link.ld -Wl,--gc-sections -Wl,--no-warn-rwx-segments -Wl,-Map,$(BUILD)/arm11.map -o $@ $(A11_OBJ) -lgcc

$(BUILD)/arm9/%.o: arm9/%.c
	@mkdir -p $(@D)
	$(CC) $(A9_FLAGS) -MMD -MP -c -o $@ $<

$(BUILD)/arm9/%.o: arm9/%.s
	@mkdir -p $(@D)
	$(CC) $(A9_FLAGS) -x assembler-with-cpp -c -o $@ $<

$(BUILD)/arm11/%.o: arm11/%.c
	@mkdir -p $(@D)
	$(CC) $(A11_FLAGS) -MMD -MP -c -o $@ $<

$(BUILD)/arm11/%.o: arm11/%.s
	@mkdir -p $(@D)
	$(CC) $(A11_FLAGS) -x assembler-with-cpp -c -o $@ $<

$(BUILD)/arm9/%.o: common/%.c
	@mkdir -p $(@D)
	$(CC) $(A9_FLAGS) -MMD -MP -c -o $@ $<

$(BUILD)/arm11/%.o: common/%.c
	@mkdir -p $(@D)
	$(CC) $(A11_FLAGS) -MMD -MP -c -o $@ $<

hosttest:
	@mkdir -p $(HOSTBUILD)
	$(HOSTCC) -O2 -std=c11 -Wall -Wextra -DANUBIS_3DS_HOSTTEST -Icommon \
		common/anubis_core.c common/sha256_soft.c common/sha256_hw.c test_host.c \
		-o $(HOSTBUILD)/test_host
	./$(HOSTBUILD)/test_host

size: $(BUILD)/arm9.elf $(BUILD)/arm11.elf
	$(SIZE) $^
	$(READELF) -h $(BUILD)/arm9.elf | grep -E 'Entry|Machine'
	$(READELF) -h $(BUILD)/arm11.elf | grep -E 'Entry|Machine'

clean:
	rm -rf $(BUILD) $(HOSTBUILD)

-include $(wildcard $(BUILD)/arm9/*.d $(BUILD)/arm11/*.d)
