# Anubis solver for MS-DOS (16-bit, VGA mode 13h).
#
#   make                 # -> ANUBIS.EXE (Open Watcom, 16-bit DOS)
#   make hosttest        # the SHA-256 known answers on this machine
#   make run             # ANUBIS.EXE in DOSBox
#   make clean
#
# The build needs Open Watcom 2.0. Point WATCOM at the tree that holds
# binl64/wcl and lib286; the snapshot tarball from
# https://github.com/open-watcom/open-watcom-v2/releases works as-is:
#
#   make WATCOM=/opt/watcom
#
# Nothing here is a Linux binary: wcl is the Linux-hosted compiler and it
# emits a real 16-bit DOS executable.
WATCOM ?= /opt/watcom
WCL    ?= $(WATCOM)/binl64/wcl
CC     ?= cc

# -ms small model (one 64 KB code segment, one 64 KB data segment),
# -3  386 instructions (32-bit longs in registers, which SHA-256 wants),
# -ot optimise for time, -zq quiet, -bt=dos target DOS.
WCFLAGS ?= -ms -3 -ot -zq -bt=dos -zastd=c99 -i=$(WATCOM)/h

SRC = main.c ui.c sha256.c
HDR = ui.h sha256.h sha256_rounds.h sha256_vectors.h font8x8.h

# wcl looks for wcc/wlink/wlib on PATH and for the runtime libraries under
# $WATCOM, so the compiler tree has to be on PATH for the recipe only.
WATCOM_ENV = WATCOM=$(WATCOM) INCLUDE=$(WATCOM)/h \
             PATH=$(WATCOM)/binl64:$$PATH

all: ANUBIS.EXE

ANUBIS.EXE: $(SRC) $(HDR)
	$(WATCOM_ENV) $(WCL) $(WCFLAGS) -fe=$@ $(SRC)
	@echo "built $@"

hosttest:
	@mkdir -p build
	$(CC) -O2 -Wall -Wextra -I. sha256.c test_host.c -o build/test_host
	./build/test_host

run: ANUBIS.EXE
	dosbox -c "mount c ." -c "c:" -c "cycles auto" -c "ANUBIS.EXE"

clean:
	rm -f ANUBIS.EXE *.obj *.o
	rm -rf build

.PHONY: all hosttest run clean
