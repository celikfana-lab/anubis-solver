CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -static -I../linux
BIN      = anubis-chipctl
LIB      = libanubis_chip.a

all: $(BIN) $(LIB)

# Dynamic test for the card client inside libanubis_solver.so.  Built on demand
# by card/tools/vchip_qemu_test.sh; it is not part of `all` because it needs the
# repository's .so to exist.
so_card_test: so_card_test.c ../linux/anubis_pci.h
	$(CC) -O2 -Wall -Wextra -I../../include -o $@ so_card_test.c \
	    -L../.. -lanubis_solver -Wl,-rpath,'$$ORIGIN' -pthread

$(BIN): anubis_chipctl.c anubis_chip.c anubis_chip.h ../linux/anubis_pci.h
	$(CC) $(CFLAGS) -o $@ anubis_chipctl.c anubis_chip.c

$(LIB): anubis_chip.o
	ar rcs $@ $^

anubis_chip.o: anubis_chip.c anubis_chip.h ../linux/anubis_pci.h
	$(CC) $(CFLAGS) -c -o $@ anubis_chip.c

clean:
	rm -f $(BIN) $(LIB) anubis_chip.o so_card_test
