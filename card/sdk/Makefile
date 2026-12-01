CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -static -I../linux
BIN      = anubis-chipctl
LIB      = libanubis_chip.a

all: $(BIN) $(LIB)

$(BIN): anubis_chipctl.c anubis_chip.c anubis_chip.h ../linux/anubis_pci.h
	$(CC) $(CFLAGS) -o $@ anubis_chipctl.c anubis_chip.c

$(LIB): anubis_chip.o
	ar rcs $@ $^

anubis_chip.o: anubis_chip.c anubis_chip.h ../linux/anubis_pci.h
	$(CC) $(CFLAGS) -c -o $@ anubis_chip.c

clean:
	rm -f $(BIN) $(LIB) anubis_chip.o
