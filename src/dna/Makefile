# The DNA tier: SHA-256 as a DNA strand-displacement threshold circuit.
#
#   make            simdna + sha256.dna (the circuit is generated, ~11 MB)
#   make check      hashlib KATs, domain invariants, Anubis searches
#   make strand N=1090   print one wire's DNA domain and its complement
#   make clean
#
# sha256.dna is generated, not checked in: `python3 gen_dna.py sha256.dna`.
CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra
PYTHON  ?= python3
PROG    := sha256.dna
N       ?= 1090

.PHONY: all check strand clean

all: simdna $(PROG)

simdna: simdna.c
	$(CC) $(CFLAGS) -o $@ $<

$(PROG): gen_dna.py
	$(PYTHON) gen_dna.py $@

check: all
	$(PYTHON) check.py

strand: all
	$(PYTHON) gen_dna.py --strand $(N)

clean:
	rm -f simdna $(PROG)
