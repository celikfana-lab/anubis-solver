# The Brainfuck tier: SHA-256 over the 68-byte Anubis message, generated as a
# real Brainfuck program and run by `fastbf`.
#
#   make            fastbf + sha256.b (the .b is generated, ~307 MB)
#   make check      known-answer tests + Anubis nonce searches vs hashlib
#   make bench      one-hash timing through the engine
#   make clean
#
# sha256.b is generated, not checked in: `python3 gen_sha256.py sha256.b`.
CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra
PYTHON  ?= python3

PROG := sha256.b

.PHONY: all check bench clean

all: fastbf $(PROG)

fastbf: fastbf.c
	$(CC) $(CFLAGS) -o $@ $<

$(PROG): gen_sha256.py
	$(PYTHON) gen_sha256.py $@

check: all
	$(PYTHON) check.py

bench: all
	$(PYTHON) bench.py

clean:
	rm -f fastbf $(PROG)
