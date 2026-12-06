# Malbolge20 tier: SHA-256 source, native check, and the x86-64 fast engine.
#
#   make            sha256 (native reference) + fast20 (x86-64 engine)
#   make check      SHA-256 known-answer tests against the native build
#   make bench      reference interpreter vs fast20 on the hello20 sample
#   make sha256.mg  Malbolge20 pseudo-instructions (needs pyMalbolge)
#   make sha256.mc  low-level assembly
#
# The last two targets need a pyMalbolge checkout:
#   git clone https://github.com/Aiaid/pyMalbolge
#   make MALBOLGE_DIR=/path/to/pyMalbolge sha256.mc
CC       ?= cc
CFLAGS   ?= -O2 -Wall -Wextra
MALBOLGE_DIR ?= $(HOME)/pyMalbolge
REF      := ../../3rd_party/malbolge20-interpreter

.PHONY: all check bench clean
all: sha256 fast20

sha256: sha256.c native_eof.h
	$(CC) $(CFLAGS) -include native_eof.h -o $@ sha256.c

fast20: fast20.c
	$(CC) $(CFLAGS) -o $@ fast20.c

check: sha256
	@head -c 68 /dev/zero | ./sha256 | xxd -p -c 256 | grep -qx 1751ac12e70e15b4f76c16775cd329ae55973b612521dab2de828a5cdb6c8ab3 && echo "sha256(68 zero bytes): ok"
	@python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(68)))' | ./sha256 | xxd -p -c 256 | grep -qx 7ded979c0153ebb9ef28a15a314d0b27b41c4f8eed700b54974b48eb3ecaf91c && echo "sha256(0..67): ok"

bench: fast20
	@echo "reference:"; /usr/bin/time -f "  %e s  %M KB" $(REF)/malbolge20 $(REF)/sample/hello20.mb
	@echo "fast20:";    /usr/bin/time -f "  %e s  %M KB" ./fast20 --stats $(REF)/sample/hello20.mb

# PyMalbolge is MIT-licensed and not vendored. Set PYTHONPATH or MALBOLGE_DIR.
sha256.mg: sha256.c
	PYTHONPATH=$(MALBOLGE_DIR):$$PYTHONPATH python3 -c 'from malbolge.compiler.c2mg import compile_c_to_mg; open("sha256.mg","w").write(compile_c_to_mg(open("sha256.c").read()))'

sha256.mc: sha256.mg
	PYTHONPATH=$(MALBOLGE_DIR):$$PYTHONPATH python3 -c 'from malbolge.compiler.mg2mc import translate_mg_to_mc; open("sha256.mc","w").write(translate_mg_to_mc(open("sha256.mg").read()))'

clean:
	rm -f sha256 fast20 sha256.mg sha256.mc sha256.mb

.PHONY: sha256.mg sha256.mc
