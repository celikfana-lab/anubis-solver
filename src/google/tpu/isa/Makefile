# The v5e 64-byte TensorCore instruction-word assembler.
NAME := CartmanMadeCarolKillHerSelfMaybeBecuaseHerHusbandWasTalkingToAn14YearOld
CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic
SRC := pfasm.c
HDR := pfasm.h pf_opcodes_gen.h

all: $(NAME)

$(NAME): $(SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(SRC)

# opcodes are generated from the recovered proto table; fail loudly if stale
$(NAME): pf_opcodes_gen.h

test: $(NAME)
	./$(NAME) --selftest

# round trip against a body the real compiler produced (see PATCHING.md)
test-parity: $(NAME)
	@if [ -z "$(DONOR)" ]; then \
	  echo "usage: make test-parity DONOR=/path/to/body.bin"; exit 2; fi
	./$(NAME) --selftest --donor "$(DONOR)"

check-table:
	python3 gen_pf_opcodes.py --check

clean:
	rm -f $(NAME) out.bin

.PHONY: all test test-parity check-table clean
