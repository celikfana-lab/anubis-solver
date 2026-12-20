# hassasm - SM75 (Turing) HASS assembler
CXX ?= g++
CC ?= cc
CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra
LDFLAGS ?=

all: hassasm

hassasm: hass.cpp hass_tables.inc hass_selftest.inc
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ hass.cpp

selftest: hassasm
	./hassasm --selftest

examples: hassasm
	./hassasm examples/hello.s -o examples/hello.cubin
	./hassasm examples/one_plus_one.s -o examples/one_plus_one.cubin
	./hassasm examples/coin_flip.s -o examples/coin_flip.cubin

host: examples
	$(CC) -O2 -Wall -Wextra examples/run.c -ldl -o examples/run_example
	$(CC) -O2 -Wall -Wextra examples/coin_flip_game.c -ldl -o examples/coin_flip_game

test: selftest examples

clean:
	rm -f hassasm examples/hello.cubin examples/one_plus_one.cubin examples/coin_flip.cubin examples/run_example examples/coin_flip_game *.o

.PHONY: all selftest examples host test clean
