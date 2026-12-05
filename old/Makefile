# Build the archived flixbrute solver and the head-to-head harness.
#
#   make            both benches
#   make run        the comparison table (results/old-vs-new.json + stdout)
#   make check-work nonce+1 vs the solver's exact candidate counter
#
# The archive sources are copied byte-for-byte from flixbrute; this Makefile is
# new (flixbrute's own Makefile links SDL, mpv and libcurl, none of which the
# solver needs). Flags mirror flixbrute's rule: src/*.c at -O3 without
# -march=native, the vendored Argon2 at -march=native because its fill_block is
# ISA-sensitive.
CC      ?= cc
CFLAGS  ?= -O3 -g -Wall -Wextra
NATIVE  ?= -march=native
INC     := -Isrc -I3rdparty/argon2
LDLIBS  := -lcrypto -lpthread -lm

ARGO_SRC := 3rdparty/argon2/argon2.c 3rdparty/argon2/core.c 3rdparty/argon2/encoding.c \
            3rdparty/argon2/opt.c 3rdparty/argon2/thread.c 3rdparty/argon2/blake2/blake2b.c
ARGO_OBJ := $(ARGO_SRC:.c=.o)
OLD_SRC  := src/anubis.c src/hashx.c src/util.c
OLD_OBJ  := $(OLD_SRC:.c=.o)

.PHONY: all run check-work clean
all: bench_old bench_new

src/%.o: src/%.c
	$(CC) $(CFLAGS) -std=gnu11 $(INC) -c $< -o $@

3rdparty/argon2/%.o: 3rdparty/argon2/%.c
	$(CC) $(CFLAGS) $(NATIVE) -std=gnu11 $(INC) -c $< -o $@

bench_old.o: bench_old.c
	$(CC) $(CFLAGS) -std=gnu11 $(INC) -c $< -o $@

bench_old: $(OLD_OBJ) $(ARGO_OBJ) bench_old.o
	$(CC) -o $@ $^ $(LDLIBS)

bench_new: bench_new.c ../libanubis_solver.so
	$(CC) $(CFLAGS) -std=gnu11 -I../include -o $@ bench_new.c \
	    -L.. -lanubis_solver -Wl,-rpath,'$$ORIGIN/..' -lm

run: all
	./compare.py

check-work: bench_old
	./check_work_estimator.py

clean:
	rm -f bench_old bench_new bench_old.o $(OLD_OBJ) $(ARGO_OBJ)
