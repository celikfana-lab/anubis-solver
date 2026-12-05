HIPCC ?= hipcc
HIPFLAGS ?= -O3 -Wall -Wextra

all: probe

probe: probe.cpp
	$(HIPCC) $(HIPFLAGS) -o $@ $<

run: probe
	./probe

clean:
	rm -f probe

.PHONY: all run clean
