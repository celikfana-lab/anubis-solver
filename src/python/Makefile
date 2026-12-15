# Python-bytecode tier (CPython 3.15 only)
PYTHON ?= python3.15
PYBC   := anubis315.pyc

all: $(PYBC)

$(PYBC): build.py asm315.py gen_algos.py gen_more.py
	$(PYTHON) build.py

check: $(PYBC)
	$(PYTHON) check.py

bench: $(PYBC)
	$(PYTHON) bench.py

compare: $(PYBC)
	$(PYTHON) bench_compare.py

clean:
	rm -f $(PYBC)

.PHONY: all check bench compare clean
