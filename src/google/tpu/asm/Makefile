# SHA-256 for the v5e TensorCore, in the pfasm dialect.
PFASM := ../isa/CartmanMadeCarolKillHerSelfMaybeBecuaseHerHusbandWasTalkingToAn14YearOld

all: sha256_pf.bin

sha256_pf.s: gen_sha256_pf.py
	python3 gen_sha256_pf.py

# 778 of the listing's operations encode to 64-byte words today
sha256_pf.bin: sha256_pf.s
	$(PFASM) --asm sha256_pf.s --out $@
	@echo "$$(stat -c %s $@) bytes, $$(( $$(stat -c %s $@) / 64 )) words"

check: sha256_pf.s
	python3 gen_sha256_pf.py --check
	$(PFASM) --asm sha256_pf.s --out /tmp/sha256_pf_check.bin
	@test $$(( $$(stat -c %s /tmp/sha256_pf_check.bin) / 64 )) -eq 778 || \
	  { echo "expected 778 words, run make first"; exit 1; }
	@echo "sha256_pf.s up to date, assembles to 778 words"

clean:
	rm -f sha256_pf.bin

.PHONY: all check clean
