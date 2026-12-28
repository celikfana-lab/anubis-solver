# SHA-256 for the v5e TensorCore:
#   sha256_pf.s   legacy partial pxc/pfasm-dialect listing
#   sha256_vxc.s  complete vxc listing, assembled by libtpu's native encoder
PFASM := ../isa/CartmanMadeCarolKillHerSelfMaybeBecuaseHerHusbandWasTalkingToAn14YearOld
VXCASM := ../isa/vxcasm.py
VXCGEN := gen_sha256_vxc.py

all: sha256_pf.bin vxc

sha256_pf.s: gen_sha256_pf.py
	python3 gen_sha256_pf.py

# 778 of the listing's operations encode to 64-byte words today
sha256_pf.bin: sha256_pf.s
	$(PFASM) --asm sha256_pf.s --out $@
	@echo "$$(stat -c %s $@) bytes, $$(( $$(stat -c %s $@) / 64 )) words"

vxc: sha256_vxc.s sha256_vxc.bin

sha256_vxc.s: $(VXCGEN)
	python3 $(VXCGEN) --out $@

sha256_vxc.bin: sha256_vxc.s
	python3 $(VXCASM) $< -o $@
	@echo "$$(stat -c %s $@) bytes, $$(( $$(stat -c %s $@) / 64 )) bundles"

check: sha256_pf.s
	python3 gen_sha256_pf.py --check
	$(PFASM) --asm sha256_pf.s --out /tmp/sha256_pf_check.bin
	@test $$(( $$(stat -c %s /tmp/sha256_pf_check.bin) / 64 )) -eq 778 || \
	  { echo "expected 778 words, run make first"; exit 1; }
	@echo "sha256_pf.s up to date, assembles to 778 words"

check-vxc: sha256_vxc.s
	python3 $(VXCGEN) --check
	python3 test_sha256_vxc.py
	@echo "sha256_vxc.s up to date, emulates and encodes cleanly"

clean:
	rm -f sha256_pf.bin sha256_vxc.bin

.PHONY: all check check-vxc clean vxc
