# hxfarm — 512 HashX cores, one challenge each, behind one router
#
#   make sim        run the farm (scaled down; see SIM_CORES / SIM_JOBS)
#   make vectors    regenerate tb/vec_hxfarm.hex from the C HashX reference
#   make vsim       Verilator build+run, ~100x faster than Icarus
#   make area       Yosys cell count for one core
#   make clean
#
# The HashX interpreter, PRF and SipRound are the ones in beyond/rtl/hashx/;
# the FIFO is hwfarm's. This directory only adds the core wrapper, the program
# store and the router.

IVERILOG  ?= iverilog
VVP       ?= vvp
YOSYS     ?= yosys
CC        ?= cc
VERILATOR ?= $(shell command -v verilator 2>/dev/null || echo ../../verilator/bin/verilator)

IVFLAGS  ?= -g2012 -I rtl

SIM_CORES  ?= 2
SIM_JOBS   ?= 3
VSIM_JOBS  ?= 64
VJOBS      ?= 0
VSPLIT     ?= 20000

B = build

HXRTL := ../beyond/rtl/hashx/sipround.v ../beyond/rtl/hashx/hashx_prf.v \
         ../beyond/rtl/hashx/hashx_exec.v ../beyond/rtl/hashx/hashx_top.v \
         ../beyond/rtl/hashx/anubis_hashx_solve.v
RTL   := rtl/hx_prog_ram.v rtl/hx_core.v rtl/hxfarm.v ../hwfarm/rtl/fifo_sync.v \
         $(HXRTL)
REF   := ../src/hashx
VEC   := tb/vec_hxfarm.hex

.PHONY: all sim vsim vectors area clean

all: sim

$(B):
	@mkdir -p $(B)

# ---- vectors (from the C reference, not committed) ---------------------
$(B)/gen_vectors: tools/gen_vectors.c $(REF)/hashx.c | $(B)
	$(CC) -O2 -I $(REF) -o $@ tools/gen_vectors.c $(REF)/hashx.c

$(VEC): $(B)/gen_vectors
	$(B)/gen_vectors $@ 512

vectors: $(VEC)

# ---- Icarus: the whole farm, small ------------------------------------
# geometry in the name so changing SIM_CORES/SIM_JOBS rebuilds
SIMTAG = $(SIM_CORES)x$(SIM_JOBS)
$(B)/tb_hxfarm_$(SIMTAG): tb/tb_hxfarm.v $(RTL) $(VEC) | $(B)
	$(IVERILOG) $(IVFLAGS) -Ptb_hxfarm.N_CORES=$(SIM_CORES) \
	  -Ptb_hxfarm.NJOBS=$(SIM_JOBS) -o $@ tb/tb_hxfarm.v $(RTL)

sim: $(B)/tb_hxfarm_$(SIMTAG)
	$(VVP) $(B)/tb_hxfarm_$(SIMTAG)

# ---- Verilator: the same farm, fast -----------------------------------
VFLAGS = --cc --exe --build -j $(VJOBS) -O3 -Wno-fatal -I$(CURDIR)/rtl -CFLAGS -O2 \
         --output-split $(VSPLIT) --output-split-cfuncs $(VSPLIT) \
         --top-module hxfarm -GN_CORES=$(SIM_CORES) \
         -GJOBFIFO_DEPTH=64 -GPROGFIFO_DEPTH=64 -GRESFIFO_DEPTH=64

VDIR = $(B)/obj_hxfarm_$(SIM_CORES)

# Absolute paths: Verilator's generated make runs inside --Mdir, so relative
# source/include paths break on older/system Verilator builds.
VSIM_SRCS = $(CURDIR)/tb/sim_hxfarm.cpp $(abspath $(RTL))

$(VDIR)/Vhxfarm: $(RTL) tb/sim_hxfarm.cpp $(VEC) | $(B)
	$(VERILATOR) $(VFLAGS) --Mdir $(abspath $(VDIR)) -o Vhxfarm $(VSIM_SRCS)

vsim: $(VDIR)/Vhxfarm
	./$(VDIR)/Vhxfarm $(VEC) $(VSIM_JOBS)

# ---- area --------------------------------------------------------------
# One core: the interpreter, PRF, finalisation and the 8 KiB program store.
area:
	$(YOSYS) -p "read_verilog -sv -Irtl rtl/hx_prog_ram.v rtl/hx_core.v \
	  $(HXRTL); synth -top hx_core -flatten; stat" 2>&1 | tail -30

clean:
	rm -rf $(B)
