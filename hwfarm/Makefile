# hwfarm — 1024 independent Anubis challenge solvers in Verilog
#
#   make sim        run every testbench (scaled-down farm; see SIM_CORES/SIM_LANES)
#   make vectors    regenerate tb/vec_jobs.vh from tools/gen_vectors.py
#   make area       Yosys gate/flop count for one pipelined lane
#   make clean

IVERILOG  ?= iverilog
VVP       ?= vvp
YOSYS     ?= yosys
VERILATOR ?= $(shell command -v verilator 2>/dev/null || echo ../../verilator/bin/verilator)

IVFLAGS  ?= -g2012 -I rtl -I tb

SIM_CORES ?= 1
SIM_LANES ?= 1

RTL_COMMON = rtl/sha256_round.v rtl/sha256_pipe.v rtl/bcd_add.v
RTL_FARM   = rtl/pow_lane.v rtl/solver_core.v rtl/fifo_sync.v rtl/anubis_farm.v
RTL_ALL    = $(RTL_COMMON) $(RTL_FARM)

.PHONY: all sim vsim vectors area clean

all: sim

build:
	@mkdir -p build

build/tb_sha256_pipe: tb/tb_sha256_pipe.v rtl/sha256_pipe.v rtl/sha256_round.v | build
	$(IVERILOG) $(IVFLAGS) -o $@ tb/tb_sha256_pipe.v rtl/sha256_pipe.v rtl/sha256_round.v

build/tb_bcd: tb/tb_bcd.v rtl/bcd_add.v | build
	$(IVERILOG) $(IVFLAGS) -o $@ tb/tb_bcd.v rtl/bcd_add.v

# include the geometry in the output name so changing SIM_CORES/LANES rebuilds
SIMTAG = $(SIM_CORES)x$(SIM_LANES)
build/tb_anubis_farm_$(SIMTAG): tb/tb_anubis_farm.v $(RTL_ALL) tb/vec_jobs.vh | build
	$(IVERILOG) $(IVFLAGS) -Ptb_anubis_farm.N_CORES=$(SIM_CORES) \
	  -Ptb_anubis_farm.LANES=$(SIM_LANES) -o $@ tb/tb_anubis_farm.v $(RTL_ALL)

vectors:
	python3 tools/gen_vectors.py

sim: build/tb_sha256_pipe build/tb_bcd build/tb_anubis_farm_$(SIMTAG)
	@echo '== sha256 pipeline =='
	@$(VVP) build/tb_sha256_pipe | grep -v VCD
	@echo '== bcd counter =='
	@$(VVP) build/tb_bcd
	@echo '== farm ($(SIM_CORES) cores x $(SIM_LANES) lanes) =='
	@$(VVP) build/tb_anubis_farm_$(SIMTAG) | grep -v VCD

# Verilator: same farm, ~1000x faster. This is how you run a realistic
# core count (SIM_CORES=64 LANES=4 and up, depending on host RAM).
VJOBS  ?= 0
VFLAGS = --cc --exe --build -j $(VJOBS) -O3 -Wno-fatal -I$(CURDIR)/rtl -CFLAGS -O2 \
         --output-split 20000 --output-split-cfuncs 20000 \
         --top-module anubis_farm \
         -GN_CORES=$(SIM_CORES) -GLANES=$(SIM_LANES) \
         -GJOBFIFO_DEPTH=64 -GRESFIFO_DEPTH=64

# one build directory per configuration, so changing SIM_CORES rebuilds
VDIR = build/obj_farm_$(SIM_CORES)x$(SIM_LANES)

# Absolute paths: Verilator's generated make runs inside --Mdir, so relative
# source/include paths break on older/system Verilator builds.
VSIM_SRCS = $(CURDIR)/tb/sim_farm.cpp $(addprefix $(CURDIR)/,$(RTL_ALL))

$(VDIR)/Vanubis_farm: $(RTL_ALL) tb/sim_farm.cpp | build
	$(VERILATOR) $(VFLAGS) --Mdir $(abspath $(VDIR)) -o Vanubis_farm \
	  $(VSIM_SRCS)

vsim: $(VDIR)/Vanubis_farm
	./$(VDIR)/Vanubis_farm tb/vec_jobs.txt

# One fully pipelined lane, exactly as instantiated in pow_lane.
area:
	$(YOSYS) -q -p "read_verilog -sv rtl/sha256_round.v rtl/sha256_pipe.v; \
	  synth -top sha256_pipe -chparam HOLD_MID 1; stat" 2>&1 | tail -40

clean:
	rm -rf build
