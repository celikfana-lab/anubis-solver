"""SHA-256 PoW kernel A/B on ZeroGPU (RTX Pro 6000 Blackwell, sm_120).

Loads hand-written PTX through the CUDA *driver* API (cuModuleLoadData), so no
nvcc and no CUDA toolkit are needed at run time -- just libcuda, the same path
the anubis-solver PTX tier uses. Every variant's digest is checked against
hashlib before any timing.

The question: on Turing the INT32 pipe is 16 lanes/block, so a warp integer
instruction costs 2 clocks and moving adds onto the FP32 pipe as IMAD helped
(+5%, measured). Blackwell unifies FP32/INT32 into 128 lanes/SM, so every
instruction should cost 1 clock and the kernel should become issue/latency
bound -- which predicts the IMAD variant is now SLOWER because it emits 19%
more instructions (1652 vs 1392 per hash).
"""
import ctypes, hashlib, os, subprocess
import gradio as gr
import spaces

IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
RESULT_BYTES = 304

def _p(x):
    return ctypes.cast(ctypes.byref(x), ctypes.c_void_p)

class Ctx:
    def __init__(self):
        L = ctypes.CDLL("libcuda.so.1")
        self.L = L
        L.cuInit.argtypes = [ctypes.c_uint]
        L.cuDeviceGet.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_int]
        L.cuDevicePrimaryCtxRetain.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_int]
        L.cuCtxSetCurrent.argtypes = [ctypes.c_void_p]
        L.cuModuleLoadData.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
        L.cuModuleGetFunction.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.c_char_p]
        L.cuMemAlloc.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t]
        L.cuMemcpyDtoH.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_size_t]
        L.cuEventCreate.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_uint]
        L.cuEventRecord.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        L.cuEventSynchronize.argtypes = [ctypes.c_void_p]
        L.cuEventElapsedTime.argtypes = [ctypes.POINTER(ctypes.c_float), ctypes.c_void_p, ctypes.c_void_p]
        L.cuLaunchKernel.argtypes = [ctypes.c_void_p] + [ctypes.c_uint] * 7 + \
                                    [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        L.cuDeviceGetAttribute.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_int, ctypes.c_int]
        self.memset = getattr(L, "cuMemsetD8_v2", L.cuMemsetD8)
        self.memset.argtypes = [ctypes.c_uint64, ctypes.c_char, ctypes.c_size_t]
        rc = L.cuInit(0)
        if rc:
            raise RuntimeError("cuInit rc=%d" % rc)
        dev = ctypes.c_int(0)
        L.cuDeviceGet(ctypes.byref(dev), 0)
        self.dev = dev
        ctx = ctypes.c_void_p()
        L.cuDevicePrimaryCtxRetain(ctypes.byref(ctx), dev)
        L.cuCtxSetCurrent(ctx)
        sm = ctypes.c_int(0)
        L.cuDeviceGetAttribute(ctypes.byref(sm), 16, dev)   # MULTIPROCESSOR_COUNT
        self.sm_count = sm.value
        self.capability = self._cap(dev)
        self.d_res = ctypes.c_uint64()
        if L.cuMemAlloc(ctypes.byref(self.d_res), RESULT_BYTES):
            raise RuntimeError("cuMemAlloc failed")
        self.buf = ctypes.create_string_buffer(RESULT_BYTES)
        self.e0, self.e1 = ctypes.c_void_p(), ctypes.c_void_p()
        L.cuEventCreate(ctypes.byref(self.e0), 0)
        L.cuEventCreate(ctypes.byref(self.e1), 0)

    def _cap(self, dev):
        maj, mnr = ctypes.c_int(0), ctypes.c_int(0)
        self.L.cuDeviceGetAttribute(ctypes.byref(maj), 75, dev)
        self.L.cuDeviceGetAttribute(ctypes.byref(mnr), 76, dev)
        return (maj.value, mnr.value)

    def module(self, ptx):
        mod = ctypes.c_void_p()
        data = ctypes.create_string_buffer(ptx.encode() + b"\0")
        rc = self.L.cuModuleLoadData(ctypes.byref(mod), ctypes.cast(data, ctypes.c_void_p))
        if rc:
            raise RuntimeError("cuModuleLoadData rc=%d" % rc)
        fn = ctypes.c_void_p()
        rc = self.L.cuModuleGetFunction(ctypes.byref(fn), mod, b"sha256_opt_kernel")
        if rc:
            raise RuntimeError("cuModuleGetFunction rc=%d" % rc)
        return fn

    def run(self, fn, ilp, imad, difficulty, base, count, block=256, timed=False):
        threads = max(1, (count + ilp - 1) // ilp)
        blocks = max(1, (threads + block - 1) // block)
        args = [ctypes.c_uint32(v) for v in IV]
        for v in (0, 1, 1, difficulty, 0, base, count):   # prefix_len, mode, use_le, ...
            args.append(ctypes.c_uint32(v))
        if imad:
            args.append(ctypes.c_uint32(1))
        args.append(ctypes.c_uint64(self.d_res.value))
        arr = (ctypes.c_void_p * len(args))(*[_p(a) for a in args])
        if self.memset(self.d_res.value, b"\0", RESULT_BYTES):
            raise RuntimeError("memset failed")
        if timed:
            self.L.cuEventRecord(self.e0, None)
        rc = self.L.cuLaunchKernel(fn, blocks, 1, 1, block, 1, 1, 0, None, arr, None)
        if rc:
            raise RuntimeError("cuLaunchKernel rc=%d" % rc)
        if timed:
            self.L.cuEventRecord(self.e1, None)
            self.L.cuEventSynchronize(self.e1)
            ms = ctypes.c_float()
            self.L.cuEventElapsedTime(ctypes.byref(ms), self.e0, self.e1)
            return ms.value
        self.L.cuModuleGetFunction  # keep
        self.L.cuMemcpyDtoH(self.buf, self.d_res.value, RESULT_BYTES)
        n = int.from_bytes(self.buf.raw[0:4], "little")
        out = []
        for i in range(min(n, 8)):
            o = 16 + 4 * i
            h = 112 + 32 * i
            out.append((int.from_bytes(self.buf.raw[o:o + 4], "little"),
                        self.buf.raw[h:h + 32]))
        return out

def read_clock():
    try:
        r = subprocess.run(["nvidia-smi", "--query-gpu=name,clocks.sm,clocks.max.sm",
                            "--format=csv,noheader,nounits"], capture_output=True, text=True)
        return r.stdout.strip().splitlines()[0] if r.returncode == 0 else None
    except Exception:
        return None

VARIANTS = [
    ("ilp1 plain", "kernels/sha256_ilp1_sm120.ptx", 1, False),
    ("ilp2 plain", "kernels/sha256_ilp2_sm120.ptx", 2, False),
    ("ilp4 plain", "kernels/sha256_ilp4_sm120.ptx", 4, False),
    ("ilp2 imad",  "kernels/sha256_ilp2_imad_sm120.ptx", 2, True),
]
NONCES = 1 << 28
REPS = 4

@spaces.GPU(duration=90)
def bench():
    lines = []
    out = []
    try:
        c = Ctx()
    except Exception as e:
        return "driver API failed: %r\nclock: %s" % (e, read_clock())
    clk = read_clock()
    lines.append("**device**: %s SMs, compute %d.%d, clock %s" %
                 (c.sm_count, c.capability[0], c.capability[1], clk))
    lines.append("")
    lines.append("| variant | digest | best ms | GH/s | vs ilp2 plain |")
    lines.append("|---|---|---:|---:|---:|")
    base_rate = None
    for name, path, ilp, imad in VARIANTS:
        try:
            with open(path) as f:
                ptx = f.read()
            fn = c.module(ptx)
            hits = c.run(fn, ilp, imad, 0, 0, 8)
            ok = len(hits) >= 8 and all(
                h == hashlib.sha256(n.to_bytes(4, "little")).digest() for n, h in hits[:8])
            best = min(c.run(fn, ilp, imad, 255, 0, NONCES, timed=True) for _ in range(REPS))
            gh = NONCES / best / 1e3 if best > 0 else 0.0
            if name == "ilp2 plain":
                base_rate = gh
            rel = (gh / base_rate) if base_rate else 0.0
            lines.append("| %s | %s | %.2f | %.2f | %.2fx |" %
                         (name, "ok" if ok else "MISMATCH", best, gh, rel))
            out.append((name, ok, best, gh))
        except Exception as e:
            lines.append("| %s | ERROR | | | %r |" % (name, e))
    # canary: does a sm_75 PTX also load here (PTX forward compatibility)?
    try:
        with open("kernels/sha256_canary_sm75.ptx") as f:
            c.module(f.read())
        lines.append("")
        lines.append("canary sm_75 PTX: loads on this card (forward-compatible)")
    except Exception as e:
        lines.append("")
        lines.append("canary sm_75 PTX failed: %r" % e)
    return "\n".join(lines)

with gr.Blocks() as demo:
    gr.Markdown("# SHA-256 PTX kernel A/B on ZeroGPU\nRuns on demand; each call spends ~30 s of GPU quota.")
    o = gr.Markdown()
    gr.Button("Run the A/B").click(bench, None, o)
demo.load(bench, None, o) if os.environ.get("ZG_AUTO") else None

demo.queue().launch()
