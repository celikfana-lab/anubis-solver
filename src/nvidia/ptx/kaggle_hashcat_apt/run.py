#!/usr/bin/env python3
"""Same-session, clock-logged SHA-256 comparison: distro hashcat mode 1400 vs
our hand-written PTX Anubis PoW kernel, on a Kaggle 2x Tesla T4 box.

The first attempt built hashcat from source inside the GPU session; Kaggle
cancelled that kernel twice at exactly the moment the build started. This
variant does not build anything: it installs the distribution's hashcat
(6.2.6, OpenCL) and sets up the NVIDIA ICD, so the GPU session stays short.

Both sides hash exactly one 64-byte block per candidate:

  hashcat -m 1400 : SHA-256(password), candidates built on the host
  ours            : SHA-256(midstate || 4-byte nonce), leading-zero check

hashcat 6.2.6 does not emit JSON, so its speed comes from the
"Speed.#N.........: 3194.4 MH/s" line and its clock comes from an nvidia-smi
sampler that runs during the benchmark (the header's "Clock" line is the
device maximum, 1590, not what it ran at). Our side uses the CUDA-event
kernel time the loader reports, and the same sampler.
"""
import ctypes
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

OUT = Path("/kaggle/working")
SRC = Path(__file__).resolve().parent
REPO_URL = "https://github.com/celikfana-lab/anubis-solver.git"
CUB = OUT / "cubins"

MODE = 1400
TOTAL = 1 << 30
REPS = 3
ROUNDS = 3
WARMUP_S = 2.5

IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

STATUS = {"stage": "start"}
LOCK = threading.Lock()


def stage(name, **kw):
    STATUS.update({"stage": name, **kw})
    (OUT / "status.json").write_text(json.dumps(STATUS))
    print("STAGE %s %s" % (name, json.dumps(kw)), flush=True)


def sh(cmd, cwd=None, env=None, timeout=1800, check=False, quiet=False):
    e = dict(os.environ)
    if env:
        e.update(env)
    if not quiet:
        print("$", cmd if isinstance(cmd, str) else " ".join(cmd), flush=True)
    try:
        r = subprocess.run(cmd, shell=isinstance(cmd, str), cwd=cwd, env=e,
                           capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        class R:
            returncode = 127
            stdout = ""
            stderr = str(exc)
        return R()
    except subprocess.TimeoutExpired as exc:
        class R:
            returncode = 124
            stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            stderr = "timeout after %ss" % timeout
        return R()
    if not quiet:
        if r.stdout:
            print(r.stdout[-2500:], flush=True)
        if r.returncode != 0 and r.stderr:
            print(r.stderr[-2500:], flush=True)
    if check and r.returncode != 0:
        raise RuntimeError("failed: %s" % (cmd,))
    return r


def gpu_list():
    return sh("nvidia-smi -L", check=False).stdout.strip()


def nvsmi_clock(phys):
    try:
        r = subprocess.run(
            ["nvidia-smi", "-i", str(phys),
             "--query-gpu=clocks.sm,clocks.max.sm,temperature.gpu,power.draw",
             "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            return None
        p = [x.strip() for x in r.stdout.splitlines()[0].split(",")]
        return {"sm_mhz": int(p[0]), "max_mhz": int(p[1]),
                "temp_c": float(p[2]), "power_w": float(p[3])}
    except Exception:
        return None


class Sampler(threading.Thread):
    def __init__(self, phys, period=0.2):
        super().__init__(daemon=True)
        self.phys = phys
        self.period = period
        self.samples = []
        self.stop = False

    def run(self):
        while not self.stop:
            c = nvsmi_clock(self.phys)
            with LOCK:
                if c:
                    self.samples.append(c)
            time.sleep(self.period)

    def summary(self):
        with LOCK:
            s = list(self.samples)
        if not s:
            return None
        sm = sorted(x["sm_mhz"] for x in s)
        return {"n": len(s), "sm_mhz_median": sm[len(sm) // 2],
                "sm_mhz_min": sm[0], "sm_mhz_max": sm[-1],
                "temp_c_max": max(x["temp_c"] for x in s),
                "power_w_median": sorted(x["power_w"] for x in s)[len(s) // 2]}


def resolve_src():
    global SRC
    if (SRC / "ptx_loader.c").exists():
        return SRC
    repo = OUT / "anubis-solver"
    print("$ git clone", REPO_URL, "(kernel files not uploaded)", flush=True)
    subprocess.run(["git", "clone", "--depth", "1", REPO_URL, str(repo)],
                   capture_output=True, text=True, timeout=900)
    SRC = repo / "src" / "nvidia" / "ptx"
    return SRC


resolve_src()


# --------------------------------------------------------------------------
# our kernel
# --------------------------------------------------------------------------
def compile_loader():
    so = str(OUT / "libanubis_ptx_loader.so")
    base = ["gcc", "-O2", "-shared", "-fPIC", "-o", so, "ptx_loader.c"]
    incs = []
    for pat in ("/usr/local/cuda*/include", "/usr/local/cuda*/targets/*/include",
                "/usr/include"):
        incs += [d for d in glob.glob(pat) if os.path.exists(os.path.join(d, "cuda.h"))]
    libs = ["-L" + d for d in glob.glob("/usr/local/cuda*/lib64/stubs")]
    cands = []
    for h in ([["-I" + incs[0]]] if incs else []) + [[]]:
        cands.append(h + ["-DANUBIS_DLOPEN_CUDA"])
        cands.append(h + ["-DANUBIS_MIN_CUDA_H", "-DANUBIS_DLOPEN_CUDA"])
        cands.append(h + libs + ["-lcuda"])
        cands.append(h + libs + ["-DANUBIS_MIN_CUDA_H", "-lcuda"])
    last = None
    for extra in cands:
        last = sh(base + extra, cwd=SRC, check=False)
        if last.returncode == 0:
            return so, None
    return None, (last.stdout + last.stderr)[-2000:]


def find_ptxas():
    w = shutil.which("ptxas")
    if w:
        return w
    for c in sorted(glob.glob("/usr/local/cuda*/bin/ptxas")):
        return c
    return None


def _src_file(name):
    for cand in (SRC / name, SRC / "cubin" / name):
        if cand.exists():
            return cand
    return SRC / name


def prepare_cubins():
    CUB.mkdir(parents=True, exist_ok=True)
    info = {"ptxas": find_ptxas(), "built": False, "files": []}
    for name in ("sha256_pow.cubin", "sha256_opt_ilp2.cubin"):
        shutil.copy(_src_file(name), CUB / name)
    if info["ptxas"]:
        r = sh([info["ptxas"], "-arch=sm_75", "-o", str(CUB / "sha256_pow.cubin"),
                str(SRC / "sha256_pow.ptx")], check=False)
        r2 = sh([info["ptxas"], "-arch=sm_75", "-o", str(CUB / "sha256_opt_ilp2.cubin"),
                 str(SRC / "sha256_opt.ptx")], check=False)
        info["built"] = (r.returncode == 0 and r2.returncode == 0)
        if not info["built"]:
            shutil.copy(_src_file("sha256_opt_ilp2.cubin"), CUB / "sha256_opt_ilp2.cubin")
            shutil.copy(_src_file("sha256_pow.cubin"), CUB / "sha256_pow.cubin")
    for p in sorted(CUB.glob("*.cubin")):
        info["files"].append({"name": p.name, "bytes": p.stat().st_size})
    return info


class Lib:
    def __init__(self, so):
        self.lib = ctypes.CDLL(so)
        self.lib.anubis_ptx_available.restype = ctypes.c_int
        self.lib.anubis_ptx_info.restype = ctypes.c_char_p
        self.lib.anubis_ptx_last_kernel_ms.restype = ctypes.c_double
        self.lib.anubis_ptx_solve.restype = ctypes.c_int
        self.lib.anubis_ptx_solve.argtypes = [
            ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            ctypes.c_uint64, ctypes.c_double,
            ctypes.POINTER(ctypes.c_uint32), ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_double)]
        self.mid = (ctypes.c_uint32 * 8)(*IV)
        self.avail = bool(self.lib.anubis_ptx_available())
        raw = self.lib.anubis_ptx_info()
        self.info = raw.decode() if raw else None

    def solve(self, difficulty, bits, max_nonce):
        nonce = ctypes.c_uint32(0)
        out = ctypes.create_string_buffer(65)
        ms = ctypes.c_double(0.0)
        rc = self.lib.anubis_ptx_solve(self.mid, 0, 1, 1, difficulty, bits,
                                       max_nonce, 0.0, ctypes.byref(nonce),
                                       out, ctypes.byref(ms))
        km = self.lib.anubis_ptx_last_kernel_ms()
        return rc, nonce.value, out.value.decode(), ms.value, km


def set_ours_env(visible):
    os.environ["CUDA_VISIBLE_DEVICES"] = visible
    os.environ["ANUBIS_PTX_DIR"] = str(CUB)
    os.environ["ANUBIS_PTX_ILP"] = "2"
    os.environ["ANUBIS_PTX_LOOP"] = "1"
    os.environ["ANUBIS_PTX_BLOCK"] = "512"
    os.environ["ANUBIS_PTX_CHUNK"] = str(1 << 24)


def ours_bench(visible):
    """Run in this process after set_ours_env(), so one child == one setting."""
    out = {"visible": visible, "bench": [], "correctness": []}
    try:
        L = Lib(str(OUT / "libanubis_ptx_loader.so"))
    except Exception as exc:
        out["error"] = "load: %s" % exc
        return out
    out["info"] = L.info
    if not L.avail:
        out["error"] = L.info or "no device"
        return out
    rc, nonce, hexd, ms, km = L.solve(20, 1, 1 << 32)
    exp = hashlib.sha256(nonce.to_bytes(4, "little")).hexdigest()
    out["correctness"].append({"name": "20-bit hit", "nonce": nonce,
                               "ok": rc == 0 and hexd == exp and exp.startswith("0" * 5)})
    rc, nonce, hexd, ms, km = L.solve(0, 0, 1 << 16)
    exp = hashlib.sha256(nonce.to_bytes(4, "little")).hexdigest()
    out["correctness"].append({"name": "first nonce", "nonce": nonce,
                               "ok": rc == 0 and hexd == exp})
    t0 = time.time()
    while time.time() - t0 < WARMUP_S:
        L.solve(255, 1, 1 << 28)
    total = (1 << 31) if "," in visible else TOTAL
    for rep in range(REPS):
        s = Sampler(0)
        s.start()
        rc, nonce, hexd, ms, km = L.solve(255, 1, total - 1)
        s.stop = True
        s.join(timeout=5)
        out["bench"].append({"rep": rep, "wall_ms": ms, "kernel_ms": km,
                             "mhps": (total / (km / 1000.0) / 1e6) if km > 0 else 0.0,
                             "clock": nvsmi_clock(0), "sampled": s.summary()})
    return out


# --------------------------------------------------------------------------
# hashcat (distro package)
# --------------------------------------------------------------------------
def install_hashcat():
    info = {}
    r = sh("apt-get update -qq", timeout=300, check=False)
    info["update_rc"] = r.returncode
    r = sh("apt-get install -y --no-install-recommends hashcat ocl-icd-libopencl1 clinfo",
           timeout=600, check=False)
    info["install_rc"] = r.returncode
    info["version"] = sh("hashcat --version", check=False).stdout.strip()
    libs = (glob.glob("/usr/lib/x86_64-linux-gnu/libnvidia-opencl.so*")
            + glob.glob("/usr/lib64/libnvidia-opencl.so*")
            + glob.glob("/usr/local/cuda*/lib64/libnvidia-opencl.so*"))
    try:
        os.makedirs("/etc/OpenCL/vendors", exist_ok=True)
        name = os.path.basename(libs[0]) if libs else "libnvidia-opencl.so.1"
        Path("/etc/OpenCL/vendors/nvidia.icd").write_text(name + "\n")
        info["icd"] = name
    except Exception as exc:
        info["icd"] = "error: %s" % exc
    info["nvidia_opencl_libs"] = libs[:3]
    info["clinfo"] = sh("clinfo -l", check=False).stdout.strip()
    info["backend_info"] = sh("hashcat -I", check=False).stdout[-4000:]
    return info


SPEED_RE = re.compile(r"Speed\.#(\d+)\.*:\s*([\d.]+)\s*([kKmMgG]?H/[sS])")


def parse_speeds(text):
    out = []
    for line in text.splitlines():
        m = SPEED_RE.search(line)
        if not m:
            continue
        val = float(m.group(2))
        unit = m.group(3).lower()
        mul = {"h/s": 1, "kh/s": 1e3, "mh/s": 1e6, "gh/s": 1e9}.get(unit, 0)
        out.append({"device": int(m.group(1)), "raw": line.strip(),
                    "hs": val * mul})
    return out


def run_hashcat(visible, tag):
    env = {}
    cuda_lib = "/usr/local/cuda/lib64"
    if os.path.isdir(cuda_lib):
        env["LD_LIBRARY_PATH"] = cuda_lib + ":" + os.environ.get("LD_LIBRARY_PATH", "")
    rec = {"tag": tag, "visible": visible, "attempts": []}
    for name, extra, e in [
        ("plain", [], env),
        ("force", ["--force"], env),
        ("no-ocl", ["--backend-ignore-opencl"], env),
    ]:
        cmd = ["hashcat", "-b", "-m", str(MODE), "-d", "1"] + extra
        s = Sampler(int(visible))
        s.start()
        r = sh(cmd, env={**os.environ, **e, "CUDA_VISIBLE_DEVICES": visible},
               timeout=240, check=False)
        s.stop = True
        s.join(timeout=5)
        speeds = parse_speeds(r.stdout)
        rec["attempts"].append({"backend": name, "rc": r.returncode,
                                "speeds": speeds, "sampled": s.summary(),
                                "stdout_tail": r.stdout[-2500:],
                                "stderr_tail": r.stderr[-1500:]})
        if speeds and max(x["hs"] for x in speeds) > 0:
            rec["chosen"] = name
            rec["speeds"] = speeds
            return rec
    return rec


# --------------------------------------------------------------------------
def main():
    OUT.mkdir(parents=True, exist_ok=True)
    result = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "mode": MODE, "total_nonces": TOTAL, "reps": REPS,
              "rounds": ROUNDS, "errors": []}
    try:
        stage("gpu")
        result["gpu"] = {
            "list": gpu_list(),
            "clocks": {str(i): nvsmi_clock(i) for i in (0, 1)},
            "max_clock": sh("nvidia-smi --query-gpu=clocks.max.sm "
                            "--format=csv,noheader,nounits", check=False).stdout.strip(),
            "power_limit": sh("nvidia-smi --query-gpu=power.limit "
                              "--format=csv,noheader,nounits", check=False).stdout.strip(),
            "driver": sh("nvidia-smi --query-gpu=driver_version "
                          "--format=csv,noheader", check=False).stdout.strip(),
        }

        stage("loader")
        so, err = compile_loader()
        if so is None:
            raise RuntimeError("loader build failed: %s" % err)
        result["loader"] = {"so": so, "cubin": prepare_cubins()}

        stage("ours-selftest")
        r = sh([sys.executable, __file__, "--ours", "0"], timeout=300, check=False)
        line = [x for x in r.stdout.splitlines() if x.startswith("RESULT ")]
        result["ours_selftest"] = json.loads(line[-1][7:]) if line else {
            "error": (r.stdout + r.stderr)[-2000:]}
        sel = result["ours_selftest"]
        if sel.get("error") or not all(c["ok"] for c in sel.get("correctness", [])):
            raise RuntimeError("our kernel self-test failed: %s" % json.dumps(sel)[:800])

        stage("hashcat-install")
        result["hashcat"] = install_hashcat()

        stage("runs")
        result["pages"] = []
        for rnd in range(ROUNDS):
            order = [0, 1] if rnd % 2 == 0 else [1, 0]
            for phys in order:
                rec = {"round": rnd, "phys": phys}
                r = sh([sys.executable, __file__, "--ours", str(phys)],
                       timeout=300, check=False)
                line = [x for x in r.stdout.splitlines() if x.startswith("RESULT ")]
                rec["ours"] = json.loads(line[-1][7:]) if line else {
                    "error": (r.stdout + r.stderr)[-1500:]}
                rec["hashcat"] = run_hashcat(str(phys), "gpu%d" % phys)
                result["pages"].append(rec)
                print("PAGE " + json.dumps({
                    "round": rnd, "phys": phys,
                    "ours_mhps": (rec["ours"].get("bench") or [{}])[0].get("mhps"),
                    "hc": [(x["hs"], (rec["hashcat"].get("attempts") or [{}])[0]
                            .get("sampled")) for x in rec["hashcat"].get("speeds", [])]}),
                    flush=True)

        stage("both")
        r = sh([sys.executable, __file__, "--ours", "0,1"], timeout=300, check=False)
        line = [x for x in r.stdout.splitlines() if x.startswith("RESULT ")]
        result["both"] = {"ours": json.loads(line[-1][7:]) if line else {
            "error": (r.stdout + r.stderr)[-1500:]}}
    except Exception as exc:
        result["errors"].append(str(exc))
        (OUT / "error.json").write_text(json.dumps({"error": str(exc)}))
    finally:
        result["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        result["status"] = STATUS
        (OUT / "result.json").write_text(json.dumps(result, indent=1))
        print("WROTE", OUT / "result.json", flush=True)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--ours":
        set_ours_env(sys.argv[2])
        print("RESULT " + json.dumps(ours_bench(sys.argv[2])), flush=True)
    else:
        main()
