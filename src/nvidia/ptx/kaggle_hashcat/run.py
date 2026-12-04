#!/usr/bin/env python3
"""Same-session, clock-logged SHA-256 comparison: hashcat mode 1400 vs our
hand-written PTX Anubis PoW kernel, on a Kaggle 2x Tesla T4 box.

Why this exists
---------------
SPEED.md compares our 1.87 MH/s per MHz with "published hashcat 1400 numbers"
that work out to 2.0-2.1 MH/s per MHz. Published numbers were taken at an
unknown clock, in an unknown session, with an unknown hashcat version. This job
measures both sides in one session, on the same cards, alternating, with each
side's own clock stamped on the row.

Both sides hash exactly one 64-byte block per candidate:

  hashcat -m 1400 : SHA-256(password), candidates formatted on the host
  ours            : SHA-256(midstate || 4-byte nonce), leading-zero check

so the arithmetic per candidate is the same 64 rounds + 48 schedule words. The
differences that remain are code shape (vector width, unrolling, the digest
compare) and whatever the driver does with each kernel.

What is recorded
----------------
* hashcat: --benchmark-json gives per-device speed and corespeed (MHz). Tried
  with the CUDA/NVRTC backend first, then the default backend, then an NVIDIA
  OpenCL ICD, so a Kaggle image without one of them still produces evidence.
* ours: kernel-only time from CUDA events around each launch (same definition
  as hashcat's benchmark), plus an nvidia-smi clock sample per rep.
* hashcat's cached kernel (cubin or PTX) is disassembled when nvdisasm/ptxas
  are present, so its SASS instruction count per work item can be compared
  with our 1440-per-hash kernel.

Everything lands in /kaggle/working/result.json, including failures.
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
import time
from pathlib import Path

OUT = Path("/kaggle/working")
SRC = Path(__file__).resolve().parent
REPO_URL = "https://github.com/celikfana-lab/anubis-solver.git"
CUB = OUT / "cubins"
HC = OUT / "hashcat"
HC_URL = "https://github.com/hashcat/hashcat.git"

MODE = 1400
TOTAL = 1 << 30          # nonces per throughput rep (ours)
REPS = 3
ROUNDS = 3
WARMUP_S = 2.5

IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

STATUS = {"stage": "start"}


def resolve_src():
    """The kernel files sit beside this script when Kaggle uploads the whole
    folder. If only the script was uploaded, take them from the public repo at
    the commit this script was written against."""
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


def stage(name, **kw):
    STATUS.update({"stage": name, **kw})
    (OUT / "status.json").write_text(json.dumps(STATUS))
    print("STAGE %s %s" % (name, json.dumps(kw)), flush=True)


def sh(cmd, cwd=None, env=None, timeout=1800, check=False):
    e = dict(os.environ)
    if env:
        e.update(env)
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
    if r.stdout:
        print(r.stdout[-3000:], flush=True)
    if r.returncode != 0 and r.stderr:
        print(r.stderr[-3000:], flush=True)
    if check and r.returncode != 0:
        raise RuntimeError("failed: %s" % (cmd,))
    return r


def gpu_list():
    r = sh("nvidia-smi -L", check=False)
    return r.stdout.strip()


def clock(phys):
    r = sh(["nvidia-smi", "-i", str(phys),
            "--query-gpu=clocks.sm,clocks.max.sm,temperature.gpu,power.draw",
            "--format=csv,noheader,nounits"], check=False, timeout=30)
    if r.returncode != 0:
        return None
    try:
        parts = [x.strip() for x in r.stdout.splitlines()[0].split(",")]
        return {"sm_mhz": int(parts[0]), "max_mhz": int(parts[1]),
                "temp_c": float(parts[2]), "power_w": float(parts[3])}
    except Exception:
        return None


# --------------------------------------------------------------------------
# our kernel
# --------------------------------------------------------------------------
def compile_loader():
    # /kaggle/src is read-only when the files travel with the kernel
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
    for c in ("ptxas",):
        w = shutil.which(c)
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
    """Build from the checked-in PTX when ptxas is available, else keep the
    checked-in sm_75 cubins. Either way report what ended up in CUB."""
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


def ours_child(phys):
    os.environ["CUDA_VISIBLE_DEVICES"] = str(phys)
    os.environ["ANUBIS_PTX_DIR"] = str(CUB)
    os.environ["ANUBIS_PTX_ILP"] = "2"
    os.environ["ANUBIS_PTX_LOOP"] = "1"
    os.environ["ANUBIS_PTX_BLOCK"] = "512"
    os.environ["ANUBIS_PTX_CHUNK"] = str(1 << 24)
    so = str(OUT / "libanubis_ptx_loader.so")
    out = {"phys": phys, "bench": [], "correctness": []}
    try:
        L = Lib(so)
    except Exception as exc:
        out["error"] = "load: %s" % exc
        print("RESULT " + json.dumps(out))
        return
    out["info"] = L.info
    if not L.avail:
        out["error"] = L.info or "no device"
        print("RESULT " + json.dumps(out))
        return

    # 20 leading zero bits, digest re-checked against hashlib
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
    out["clock_warm"] = clock(phys)
    for rep in range(REPS):
        rc, nonce, hexd, ms, km = L.solve(255, 1, TOTAL - 1)
        out["bench"].append({
            "rep": rep, "wall_ms": ms, "kernel_ms": km,
            "mhps": (TOTAL / (km / 1000.0) / 1e6) if km > 0 else 0.0,
            "clock": clock(phys)})
    print("RESULT " + json.dumps(out))


# --------------------------------------------------------------------------
# hashcat
# --------------------------------------------------------------------------
def find_hashcat_json(stdout):
    best = None
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict) and "devices" in obj:
            best = obj
    return best


def ensure_opencl():
    notes = []
    try:
        os.makedirs("/etc/OpenCL/vendors", exist_ok=True)
        libs = (glob.glob("/usr/lib/x86_64-linux-gnu/libnvidia-opencl.so*")
                + glob.glob("/usr/lib64/libnvidia-opencl.so*")
                + glob.glob("/usr/local/cuda*/lib64/libnvidia-opencl.so*"))
        name = os.path.basename(libs[0]) if libs else "libnvidia-opencl.so.1"
        Path("/etc/OpenCL/vendors/nvidia.icd").write_text(name + "\n")
        notes.append("wrote /etc/OpenCL/vendors/nvidia.icd -> %s (found=%s)"
                     % (name, bool(libs)))
    except Exception as exc:
        notes.append("icd: %s" % exc)
    r = sh("apt-get install -y --no-install-recommends ocl-icd-libopencl1 clinfo",
           check=False, timeout=300)
    notes.append("apt: rc=%d" % r.returncode)
    return notes


def hc_env(visible):
    e = {"CUDA_VISIBLE_DEVICES": visible}
    cuda_lib = "/usr/local/cuda/lib64"
    if os.path.isdir(cuda_lib):
        e["LD_LIBRARY_PATH"] = cuda_lib + ":" + os.environ.get("LD_LIBRARY_PATH", "")
    return e


def run_hashcat(visible, devs, tag):
    base = ["./hashcat", "-b", "-m", str(MODE), "--benchmark-json"]
    if devs:
        base += ["-d", ",".join(str(d) for d in devs)]
    attempts = [
        ("cuda", base + ["--backend-ignore-opencl"], hc_env(visible)),
        ("default", base, hc_env(visible)),
        ("cuda-force", base + ["--backend-ignore-opencl", "--force"], hc_env(visible)),
        ("default-force", base + ["--force"], hc_env(visible)),
    ]
    rec = {"tag": tag, "visible": visible, "devs": devs, "attempts": []}
    for name, cmd, env in attempts:
        r = sh(cmd, cwd=HC, env=env, timeout=600, check=False)
        js = find_hashcat_json(r.stdout)
        rec["attempts"].append({
            "backend": name, "rc": r.returncode,
            "json": js,
            "stdout_tail": r.stdout[-2500:],
            "stderr_tail": r.stderr[-2500:]})
        if js and js.get("devices"):
            speeds = [d.get("speed", 0) for d in js["devices"]]
            if speeds and max(speeds) > 0:
                rec["chosen"] = name
                rec["devices"] = js["devices"]
                return rec
    # last resort: an NVIDIA OpenCL ICD
    rec["opencl_notes"] = ensure_opencl()
    for name, cmd, env in [("opencl", base, hc_env(visible)),
                           ("opencl-force", base + ["--force"], hc_env(visible))]:
        r = sh(cmd, cwd=HC, env=env, timeout=600, check=False)
        js = find_hashcat_json(r.stdout)
        rec["attempts"].append({
            "backend": name, "rc": r.returncode, "json": js,
            "stdout_tail": r.stdout[-2500:], "stderr_tail": r.stderr[-2500:]})
        if js and js.get("devices"):
            speeds = [d.get("speed", 0) for d in js["devices"]]
            if speeds and max(speeds) > 0:
                rec["chosen"] = name
                rec["devices"] = js["devices"]
                return rec
    return rec


def sass_inventory():
    out = {"our_cubin": None, "hashcat_cache": []}
    nvdisasm = shutil.which("nvdisasm")
    ptxas = find_ptxas()

    def count(path, is_ptx):
        nonlocal out
        cub = path
        if is_ptx:
            if not ptxas:
                return None
            cub = str(OUT / "cache_from_ptx.cubin")
            if sh([ptxas, "-arch=sm_75", "-o", cub, str(path)],
                  check=False).returncode != 0:
                return None
        if not nvdisasm:
            return None
        r = sh([nvdisasm, "-c", cub], check=False, timeout=120)
        if r.returncode != 0:
            return None
        lines = r.stdout.splitlines()
        funcs = {}
        cur = None
        for line in lines:
            m = re.match(r"\s*\.text\.(\S+)", line)
            if m:
                cur = m.group(1)
                funcs.setdefault(cur, 0)
                continue
            if re.match(r"\s+/\*[0-9a-f]{4}\*/", line):
                funcs[cur or "?"] = funcs.get(cur or "?", 0) + 1
        regs = None
        m = re.search(r"SHI_REGISTERS=(\d+)", r.stdout)
        if m:
            regs = int(m.group(1))
        return {"functions": funcs, "total": sum(funcs.values()), "registers": regs}

    our = _src_file("sha256_opt_ilp2.cubin")
    if our.exists() and nvdisasm:
        out["our_cubin"] = count(str(our), False)
    cache_dirs = [Path.home() / ".cache/hashcat", OUT / "cache"]
    seen = set()
    for d in cache_dirs:
        for p in d.rglob("*"):
            if not p.is_file() or p in seen:
                continue
            seen.add(p)
            b = p.read_bytes()[:256]
            is_ptx = b.lstrip().startswith(b"//") or b"target sm_" in b
            is_elf = b.startswith(b"\x7fELF")
            if not (is_ptx or is_elf):
                continue
            info = count(str(p), is_ptx)
            if info is None:
                continue
            if any("1400" in f for f in info["functions"]) or "1400" in p.name:
                out["hashcat_cache"].append({
                    "path": str(p), "bytes": p.stat().st_size,
                    "ptx": is_ptx, **info})
    return out


# --------------------------------------------------------------------------
# driver
# --------------------------------------------------------------------------
def main():
    OUT.mkdir(parents=True, exist_ok=True)
    resolve_src()
    result = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "mode": MODE, "total_nonces": TOTAL, "reps": REPS,
              "rounds": ROUNDS, "errors": []}
    (OUT / "error.json").unlink(missing_ok=True)
    try:
        stage("gpu")
        result["gpu"] = {
            "list": gpu_list(),
            "clocks": {str(i): clock(i) for i in (0, 1)},
            "sm_clock_max": sh("nvidia-smi --query-gpu=clocks.max.sm "
                               "--format=csv,noheader,nounits", check=False).stdout.strip(),
            "driver": sh("nvidia-smi --query-gpu=driver_version "
                          "--format=csv,noheader", check=False).stdout.strip(),
            "cuda": sh("nvcc --version", check=False).stdout.strip()[-300:],
            "nvrtc": sh("bash -lc 'ls /usr/local/cuda*/lib64/libnvrtc* 2>/dev/null | head'",
                        check=False).stdout.strip(),
            "ptxas": sh("bash -lc 'command -v ptxas; ptxas --version | tail -2'",
                        check=False).stdout.strip(),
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

        stage("hashcat-clone")
        if HC.exists():
            shutil.rmtree(HC)
        r = sh(["git", "clone", "--depth", "1", HC_URL, str(HC)], timeout=600)
        result["hashcat"] = {
            "commit": sh(["git", "-C", str(HC), "log", "-1", "--format=%H %ad %s",
                          "--date=short"], check=False).stdout.strip(),
            "build": None}

        stage("hashcat-build")
        rb = sh("make -j$(nproc)", cwd=HC, timeout=3000, check=False)
        result["hashcat"]["build"] = {"rc": rb.returncode,
                                      "tail": (rb.stdout + rb.stderr)[-2000:]}
        if rb.returncode != 0:
            raise RuntimeError("hashcat build failed")
        result["hashcat"]["version"] = sh(["./hashcat", "--version"], cwd=HC,
                                         check=False).stdout.strip()
        result["hashcat"]["info"] = sh(["./hashcat", "-I"], cwd=HC,
                                       check=False).stdout[-4000:]

        stage("runs")
        result["pages"] = []
        for rnd in range(ROUNDS):
            order = [(0, 1), (1, 0)] if rnd % 2 == 0 else [(1, 0), (0, 1)]
            for phys, hcdev in order:
                rec = {"round": rnd, "phys": phys}
                # our kernel on this GPU
                r = sh([sys.executable, __file__, "--ours", str(phys)],
                       timeout=300, check=False)
                line = [x for x in r.stdout.splitlines() if x.startswith("RESULT ")]
                rec["ours"] = json.loads(line[-1][7:]) if line else {
                    "error": (r.stdout + r.stderr)[-1500:]}
                # hashcat on the same GPU, only that GPU visible
                rec["hashcat"] = run_hashcat(str(phys), [1], "gpu%d" % phys)
                result["pages"].append(rec)
                print("PAGE " + json.dumps({
                    "round": rnd, "phys": phys,
                    "ours_mhps": rec["ours"].get("bench", [{}])[0].get("mhps"),
                    "hc": [(d.get("speed"), d.get("corespeed"))
                           for d in rec["hashcat"].get("devices", [])]}))

        stage("both")
        result["both"] = {}
        r = sh([sys.executable, __file__, "--ours", "0,1"], timeout=300, check=False)
        line = [x for x in r.stdout.splitlines() if x.startswith("RESULT ")]
        result["both"]["ours"] = json.loads(line[-1][7:]) if line else {
            "error": (r.stdout + r.stderr)[-1500:]}
        result["both"]["hashcat"] = run_hashcat("0,1", None, "both")

        stage("sass")
        result["sass"] = sass_inventory()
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
        if "," in sys.argv[2]:
            # both GPUs in one process: the loader runs a wave on each and
            # kern_ms is the slowest device, so the result is aggregate
            os.environ["CUDA_VISIBLE_DEVICES"] = sys.argv[2]
            os.environ["ANUBIS_PTX_DIR"] = str(CUB)
            os.environ["ANUBIS_PTX_ILP"] = "2"
            os.environ["ANUBIS_PTX_LOOP"] = "1"
            os.environ["ANUBIS_PTX_BLOCK"] = "512"
            os.environ["ANUBIS_PTX_CHUNK"] = str(1 << 24)
            L = Lib(str(OUT / "libanubis_ptx_loader.so"))
            out = {"phys": sys.argv[2], "info": L.info, "bench": []}
            t0 = time.time()
            while time.time() - t0 < WARMUP_S:
                L.solve(255, 1, 1 << 28)
            for rep in range(REPS):
                rc, nonce, hexd, ms, km = L.solve(255, 1, (1 << 31) - 1)
                out["bench"].append({
                    "rep": rep, "wall_ms": ms, "kernel_ms": km,
                    "mhps": ((1 << 31) / (km / 1000.0) / 1e6) if km > 0 else 0.0,
                    "clock": clock(0)})
            print("RESULT " + json.dumps(out))
        else:
            ours_child(int(sys.argv[2]))
    else:
        main()
