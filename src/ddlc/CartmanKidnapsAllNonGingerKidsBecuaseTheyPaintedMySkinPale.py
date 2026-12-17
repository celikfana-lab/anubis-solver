#!/usr/bin/env python3
"""CartmanKidnapsAllNonGingerKidsBecuaseTheyPaintedMySkinPale.

A live "debugger" for the Windows release of Doki Doki Literature Club running
under Wine on Linux.  It does not touch the game's files.  It finds the running
DDLC process, reads the base address of its python27.dll from /proc, and hands
a short Python payload to the game's own Python 2.7 interpreter through
src/ddlc/inject_wine.py (OpenProcess + VirtualAllocEx + CreateRemoteThread).

Once armed, the payload hooks ADVCharacter.__call__ in memory.  When Sayori's
"Haaahhh...haaahhh..." line is reached, it replaces Sayori with the
anti-anti-ai mascot, asks for an Anubis sha256 challenge and a difficulty
(LEFT/RIGHT arrows, ENTER to start), solves it with the pure-Python sha256
solver from ddlc_payload.py while showing a progress bar and ETA, prints
challenge+nonce as the final HEX code, and puts Sayori back.

Usage:
    python3 CartmanKidnapsAllNonGingerKidsBecuaseTheyPaintedMySkinPale.py [--pid PID]
    python3 CartmanKidnapsAllNonGingerKidsBecuaseTheyPaintedMySkinPale.py --list
"""

from __future__ import annotations

import argparse
import base64
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
INJECTOR = HERE / "inject_wine.py"
PAYLOAD = HERE / "ddlc_payload.py"
PROGRAM_NAME = "CartmanKidnapsAllNonGingerKidsBecuaseTheyPaintedMySkinPale"


def process_env(pid: int) -> dict[str, str]:
    try:
        raw = Path("/proc/%d/environ" % pid).read_bytes()
    except OSError:
        return {}
    env = {}
    for item in raw.split(b"\0"):
        if b"=" in item:
            k, v = item.split(b"=", 1)
            env[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
    return env


def cmdline(pid: int) -> list[str]:
    try:
        raw = Path("/proc/%d/cmdline" % pid).read_bytes()
    except OSError:
        return []
    return [p.decode("utf-8", "replace").strip() for p in raw.split(b"\0") if p.strip()]


def wine_to_linux(path: str, env: dict[str, str]) -> str | None:
    """Translate Z:\\... or C:\\... to the Linux path using the prefix drives."""

    path = path.strip().strip('"')
    if len(path) < 2 or path[1] != ":":
        return None

    drive = path[0].lower()
    rest = path[2:].replace("\\", "/").lstrip("/")
    prefix = env.get("WINEPREFIX") or os.path.expanduser("~/.wine")
    link = Path(prefix) / "dosdevices" / (drive + ":")
    try:
        base = str(Path(os.path.realpath(str(link))))
    except OSError:
        return None
    return str(Path(base) / rest) if rest else base


def linux_to_wine(path: str) -> str:
    return "Z:" + str(Path(path).resolve()).replace("/", "\\")


def find_ddlc_processes() -> list[dict]:
    results = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == os.getpid():
            continue
        args = cmdline(pid)
        if not args:
            continue
        exe = args[0]
        if "ddlc.exe" not in exe.lower():
            continue
        env = process_env(pid)
        linux_exe = wine_to_linux(exe, env)
        if not linux_exe or not os.path.exists(linux_exe):
            continue
        libdir = os.path.dirname(linux_exe)
        if not os.path.exists(os.path.join(libdir, "python27.dll")):
            continue
        results.append({
            "pid": pid,
            "windows_exe": exe,
            "linux_exe": linux_exe,
            "libdir": libdir,
            "env": env,
        })
    results.sort(key=lambda item: item["pid"])
    return results


def python27_base(pid: int) -> int | None:
    try:
        with open("/proc/%d/maps" % pid, "r") as f:
            maps = f.read()
    except OSError:
        return None
    starts = []
    for line in maps.splitlines():
        if "python27.dll" not in line.lower():
            continue
        try:
            starts.append(int(line.split("-", 1)[0], 16))
        except ValueError:
            pass
    return min(starts) if starts else None


def build_code() -> str:
    payload_win = linux_to_wine(str(PAYLOAD))
    return (
        "import sys\n"
        "sys.dont_write_bytecode = True\n"
        "import imp\n"
        "m = imp.load_source('ddlc_payload', %r)\n"
        "m.install()\n" % payload_win
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=PROGRAM_NAME)
    parser.add_argument("--pid", type=int, help="DDLC.exe process to patch")
    parser.add_argument("--list", action="store_true", help="list DDLC processes")
    parser.add_argument("--wine", default=os.environ.get("WINE") or shutil.which("wine"),
                        help="wine executable (default: wine on PATH)")
    parser.add_argument("--dry-run", action="store_true",
                        help="print what would be injected, do not patch")
    args = parser.parse_args()

    procs = find_ddlc_processes()
    if args.list:
        for p in procs:
            print("%d  %s" % (p["pid"], p["windows_exe"]))
        if not procs:
            print("no DDLC.exe process with python27.dll found")
        return 0

    if args.pid is not None:
        procs = [p for p in procs if p["pid"] == args.pid]
        if not procs:
            print("pid %d is not a DDLC.exe process with python27.dll" % args.pid)
            return 1

    if not procs:
        print("No DDLC.exe process found.  Is the game running under Wine?")
        print("(If it is, the game must be the 32-bit DDLC release with "
              "lib/windows-i686/python27.dll.)")
        return 1

    if len(procs) > 1:
        print("Several DDLC processes are running; pick one with --pid:")
        for p in procs:
            print("  --pid %d  %s" % (p["pid"], p["windows_exe"]))
        return 1

    p = procs[0]
    pid = p["pid"]
    base = python27_base(pid)
    if base is None:
        print("Could not find python27.dll in /proc/%d/maps" % pid)
        return 1

    if not args.wine:
        print("wine not found on PATH; pass --wine /path/to/wine")
        return 1

    env = dict(os.environ)
    # Keep the target's Wine prefix (and its server) if it has one.
    if p["env"].get("WINEPREFIX"):
        env["WINEPREFIX"] = p["env"]["WINEPREFIX"]
    env["WINEDEBUG"] = "-all"

    libdir = p["libdir"]
    root = os.path.dirname(os.path.dirname(libdir))
    python_exe = os.path.join(libdir, "python.exe")
    if not os.path.exists(python_exe):
        print("python.exe not found next to python27.dll: %s" % python_exe)
        return 1

    win_root = linux_to_wine(root)
    win_lib = linux_to_wine(os.path.join(libdir, "Lib"))
    win_stdlib = linux_to_wine(os.path.join(root, "lib", "pythonlib2.7"))
    env["PYTHONPATH"] = win_lib + ";" + win_stdlib

    code = build_code()
    if args.dry_run:
        print("pid:", pid)
        print("python27.dll base: 0x%x" % base)
        print("libdir:", libdir)
        print("python:", python_exe)
        print("PYTHONPATH:", env["PYTHONPATH"])
        print("code:\n" + code)
        return 0

    encoded = base64.b64encode(code.encode("ascii")).decode("ascii")
    cmd = [
        args.wine,
        python_exe,
        "-O",
        "-S",
        linux_to_wine(str(INJECTOR)),
        "auto",
        "-",
        encoded,
    ]

    print("arming %s in pid %d (python27.dll @ 0x%x)..." % (PROGRAM_NAME, pid, base))
    proc = subprocess.run(cmd, cwd=libdir, env=env, capture_output=True, text=True)
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    if out:
        print(out)
    if err:
        # Wine's fixme lines are noise; show anything else.
        for line in err.splitlines():
            if "fixme:" not in line.lower():
                print(line)
    if proc.returncode != 0:
        print("injection failed (wine exit %d)" % proc.returncode)
        return 1

    print("armed.  Start/continue a new game and reach Sayori's "
          "\"Haaahhh...haaahhh...\" line.")
    print("The anti-anti-ai mascot will take over there; LEFT/RIGHT choose "
          "difficulty, ENTER starts, ESC cancels.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
