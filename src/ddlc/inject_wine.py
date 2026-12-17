#!/usr/bin/env python
"""Inject one line of Python into a running Ren'Py game (Python 2.7, Windows).

Run this with the game's own ``python.exe`` under Wine.  It opens the target
process, finds its ``python27.dll``, writes the code string and a tiny x86
thread stub into the target with ``VirtualAllocEx``/``WriteProcessMemory``, and
starts the stub with ``CreateRemoteThread``.  The stub takes the GIL with
``PyGILState_Ensure``, calls ``PyRun_SimpleString`` and releases the GIL.

Usage:
    python.exe -O -S inject_wine.py <wine_pid|auto> <python27_base_hex|-> <base64_python_code>

``wine_pid`` is the *Wine* process id (not the Linux pid), or ``auto`` to pick
the single DDLC.exe process in this Wine session.  ``python27_base_hex`` may
be ``-`` to look the module up with Toolhelp32.
"""

from __future__ import print_function

import base64
import ctypes
import struct
import sys
from ctypes import wintypes

PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
PAGE_EXECUTE_READWRITE = 0x40
INFINITE = 0xFFFFFFFF
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t,
                                    wintypes.DWORD, wintypes.DWORD]
kernel32.VirtualAllocEx.restype = wintypes.LPVOID
kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t,
                                   wintypes.DWORD]
kernel32.VirtualFreeEx.restype = wintypes.BOOL
kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, wintypes.LPVOID,
                                        wintypes.LPCVOID, ctypes.c_size_t,
                                        ctypes.POINTER(ctypes.c_size_t)]
kernel32.WriteProcessMemory.restype = wintypes.BOOL
kernel32.CreateRemoteThread.argtypes = [wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t,
                                        wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD,
                                        ctypes.POINTER(wintypes.DWORD)]
kernel32.CreateRemoteThread.restype = wintypes.HANDLE
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD
kernel32.GetExitCodeThread.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.GetExitCodeThread.restype = wintypes.BOOL
kernel32.GetModuleHandleA.argtypes = [wintypes.LPCSTR]
kernel32.GetModuleHandleA.restype = wintypes.HMODULE
kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.Module32FirstW.restype = wintypes.BOOL
kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.Module32NextW.restype = wintypes.BOOL
kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.Process32FirstW.restype = wintypes.BOOL
kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.Process32NextW.restype = wintypes.BOOL


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", ctypes.c_void_p),
        ("szModule", wintypes.WCHAR * 256),
        ("szExePath", wintypes.WCHAR * 260),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def find_ddlc_pids():
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        raise OSError("CreateToolhelp32Snapshot(process) failed: %d" %
                      ctypes.get_last_error())
    pids = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            if entry.szExeFile.lower() == "ddlc.exe":
                pids.append(int(entry.th32ProcessID))
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    return pids


def find_module_base(pid, wanted):
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid)
    if not snap or snap == INVALID_HANDLE_VALUE:
        raise OSError("CreateToolhelp32Snapshot failed: %d" % ctypes.get_last_error())
    try:
        entry = MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(MODULEENTRY32W)
        ok = kernel32.Module32FirstW(snap, ctypes.byref(entry))
        while ok:
            if entry.szModule.lower() == wanted.lower():
                return int(entry.modBaseAddr)
            ok = kernel32.Module32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    raise OSError("module %s not found in pid %d" % (wanted, pid))


def rva_of(dll, base, name):
    func = ctypes.cast(getattr(dll, name), ctypes.c_void_p).value
    return func - base


def build_stub(base, ensure_addr, run_addr, release_addr, code_addr):
    out = bytearray()

    def call(addr):
        next_ip = base + len(out) + 5
        out.extend(b"\xe8" + struct.pack("<i", addr - next_ip))

    call(ensure_addr)
    out.extend(b"\x50")                          # push eax (GIL state)
    out.extend(b"\x68" + struct.pack("<I", code_addr))  # push code address
    call(run_addr)
    out.extend(b"\x83\xc4\x04")                  # add esp, 4  (drop code arg)
    call(release_addr)
    out.extend(b"\x83\xc4\x04")                  # add esp, 4  (drop state arg)
    out.extend(b"\xc2\x04\x00")                  # ret 4 (stdcall thread proc)
    return bytes(out)


def main(argv):
    if len(argv) != 4:
        print(__doc__)
        return 2

    if argv[1] in ("-", "auto"):
        pids = find_ddlc_pids()
        if not pids:
            print("no DDLC.exe process in this Wine session")
            return 1
        if len(pids) > 1:
            print("several DDLC.exe processes: %s; pass a Wine PID explicitly" %
                  ", ".join(str(p) for p in pids))
            return 1
        pid = pids[0]
    else:
        pid = int(argv[1], 0)

    if argv[2] == "-":
        base = find_module_base(pid, "python27.dll")
    else:
        base = int(argv[2], 16)

    code = base64.b64decode(argv[3])
    if not isinstance(code, bytes):
        code = code.encode("ascii")
    code += b"\x00"

    hproc = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hproc:
        print("OpenProcess(%d) failed: %d" % (pid, ctypes.get_last_error()))
        return 1

    allocations = []
    try:
        code_buf = kernel32.VirtualAllocEx(hproc, None, len(code),
                                           MEM_COMMIT | MEM_RESERVE,
                                           PAGE_EXECUTE_READWRITE)
        if not code_buf:
            raise OSError("VirtualAllocEx(code) failed: %d" % ctypes.get_last_error())
        allocations.append(code_buf)

        written = ctypes.c_size_t(0)
        if not kernel32.WriteProcessMemory(hproc, code_buf, code, len(code),
                                           ctypes.byref(written)):
            raise OSError("WriteProcessMemory(code) failed: %d" % ctypes.get_last_error())

        # python27.dll is already in the injector process too; use its exports
        # to get RVAs, then add the target's base address.
        pydll = ctypes.WinDLL("python27.dll")
        own_base = int(kernel32.GetModuleHandleA(b"python27.dll"))
        run_rva = rva_of(pydll, own_base, "PyRun_SimpleString")
        ensure_rva = rva_of(pydll, own_base, "PyGILState_Ensure")
        release_rva = rva_of(pydll, own_base, "PyGILState_Release")

        stub = build_stub(0, base + ensure_rva, base + run_rva,
                          base + release_rva, int(code_buf))

        stub_buf = kernel32.VirtualAllocEx(hproc, None, len(stub),
                                           MEM_COMMIT | MEM_RESERVE,
                                           PAGE_EXECUTE_READWRITE)
        if not stub_buf:
            raise OSError("VirtualAllocEx(stub) failed: %d" % ctypes.get_last_error())
        allocations.append(stub_buf)

        # Rebuild with the real stub address now that it is known.
        stub = build_stub(int(stub_buf), base + ensure_rva, base + run_rva,
                          base + release_rva, int(code_buf))
        written = ctypes.c_size_t(0)
        if not kernel32.WriteProcessMemory(hproc, stub_buf, stub, len(stub),
                                           ctypes.byref(written)):
            raise OSError("WriteProcessMemory(stub) failed: %d" % ctypes.get_last_error())

        tid = wintypes.DWORD(0)
        thread = kernel32.CreateRemoteThread(hproc, None, 0, stub_buf, None, 0,
                                             ctypes.byref(tid))
        if not thread:
            raise OSError("CreateRemoteThread failed: %d" % ctypes.get_last_error())

        try:
            wait = kernel32.WaitForSingleObject(thread, 5000)
            if wait != 0:
                print("remote thread wait returned 0x%x" % wait)
                return 1
            exit_code = wintypes.DWORD(0)
            kernel32.GetExitCodeThread(thread, ctypes.byref(exit_code))
            print("injected into pid %d (thread %d, exit %d)" % (
                pid, tid.value, exit_code.value))
        finally:
            kernel32.CloseHandle(thread)

        return 0
    except Exception as exc:
        print("inject failed: %s" % (exc,))
        return 1
    finally:
        for addr in allocations:
            kernel32.VirtualFreeEx(hproc, addr, 0, 0x8000)  # MEM_RELEASE
        kernel32.CloseHandle(hproc)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
