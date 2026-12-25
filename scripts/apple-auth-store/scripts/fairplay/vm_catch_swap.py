#!/usr/bin/env python3
"""Intel macOS VM LLDB 4-HWBP relay for one-time FairPlay kbsync/keybag capture.

Runs on an Intel x86_64 macOS Sequoia (15.8.3) VM with SIP temporarily disabled
for debugging Music.app. Replaces the outgoing kbsync buffer with the UniXNU
arm64e tx=2 kbsync, captures the server-returned diversity-bag and keybag,
and skips local VM SC Info writes so the VM's own state remains untouched.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import signal
import struct
import subprocess
import sys
import time

sys.path.insert(0, subprocess.check_output(["lldb", "-P"], text=True).strip())
import lldb  # noqa: E402


def log(pid: int, msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}][swap:{pid}] {msg}", flush=True)


def find_mod_base(tgt: lldb.SBTarget, name: str) -> int:
    for m in tgt.module_iter():
        if m.GetFileSpec().GetFilename() == name:
            for s in m.section_iter():
                if s.GetName() == "__TEXT":
                    return int(s.GetLoadAddress(tgt))
    return 0


def set_hwbp(dbg: lldb.SBDebugger, tgt: lldb.SBTarget, addr: int, label: str, pid: int) -> int | None:
    res = lldb.SBCommandReturnObject()
    dbg.GetCommandInterpreter().HandleCommand(f"breakpoint set -H -a {addr:#x}", res)
    if not res.Succeeded():
        log(pid, f"HWBP FAILED {label} @ {addr:#x}: {res.GetError().strip()}")
        return None
    bp = tgt.GetBreakpointAtIndex(tgt.GetNumBreakpoints() - 1)
    log(pid, f"HWBP OK {label} @ {addr:#x} id={bp.GetID()} hw={bp.IsHardware()}")
    return int(bp.GetID())


def dump_buf(proc: lldb.SBProcess, out_dir: str, ptr: int, length: int, prefix: str, seq: int, pid: int) -> str | None:
    if not ptr or length <= 0 or length > 2 * 1024 * 1024:
        return None
    err = lldb.SBError()
    data = proc.ReadMemory(ptr, length, err)
    if not err.Success() or not data:
        return None
    h = hashlib.sha256(data).hexdigest()[:8]
    path = os.path.join(out_dir, f"{prefix}_{seq:03d}.bin")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    log(pid, f"CAPTURED {path} len={len(data)} sha8={h}")
    return path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pid", type=int, help="Target Music.app PID")
    ap.add_argument("--kbsync", default="/tmp/fpd_test/nx_kb_tx2.bin", help="Input arm64e tx=2 kbsync path")
    ap.add_argument("--out-dir", default="/tmp/fpd_test/captured_swap", help="Output directory for captured bags")
    ap.add_argument("--stop-file", default="/tmp/fpd_test/stop_swap", help="Optional sentinel file to detach early")
    ap.add_argument("--timeout", type=int, default=300, help="Hard alarm timeout in seconds (default 300)")
    args = ap.parse_args()

    signal.alarm(args.timeout)
    os.makedirs(args.out_dir, exist_ok=True)
    with open(args.kbsync, "rb") as f:
        swap_kb = f.read()

    dbg = lldb.SBDebugger.Create()
    dbg.SetAsync(True)
    dbg.HandleCommand("settings set target.preload-symbols false")
    tgt = dbg.CreateTarget("")
    err = lldb.SBError()
    proc = tgt.AttachToProcessWithID(dbg.GetListener(), args.pid, err)
    if not err.Success() or not proc.IsValid():
        log(args.pid, f"FAILED attach: {err}")
        return 1

    listener = dbg.GetListener()
    ev = lldb.SBEvent()
    for _ in range(60):
        if proc.GetState() == lldb.eStateStopped:
            break
        listener.WaitForEvent(1, ev)

    music_base = find_mod_base(tgt, "Music")
    log(args.pid, f"ATTACHED Music={music_base:#x} swap_kb_len={len(swap_kb)}")
    if not music_base:
        proc.Detach()
        return 1

    # macOS Sequoia 15.8.3 Music (x86_64) offsets
    addr_antidbg = music_base + 0x9535c0
    addr_kbs_ret = music_base + 0x5e8bbc
    addr_divbag = music_base + 0x5e92f0
    addr_keybag = music_base + 0x5e954c
    addr_kb_chk = music_base + 0x3b9163

    set_hwbp(dbg, tgt, addr_antidbg, "antidbg", args.pid)
    bp_kbs = set_hwbp(dbg, tgt, addr_kbs_ret, "Music.kbsync_ret", args.pid)
    set_hwbp(dbg, tgt, addr_divbag, "Music.divbag", args.pid)
    set_hwbp(dbg, tgt, addr_keybag, "Music.keybag", args.pid)

    proc.Continue()
    log(args.pid, "RUNNING (4 HWBPs active)...")

    seq = 0
    antidbg_hits = 0
    got_keybag = False

    while True:
        if os.path.exists(args.stop_file) or got_keybag:
            log(args.pid, "Stopping & detaching cleanly...")
            if proc.GetState() == lldb.eStateRunning:
                proc.Stop()
                for _ in range(20):
                    if proc.GetState() == lldb.eStateStopped:
                        break
                    listener.WaitForEvent(1, ev)
            tgt.DeleteAllBreakpoints()
            proc.Detach()
            log(args.pid, "DETACHED cleanly.")
            break

        if listener.WaitForEvent(1, ev):
            if lldb.SBProcess.EventIsProcessEvent(ev):
                st = lldb.SBProcess.GetStateFromEvent(ev)
                if st in (lldb.eStateExited, lldb.eStateCrashed, lldb.eStateDetached):
                    log(args.pid, f"ENDED state={st}")
                    break
                if st == lldb.eStateStopped:
                    for th in proc:
                        sr = th.GetStopReason()
                        if sr == lldb.eStopReasonNone:
                            continue
                        fr = th.GetFrameAtIndex(0)
                        pc = fr.GetPC()
                        if sr == lldb.eStopReasonBreakpoint:
                            if pc == addr_antidbg:
                                antidbg_hits += 1
                                rsp = fr.FindRegister("rsp").GetValueAsUnsigned()
                                rerr = lldb.SBError()
                                ret_bytes = proc.ReadMemory(rsp, 8, rerr)
                                if rerr.Success() and len(ret_bytes) == 8:
                                    ret_addr = struct.unpack("<Q", ret_bytes)[0]
                                    fr.FindRegister("rip").SetValueFromCString(f"{ret_addr:#x}")
                                    fr.FindRegister("rsp").SetValueFromCString(f"{rsp + 8:#x}")
                                    fr.FindRegister("rax").SetValueFromCString("0x0")
                                    if antidbg_hits <= 3 or antidbg_hits % 10 == 0:
                                        log(args.pid, f"BYPASSED antidbg #{antidbg_hits}")
                            elif pc == addr_kbs_ret:
                                rc = fr.FindRegister("rax").GetValueAsUnsigned() & 0xffffffff
                                rbp = fr.FindRegister("rbp").GetValueAsUnsigned()
                                rerr = lldb.SBError()
                                buf_ptr_b = proc.ReadMemory(rbp - 0x40, 8, rerr)
                                buf_len_b = proc.ReadMemory(rbp - 0x34, 4, rerr)
                                if rerr.Success() and len(buf_ptr_b) == 8 and len(buf_len_b) == 4:
                                    buf_ptr = struct.unpack("<Q", buf_ptr_b)[0]
                                    buf_len = struct.unpack("<I", buf_len_b)[0]
                                    if rc == 0 and buf_ptr and buf_len >= len(swap_kb):
                                        werr = lldb.SBError()
                                        proc.WriteMemory(buf_ptr, swap_kb, werr)
                                        proc.WriteMemory(rbp - 0x34, struct.pack("<I", len(swap_kb)), werr)
                                        log(args.pid, f"SWAPPED kbsync len={len(swap_kb)} ok={werr.Success()}")
                                        if bp_kbs:
                                            tgt.BreakpointDelete(bp_kbs)
                                            bp_kbs = None
                                            set_hwbp(dbg, tgt, addr_kb_chk, "Music.kb_chk", args.pid)
                            elif pc == addr_kb_chk:
                                log(args.pid, "HIT Music.kb_chk")
                            elif pc == addr_divbag:
                                seq += 1
                                ptr = fr.FindRegister("rsi").GetValueAsUnsigned()
                                ln = fr.FindRegister("rdx").GetValueAsUnsigned() & 0xffffffff
                                log(args.pid, f"HIT Music.divbag #{seq} len={ln} (skipping VM write)")
                                dump_buf(proc, args.out_dir, ptr, ln, "swap_divbag", seq, args.pid)
                                fr.FindRegister("rip").SetValueFromCString(f"{addr_divbag + 5:#x}")
                                fr.FindRegister("rax").SetValueFromCString("0x0")
                            elif pc == addr_keybag:
                                seq += 1
                                ptr = fr.FindRegister("rsi").GetValueAsUnsigned()
                                ln = fr.FindRegister("rdx").GetValueAsUnsigned() & 0xffffffff
                                log(args.pid, f"HIT Music.keybag #{seq} len={ln} (skipping VM write)")
                                dump_buf(proc, args.out_dir, ptr, ln, "swap_keybag", seq, args.pid)
                                rsp = fr.FindRegister("rsp").GetValueAsUnsigned()
                                rerr = lldb.SBError()
                                ret_bytes = proc.ReadMemory(rsp, 8, rerr)
                                if rerr.Success() and len(ret_bytes) == 8:
                                    ret_addr = struct.unpack("<Q", ret_bytes)[0]
                                    fr.FindRegister("rip").SetValueFromCString(f"{ret_addr:#x}")
                                    fr.FindRegister("rsp").SetValueFromCString(f"{rsp + 8:#x}")
                                    fr.FindRegister("rax").SetValueFromCString("0x0")
                                got_keybag = True
                    if not got_keybag:
                        proc.Continue()

    lldb.SBDebugger.Destroy(dbg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
