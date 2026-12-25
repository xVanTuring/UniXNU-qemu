#!/usr/bin/env python3
"""Prepare UniXNU arm64e FairPlay relay bundles & wait harness from user's VM slices.

Runs on either:
  - macOS (Xcode / iPhoneOS SDK installed: auto-detects `xcrun -sdk iphoneos clang`
    and native `/usr/bin/codesign`), OR
  - Linux / WSL2 cross-compile host (requires `xnu-clang` + `codesign` or `ldid`
    from `superboyyy/hakios-arm64e-dada/base/xnu-deps/host/bin/` and `iPhoneOS.sdk`).

All device/account identifiers (FP_MAC_HEX, FP_UUID, FP_SERIAL, FP_DSID) are read
at runtime from environment variables on UniXNU; zero private IDs are embedded.
"""
from __future__ import annotations

import argparse
import glob
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys

DEFAULT_PATH = "/root/hakios-unixnu/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DEFAULT_SDK = "/root/hakios-unixnu/sdk/iPhoneOS.sdk"
FP_TARGET_DIR = "/tmp/fp_test"


def run(cmd: list[str], env: dict[str, str]) -> None:
    subprocess.run(cmd, env=env, check=True)


def ad_hoc_sign(target: Path, signer: list[str], env: dict[str, str], verify: bool = False) -> None:
    if Path(signer[0]).name.startswith("ldid"):
        run([*signer, "-S", str(target)], env)
    else:
        run([*signer, "-f", "-s", "-", str(target)], env)
        if verify:
            run([*signer, "-v", str(target)], env)


def resolve_toolchain(
    sdk_arg: str | None,
    cc_arg: str | None,
    codesign_arg: str | None,
    extra_path: str | None,
) -> tuple[str, list[str], list[str], dict[str, str]]:
    env = os.environ.copy()
    path_parts: list[str] = []
    if extra_path:
        path_parts.append(extra_path)
    if env.get("PATH"):
        path_parts.append(env["PATH"])
    path_parts.append(DEFAULT_PATH)
    env["PATH"] = os.pathsep.join(path_parts)

    # Resolve iPhoneOS SDK
    sdk = sdk_arg or env.get("IOS_SDK") or ""
    if not sdk and sys.platform == "darwin":
        try:
            sdk = subprocess.check_output(
                ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
        except Exception:
            sdk = ""
    if not sdk:
        sdk = DEFAULT_SDK

    # Resolve arm64e iOS compiler
    cc_raw = cc_arg or env.get("XNU_CLANG") or ""
    if cc_raw:
        cc = shlex.split(cc_raw)
    elif shutil.which("xnu-clang", path=env["PATH"]):
        cc = ["xnu-clang"]
    elif sys.platform == "darwin" and shutil.which("xcrun", path=env["PATH"]):
        cc = ["xcrun", "-sdk", "iphoneos", "clang"]
    else:
        cc = ["xnu-clang"]

    # Resolve ad-hoc signer (codesign or ldid)
    signer_raw = codesign_arg or env.get("CODESIGN") or ""
    if signer_raw:
        signer = shlex.split(signer_raw)
    elif shutil.which("codesign", path=env["PATH"]):
        signer = ["codesign"]
    elif shutil.which("ldid", path=env["PATH"]):
        signer = ["ldid"]
    else:
        signer = ["codesign"]

    if not Path(sdk).is_dir():
        raise SystemExit(
            f"ERROR: iPhoneOS.sdk not found at {sdk!r}.\n"
            "  - macOS: install Xcode and pass --sdk \"$(xcrun --sdk iphoneos --show-sdk-path)\"\n"
            "  - Linux/WSL2: pass --sdk /path/to/iPhoneOS.sdk (or set IOS_SDK)"
        )
    if not shutil.which(cc[0], path=env["PATH"]):
        raise SystemExit(
            f"ERROR: Compiler {cc[0]!r} not found in PATH.\n"
            "  - macOS: run directly on macOS with Xcode installed (uses `xcrun -sdk iphoneos clang`), OR\n"
            "  - Linux/WSL2: obtain `xnu-clang` from https://github.com/superboyyy/hakios-arm64e-dada "
            "(base/xnu-deps/host/bin/xnu-clang + /opt/unixnu-linux CLT) and pass --extra-path <bin_dir> or --cc <path>."
        )
    if not shutil.which(signer[0], path=env["PATH"]):
        raise SystemExit(
            f"ERROR: Code signer {signer[0]!r} not found in PATH.\n"
            "  - macOS: uses system `/usr/bin/codesign`, OR\n"
            "  - Linux/WSL2: obtain `codesign` from https://github.com/superboyyy/hakios-arm64e-dada "
            "(base/xnu-deps/host/bin/codesign) or install `ldid`, then pass --extra-path <bin_dir> or --codesign <path>."
        )

    return sdk, cc, signer, env


def relocate_corefp(src: Path, dst: Path, signer: list[str], env: dict[str, str]) -> None:
    data = bytearray(src.read_bytes())
    replacements = {
        b"/System/Library/PrivateFrameworks/CoreFP.framework/CoreFP": f"{FP_TARGET_DIR}/CoreFP_ios.dylib".encode(),
        b"/System/Library/PrivateFrameworks/StoreFoundation.framework/Versions/A/StoreFoundation": b"/usr/lib/libSystem.B.dylib",
        b"/System/Library/Frameworks/CoreServices.framework/Versions/A/CoreServices": b"/usr/lib/libSystem.B.dylib",
        b"/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit": b"/System/Library/Frameworks/IOKit.framework/IOKit",
        b"/System/Library/Frameworks/DiskArbitration.framework/Versions/A/DiskArbitration": b"/usr/lib/libSystem.B.dylib",
        b"/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation": b"/System/Library/Frameworks/Foundation.framework/Foundation",
        b"/System/Library/Frameworks/Security.framework/Versions/A/Security": b"/System/Library/Frameworks/Security.framework/Security",
        b"/System/Library/Frameworks/UniformTypeIdentifiers.framework/Versions/A/UniformTypeIdentifiers": b"/System/Library/Frameworks/UniformTypeIdentifiers.framework/UniformTypeIdentifiers",
        b"/usr/lib/libbsm.0.dylib": b"/usr/lib/libz.1.dylib",
    }
    magic, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<IIIIIIII", data, 0)
    assert magic == 0xfeedfacf, f"bad magic {magic:#x}"
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x32:  # LC_BUILD_VERSION -> iOS 17.0 / SDK 18.0
            struct.pack_into("<III", data, off + 8, 2, 0x00110000, 0x00120000)
        elif cmd in (0xc, 0xd, 0x80000018):
            str_off = struct.unpack_from("<I", data, off + 8)[0]
            old_s = bytes(data[off + str_off : off + cmdsize]).split(b"\x00", 1)[0]
            if old_s in replacements:
                new_s = replacements[old_s]
                cap = cmdsize - str_off
                assert len(new_s) + 1 <= cap, f"{new_s} > cap {cap}"
                data[off + str_off : off + cmdsize] = new_s + b"\x00" * (cap - len(new_s))
        off += cmdsize
    dst.write_bytes(data)
    ad_hoc_sign(dst, signer, env, verify=True)


def build_fairplayd_bundle(
    src: Path, work: Path, out: Path, sdk: str, cc: list[str], signer: list[str], env: dict[str, str]
) -> None:
    ba = bytearray(src.read_bytes())
    magic, cputype, cpusubtype, _, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<IIIIIIII", ba, 0)
    assert magic == 0xfeedfacf
    off = 32
    dylibs: list[str] = []
    fixups_off = 0
    text_fo = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", ba, off)
        if cmd == 0x19:
            nm = bytes(ba[off + 8 : off + 24]).split(b"\x00", 1)[0]
            if nm == b"__TEXT":
                _, _, text_fo, _ = struct.unpack_from("<QQQQ", ba, off + 24)
        elif cmd in (0xc, 0x80000018, 0x8000001f):
            so = struct.unpack_from("<I", ba, off + 8)[0]
            dylibs.append(bytes(ba[off + so : off + cmdsize]).split(b"\x00", 1)[0].decode())
        elif cmd == 0x80000034:
            fixups_off = struct.unpack_from("<I", ba, off + 8)[0]
        off += cmdsize

    ios_safe = {
        "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit": "/System/Library/Frameworks/IOKit.framework/IOKit",
        "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation": "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
        "/System/Library/Frameworks/Security.framework/Versions/A/Security": "/System/Library/Frameworks/Security.framework/Security",
        "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation": "/System/Library/Frameworks/Foundation.framework/Foundation",
        "/usr/lib/libMobileGestalt.dylib": "/usr/lib/libMobileGestalt.dylib",
        "/usr/lib/libSystem.B.dylib": "/usr/lib/libSystem.B.dylib",
        "/usr/lib/libobjc.A.dylib": "/usr/lib/libobjc.A.dylib",
    }

    exports: set[str] = set()
    objc_cls: set[str] = set()
    for tf in glob.glob(f"{sdk}/**/*.tbd", recursive=True):
        txt = Path(tf).read_text(errors="ignore")
        exports.update(re.findall(r"_[A-Za-z0-9_$]+", txt))
        for m in re.findall(r"objc-classes:\s*\[([^\]]+)\]", txt, re.S):
            objc_cls.update(re.findall(r"[A-Za-z0-9_]+", m))

    hdr = struct.unpack_from("<7I", ba, fixups_off)
    starts_off, imports_off, syms_off, imports_cnt, imports_fmt, _ = hdr[1:7]
    assert imports_fmt == 2

    stub_syms: set[str] = set()
    need_rebind: set[int] = set()
    for idx in range(imports_cnt):
        val, _ = struct.unpack_from("<Ii", ba, fixups_off + imports_off + idx * 8)
        lib_ord = val & 0xff
        name_off = (val >> 9) & 0x7fffff
        s_start = fixups_off + syms_off + name_off
        sname = bytes(ba[s_start : ba.find(b"\x00", s_start)]).decode("utf-8", errors="replace")
        dname = dylibs[lib_ord - 1] if 1 <= lib_ord <= len(dylibs) else ""
        ok = (
            (sname in exports)
            or (sname.startswith("_OBJC_CLASS_$_") and sname[14:] in objc_cls)
            or (sname.startswith("_OBJC_METACLASS_$_") and sname[18:] in objc_cls)
            or sname in ("_malloc_type_malloc", "_malloc_type_calloc", "_malloc_type_realloc", "_malloc_type_free", "_MGCopyAnswer", "_MGCopyAnswerWithError")
        )
        if dname not in ios_safe or not ok:
            stub_syms.add(sname)
            need_rebind.add(idx)

    classes = sorted({s[14:] for s in stub_syms if s.startswith("_OBJC_CLASS_$_")} | {s[18:] for s in stub_syms if s.startswith("_OBJC_METACLASS_$_")})
    c_syms = sorted([s for s in stub_syms if not s.startswith("_OBJC_")])

    stub_m = work / "libfpdstub.m"
    stub_s = work / "libfpdstub_syms.s"
    stub_m.write_text(
        "#import <Foundation/Foundation.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n\n"
        "int CSBackupSetItemExcluded(const void *u, uint8_t ex, uint8_t p) { (void)u;(void)ex;(void)p; return 0; }\n"
        "int bootpolicy_get_security_mode(uint32_t *mode) { if (mode) *mode = 1; return 0; }\n"
        "int bootpolicy_root_volume_uuid_value(char *buf, size_t sz) {\n"
        "    const char *u = getenv(\"FP_UUID\") ? getenv(\"FP_UUID\") : \"00000000-0000-0000-0000-000000000000\";\n"
        "    if (buf && sz > 0) { strncpy(buf, u, sz - 1); buf[sz - 1] = '\\0'; } return 0;\n"
        "}\n"
        "int bootpolicy_default_policy_volume_path_value(char *buf, size_t sz) {\n"
        "    if (buf && sz > 0) { strncpy(buf, \"/\", sz - 1); buf[sz - 1] = '\\0'; } return 0;\n"
        "}\n"
        "void audit_token_to_au32(const uint32_t tok[8], uint32_t *auidp, uint32_t *euidp, uint32_t *egidp, uint32_t *ruidp, uint32_t *rgidp, int *pidp, uint32_t *asidp, void *tidp) {\n"
        "    (void)tidp; if(auidp)*auidp=tok[0]; if(euidp)*euidp=tok[1]; if(egidp)*egidp=tok[2]; if(ruidp)*ruidp=tok[3]; if(rgidp)*rgidp=tok[4]; if(pidp)*pidp=(int)tok[5]; if(asidp)*asidp=tok[6];\n"
        "}\n"
        + "".join(f"@interface {c} : NSObject @end\n@implementation {c} @end\n" for c in classes),
        encoding="utf-8",
    )
    handled = {"_CSBackupSetItemExcluded", "_bootpolicy_get_security_mode", "_bootpolicy_root_volume_uuid_value", "_bootpolicy_default_policy_volume_path_value", "_audit_token_to_au32"}
    stub_s.write_text(
        ".section __TEXT,__text,regular,pure_instructions\n.p2align 2\n"
        + "".join(f'.globl "{s}"\n"{s}":\n    mov x0, #0\n    ret\n' for s in c_syms if s not in handled),
        encoding="utf-8",
    )
    stub_out = out / "libfpdstub.dylib"
    run([*cc, "-arch", "arm64e", "-isysroot", sdk, "-miphoneos-version-min=17.0", "-dynamiclib", "-Os", "-fobjc-arc",
         "-install_name", f"{FP_TARGET_DIR}/libfpdstub.dylib", "-compatibility_version", "1.0.0", "-current_version", "5000.0.0",
         "-framework", "Foundation", "-o", str(stub_out), str(stub_m), str(stub_s)], env)
    ad_hoc_sign(stub_out, signer, env)

    off = 32
    new_cmds = bytearray()
    new_ncmds = 0
    dylib_ord = stub_ord = 0
    dropped_pagezero = False
    stub_path = f"{FP_TARGET_DIR}/libfpdstub.dylib".encode()
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", ba, off)
        chunk = bytearray(ba[off : off + cmdsize])
        off += cmdsize
        if cmd == 0x19 and bytes(chunk[8:24]).split(b"\x00", 1)[0] == b"__PAGEZERO":
            dropped_pagezero = True
            continue
        elif cmd == 0x80000028:
            continue
        elif cmd == 0x32:
            struct.pack_into("<III", chunk, 8, 2, 0x00110000, 0x00120000)
        elif cmd in (0xc, 0x80000018, 0x8000001f):
            dylib_ord += 1
            str_off = struct.unpack_from("<I", chunk, 8)[0]
            old_s = bytes(chunk[str_off:]).split(b"\x00", 1)[0].decode()
            if old_s in ios_safe:
                new_s = ios_safe[old_s].encode()
            else:
                new_s = stub_path
                if stub_ord == 0:
                    stub_ord = dylib_ord
            struct.pack_into("<I", chunk, 0, 0xc)
            if new_s == stub_path:
                struct.pack_into("<II", chunk, 16, 0x00010000, 0x00010000)
            new_sz = (str_off + len(new_s) + 1 + 7) & ~7
            chunk = bytearray(chunk[:str_off]) + new_s + b"\x00" * (new_sz - str_off - len(new_s))
            struct.pack_into("<I", chunk, 4, new_sz)
        new_cmds += chunk
        new_ncmds += 1

    assert stub_ord > 0 and len(new_cmds) <= sizeofcmds
    struct.pack_into("<IIIIIIII", ba, 0, magic, cputype, cpusubtype, 8, new_ncmds, len(new_cmds), flags, reserved)
    ba[32 : 32 + sizeofcmds] = new_cmds + b"\x00" * (sizeofcmds - len(new_cmds))

    for idx in need_rebind:
        val, addend = struct.unpack_from("<Ii", ba, fixups_off + imports_off + idx * 8)
        struct.pack_into("<Ii", ba, fixups_off + imports_off + idx * 8, (val & ~0xff) | (stub_ord & 0xff), addend)

    if dropped_pagezero:
        st_pos = fixups_off + starts_off
        seg_cnt = struct.unpack_from("<I", ba, st_pos)[0]
        seg_offs = list(struct.unpack_from(f"<{seg_cnt}I", ba, st_pos + 4))
        assert seg_offs[0] == 0
        struct.pack_into("<I", ba, st_pos, seg_cnt - 1)
        for j, so in enumerate(seg_offs[1:]):
            struct.pack_into("<I", ba, st_pos + 4 + j * 4, so)
        struct.pack_into("<I", ba, st_pos + 4 + (seg_cnt - 1) * 4, 0)

    # Allow FairPlayIOKit init check to return cleanly without hardware SEP kext
    patch_fo = text_fo + 0xc88760
    if struct.unpack_from("<I", ba, patch_fo)[0] == 0x1a9f17e8:
        struct.pack_into("<I", ba, patch_fo, 0x52800028)  # mov w8, #1

    fpd_out = out / "fairplayd_ios_bypass.bundle"
    fpd_out.write_bytes(ba)
    ad_hoc_sign(fpd_out, signer, env)


def build_mac_bundle_stub(
    src: Path,
    out_bundle: Path,
    stub_name: str,
    out: Path,
    work: Path,
    sdk: str,
    reexport_fws: list[str],
    cc: list[str],
    signer: list[str],
    env: dict[str, str],
) -> None:
    raw = bytearray(src.read_bytes())
    ncmds, sizeofcmds = struct.unpack_from("<II", raw, 16)
    dylibs: list[str] = []
    cf_off = 0
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", raw, off)
        if cmd in (0x0c, 0x80000018, 0x8000001f):
            so = struct.unpack_from("<I", raw, off + 8)[0]
            dylibs.append(bytes(raw[off + so : off + cmdsize]).split(b"\x00", 1)[0].decode())
        elif cmd == 0x80000034:
            cf_off = struct.unpack_from("<I", raw, off + 8)[0]
        off += cmdsize

    ios_direct = {
        "/usr/lib/libSystem.B.dylib": "/usr/lib/libSystem.B.dylib",
        "/usr/lib/libobjc.A.dylib": "/usr/lib/libobjc.A.dylib",
        "/usr/lib/libc++.1.dylib": "/usr/lib/libc++.1.dylib",
        "/usr/lib/libz.1.dylib": "/usr/lib/libz.1.dylib",
        "/usr/lib/libsqlite3.dylib": "/usr/lib/libsqlite3.dylib",
    }
    if not reexport_fws:
        ios_direct.update({
            "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation": "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
            "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation": "/System/Library/Frameworks/Foundation.framework/Foundation",
            "/System/Library/Frameworks/Security.framework/Versions/A/Security": "/System/Library/Frameworks/Security.framework/Security",
            "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit": "/System/Library/Frameworks/IOKit.framework/IOKit",
        })

    tbd_map = {
        fw: Path(f"{sdk}/System/Library/Frameworks/{fw}.framework/{fw}.tbd").read_text(errors="ignore")
        for fw in reexport_fws
    }
    all_tbd = "\n".join(tbd_map.values())

    def sym_in_tbd(nm: str, tbd: str) -> bool:
        tok_s = nm.split("$_", 1)[1] if (nm.startswith("_OBJC_CLASS_$_") or nm.startswith("_OBJC_METACLASS_$_")) else nm
        return any(tok in tbd for tok in (f" {tok_s},", f" {tok_s} ", f" {tok_s}\n", f"[{tok_s},", f"'{tok_s}'", f" {tok_s}]"))

    hdr = struct.unpack_from("<7I", raw, cf_off)
    starts_off, imports_off, syms_off, imports_cnt, imports_fmt, _ = hdr[1:7]
    ord_fw = {}
    stub_ords = set()
    for idx, p in enumerate(dylibs, start=1):
        if p in ios_direct:
            continue
        fw = next((f for f in reexport_fws if f"/{f}.framework/" in p), None)
        if fw:
            ord_fw[idx] = fw
        else:
            stub_ords.add(idx)

    stub_syms: set[str] = set()
    for i in range(imports_cnt):
        if imports_fmt == 1:
            w0 = struct.unpack_from("<I", raw, cf_off + imports_off + i * 4)[0]
        else:
            w0, _ = struct.unpack_from("<Ii", raw, cf_off + imports_off + i * 8)
        lib_ord = w0 & 0xff
        name_off = (w0 >> 9) & 0x7fffff
        end = raw.find(b"\x00", cf_off + syms_off + name_off)
        nm = bytes(raw[cf_off + syms_off + name_off : end]).decode()
        if lib_ord in stub_ords or (lib_ord in ord_fw and not sym_in_tbd(nm, tbd_map[ord_fw[lib_ord]])):
            if nm not in ("_OBJC_CLASS_$_NSObject", "_OBJC_METACLASS_$_NSObject"):
                if not ((nm.startswith("_OBJC_CLASS_$_") or nm.startswith("_OBJC_METACLASS_$_")) and sym_in_tbd(nm, all_tbd)):
                    stub_syms.add(nm)

    classes = sorted({s[14:] for s in stub_syms if s.startswith("_OBJC_CLASS_$_")} | {s[18:] for s in stub_syms if s.startswith("_OBJC_METACLASS_$_")})
    c_syms = sorted(s for s in stub_syms if not s.startswith("_OBJC_CLASS_$_") and not s.startswith("_OBJC_METACLASS_$_"))

    stem = Path(stub_name).stem
    sm = work / f"{stem}.m"
    ss = work / f"{stem}_syms.s"
    sm.write_text("#import <Foundation/Foundation.h>\n" + "".join(f"@interface {c} : NSObject @end\n@implementation {c} @end\n" for c in classes), encoding="utf-8")

    def is_data_sym(s: str) -> bool:
        return s.startswith(("_k", "__k", "_OBJC_IVAR_", "_OBJC_EHTYPE_", "__ZTV", "__ZTI", "__ZTS")) or s.endswith(("Notification", "Key", "Domain", "Error", "Constant"))

    ss.write_text(
        ".section __DATA,__data\n.p2align 3\n"
        + "".join(f".globl {s}\n{s}: .quad 0, 0, 0, 0\n" for s in c_syms if is_data_sym(s))
        + ".section __TEXT,__text\n.p2align 2\n"
        + "".join(f".globl {s}\n{s}:\n  mov x0, #0\n  ret\n" for s in c_syms if not is_data_sym(s)),
        encoding="utf-8",
    )
    stub_path = f"{FP_TARGET_DIR}/{stub_name}"
    cmd = [*cc, "-arch", "arm64e", "-isysroot", sdk, "-miphoneos-version-min=17.0", "-dynamiclib",
           "-install_name", stub_path, "-compatibility_version", "1.0.0", "-current_version", "5000.0.0",
           "-framework", "Foundation"]
    for fw in reexport_fws:
        cmd += ["-Wl,-reexport_framework", fw]
    cmd += ["-o", str(out / stub_name), str(sm), str(ss)]
    run(cmd, env)
    ad_hoc_sign(out / stub_name, signer, env)

    struct.pack_into("<I", raw, 12, 8)  # MH_BUNDLE
    new_cmds = bytearray()
    new_ncmds = 0
    off = 32
    for _ in range(ncmds):
        cmd_t, cmdsize = struct.unpack_from("<II", raw, off)
        chunk = bytearray(raw[off : off + cmdsize])
        off += cmdsize
        if cmd_t == 0x19 and bytes(chunk[8:24]).split(b"\x00", 1)[0] == b"__PAGEZERO":
            continue
        elif cmd_t == 0x80000028:
            continue
        elif cmd_t == 0x32:
            struct.pack_into("<III", chunk, 8, 2, 0x00110000, 0x00120000)
        elif cmd_t in (0x0c, 0x80000018, 0x8000001f):
            stroff = struct.unpack_from("<I", chunk, 8)[0]
            old_p = bytes(chunk[stroff:]).split(b"\x00", 1)[0].decode()
            new_p = ios_direct.get(old_p, stub_path)
            struct.pack_into("<II", chunk, 16, 0x00010000, 0x00010000)
            nb = new_p.encode() + b"\x00"
            new_sz = (stroff + len(nb) + 7) & ~7
            chunk = chunk[:stroff] + nb + b"\x00" * (new_sz - stroff - len(nb))
            struct.pack_into("<I", chunk, 4, new_sz)
        new_cmds += chunk
        new_ncmds += 1

    assert len(new_cmds) <= sizeofcmds
    raw[32 : 32 + len(new_cmds)] = new_cmds
    raw[32 + len(new_cmds) : 32 + sizeofcmds] = b"\x00" * (sizeofcmds - len(new_cmds))
    struct.pack_into("<II", raw, 16, new_ncmds, len(new_cmds))

    starts_abs = cf_off + starts_off
    seg_cnt = struct.unpack_from("<I", raw, starts_abs)[0]
    seg_offs = list(struct.unpack_from(f"<{seg_cnt}I", raw, starts_abs + 4))
    struct.pack_into("<I", raw, starts_abs, seg_cnt - 1)
    for i, so in enumerate(seg_offs[1:]):
        struct.pack_into("<I", raw, starts_abs + 4 + i * 4, so)
    struct.pack_into("<I", raw, starts_abs + 4 + (seg_cnt - 1) * 4, 0)
    out_bundle.write_bytes(raw)
    ad_hoc_sign(out_bundle, signer, env)


INPROC_C = r'''#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <pthread.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <CoreFoundation/CoreFoundation.h>

typedef uint32_t io_object_t;
typedef io_object_t io_registry_entry_t;
typedef io_object_t io_iterator_t;
typedef io_object_t io_service_t;
typedef io_object_t io_connect_t;
typedef char io_name_t[128];

extern kern_return_t bootstrap_check_in(mach_port_t bp, const char *service_name, mach_port_t *sp);
extern kern_return_t bootstrap_look_up(mach_port_t bp, const char *service_name, mach_port_t *sp);
extern int ptrace(int request, pid_t pid, caddr_t addr, int data);
extern kern_return_t IOServiceGetMatchingServices(mach_port_t mainPort, CFDictionaryRef matching, io_iterator_t *existing);
extern io_service_t IOServiceGetMatchingService(mach_port_t mainPort, CFDictionaryRef matching);
extern io_object_t IOIteratorNext(io_iterator_t iterator);
extern kern_return_t IORegistryEntryGetParentEntry(io_registry_entry_t entry, const io_name_t plane, io_registry_entry_t *parent);
extern CFTypeRef IORegistryEntryCreateCFProperty(io_registry_entry_t entry, CFStringRef key, CFAllocatorRef allocator, uint32_t options);
extern kern_return_t IOObjectRelease(io_object_t object);
extern kern_return_t IOServiceOpen(io_service_t service, task_port_t owningTask, uint32_t type, io_connect_t *connect);
extern kern_return_t IOConnectCallStructMethod(mach_port_t connection, uint32_t selector, const void *inputStruct, size_t inputStructCnt, void *outputStruct, size_t *outputStructCnt);

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { const void *replacement; const void *replacee; } _interpose_##_replacee \
    __attribute__((section("__DATA,__interpose"))) = { (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee };

#define FAKE_ITER   0x7f001001u
#define FAKE_IFACE  0x7f001002u
#define FAKE_CTRL   0x7f001003u
#define FAKE_PLAT   0x7f001004u
#define FAKE_FPIOK  0x7f001005u
#define FAKE_FPCNN  0x7f001006u
#define FAKE_FPITER 0x7f001007u

static pthread_mutex_t g_svc_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { char name[128]; mach_port_t port; } g_svcs[16];
static int g_svc_cnt = 0;
static int g_iter_state = 0;
static int g_fp_iter_state = 0;

int inproc_fpsd_ready(void) {
    pthread_mutex_lock(&g_svc_lock);
    int r = 0;
    for (int i = 0; i < g_svc_cnt; i++) {
        if (strcmp(g_svcs[i].name, "com.apple.fpsd") == 0) { r = 1; break; }
    }
    pthread_mutex_unlock(&g_svc_lock);
    return r;
}

static int my_ptrace(int req, pid_t pid, caddr_t addr, int data) {
    (void)req; (void)pid; (void)addr; (void)data;
    return 0;
}

static kern_return_t my_bootstrap_check_in(mach_port_t bp, const char *service_name, mach_port_t *sp) {
    (void)bp;
    pthread_mutex_lock(&g_svc_lock);
    mach_port_t p = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
    if (kr == KERN_SUCCESS) {
        mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
        if (g_svc_cnt < 16) {
            strncpy(g_svcs[g_svc_cnt].name, service_name ? service_name : "", 127);
            g_svcs[g_svc_cnt].port = p;
            g_svc_cnt++;
        }
        *sp = p;
    }
    pthread_mutex_unlock(&g_svc_lock);
    return kr;
}

static kern_return_t my_bootstrap_look_up(mach_port_t bp, const char *service_name, mach_port_t *sp) {
    if (service_name) {
        pthread_mutex_lock(&g_svc_lock);
        for (int i = 0; i < g_svc_cnt; i++) {
            if (strcmp(g_svcs[i].name, service_name) == 0) {
                mach_port_t p = g_svcs[i].port;
                mach_port_mod_refs(mach_task_self(), p, MACH_PORT_RIGHT_SEND, 1);
                *sp = p;
                pthread_mutex_unlock(&g_svc_lock);
                return KERN_SUCCESS;
            }
        }
        pthread_mutex_unlock(&g_svc_lock);
    }
    return bootstrap_look_up(bp, service_name, sp);
}

static kern_return_t my_IOServiceGetMatchingServices(mach_port_t mainPort, CFDictionaryRef matching, io_iterator_t *existing) {
    if (matching) {
        CFTypeRef val = CFDictionaryGetValue(matching, CFSTR("IOProviderClass"));
        if (val && CFGetTypeID(val) == CFStringGetTypeID()) {
            char cls[128] = {0};
            CFStringGetCString((CFStringRef)val, cls, sizeof(cls), kCFStringEncodingUTF8);
            if (strcmp(cls, "IOEthernetInterface") == 0) {
                CFRelease(matching); g_iter_state = 0; *existing = FAKE_ITER; return KERN_SUCCESS;
            }
            if (strstr(cls, "FairPlay")) {
                CFRelease(matching); g_fp_iter_state = 0; *existing = FAKE_FPITER; return KERN_SUCCESS;
            }
        }
    }
    return IOServiceGetMatchingServices(mainPort, matching, existing);
}

static io_service_t my_IOServiceGetMatchingService(mach_port_t mainPort, CFDictionaryRef matching) {
    if (matching) {
        CFTypeRef val = CFDictionaryGetValue(matching, CFSTR("IOProviderClass"));
        if (val && CFGetTypeID(val) == CFStringGetTypeID()) {
            char cls[128] = {0};
            CFStringGetCString((CFStringRef)val, cls, sizeof(cls), kCFStringEncodingUTF8);
            if (strcmp(cls, "IOPlatformExpertDevice") == 0) { CFRelease(matching); return FAKE_PLAT; }
            if (strstr(cls, "FairPlay")) { CFRelease(matching); return FAKE_FPIOK; }
        }
    }
    return IOServiceGetMatchingService(mainPort, matching);
}

static io_object_t my_IOIteratorNext(io_iterator_t iterator) {
    if (iterator == FAKE_ITER) { if (g_iter_state == 0) { g_iter_state = 1; return FAKE_IFACE; } return 0; }
    if (iterator == FAKE_FPITER) { if (g_fp_iter_state == 0) { g_fp_iter_state = 1; return FAKE_FPIOK; } return 0; }
    return iterator ? IOIteratorNext(iterator) : 0;
}

static kern_return_t my_IORegistryEntryGetParentEntry(io_registry_entry_t entry, const io_name_t plane, io_registry_entry_t *parent) {
    if (entry == FAKE_IFACE) { *parent = FAKE_CTRL; return KERN_SUCCESS; }
    return IORegistryEntryGetParentEntry(entry, plane, parent);
}

static CFTypeRef my_IORegistryEntryCreateCFProperty(io_registry_entry_t entry, CFStringRef key, CFAllocatorRef allocator, uint32_t options) {
    if (key) {
        char kbuf[128] = {0};
        CFStringGetCString(key, kbuf, sizeof(kbuf), kCFStringEncodingUTF8);
        if (strcmp(kbuf, "IOMACAddress") == 0) {
            uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
            const char *mh = getenv("FP_MAC_HEX");
            if (mh && strlen(mh) == 12) {
                for (int i = 0; i < 6; i++) { unsigned int v = 0; sscanf(mh + i * 2, "%2x", &v); mac[i] = (uint8_t)v; }
            }
            return CFDataCreate(allocator, mac, 6);
        }
        if (strcmp(kbuf, "IOPlatformUUID") == 0) {
            const char *u = getenv("FP_UUID") ? getenv("FP_UUID") : "00000000-0000-0000-0000-000000000000";
            return CFStringCreateWithCString(allocator, u, kCFStringEncodingUTF8);
        }
        if (strcmp(kbuf, "IOPlatformSerialNumber") == 0) {
            const char *s = getenv("FP_SERIAL") ? getenv("FP_SERIAL") : "C02000000000";
            return CFStringCreateWithCString(allocator, s, kCFStringEncodingUTF8);
        }
        if (strcmp(kbuf, "IOBuiltin") == 0 || strcmp(kbuf, "IOPrimaryInterface") == 0) return kCFBooleanTrue;
        if (strcmp(kbuf, "BSD Name") == 0) return CFSTR("en0");
    }
    if (entry >= FAKE_ITER && entry <= FAKE_FPITER) return NULL;
    return IORegistryEntryCreateCFProperty(entry, key, allocator, options);
}

static kern_return_t my_IOObjectRelease(io_object_t object) {
    if (object >= FAKE_ITER && object <= FAKE_FPITER) return KERN_SUCCESS;
    return IOObjectRelease(object);
}

static kern_return_t my_IOServiceOpen(io_service_t service, task_port_t owningTask, uint32_t type, io_connect_t *connect) {
    if (service == FAKE_FPIOK) { *connect = FAKE_FPCNN; return KERN_SUCCESS; }
    return IOServiceOpen(service, owningTask, type, connect);
}

static kern_return_t my_IOConnectCallStructMethod(mach_port_t connection, uint32_t selector, const void *inS, size_t inCnt, void *outS, size_t *outCnt) {
    (void)selector; (void)inS; (void)inCnt;
    if (connection == FAKE_FPCNN) {
        if (outS && outCnt && *outCnt > 0) memset(outS, 0, *outCnt);
        return KERN_SUCCESS;
    }
    return IOConnectCallStructMethod(connection, selector, inS, inCnt, outS, outCnt);
}

static const char *remap_path(const char *path, char *buf, size_t bufsz) {
    if (!path) return path;
    const char *root = getenv("FP_FPSD_ROOT") ? getenv("FP_FPSD_ROOT") : "/tmp/fp_test/arm64e_enroll";
    const char *corefp_pfx = "/System/Library/PrivateFrameworks/CoreFP.framework";
    size_t cpl = strlen(corefp_pfx);
    if (strncmp(path, corefp_pfx, cpl) == 0) {
        snprintf(buf, bufsz, "/tmp/fp_test/CoreFP.framework%s", path + cpl);
        return buf;
    }
    const char *p1 = "/private/var/db/fpsd";
    const char *p2 = "/var/db/fpsd";
    const char *p3 = "/Users/Shared/SC Info";
    if (strncmp(path, p1, strlen(p1)) == 0) { snprintf(buf, bufsz, "%s%s", root, path + strlen(p1)); return buf; }
    if (strncmp(path, p2, strlen(p2)) == 0) { snprintf(buf, bufsz, "%s%s", root, path + strlen(p2)); return buf; }
    if (strncmp(path, p3, strlen(p3)) == 0) { snprintf(buf, bufsz, "%s/SC Info%s", root, path + strlen(p3)); return buf; }
    return path;
}

static int my_open(const char *path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) { va_list ap; va_start(ap, oflag); mode = (mode_t)va_arg(ap, int); va_end(ap); }
    char buf[512];
    return open(remap_path(path, buf, sizeof(buf)), oflag, mode);
}
static int my_stat(const char *path, struct stat *st) { char b[512]; return stat(remap_path(path, b, sizeof(b)), st); }
static int my_lstat(const char *path, struct stat *st) { char b[512]; return lstat(remap_path(path, b, sizeof(b)), st); }
static int my_mkdir(const char *path, mode_t m) { char b[512]; return mkdir(remap_path(path, b, sizeof(b)), m); }
static void *my_dlopen(const char *path, int mode) { char b[512]; return dlopen(remap_path(path, b, sizeof(b)), mode); }

DYLD_INTERPOSE(my_ptrace, ptrace)
DYLD_INTERPOSE(my_bootstrap_check_in, bootstrap_check_in)
DYLD_INTERPOSE(my_bootstrap_look_up, bootstrap_look_up)
DYLD_INTERPOSE(my_IOServiceGetMatchingServices, IOServiceGetMatchingServices)
DYLD_INTERPOSE(my_IOServiceGetMatchingService, IOServiceGetMatchingService)
DYLD_INTERPOSE(my_IOIteratorNext, IOIteratorNext)
DYLD_INTERPOSE(my_IORegistryEntryGetParentEntry, IORegistryEntryGetParentEntry)
DYLD_INTERPOSE(my_IORegistryEntryCreateCFProperty, IORegistryEntryCreateCFProperty)
DYLD_INTERPOSE(my_IOObjectRelease, IOObjectRelease)
DYLD_INTERPOSE(my_IOServiceOpen, IOServiceOpen)
DYLD_INTERPOSE(my_IOConnectCallStructMethod, IOConnectCallStructMethod)
DYLD_INTERPOSE(my_open, open)
DYLD_INTERPOSE(my_stat, stat)
DYLD_INTERPOSE(my_lstat, lstat)
DYLD_INTERPOSE(my_mkdir, mkdir)
DYLD_INTERPOSE(my_dlopen, dlopen)
'''

WAIT_M = r'''#import <Foundation/Foundation.h>
#include <CommonCrypto/CommonDigest.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <pthread.h>
#include <sys/stat.h>
#include <dlfcn.h>
#include <ptrauth.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>

typedef struct { uint32_t IDLength; uint8_t ID[20]; } FairPlayHWInfo;

static uintptr_t find_base(const char *substr) {
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, substr)) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

static void sha8_hex(const void *buf, size_t len, char out[9]) {
    uint8_t d[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(buf, (CC_LONG)len, d);
    snprintf(out, 9, "%02x%02x%02x%02x", d[0], d[1], d[2], d[3]);
}

static void write_bin(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) { write(fd, buf, len); close(fd); }
}

static void on_alarm(int s) { (void)s; printf("[ALARM] timeout\n"); _exit(0); }

static void *worker_thread(void *arg) {
    (void)arg;
    @autoreleasepool {
        const char *dsid_s = getenv("FP_DSID");
        const char *mh = getenv("FP_MAC_HEX");
        if (!dsid_s || !mh || strlen(mh) != 12) {
            fprintf(stderr, "Usage error: FP_DSID and 12-hex FP_MAC_HEX env vars are required\n");
            _exit(2);
        }
        uint64_t dsid = strtoull(dsid_s, NULL, 10);

        typedef int (*ready_fn_t)(void);
        ready_fn_t is_ready = (ready_fn_t)dlsym(RTLD_DEFAULT, "inproc_fpsd_ready");
        for (int i = 0; i < 40 && !(is_ready && is_ready()); i++) usleep(100000);
        usleep(400000);

        dlopen("/tmp/fp_test/libmacstub_sd.dylib", RTLD_NOW | RTLD_GLOBAL);
        void *h_sd = dlopen("/tmp/fp_test/storedownloadd_ios.bundle", RTLD_NOW | RTLD_LOCAL);
        dlopen("/tmp/fp_test/libmacstub_amp.dylib", RTLD_NOW | RTLD_GLOBAL);
        void *h_amp = dlopen("/tmp/fp_test/AMPLibraryAgent_ios.bundle", RTLD_NOW | RTLD_LOCAL);
        if (!h_sd || !h_amp) _exit(11);

        uintptr_t sd_base = find_base("storedownloadd_ios.bundle");
        uintptr_t amp_base = find_base("AMPLibraryAgent_ios.bundle");

        typedef int (*loader_t)(const char *);
        typedef int (*ctx_t)(uint32_t, const FairPlayHWInfo *, const char *, uint32_t *);
        typedef int (*kbsync_t)(uint32_t, uint64_t, uint32_t, uint32_t, uint8_t **, uint32_t *);
        typedef int (*impkb_t)(uint32_t, const void *, uint32_t);
        typedef int (*impdiv_t)(uint32_t, const void *, uint32_t);
        typedef void (*fpfree_t)(void *);

        loader_t sd_load   = (loader_t)ptrauth_sign_unauthenticated((void *)(sd_base + 0x4f0f8), ptrauth_key_asia, 0);
        loader_t amp_load  = (loader_t)ptrauth_sign_unauthenticated((void *)(amp_base + 0x2ef24), ptrauth_key_asia, 0);
        ctx_t    sd_ctx    = (ctx_t)ptrauth_sign_unauthenticated((void *)(sd_base + 0x4f270), ptrauth_key_asia, 0);
        kbsync_t sd_kbsync = (kbsync_t)ptrauth_sign_unauthenticated((void *)(sd_base + 0x805b0), ptrauth_key_asia, 0);
        fpfree_t sd_free   = (fpfree_t)ptrauth_sign_unauthenticated((void *)(sd_base + 0x4f444), ptrauth_key_asia, 0);
        impkb_t  amp_impkb = (impkb_t)ptrauth_sign_unauthenticated((void *)(amp_base + 0xbcfc0), ptrauth_key_asia, 0);
        impdiv_t amp_impdv = (impdiv_t)ptrauth_sign_unauthenticated((void *)(amp_base + 0xd11d0), ptrauth_key_asia, 0);

        sd_load("/tmp/fp_test/CoreFP.framework/Versions/A/CoreFP");
        amp_load("/tmp/fp_test/CoreFP.framework/Versions/A/CoreFP");

        FairPlayHWInfo hw;
        memset(&hw, 0, sizeof(hw));
        hw.IDLength = 6;
        for (int i = 0; i < 6; i++) { unsigned int v = 0; sscanf(mh + i * 2, "%2x", &v); hw.ID[i] = (uint8_t)v; }

        const char *sc_dir = getenv("FP_SC_DIR") ? getenv("FP_SC_DIR") : "/tmp/fp_test/arm64e_enroll/SC Info";
        uint32_t gctx = 0;
        int rc_ctx = sd_ctx(0, &hw, sc_dir, &gctx);
        printf("[WAIT] FPContextCreate rc=%d gctx=0x%x\n", rc_ctx, gctx);
        if (rc_ctx != 0 || !gctx) _exit(12);

        uint8_t *kb2 = NULL; uint32_t kb2_len = 0;
        int rc2 = sd_kbsync(gctx, dsid, 0, 2, &kb2, &kb2_len);
        printf("[WAIT] kbsync(tx=2) rc=%d len=%u\n", rc2, kb2_len);
        if (rc2 == 0 && kb2 && kb2_len > 0) {
            write_bin("/tmp/fp_test/arm64e_enroll/kb_tx2.bin", kb2, kb2_len);
            sd_free(kb2);
        }
        printf("READY_FOR_KEYBAG\n");
        fflush(stdout);

        for (int i = 0; i < 2400; i++) {
            struct stat st;
            if (stat("/tmp/fp_test/arm64e_enroll/go.flag", &st) == 0) break;
            usleep(100000);
        }

        NSData *dv = [NSData dataWithContentsOfFile:@"/tmp/fp_test/arm64e_enroll/server_div.bin"];
        if (dv.length > 0) {
            int rc_dv = amp_impdv(gctx, dv.bytes, (uint32_t)dv.length);
            printf("[WAIT] FPImportDiversityBag rc=%d\n", rc_dv);
        }
        NSData *kb = [NSData dataWithContentsOfFile:@"/tmp/fp_test/arm64e_enroll/server_kb.bin"];
        if (kb.length > 0) {
            int rc_ik = amp_impkb(gctx, kb.bytes, (uint32_t)kb.length);
            printf("[WAIT] FPImportKeybag rc=%d\n", rc_ik);
            NSString *sidbPath = [NSString stringWithFormat:@"%s/SC Info.sidb", sc_dir];
            NSData *sd = [NSData dataWithContentsOfFile:sidbPath];
            if (sd.length > 0) {
                char s8[9]; sha8_hex(sd.bytes, sd.length, s8);
                printf("[WAIT] WRITTEN SC Info.sidb: %lu B sha8=%s\n", (unsigned long)sd.length, s8);
            }
        }
    }
    _exit(0);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    signal(SIGALRM, on_alarm);
    alarm(300);

    dlopen("/tmp/fp_test/libfpdstub.dylib", RTLD_NOW | RTLD_GLOBAL);
    void *h_fpd = dlopen("/tmp/fp_test/fairplayd_ios_bypass.bundle", RTLD_NOW | RTLD_LOCAL);
    if (!h_fpd) { printf("dlopen fpd err: %s\n", dlerror()); return 1; }
    uintptr_t fpd_base = find_base("fairplayd_ios_bypass.bundle");

    pthread_t wtid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 8 * 1024 * 1024);
    pthread_create(&wtid, &attr, worker_thread, NULL);

    typedef int (*main_fn_t)(int, char **, char **, char **);
    main_fn_t fpd_main = (main_fn_t)ptrauth_sign_unauthenticated((void *)(fpd_base + 0xde18dc), ptrauth_key_asia, 0);
    char *argv[] = {"fairplayd", NULL};
    char *envp[] = {NULL};
    fpd_main(1, argv, envp, envp);
    sleep(5);
    return 0;
}
'''


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--slices-dir", type=Path, required=True, help="Dir containing VM arm64e slices (CoreFP_arm64e.bin, fairplayd_arm64e.bin, storedownloadd_arm64e, AMPLibraryAgent_arm64e, CoreFP.icxs)")
    ap.add_argument("--out-dir", type=Path, required=True, help="Output directory for UniXNU /tmp/fp_test artifacts")
    ap.add_argument("--sdk", default=None, help="iPhoneOS.sdk path (default: $IOS_SDK, or macOS xcrun iphoneos SDK, or Linux fallback)")
    ap.add_argument("--cc", default=None, help="arm64e iOS compiler command (default: $XNU_CLANG, `xnu-clang`, or macOS `xcrun -sdk iphoneos clang`)")
    ap.add_argument("--codesign", default=None, help="Ad-hoc signer command (default: $CODESIGN, `codesign`, or `ldid`)")
    ap.add_argument("--extra-path", default=None, help="Optional extra PATH prefix (e.g. $WORKDIR/hakios-arm64e-dada/base/xnu-deps/host/bin)")
    args = ap.parse_args()

    sdk, cc, signer, env = resolve_toolchain(args.sdk, args.cc, args.codesign, args.extra_path)

    req = ("CoreFP_arm64e.bin", "fairplayd_arm64e.bin", "storedownloadd_arm64e", "AMPLibraryAgent_arm64e", "CoreFP.icxs")
    for fn in req:
        if not (args.slices_dir / fn).is_file():
            raise FileNotFoundError(f"Missing required VM slice: {args.slices_dir / fn}")

    work = args.out_dir / "_build"
    out = args.out_dir
    work.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)

    relocate_corefp(args.slices_dir / "CoreFP_arm64e.bin", out / "CoreFP_ios.dylib", signer, env)
    shutil.copy2(args.slices_dir / "CoreFP.icxs", out / "CoreFP.icxs")
    build_fairplayd_bundle(args.slices_dir / "fairplayd_arm64e.bin", work, out, sdk, cc, signer, env)
    build_mac_bundle_stub(args.slices_dir / "storedownloadd_arm64e", out / "storedownloadd_ios.bundle", "libmacstub_sd.dylib", out, work, sdk, [], cc, signer, env)
    build_mac_bundle_stub(args.slices_dir / "AMPLibraryAgent_arm64e", out / "AMPLibraryAgent_ios.bundle", "libmacstub_amp.dylib", out, work, sdk, ["CoreFoundation", "Foundation", "Security", "IOKit"], cc, signer, env)

    inproc_c = work / "libinproc_fpd.c"
    inproc_c.write_text(INPROC_C, encoding="utf-8")
    inproc_so = out / "libinproc_fpd.dylib"
    run([*cc, "-arch", "arm64e", "-isysroot", sdk, "-miphoneos-version-min=17.0", "-dynamiclib", "-Os", "-Wall", "-Wextra",
         "-install_name", f"{FP_TARGET_DIR}/libinproc_fpd.dylib", "-framework", "CoreFoundation", "-framework", "IOKit", "-o", str(inproc_so), str(inproc_c)], env)
    ad_hoc_sign(inproc_so, signer, env)

    wait_m = work / "e2e_arm64e_wait.m"
    wait_m.write_text(WAIT_M, encoding="utf-8")
    wait_bin = out / "e2e_arm64e_wait"
    run([*cc, "-arch", "arm64e", "-isysroot", sdk, "-miphoneos-version-min=17.0", "-fobjc-arc", "-framework", "Foundation",
         "-o", str(wait_bin), str(wait_m)], env)
    ad_hoc_sign(wait_bin, signer, env)
    print(f"PREPARED_ARM64E_RELAY_OK out={out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
