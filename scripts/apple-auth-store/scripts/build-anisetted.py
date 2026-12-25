#!/usr/bin/env python3
"""Cross-compile MbedTLS v3.6.2 + apple-auth v0.1.3 (+ store-v1-md patch), fpdec, and unixnu-anisetted."""
import argparse
import concurrent.futures
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

APPLE_AUTH_REPO = 'https://github.com/apple-auth/apple-auth.git'
APPLE_AUTH_TAG = 'v0.1.3'
APPLE_AUTH_COMMIT = '98c862f7bebc8283a9b87f1578e703f0765dc81d'

MBEDTLS_URL = 'https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.2/mbedtls-3.6.2.tar.bz2'
MBEDTLS_SHA256 = '8b54fb9bcf4d5a7078028e0520acddefb7900b3e66fec7f7175bb5b7d85ccdca'

APPLE_AUTH_CORE_SOURCES = [
    'src/adi/core.cpp',
    'src/adi/key_derivation.cpp',
    'src/adi/file_key/mutation.cpp',
    'src/adi/state.cpp',
    'src/adi/otp.cpp',
    'src/adi/mac.cpp',
    'src/adi/android.cpp',
    'src/adi/parameters.cpp',
    'src/adi/provisioning.cpp',
    'src/adi/provisioning/mixer.cpp',
    'src/adi/provisioning/seed.cpp',
    'src/crypto/crypto.cpp',
    'src/store/core.cpp',
]

STATIC_EXPORT_H = """#ifndef APPLE_AUTH_EXPORT_H
#define APPLE_AUTH_EXPORT_H
#define APPLE_AUTH_EXPORT
#define APPLE_AUTH_NO_EXPORT
#define APPLE_AUTH_DEPRECATED
#define APPLE_AUTH_DEPRECATED_EXPORT
#define APPLE_AUTH_DEPRECATED_NO_EXPORT
#endif
"""

IOS_ARM64E_CC_WRAPPER = """#!/bin/sh
set -e
out=""
skip_next=0
for arg in "$@"; do
    if [ "$skip_next" = "1" ]; then
        skip_next=0
        continue
    fi
    case "$arg" in
        -arch)
            skip_next=1
            continue
            ;;
    esac
    escaped=$(printf "%s" "$arg" | sed "s/'/'\\\\''/g")
    out="$out '$escaped'"
done
eval "exec xcrun clang -target $IOS_TARGET -isysroot \\"$IOS_SDK\\" $out"
"""


def cdhash_of(binary: Path) -> str:
    detail = subprocess.run(
        ['codesign', '--display', '--verbose=4', str(binary)],
        check=True, capture_output=True, text=True,
    ).stderr
    match = re.search(r'^CDHash=([0-9a-f]{40})$', detail, re.M)
    if not match:
        raise SystemExit(f'signed binary has no CDHash: {binary}')
    return match.group(1)


def download_verified(url: str, dest: Path, expected_sha256: str) -> None:
    req = urllib.request.Request(url, headers={'User-Agent': 'UniXNU-AppleAuthStore/1.0'})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp, dest.open('wb') as out:
            shutil.copyfileobj(resp, out)
    except Exception:
        dest.unlink(missing_ok=True)
        subprocess.run(['curl', '-fsSL', '--retry', '3', '-o', str(dest), url], check=True)
    actual = hashlib.sha256(dest.read_bytes()).hexdigest()
    if expected_sha256 and actual != expected_sha256:
        raise SystemExit(f'SHA-256 mismatch for {url}: got {actual}, expected {expected_sha256}')


def build_mbedcrypto(work: Path, sdk: str, target: str, out_lib: Path, out_inc: Path) -> None:
    tarball = work / 'mbedtls-3.6.2.tar.bz2'
    download_verified(MBEDTLS_URL, tarball, MBEDTLS_SHA256)
    src_root = work / 'mbedtls-src'
    src_root.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tarball, 'r:bz2') as tf:
        tf.extractall(src_root)
    subdirs = [p for p in src_root.iterdir() if p.is_dir()]
    if len(subdirs) != 1:
        raise SystemExit(f'Unexpected mbedtls tarball layout in {src_root}')
    mbed_dir = subdirs[0]

    clang = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--find', 'clang'], text=True).strip()
    ar = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--find', 'ar'], text=True).strip()
    ranlib = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--find', 'ranlib'], text=True).strip()

    build_dir = work / 'mbedtls-build'
    gen = ['-G', 'Ninja'] if shutil.which('ninja') else []
    arch = 'arm64e' if 'arm64e' in target else 'arm64'
    c_flags = f'-target {target} -isysroot {sdk} -Os -fstack-protector-strong'
    subprocess.run([
        'cmake', '-S', str(mbed_dir), '-B', str(build_dir), *gen,
        '-DCMAKE_BUILD_TYPE=Release',
        '-DCMAKE_SYSTEM_NAME=Darwin',
        '-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY',
        f'-DCMAKE_C_COMPILER={clang}',
        f'-DCMAKE_AR={ar}',
        f'-DCMAKE_RANLIB={ranlib}',
        f'-DCMAKE_OSX_SYSROOT={sdk}',
        f'-DCMAKE_OSX_ARCHITECTURES={arch}',
        '-DCMAKE_OSX_DEPLOYMENT_TARGET=',
        f'-DCMAKE_C_FLAGS={c_flags}',
        '-DENABLE_TESTING=OFF',
        '-DENABLE_PROGRAMS=OFF',
        '-DUSE_SHARED_MBEDTLS_LIBRARY=OFF',
        '-DUSE_STATIC_MBEDTLS_LIBRARY=ON',
        '-DMBEDTLS_FATAL_WARNINGS=OFF',
    ], check=True)

    jobs = str(os.cpu_count() or 4)
    subprocess.run(['cmake', '--build', str(build_dir), '--target', 'mbedcrypto', '--parallel', jobs], check=True)

    built_lib = build_dir / 'library/libmbedcrypto.a'
    if not built_lib.is_file():
        raise SystemExit(f'Missing built libmbedcrypto.a at {built_lib}')
    shutil.copy2(built_lib, out_lib)
    if out_inc.exists():
        shutil.rmtree(out_inc)
    shutil.copytree(mbed_dir / 'include', out_inc)


def build_apple_auth(work: Path, sdk: str, target: str, mbed_inc: Path, patch_path: Path, out_lib: Path, out_inc: Path) -> None:
    src_dir = work / 'apple-auth-src'
    subprocess.run(
        ['git', 'clone', '--depth', '1', '--branch', APPLE_AUTH_TAG, APPLE_AUTH_REPO, str(src_dir)],
        check=True,
    )
    head = subprocess.check_output(['git', '-C', str(src_dir), 'rev-parse', 'HEAD'], text=True).strip()
    if head != APPLE_AUTH_COMMIT:
        raise SystemExit(f'apple-auth {APPLE_AUTH_TAG} commit mismatch: got {head}, expected {APPLE_AUTH_COMMIT}')
    subprocess.run(['git', '-C', str(src_dir), 'apply', str(patch_path)], check=True)

    gen_inc = work / 'apple-auth-gen-inc'
    (gen_inc / 'apple_auth').mkdir(parents=True, exist_ok=True)
    (gen_inc / 'apple_auth/export.h').write_text(STATIC_EXPORT_H, encoding='utf-8')

    obj_dir = work / 'apple-auth-obj'
    obj_dir.mkdir(parents=True, exist_ok=True)

    def compile_one(rel: str) -> Path:
        src = src_dir / rel
        if not src.is_file():
            raise SystemExit(f'Missing apple-auth source: {src}')
        obj = obj_dir / (rel.replace('/', '_') + '.o')
        subprocess.run([
            'xcrun', 'clang++',
            '-target', target,
            '-isysroot', sdk,
            '-std=c++20', '-O2', '-g0',
            '-DAPPLE_AUTH_STATIC_DEFINE',
            f'-I{src_dir / "include"}',
            f'-I{gen_inc}',
            f'-I{src_dir / "src"}',
            f'-I{mbed_inc}',
            '-c', str(src),
            '-o', str(obj),
        ], check=True)
        return obj

    workers = min(len(APPLE_AUTH_CORE_SOURCES), os.cpu_count() or 4)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        objs = list(ex.map(compile_one, APPLE_AUTH_CORE_SOURCES))

    tmp_lib = obj_dir / 'libapple_auth_adi.a'
    subprocess.run(['libtool', '-static', '-o', str(tmp_lib), *[str(o) for o in objs]], check=True)
    if tmp_lib.resolve() != out_lib.resolve():
        shutil.copy2(tmp_lib, out_lib)
    if out_inc.exists():
        shutil.rmtree(out_inc)
    shutil.copytree(src_dir / 'include/apple_auth', out_inc / 'apple_auth')
    shutil.copy2(gen_inc / 'apple_auth/export.h', out_inc / 'apple_auth/export.h')


def ensure_static_deps(cache_dir: Path, sdk: str, target: str, patch_path: Path) -> tuple[Path, Path, Path, Path]:
    mbed_lib = cache_dir / 'libmbedcrypto.a'
    aa_lib = cache_dir / 'libapple_auth_adi.a'
    mbed_inc = cache_dir / 'mbed-include'
    aa_inc = cache_dir / 'aa-include'
    stamp = cache_dir / 'stamp.txt'
    want_stamp = f'{target}:{APPLE_AUTH_COMMIT}:{MBEDTLS_SHA256}:{hashlib.sha256(patch_path.read_bytes()).hexdigest()}\n'

    if (mbed_lib.is_file() and aa_lib.is_file() and
            (mbed_inc / 'mbedtls/md.h').is_file() and
            (aa_inc / 'apple_auth/core.hpp').is_file() and
            stamp.is_file() and stamp.read_text(encoding='utf-8') == want_stamp):
        return aa_lib, mbed_lib, aa_inc, mbed_inc

    cache_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='unixnu-anisette-deps-', dir=cache_dir) as td:
        work = Path(td)
        tmp_mbed_lib = work / 'libmbedcrypto.a'
        tmp_mbed_inc = work / 'mbed-include'
        tmp_aa_lib = work / 'libapple_auth_adi.a'
        tmp_aa_inc = work / 'aa-include'

        build_mbedcrypto(work, sdk, target, tmp_mbed_lib, tmp_mbed_inc)
        build_apple_auth(work, sdk, target, tmp_mbed_inc, patch_path, tmp_aa_lib, tmp_aa_inc)

        for dst in (mbed_inc, aa_inc):
            if dst.exists():
                shutil.rmtree(dst)
        shutil.move(str(tmp_mbed_inc), str(mbed_inc))
        shutil.move(str(tmp_aa_inc), str(aa_inc))
        shutil.move(str(tmp_mbed_lib), str(mbed_lib))
        shutil.move(str(tmp_aa_lib), str(aa_lib))
        stamp.write_text(want_stamp, encoding='utf-8')

    return aa_lib, mbed_lib, aa_inc, mbed_inc


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache-dir', type=Path, default=ROOT / '.cache/anisetted',
                        help='Cache directory for static dependencies')
    parser.add_argument('--output', type=Path, required=True,
                        help='Output path for unixnu-anisetted executable')
    parser.add_argument('--target', default='arm64e-apple-ios27.0',
                        help='Clang target triple (default: arm64e-apple-ios27.0)')
    parser.add_argument('--pagesize', type=int, default=16384, choices=(4096, 16384),
                        help='Code-signature page size in bytes (default: 16384)')
    parser.add_argument('--sign', action='store_true',
                        help='Ad-hoc codesign output with anisetted/entitlements.plist')
    parser.add_argument('--self-test-patch', type=Path, default=None,
                        help='Verify apple-auth-store-v1-md.patch against a local apple-auth checkout')
    args = parser.parse_args()

    ani_dir = ROOT / 'anisetted'
    patch_path = ani_dir / 'apple-auth-store-v1-md.patch'
    if not patch_path.is_file():
        raise SystemExit(f'Missing {patch_path}')

    if args.self_test_patch is not None:
        src_dir = args.self_test_patch.expanduser().resolve()
        subprocess.run(['git', '-C', str(src_dir), 'apply', '--check', str(patch_path)], check=True)
        for rel in APPLE_AUTH_CORE_SOURCES:
            if not (src_dir / rel).is_file():
                raise SystemExit(f'Missing apple-auth core source in checkout: {rel}')
        print(f'PASS: apple-auth-store-v1-md.patch and {len(APPLE_AUTH_CORE_SOURCES)} core sources verified')
        return

    src = ani_dir / 'unixnu_anisetted.mm'
    fpdec_src = ani_dir / 'fpdec.c'
    for p in (src, fpdec_src):
        if not p.is_file():
            raise SystemExit(f'Missing {p}')

    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    aa_lib, mbed_lib, aa_inc, mbed_inc = ensure_static_deps(
        args.cache_dir.expanduser().resolve(), sdk, args.target, patch_path
    )

    out = args.output.expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    fpdec_obj = out.parent / 'fpdec.o'
    subprocess.run([
        'xcrun', 'clang',
        '-target', args.target,
        '-isysroot', sdk,
        '-std=c11', '-O2', '-g0',
        '-Wall', '-Wextra', '-Wno-unused-function',
        '-DUNIXNU_FPDEC_LIBRARY_ONLY',
        f'-I{ani_dir}',
        '-c', str(fpdec_src),
        '-o', str(fpdec_obj),
    ], check=True)
    subprocess.run([
        'xcrun', 'clang++',
        '-target', args.target,
        '-isysroot', sdk,
        '-std=c++20', '-O2', '-g0', '-fobjc-arc',
        '-Wall', '-Wextra', '-Wno-unused-function', '-Wno-deprecated-declarations',
        '-DAPPLE_AUTH_STATIC_DEFINE',
        f'-I{ani_dir}',
        f'-I{aa_inc}',
        f'-I{mbed_inc}',
        str(src), str(fpdec_obj), str(aa_lib), str(mbed_lib),
        '-framework', 'Foundation',
        '-framework', 'Security',
        '-o', str(out),
    ], check=True)
    fpdec_obj.unlink(missing_ok=True)
    out.chmod(0o755)

    if args.sign:
        subprocess.run([
            'codesign', '--force', '--sign', '-',
            '--pagesize', str(args.pagesize),
            '--identifier', 'org.unixnu.anisetted',
            '--entitlements', str(ani_dir / 'entitlements.plist'),
            str(out),
        ], check=True)
        subprocess.run(['codesign', '--verify', '--strict', str(out)], check=True)
        print(f'Built & signed {out} (pagesize={args.pagesize}, CDHash={cdhash_of(out)})')
    else:
        print(f'Built {out}')


if __name__ == '__main__':
    main()
