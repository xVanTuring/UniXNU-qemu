#!/usr/bin/env python3
"""Fetch and SHA-256 verify Apple OS X 10.9 AOSKit x86-64 slice for on-device unixnu-sapd NAC.

Downloads only the 12 MiB byte range containing AOSKit from Apple's official
public OSXUpd10.9.pkg on swcdn.apple.com, extracts the x86-64 Mach-O slice,
verifies its SHA-256 digest, caches it under --cache-dir, and copies it into
<output>/AOSKit_x86_64 without disturbing other files in <output>.
"""
import argparse
import bz2
import hashlib
import shutil
import struct
import urllib.request
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

OSX109_PKG_URL = (
    'https://swcdn.apple.com/content/downloads/27/34/'
    '041-98128-A_SYPWICN3KH/5dqkl4rqgbsr18yzy61yeie9g3cmjc5hiv/OSXUpd10.9.pkg'
)
# Exact file offset in OSXUpd10.9.pkg (XAR Payload @ 0x3FC574 + byte-aligned bzip2 block @ 0x32D8587A)
# immediately preceding ./System/Library/PrivateFrameworks/AOSKit.framework/Versions/A/AOSKit.
OSX109_AOSKIT_RANGE_START = 0x3FC574 + 0x32D8587A
OSX109_AOSKIT_RANGE_LEN = 12 * 1024 * 1024
AOSKIT_X86_64_SHA256 = '86c2474b9fedd54e5624afb5907d5cae3b2b51c2cd012eeed1503eac30788a94'


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def extract_x86_64_macho_slice(fat_bytes: bytes) -> bytes:
    if len(fat_bytes) < 8:
        raise SystemExit('Truncated AOSKit Mach-O binary')
    magic = struct.unpack_from('>I', fat_bytes, 0)[0]
    if magic == 0xCAFEBABE:
        nfat = struct.unpack_from('>I', fat_bytes, 4)[0]
        for i in range(nfat):
            off = 8 + i * 20
            if off + 20 > len(fat_bytes):
                break
            cputype, _, foff, fsize, _ = struct.unpack_from('>IIIII', fat_bytes, off)
            if cputype == 0x01000007:
                if foff + fsize > len(fat_bytes):
                    raise SystemExit('Truncated x86-64 slice in fat AOSKit Mach-O')
                return fat_bytes[foff:foff + fsize]
        raise SystemExit('x86-64 slice not found in fat AOSKit Mach-O')
    if struct.unpack_from('<I', fat_bytes, 0)[0] == 0xFEEDFACF:
        return fat_bytes
    raise SystemExit('Unexpected Mach-O magic in AOSKit')


def extract_aoskit_from_cpio_stream(stream: bytes) -> bytes:
    target = b'./System/Library/PrivateFrameworks/AOSKit.framework/Versions/A/AOSKit'
    marker = stream.find(target)
    if marker < 0:
        raise SystemExit('AOSKit cpio entry not found in decompressed OSXUpd10.9 payload')
    hdr_off = marker - 76
    if hdr_off < 0 or stream[hdr_off:hdr_off + 6] != b'070707':
        raise SystemExit(f'Unexpected cpio header at {hdr_off}')
    namesize = int(stream[hdr_off + 59:hdr_off + 65], 8)
    filesize = int(stream[hdr_off + 65:hdr_off + 76], 8)
    data_off = hdr_off + 76 + namesize
    if data_off + filesize > len(stream):
        raise SystemExit(
            f'Truncated AOSKit cpio entry: need {data_off + filesize}, have {len(stream)}'
        )
    return stream[data_off:data_off + filesize]


def ensure_aoskit(cache_dir: Path, reuse_paths: list[Path]) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached = cache_dir / 'AOSKit_x86_64'
    if cached.is_file() and sha256_file(cached) == AOSKIT_X86_64_SHA256:
        print(f'Using cached verified AOSKit_x86_64: {cached}')
        return cached

    for cand in reuse_paths:
        if cand.is_file() and sha256_file(cand) == AOSKIT_X86_64_SHA256:
            shutil.copy2(cand, cached)
            print(f'Reused verified AOSKit_x86_64 from {cand}')
            return cached

    range_end = OSX109_AOSKIT_RANGE_START + OSX109_AOSKIT_RANGE_LEN - 1
    print(
        f'Fetching official Apple OSXUpd10.9.pkg byte range '
        f'{OSX109_AOSKIT_RANGE_START:#x}-{range_end:#x} (~12 MiB)...'
    )
    req = urllib.request.Request(
        OSX109_PKG_URL,
        headers={
            'Range': f'bytes={OSX109_AOSKIT_RANGE_START}-{range_end}',
            'User-Agent': 'unixnu-aoskit-fetcher/1.0',
        },
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        raw = resp.read()
    if not raw.startswith(b'1AY&SY'):
        raise SystemExit(f'Unexpected bzip2 block magic at {OSX109_AOSKIT_RANGE_START:#x}: {raw[:6].hex()}')
    dec = bz2.BZ2Decompressor()
    decomp = dec.decompress(b'BZh9' + raw)

    fat_aoskit = extract_aoskit_from_cpio_stream(decomp)
    x64_slice = extract_x86_64_macho_slice(fat_aoskit)
    got = hashlib.sha256(x64_slice).hexdigest()
    if got != AOSKIT_X86_64_SHA256:
        raise SystemExit(f'AOSKit_x86_64 sha256 mismatch: {got} != {AOSKIT_X86_64_SHA256}')
    tmp = cache_dir / 'AOSKit_x86_64.tmp'
    tmp.write_bytes(x64_slice)
    tmp.replace(cached)
    print(f'Fetched & verified AOSKit_x86_64 ({len(x64_slice)} bytes, sha256={got[:16]}...)')
    return cached


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache-dir', type=Path, default=ROOT / '.cache/aoskit',
                        help='Cache directory for verified AOSKit_x86_64')
    parser.add_argument('--output', type=Path, required=True,
                        help='Destination directory where AOSKit_x86_64 will be staged')
    parser.add_argument('--reuse', type=Path, action='append', default=[],
                        help='Optional local candidate path(s) to reuse before downloading')
    args = parser.parse_args()

    reuse = [p.expanduser().resolve() for p in args.reuse]
    cached = ensure_aoskit(args.cache_dir.expanduser().resolve(), reuse)

    out_dir = args.output.expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    # Stage zlib-compressed blob (.zlib) so build-boot-runtime.py's Mach-O scanner
    # does not mistake this Unicorn guest x86-64 data blob for a native iOS executable.
    raw_stale = out_dir / 'AOSKit_x86_64'
    if raw_stale.exists():
        raw_stale.unlink()
    raw_bytes = cached.read_bytes()
    z_bytes = zlib.compress(raw_bytes, level=9)
    dst = out_dir / 'AOSKit_x86_64.zlib'
    dst.write_bytes(z_bytes)
    dst.chmod(0o644)
    print(f'Staged AOSKit_x86_64.zlib -> {dst} ({len(z_bytes)} bytes compressed from {len(raw_bytes)} bytes)')


if __name__ == '__main__':
    main()
