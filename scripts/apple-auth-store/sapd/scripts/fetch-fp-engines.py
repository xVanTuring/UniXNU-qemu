#!/usr/bin/env python3
"""Fetch and verify Apple Music arm64-v8a FairPlay SAP ELF libraries for on-device unixnu-sapd.

Downloads Apple's public Android Apple Music APK only when a verified cached
libCoreFP.so + libstoreapi.so pair is not already present under --cache-dir,
extracts libCoreFP.so and libstoreapi.so (or libstoreservicescore.so staged as
libstoreapi.so) inside a temporary directory so the APK is never retained,
verifies ELF64 AArch64 headers and all 5 required SAP .dynsym exports, caches
the verified pair in --cache-dir, and copies them into --output.
"""
import argparse
import importlib.util
import shutil
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_APK_URL = 'https://apps.mzstatic.com/content/android-apple-music-apk/applemusic.apk'
REQUIRED = ('libCoreFP.so', 'libstoreapi.so')


def _load_extractor():
    extractor_path = Path(__file__).resolve().parent / 'extract-fp-engines.py'
    spec = importlib.util.spec_from_file_location('extract_fp_engines', extractor_path)
    if spec is None or spec.loader is None:
        raise SystemExit(f'Unable to load {extractor_path}')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _verified_pair_in_dir(extractor, directory: Path) -> bool:
    core = directory / 'libCoreFP.so'
    store = directory / 'libstoreapi.so'
    if not core.is_file() or not store.is_file():
        return False
    try:
        extractor.verify_aarch64_elf('libCoreFP.so', core.read_bytes())
        extractor.verify_sap_symbols('libstoreapi.so', store.read_bytes())
    except SystemExit:
        return False
    return True


def ensure_fp_engines(extractor, cache_dir: Path, url: str, reuse_paths: list[Path]) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    if _verified_pair_in_dir(extractor, cache_dir):
        print(f'Using cached verified fp-engines: {cache_dir}')
        return cache_dir

    for cand in reuse_paths:
        if not cand.exists():
            continue
        try:
            resolved, store_source = extractor.collect_from_archive(cand)
            extractor.verify_and_write_engines(resolved, cache_dir, store_source)
            print(f'Reused verified fp-engines from {cand}')
            return cache_dir
        except SystemExit as exc:
            print(f'Skipping reuse candidate {cand}: {exc}')

    with tempfile.TemporaryDirectory(prefix='unixnu-fp-apk-') as td:
        apk_path = Path(td) / 'applemusic.apk'
        print(f'Downloading Apple Music APK from {url} ...')
        req = urllib.request.Request(
            url,
            headers={'User-Agent': 'unixnu-fp-engines-fetcher/1.0'},
        )
        total = 0
        with urllib.request.urlopen(req, timeout=180) as resp, apk_path.open('wb') as out:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                total += len(chunk)
        print(f'Downloaded {total} bytes; extracting and verifying arm64-v8a libraries...')
        resolved, store_source = extractor.collect_from_archive(apk_path)
        extractor.verify_and_write_engines(resolved, cache_dir, store_source)

    return cache_dir


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', default=DEFAULT_APK_URL,
                        help=f'Apple Music APK URL (default: {DEFAULT_APK_URL})')
    parser.add_argument('--cache-dir', type=Path, default=ROOT / '.cache/fp-engines',
                        help='Cache directory for verified libCoreFP.so and libstoreapi.so')
    parser.add_argument('--output', type=Path, required=True,
                        help='Destination directory where verified .so files will be staged')
    parser.add_argument('--reuse', type=Path, action='append', default=[],
                        help='Optional local archive or directory path(s) to reuse before downloading')
    args = parser.parse_args()

    extractor = _load_extractor()
    reuse = [p.expanduser().resolve() for p in args.reuse]
    cache_dir = ensure_fp_engines(extractor, args.cache_dir.expanduser().resolve(), args.url, reuse)

    out_dir = args.output.expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    for name in REQUIRED:
        src = cache_dir / name
        dst = out_dir / name
        shutil.copy2(src, dst)
        dst.chmod(0o644)
        print(f'Staged {name} -> {dst} ({dst.stat().st_size} bytes)')


if __name__ == '__main__':
    main()
