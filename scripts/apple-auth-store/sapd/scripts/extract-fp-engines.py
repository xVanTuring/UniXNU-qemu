#!/usr/bin/env python3
"""Extract and verify Apple Music arm64-v8a FairPlay SAP ELF libraries (libCoreFP.so, libstoreapi.so).

Accepts a .zip, .apk, nested .apks/.xapk, or .tar/.tar.gz/.tgz archive (or a directory).
Accepts either libstoreapi.so (preferred) or libstoreservicescore.so as the store library
(staging it as libstoreapi.so) and verifies all required SAP symbols are exported.
"""
import argparse
import io
import struct
import tarfile
import zipfile
from pathlib import Path

REQUIRED = ('libCoreFP.so', 'libstoreapi.so')
STORE_CANDIDATES = ('libstoreapi.so', 'libstoreservicescore.so')
WANTED = {'libCoreFP.so', *STORE_CANDIDATES}
REQUIRED_SAP_SYMBOLS = ('N8jdR29h', 'cp2g1b9ro', 'Mib5yocT', 'Fc3vhtJDvr', 'IPaI1oem5iL')

SHT_DYNSYM = 11
SHN_UNDEF = 0


def verify_aarch64_elf(name: str, data: bytes) -> None:
    if len(data) < 64 or data[:4] != b'\x7fELF':
        raise SystemExit(f'{name}: not an ELF binary')
    ei_class = data[4]
    ei_data = data[5]
    e_machine = struct.unpack_from('<H', data, 18)[0]
    if ei_class != 2 or ei_data != 1 or e_machine != 183:
        raise SystemExit(
            f'{name}: expected ELF64 little-endian AArch64 (class=2 data=1 machine=183), '
            f'got class={ei_class} data={ei_data} machine={e_machine}'
        )


def list_elf_defined_dynsyms(name: str, data: bytes) -> set[str]:
    verify_aarch64_elf(name, data)
    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from('<HH', data, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        raise SystemExit(f'{name}: missing ELF section header table')
    if e_shoff + e_shnum * e_shentsize > len(data):
        raise SystemExit(f'{name}: truncated ELF section header table')

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sections.append(struct.unpack_from('<IIQQQQIIQQ', data, off))

    exports: set[str] = set()
    for sh in sections:
        sh_type, sh_offset, sh_size, sh_link, sh_entsize = sh[1], sh[4], sh[5], sh[6], sh[9]
        if sh_type != SHT_DYNSYM:
            continue
        if sh_entsize < 24:
            sh_entsize = 24
        if sh_link >= len(sections):
            raise SystemExit(f'{name}: invalid .dynsym sh_link={sh_link}')
        str_sh = sections[sh_link]
        str_off, str_size = str_sh[4], str_sh[5]
        if sh_offset + sh_size > len(data) or str_off + str_size > len(data):
            raise SystemExit(f'{name}: truncated .dynsym or .dynstr section')
        dynstr = data[str_off:str_off + str_size]
        count = sh_size // sh_entsize
        for j in range(count):
            sym_off = sh_offset + j * sh_entsize
            st_name, _st_info, _st_other, st_shndx, st_value, _st_size = struct.unpack_from('<IBBHQQ', data, sym_off)
            if st_name == 0 or st_shndx == SHN_UNDEF or st_shndx >= e_shnum or st_value == 0:
                continue
            if st_name >= len(dynstr):
                continue
            end = dynstr.find(b'\x00', st_name)
            if end < 0:
                end = len(dynstr)
            exports.add(dynstr[st_name:end].decode('utf-8', errors='ignore'))
    return exports


def verify_sap_symbols(name: str, data: bytes) -> None:
    exports = list_elf_defined_dynsyms(name, data)
    missing = [sym for sym in REQUIRED_SAP_SYMBOLS if sym not in exports]
    if missing:
        raise SystemExit(
            f'{name}: missing required exported SAP symbol(s) in .dynsym: {", ".join(missing)}'
        )


def _record_candidate(found: dict[str, tuple[bool, bytes]], base: str, rel_path: str, data: bytes) -> None:
    is_arm64 = 'arm64-v8a' in rel_path.replace('\\', '/').split('/')
    prev = found.get(base)
    if prev is None or (is_arm64 and not prev[0]):
        found[base] = (is_arm64, data)


def _collect_from_zipfile(zf: zipfile.ZipFile, found: dict[str, tuple[bool, bytes]], depth: int = 0) -> None:
    if depth > 2:
        return
    for info in zf.infolist():
        if info.is_dir():
            continue
        base = Path(info.filename).name
        if base in WANTED:
            _record_candidate(found, base, info.filename, zf.read(info))
        elif depth < 2 and base.endswith('.apk') and (
            'arm64' in base.lower() or 'config' in base.lower() or base == 'base.apk'
        ):
            with zipfile.ZipFile(io.BytesIO(zf.read(info))) as nested:
                _collect_from_zipfile(nested, found, depth + 1)


def collect_from_archive(src: Path) -> tuple[dict[str, bytes], str]:
    found: dict[str, tuple[bool, bytes]] = {}
    if src.is_dir():
        for p in sorted(src.rglob('*.so')):
            if p.name in WANTED:
                _record_candidate(found, p.name, str(p.relative_to(src)), p.read_bytes())
    elif zipfile.is_zipfile(src):
        with zipfile.ZipFile(src) as zf:
            _collect_from_zipfile(zf, found, depth=0)
    else:
        try:
            with tarfile.open(src, mode='r:*') as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    base = Path(member.name).name
                    if base in WANTED:
                        f = tf.extractfile(member)
                        if f is not None:
                            _record_candidate(found, base, member.name, f.read())
        except tarfile.TarError as exc:
            raise SystemExit(f'Unsupported fp-engines archive format ({src}): {exc}') from exc

    resolved: dict[str, bytes] = {}
    if 'libCoreFP.so' in found:
        resolved['libCoreFP.so'] = found['libCoreFP.so'][1]

    store_source = ''
    for cand in STORE_CANDIDATES:
        if cand in found:
            resolved['libstoreapi.so'] = found[cand][1]
            store_source = cand
            break

    missing = [name for name in REQUIRED if name not in resolved]
    if missing:
        raise SystemExit(
            f'Missing required Apple Music arm64-v8a libraries in {src}: {", ".join(missing)} '
            f'(found: {", ".join(sorted(found)) or "none"})'
        )
    return resolved, store_source


def verify_and_write_engines(resolved: dict[str, bytes], out_dir: Path, store_source: str = 'libstoreapi.so') -> None:
    verify_aarch64_elf('libCoreFP.so', resolved['libCoreFP.so'])
    verify_sap_symbols(store_source or 'libstoreapi.so', resolved['libstoreapi.so'])

    out_dir.mkdir(parents=True, exist_ok=True)
    for name in REQUIRED:
        blob = resolved[name]
        tmp = out_dir / f'.{name}.tmp'
        dst = out_dir / name
        tmp.write_bytes(blob)
        tmp.chmod(0o644)
        tmp.replace(dst)
        extra = f', from {store_source}, {len(REQUIRED_SAP_SYMBOLS)} SAP exports' if name == 'libstoreapi.so' else ''
        print(f'Verified {name}: {len(blob)} bytes (ELF64 AArch64{extra})')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='Path to .zip/.apk/.apks/.xapk/.tar.gz archive or directory')
    parser.add_argument('output', type=Path, help='Output directory for verified .so libraries')
    args = parser.parse_args()

    src = args.source.expanduser().resolve()
    if not src.exists():
        raise SystemExit(f'Missing source: {src}')

    resolved, store_source = collect_from_archive(src)
    verify_and_write_engines(resolved, args.output.expanduser().resolve(), store_source)


if __name__ == '__main__':
    main()
