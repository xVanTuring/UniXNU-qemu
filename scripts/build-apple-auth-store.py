#!/usr/bin/env python3
"""Build the AppleAuthStore compatibility layer for this board (iPadOS 17.7.11, arm64, 4 KiB pages).

  build-apple-auth-store.py [--output DIR]

Output under build/apple-auth (or --output):
  lib/libunixnu_apple_auth_store.dylib   the process-isolated compatibility library (scripts/apple-auth-store/)
  libexec/unixnu-anisetted               the loopback Anisette / Store AMD / MD daemon
  daemons/com.apple.bluetoothd.plist     the daemon's launchd job, in the place of Bluetooth (unused here)
  daemons/org.blu-sharky.adrenoprobed.plist  a quiet placeholder so zzy-native-gpu-addon-mount.patch's mount check passes
  report.json                            CDHashes (for the owner trust cache) and file digests

The sources are UniXNU/AppleAuthStore at commit 6721554, kept under scripts/apple-auth-store with the build scripts
parameterised for arm64 / 4 KiB. build-qemu-metal.py guest adds the CDHashes to the owner trust cache and copies the
files into the Data seed (/private/var/ngpu, shown over /usr/libexec and /System/Library/LaunchDaemons).
"""
import argparse
import hashlib
import json
import plistlib
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'scripts/apple-auth-store'
TARGET = 'arm64-apple-ios17.0'
PAGESIZE = '4096'


def run(command, **kwargs):
    subprocess.run([str(part) for part in command], check=True, **kwargs)


def cdhash(binary):
    detail = subprocess.run(['codesign', '--display', '--verbose=4', str(binary)], check=True, capture_output=True, text=True).stderr
    return re.search(r'^CDHash=([0-9a-f]{40})$', detail, re.M)[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--output', type=Path, default=ROOT / 'build/apple-auth')
    args = parser.parse_args()
    out = args.output.expanduser().resolve()
    if out.exists():
        shutil.rmtree(out)
    (out / 'lib').mkdir(parents=True)
    (out / 'libexec').mkdir()
    (out / 'daemons').mkdir()

    compat = out / 'compat'
    run(['python3', SRC / 'scripts/build-compat.py', '--output', compat, '--target', TARGET, '--pagesize', PAGESIZE])
    dylib = compat / 'lib/libunixnu_apple_auth_store.dylib'
    shutil.copy2(dylib, out / 'lib/libunixnu_apple_auth_store.dylib')

    anisetted = out / 'libexec/unixnu-anisetted'
    run(['python3', SRC / 'scripts/build-anisetted.py', '--cache-dir', ROOT / '.cache/anisetted',
         '--output', anisetted, '--target', TARGET, '--pagesize', PAGESIZE, '--sign'])

    # sapd: the NAC (Absinthe) and Mescal SAP signing daemon, Unicorn running Apple's AOSKit (x86-64) and Apple Music's
    # FairPlay libraries (arm64 ELF). The engines are staged under libexec/unixnu-fp-engines, sapd's fallback directory.
    cache = ROOT / '.cache/apple-auth'
    engines = out / 'libexec/unixnu-fp-engines'
    engines.mkdir(parents=True)
    run(['python3', SRC / 'sapd/scripts/fetch-aoskit.py', '--cache-dir', cache / 'aoskit', '--output', engines])
    run(['python3', SRC / 'sapd/scripts/fetch-fp-engines.py', '--cache-dir', cache / 'fp-engines', '--output', engines])
    sapd = out / 'libexec/unixnu-sapd'
    run(['python3', SRC / 'sapd/scripts/build-sapd.py', '--cache-dir', cache / 'unicorn',
         '--output', sapd, '--pagesize', PAGESIZE, '--sign'])

    # launchd starts only the jobs of its signed cache, so the daemon takes the place of an existing RunAtLoad job: Bluetooth is unused here.
    job = plistlib.loads((SRC / 'anisetted/org.unixnu.anisetted.plist').read_bytes())
    job['Label'] = 'com.apple.bluetoothd'
    job['ProgramArguments'] = ['/usr/libexec/unixnu-anisetted']
    job['StandardErrorPath'] = '/dev/null'
    (out / 'daemons/com.apple.bluetoothd.plist').write_bytes(plistlib.dumps(job, fmt=plistlib.FMT_XML))
    (out / 'daemons/org.blu-sharky.adrenoprobed.plist').write_bytes(plistlib.dumps(dict(
        Label='org.blu-sharky.adrenoprobed', ProgramArguments=['/usr/libexec/unixnu-anisetted'], RunAtLoad=True,
        KeepAlive=False, ThrottleInterval=3600, UserName='root', StandardErrorPath='/dev/null'), fmt=plistlib.FMT_XML))
    for path in out.glob('daemons/*.plist'):
        path.chmod(0o644)

    report = {
        'target': TARGET,
        'pagesize': int(PAGESIZE),
        'cdhashes': {
            'libunixnu_apple_auth_store.dylib': cdhash(out / 'lib/libunixnu_apple_auth_store.dylib'),
            'unixnu-anisetted': cdhash(anisetted),
            'unixnu-sapd': cdhash(out / 'libexec/unixnu-sapd'),
        },
        'files': {str(p.relative_to(out)): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in sorted(out.rglob('*')) if p.is_file() and p.name != 'report.json'},
    }
    (out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print('AppleAuthStore built:', out)
    for name, value in report['cdhashes'].items():
        print(' ', name, value)


if __name__ == '__main__':
    main()
