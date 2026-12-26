#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Install applications into the iPadOS guest that run-qemu.py --metal --agent is running, as Xcode builds them for a device:

  install-app.py [--run RUN_DIR] [--open] APPLICATION...     a .app, .ipa or .xcarchive; the same one again replaces it
  install-app.py [--run RUN_DIR] --remove BUNDLE_ID...
  install-app.py [--run RUN_DIR] --list
  install-app.py [--run RUN_DIR] --restore                   after a start with run-qemu.py --data, which does it: what was installed runs again

Build for "Any iOS Device (arm64)", for iPadOS 17 or earlier; signing it with a certificate is not needed. In Xcode a scheme's post-action of
Build, or on the command line:

  xcodebuild -scheme NAME -destination generic/platform=iOS -derivedDataPath build CODE_SIGNING_ALLOWED=NO
  install-app.py --open build/Build/Products/Debug-iphoneos/NAME.app

The copy that is installed is signed anew: the guest's kernel has 4 KiB pages and wants the hashes of such, and it runs only what is in a trust
cache, to which package/SharedWindow.cpp adds the new hashes. The application keeps the entitlements it has and gets a data container of its
own. What is installed is gone when the guest stops, unless run-qemu.py --data keeps the guest's data; the trust cache is made anew at every start,
so the hashes are noted beside that file. An application from the App Store is encrypted for its
buyer's devices and cannot be installed."""
import argparse
import json
import mmap
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

from qemu_run import run_directory

ROOT = Path(__file__).resolve().parents[1]
PLACE = '/private/var/ngpu/applications'          # shown in /Applications (zzyd-native-applications-union.patch)
BOX, MAGIC, HASHES = 0xa000, 0x3154535552545145, 128   # package/SharedWindow.cpp
MACHO = (b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe')

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('--run', type=Path, help='the guest\'s RUN_DIR; default: the newest')
parser.add_argument('--open', action='store_true', help='open the (last) application afterwards')
parser.add_argument('--remove', action='store_true')
parser.add_argument('--list', action='store_true')
parser.add_argument('--restore', action='store_true')
parser.add_argument('items', nargs='*')
args = parser.parse_args()
run = run_directory(args.run)
NOTE = run / 'applications.json'                   # with run-qemu.py --data a link to the note beside the data file
if not (run / 'shared.bin').is_file():
    sys.exit('no guest is running (run-qemu.py --metal --agent)')


def tool(*command, check=True):
    done = subprocess.run([str(part) for part in command], capture_output=True, text=True)
    if check and done.returncode:
        sys.exit(f'{Path(str(command[0])).name}: {(done.stderr or done.stdout).strip()}')
    return done


def agent(*command, check=True):
    return tool(sys.executable, ROOT / 'scripts/guest-agent.py', '--run', run, *command, check=check)


def macho(path):
    if path.is_symlink() or not path.is_file():
        return False
    with path.open('rb') as handle:
        return handle.read(4) in MACHO


def information(bundle):
    return plistlib.loads((bundle / 'Info.plist').read_bytes())


def find(item, work):
    """The .app in ITEM."""
    if item.suffix == '.ipa':
        with zipfile.ZipFile(item) as archive:
            for member in archive.infolist():       # with the permissions, which extractall leaves out
                target = Path(archive.extract(member, work / 'ipa'))
                if member.external_attr >> 16 & 0o111 and target.is_file():
                    target.chmod(0o755)
        found = sorted((work / 'ipa/Payload').glob('*.app'))
    elif item.suffix == '.xcarchive':
        found = sorted((item / 'Products/Applications').glob('*.app'))
    else:
        found = [item] if item.suffix == '.app' else []
    if len(found) != 1 or not (found[0] / 'Info.plist').is_file():
        sys.exit(f'{item}: no application in it')
    return found[0]


def sign(bundle):
    """Sign everything in the copy, from the inside out, and return the CDHashes and the entitlements."""
    shutil.rmtree(bundle / '_CodeSignature', ignore_errors=True)
    (bundle / 'embedded.mobileprovision').unlink(missing_ok=True)
    nested = [p for p in bundle.rglob('*') if p.is_dir() and p.suffix in ('.framework', '.appex', '.bundle', '.xctest') and (p / 'Info.plist').is_file()
              and information(p).get('CFBundleExecutable') and macho(p / information(p)['CFBundleExecutable'])]
    mains = {(p / information(p)['CFBundleExecutable']).resolve() for p in [*nested, bundle]}
    loose = [p for p in bundle.rglob('*') if macho(p) and p.resolve() not in mains]
    hashes, kept = [], {}
    for item in [*loose, *sorted(nested, key=lambda p: -len(p.parts)), bundle]:
        command = ['codesign', '--force', '--sign', '-', '--pagesize', '4096', '--timestamp=none']
        if item.suffix in ('.app', '.appex'):
            identifier = information(item)['CFBundleIdentifier']
            had = subprocess.run(['codesign', '--display', '--entitlements', '-', '--xml', str(item)], capture_output=True).stdout
            entitlements = plistlib.loads(had) if had.strip() else {}
            entitlements.setdefault('application-identifier', identifier)
            entitlements.update({'com.apple.private.security.container-required': identifier,
                                 # The trust cache makes it a platform binary, which the kernel kills for setting an exception port as
                                 # crash reporters do (EXC_GUARD, SET_EXCEPTION_BEHAVIOR; osfmk/kern/ipc_tt.c).
                                 'com.apple.private.set-exception-port': True,
                                 # What an application's own sandbox allows it, for Metal (package/QemuMetal).
                                 'com.apple.security.iokit-user-client-class': ['IOSurfaceRootUserClient', 'AGXDeviceUserClient']})
            kept[identifier] = entitlements
            file = item.with_name(item.name + '.entitlements')
            file.write_bytes(plistlib.dumps(entitlements))
            tool(*command, '--entitlements', file, item)
            file.unlink()
        else:
            tool(*command, item)
        detail = tool('codesign', '--display', '--verbose=4', '--arch', 'arm64', item).stderr
        hashes.append(bytes.fromhex(re.search(r'^CDHash=([a-f0-9]{40})$', detail, re.M)[1]))
    return hashes, kept


def trust(hashes, process):
    """Give the kernel the hashes, and the process a Metal device."""
    with (run / 'shared.bin').open('r+b') as handle:
        window = mmap.mmap(handle.fileno(), 0x10000)
    magic, request, answered = struct.unpack_from('<3Q', window, BOX)
    if magic != MAGIC:
        sys.exit('the guest\'s kernel does not take new programs: it needs the boot argument owner-runtime-trust=1, or is still starting')
    hashes = sorted(set(hashes))
    for start in range(0, len(hashes), HASHES):
        part = hashes[start:start + HASHES]
        window[BOX + 32:BOX + 32 + 20 * HASHES] = b''.join(part).ljust(20 * HASHES, b'\0')
        window[BOX + 32 + 20 * HASHES:BOX + 64 + 20 * HASHES] = process.encode()[:31].ljust(32, b'\0')
        struct.pack_into('<I', window, BOX + 24, len(part))
        request = max(request, answered) + 1
        struct.pack_into('<Q', window, BOX + 8, request)
        for _ in range(500):
            answered = struct.unpack_from('<Q', window, BOX + 16)[0]
            if answered == request:
                break
            time.sleep(0.01)
        else:
            sys.exit('the guest\'s kernel did not answer')
        status = struct.unpack_from('<I', window, BOX + 28)[0]
        if status:
            sys.exit(f'the guest\'s kernel refused the hashes ({status:#x})')


def noted():
    return json.loads(NOTE.read_text()) if NOTE.exists() else {}


def note(name, entry):
    rows = noted()
    rows.pop(name, None)
    if entry:
        rows[name] = entry
    NOTE.write_text(json.dumps(rows, indent=1))


def restore():
    """Give the kernel the hashes of what was installed in earlier runs as soon as it takes them, then name to LaunchServices what it does not know."""
    rows = noted()
    window = run / 'shared.bin'
    for _ in range(600):
        if not window.is_file():
            return
        with window.open('rb') as handle:
            handle.seek(BOX)
            if handle.read(8) == struct.pack('<Q', MAGIC):
                break
        time.sleep(0.1)
    for row in rows.values():
        trust([bytes.fromhex(value) for value in row['hashes']], row['executable'])
    print(f'{len(rows)} applications of earlier runs trusted', flush=True)


def installed():
    """Name and bundle identifier of what this put into the guest."""
    rows = {}
    for line in agent('ls', PLACE).stdout.splitlines():
        name = line.split(None, 5)[5].rstrip('/')   # mode, owner, size, date, time, name
        if not name.endswith('.app'):
            continue
        with tempfile.TemporaryDirectory() as place:
            copy = Path(place) / 'Info.plist'
            if agent('get', f'{PLACE}/{name}/Info.plist', copy, check=False).returncode == 0:
                rows[name] = plistlib.loads(copy.read_bytes())['CFBundleIdentifier']
    return rows


if args.list:
    for name, identifier in installed().items():
        print(f'{identifier}  {name}')
elif args.restore:
    restore()
elif args.remove:
    present = {identifier: name for name, identifier in installed().items()}
    for identifier in args.items:
        if identifier not in present:
            sys.exit(f'{identifier} is not installed (--list)')
        agent('unregister', f'/Applications/{present[identifier]}')
        agent('remove', f'{PLACE}/{present[identifier]}')
        note(present[identifier], None)
        print('removed', identifier)
else:
    if not args.items:
        parser.error('no application given')
    for item in args.items:
        with tempfile.TemporaryDirectory(prefix='install-app-') as place:
            began, work = time.time(), Path(place)
            source = find(Path(item).expanduser().resolve(), work)
            information_, name = information(source), source.name
            identifier, executable = information_['CFBundleIdentifier'], information_['CFBundleExecutable']
            if 'iPhoneSimulator' in information_.get('CFBundleSupportedPlatforms', []):
                sys.exit(f'{name} is built for the simulator: build it for a device (generic/platform=iOS)')
            if 'arm64' not in tool('lipo', '-archs', source / executable).stdout.split():
                sys.exit(f'{name} has no arm64 code')
            if re.search(r'cryptid [1-9]', tool('otool', '-arch', 'arm64', '-l', source / executable).stdout):
                sys.exit(f'{name} is encrypted, as applications from the App Store are: it runs on its buyer\'s devices only')
            least = information_.get('MinimumOSVersion', '1.0')
            if tuple(int(part) for part in least.split('.')[:2]) > (17, 7):
                sys.exit(f'{name} needs iPadOS {least}; the guest has 17.7: lower its deployment target')
            copy = work / 'copy' / name
            shutil.copytree(source, copy, symlinks=True)
            hashes, entitlements = sign(copy)
            trust(hashes, executable)
            agent('terminate', executable)
            agent('remove', f'{PLACE}/{name}', check=False)
            agent('push', copy, f'{PLACE}/{name}')
            (work / 'entitlements.json').write_text(json.dumps(entitlements))
            agent('register', f'/Applications/{name}', work / 'entitlements.json')
            note(name, dict(identifier=identifier, executable=executable, hashes=[value.hex() for value in hashes], entitlements=entitlements))
            size = sum(p.stat().st_size for p in copy.rglob('*') if p.is_file())
            print(f'installed {identifier}: {name}, {size / 1e6:.1f} MB, {len(hashes)} signed, {time.time() - began:.1f} s')
    if args.open:
        for attempt in range(20):       # SpringBoard hears of a new application a moment later
            if agent('open', identifier, check=False).returncode == 0:
                print('opened', identifier)
                break
            time.sleep(0.25)
        else:
            sys.exit(f'{identifier} did not open (guest-agent.py crashes, guest-agent.py log)')
