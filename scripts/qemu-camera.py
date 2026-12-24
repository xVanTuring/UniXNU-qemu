#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""What the cameras of a running guest see (run-qemu.py --metal), until this program ends:

  qemu-camera.py [--run RUN_DIR] BACK [FRONT]

A source is a picture (PNG, JPEG, HEIC ...), a film, which repeats, or "mac" for this Mac's camera. macOS asks for permission to use that one,
and it only runs while a program in the guest uses the camera. "-" leaves a camera as it is. Afterwards the cameras show their test picture.
"""
import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT.parent
parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('--run', type=Path, help='the guest\'s RUN_DIR; default: the newest')
parser.add_argument('back')
parser.add_argument('front', nargs='?', default='-')
args = parser.parse_args()
run = args.run or max((WORK / 'run').glob('2*'), default=None)
window = run and run / 'shared.bin'
host = ROOT / 'build/qemu-metal/qemu-camera-host'
if not window or not window.is_file():
    sys.exit('no guest with a memory window runs (run-qemu.py --metal)')
if not host.is_file():
    sys.exit(f'{host} missing (scripts/build-qemu-metal.py host)')
command = [str(host), '--window', str(window)]
for option, source in (('--back', args.back), ('--front', args.front)):
    if source != '-':
        command += [option, source if source == 'mac' else str(Path(source).resolve(strict=True))]
os.execv(command[0], command)
