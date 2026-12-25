#!/usr/bin/env python3
"""Set the battery that a guest of run-qemu.py --metal shows (package/Battery.cpp); it starts full and plugged in.

  qemu-battery.py [--run RUN_DIR] PERCENT               plugged in, charging below 100
  qemu-battery.py [--run RUN_DIR] PERCENT --unplugged   on battery power: applications can be tried with little left"""
import argparse
import mmap
import struct
import sys
import time
from pathlib import Path

from qemu_run import run_directory

PLACE, MAGIC = 0xb000, 0x3159524554544142             # package/Battery.cpp: magic, request, answered, percent, external, charging
parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('--run', type=Path, help='run directory (default: the newest)')
parser.add_argument('--unplugged', action='store_true')
parser.add_argument('percent', type=int)
args = parser.parse_args()
if not 0 <= args.percent <= 100:
    parser.error('PERCENT is 0 to 100')
run = run_directory(args.run)
if not (run / 'shared.bin').is_file():
    sys.exit('no guest is running (run-qemu.py --metal)')
with open(run / 'shared.bin', 'r+b') as handle:
    window = mmap.mmap(handle.fileno(), 0x10000)
magic, request = struct.unpack_from('<QI', window, PLACE)
if magic != MAGIC:
    sys.exit('the guest has no battery yet: is it still starting, or its kernel older?')
struct.pack_into('<III', window, PLACE + 16, args.percent, not args.unplugged, not args.unplugged and args.percent < 100)
request = (request + 1) & 0xffffffff
struct.pack_into('<I', window, PLACE + 8, request)
deadline = time.time() + 3
while struct.unpack_from('<I', window, PLACE + 12)[0] != request:
    if time.time() > deadline:
        sys.exit('no answer from the guest')
    time.sleep(0.05)
print(f'{args.percent} %, {"on battery power" if args.unplugged else "plugged in"}')
