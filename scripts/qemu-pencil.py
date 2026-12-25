#!/usr/bin/env python3
"""Draw with the Apple Pencil of a guest that run-qemu.py --metal is running (package/HidDevices.cpp), through the memory it shares with
this Mac.

  qemu-pencil.py [--run RUN_DIR] [--rate HZ] STROKE...
  qemu-pencil.py [--run RUN_DIR] --status

A stroke is a line, or an ellipse in the box between the points with --shape ellipse:

  X1,Y1,X2,Y2[,p=FROM[:TO]][,alt=FROM[:TO]][,az=FROM[:TO]][,s=SECONDS]

in points (pixels of the screen divided by run-qemu.py --scale). p is the force, 0 to 1 of the full one (default 0.5); alt the altitude,
90 upright and 0 flat (default 60); az the azimuth, degrees clockwise from the x axis (default 135); each runs evenly from FROM to TO along
the stroke. s is its duration (default 0.5). A stroke with the same point twice is a tap. Example, a line growing from light to full force:

  qemu-pencil.py 300,300,900,300,p=0.05:1,s=1

The guest plays the samples at their own pace, --rate a second (240, as an Apple Pencil), so a stroke has the same speed each time."""
import argparse
import math
import mmap
import re
import struct
import sys
import time
from pathlib import Path

from qemu_run import run_directory

ROOT = Path(__file__).resolve().parents[1]
# The mailbox of HidDevices.cpp: magic, written, read, stage, reports, refused, events, untilted; the ring after 256 bytes.
MAILBOX, RING, SAMPLES, MAGIC = 0x1000, 0x1100, 1024, 0x314c49434e455051
TIP, RANGE = 1, 4

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('--run', type=Path, help='run directory (default: the newest)')
parser.add_argument('--rate', type=float, default=240)
parser.add_argument('--shape', choices=('line', 'ellipse'), default='line')
parser.add_argument('--gap', type=float, default=0.25, help='seconds between two strokes')
parser.add_argument('--status', action='store_true', help='only print the driver\'s counters')
parser.add_argument('strokes', nargs='*')
args = parser.parse_args()
run = run_directory(args.run)
size = re.search(r'ramfb-size,string=(\d+)x(\d+)', (run / 'command.txt').read_text())
scale = int((re.search(r'unit-scale=(\d)', (run / 'esp/EFI/UniXNU/unixnu.toml').read_text()) or [0, 1])[1])
width, height = int(size[1]) / scale, int(size[2]) / scale


def samples(text):
    fields = text.split(',')
    x1, y1, x2, y2 = map(float, fields[:4])
    ranges = {'p': (0.5, 0.5), 'alt': (60, 60), 'az': (135, 135), 's': (0.5, 0.5)}
    for field in fields[4:]:
        name, _, value = field.partition('=')
        if name not in ranges:
            sys.exit(f'unknown field {field}')
        first, _, last = value.partition(':')
        ranges[name] = float(first), float(last or first)
    count = max(2, round(ranges['s'][0] * args.rate))
    for i in range(count + 1):
        t = i / count
        if args.shape == 'ellipse':
            x = (x1 + x2) / 2 - abs(x2 - x1) / 2 * math.cos(2 * math.pi * t)
            y = (y1 + y2) / 2 - abs(y2 - y1) / 2 * math.sin(2 * math.pi * t)
        else:
            x, y = x1 + (x2 - x1) * t, y1 + (y2 - y1) * t
        value = {name: a + (b - a) * t for name, (a, b) in ranges.items()}
        after = args.gap if i == 0 else 1 / args.rate
        point = (min(max(round(x * 0x7fff / (width - 1)), 0), 0x7fff), min(max(round(y * 0x7fff / (height - 1)), 0), 0x7fff))
        yield (round(after * 1e6), *point, min(max(round(value['p'] * 4095), 1), 4095), TIP | RANGE,
               min(max(round(value['alt'] * 100), 0), 9000), round(value['az'] * 100) % 36000)
    yield (round(1e6 / args.rate), *point, 0, 0, 9000, 0)


with open(run / 'shared.bin', 'r+b') as handle:
    window = mmap.mmap(handle.fileno(), 0x10000)


def word(index):
    return struct.unpack_from('<Q', window, MAILBOX + 8 * index)[0]


if word(0) != MAGIC:
    sys.exit('the guest\'s pencil is not there (yet): it starts with the display')
before = word(4), word(6)
seconds = 0
for stroke in args.strokes:
    for sample in samples(stroke):
        while word(1) - word(2) >= SAMPLES - 1:
            time.sleep(0.01)
        # The driver reads a sample once the count says it is there.
        struct.pack_into('<I6H', window, RING + word(1) % SAMPLES * 16, *sample)
        struct.pack_into('<Q', window, MAILBOX + 8, word(1) + 1)
        seconds += sample[0] / 1e6
deadline = time.time() + seconds + 5
while word(2) != word(1):
    if time.time() > deadline:
        sys.exit(f'the guest took {word(2)} of {word(1)} samples')
    time.sleep(0.01)
time.sleep(0.03 if args.strokes else 0)
print(f'stage {word(3)}, reports {word(4)} (+{word(4) - before[0]}), refused {word(5)}, stylus events {word(6)} (+{word(6) - before[1]}), '
      f'without tilt {word(7)}')
