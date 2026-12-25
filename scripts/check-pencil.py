#!/usr/bin/env python3
"""Check the Apple Pencil of a guest that run-qemu.py --metal --net local --agent is running and whose screen is unlocked: opens PencilTest,
draws known strokes (scripts/qemu-pencil.py) and compares them with what UIKit gave the application (its lines in the system's log).

  check-pencil.py [--run RUN_DIR]"""
import argparse
import re
import subprocess
import sys
import time
from pathlib import Path

from qemu_run import run_directory

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('--run', type=Path, help='run directory (default: the newest)')
args = parser.parse_args()
run = ['--run', str(run_directory(args.run))]
APPLICATION, FULL = 'tech.xvanturing.penciltest', 1000 / 120   # UIKit's maximumPossibleForce for a pencil
# (x1, y1, x2, y2), force, altitude, azimuth from:to, seconds
STROKES = [((100, 300, 700, 300), (0.05, 1), (90, 90), (0, 0), 1), ((100, 400, 700, 400), (0.5, 0.5), (90, 10), (45, 45), 1),
           ((100, 500, 700, 500), (0.8, 0.8), (30, 30), (0, 350), 1), ((700, 600, 100, 700), (1, 0.1), (60, 20), (200, 135), 0.5)]


def tool(name, *arguments, **options):
    return subprocess.run([sys.executable, str(ROOT / 'scripts' / name), *run, *arguments], check=True, capture_output=True, text=True, **options)


tool('guest-agent.py', 'open', APPLICATION)
time.sleep(4)
log = subprocess.Popen([sys.executable, str(ROOT / 'scripts/guest-agent.py'), *run, 'log', '--match', APPLICATION, '--seconds', '8'],
                       stdout=subprocess.PIPE, text=True)
time.sleep(1)
tool('qemu-pencil.py', *(f'{",".join(map(str, box))},p={p[0]}:{p[1]},alt={alt[0]}:{alt[1]},az={az[0]}:{az[1]},s={s}' for box, p, alt, az, s in STROKES))
lines = [line for line in log.communicate()[0].splitlines() if f'{APPLICATION}:touch ' in line and ' type=' in line]
touches = []
for line in lines:
    phase = line.split(f'{APPLICATION}:touch ')[1].split()[0]
    values = {name: float(value) for name, value in re.findall(r'(\w+)=(-?[\d.]+)(?=\s|$)', line)}
    if phase == 'began':
        touches.append([])
    if touches:
        touches[-1].append((phase, values))
problems, worst = [], dict(position=0, force=0, altitude=0, azimuth=0)
if len(touches) != len(STROKES):
    problems.append(f'{len(touches)} touches for {len(STROKES)} strokes')
for number, (touch, ((x1, y1, x2, y2), p, alt, az, seconds)) in enumerate(zip(touches, STROKES), 1):
    for phase, v in touch:
        if phase not in ('began', 'moved'):
            continue
        # Where along the stroke this sample lies, by its position; then what was sent there.
        t = ((v['x'] - x1) * (x2 - x1) + (v['y'] - y1) * (y2 - y1)) / ((x2 - x1) ** 2 + (y2 - y1) ** 2)
        error = dict(position=abs(v['y'] - (y1 + (y2 - y1) * t)), force=abs(v['force'] - FULL * (p[0] + (p[1] - p[0]) * t)),
                     altitude=abs(v['altitude'] - (alt[0] + (alt[1] - alt[0]) * t)),
                     azimuth=abs((v['azimuth'] - (az[0] + (az[1] - az[0]) * t) + 180) % 360 - 180))
        worst = {name: max(worst[name], value) for name, value in error.items()}
        if v['type'] != 2:
            problems.append(f'stroke {number}: type {v["type"]:.0f}, not a pencil')
    last = touch[-1][1]
    if touch[-1][0] != 'ended':
        problems.append(f'stroke {number} did not end: {touch[-1][0]}')
    if abs(last['samples'] - (seconds * 240 + 1)) > 2:
        problems.append(f'stroke {number}: {last["samples"]:.0f} samples of {seconds * 240 + 1:.0f}')
    if abs(last['rate'] - 240) > 12:
        problems.append(f'stroke {number}: {last["rate"]:.0f} samples a second')
for name, limit in dict(position=1, force=0.05, altitude=0.5, azimuth=1).items():
    if worst[name] > limit:
        problems.append(f'{name} is off by {worst[name]:.2f} (limit {limit})')
print(f'{len(touches)} strokes, {len(lines)} lines; largest errors: ' + ', '.join(f'{name} {value:.3f}' for name, value in worst.items()))
if problems:
    sys.exit('\n'.join(['FAIL'] + problems))
print('PASS: type, position, force, altitude, azimuth, sample count and rate')
