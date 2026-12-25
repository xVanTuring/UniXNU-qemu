#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Where the iPad of a running guest is (run-qemu.py --agent), for its applications and the system:

  qemu-location.py [--run RUN_DIR] LATITUDE,LONGITUDE [--altitude METRES]
  qemu-location.py [--run RUN_DIR] --route FILE.gpx [--speed METRES_A_SECOND] [--repeat]
  qemu-location.py [--run RUN_DIR] --off

This is the simulated location that Xcode sets on a device. A route goes along the track, route or waypoints of a GPX file, at the times of its
points or at --speed (1.4, walking, if the points have no times), and stays at its end. The location stays until the next call, --off or the
end of the guest. This Mac's own location is never used.
"""
import argparse
import json
import math
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
LONGEST = 12 * 3600     # seconds of a route
parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('--run', type=Path, help='the guest\'s RUN_DIR; default: the newest')
what = parser.add_mutually_exclusive_group(required=True)
what.add_argument('place', nargs='?', metavar='LATITUDE,LONGITUDE')
what.add_argument('--route', type=Path, metavar='FILE.gpx')
what.add_argument('--off', action='store_true', help='no location')
parser.add_argument('--altitude', type=float, default=0, metavar='METRES')
parser.add_argument('--speed', type=float, metavar='METRES_A_SECOND')
parser.add_argument('--repeat', action='store_true', help='start the route again at its end')


def coordinate(latitude, longitude):
    if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
        sys.exit(f'{latitude},{longitude} is no place: the latitude comes first, -90 to 90, then the longitude, -180 to 180')
    return latitude, longitude


def leg(a, b):
    """Metres from a to b and the course, in degrees from north."""
    (p1, l1), (p2, l2) = (map(math.radians, x[:2]) for x in (a, b))
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin((l2 - l1) / 2) ** 2
    course = math.degrees(math.atan2(math.sin(l2 - l1) * math.cos(p2), math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(l2 - l1)))
    return 2 * 6371008.8 * math.asin(min(1, math.sqrt(h))), course % 360


def track(path):
    """The points of a GPX file: latitude, longitude, altitude, seconds or None."""
    try:
        root = ElementTree.parse(path).getroot()
    except (OSError, ElementTree.ParseError) as error:
        sys.exit(f'{path}: {error}')
    for kind in ('trkpt', 'rtept', 'wpt'):
        found = [e for e in root.iter() if e.tag.rsplit('}', 1)[-1] == kind]
        if found:
            break
    points = []
    for e in found:
        rest = {child.tag.rsplit('}', 1)[-1]: child.text for child in e}
        when = datetime.fromisoformat(rest['time'].strip().replace('Z', '+00:00')).timestamp() if rest.get('time') else None
        points.append((*coordinate(float(e.get('lat')), float(e.get('lon'))), float(rest.get('ele') or 0), when))
    if len(points) < 2:
        sys.exit(f'{path} has no route: fewer than two points')
    return points


def seconds(points, speed):
    """The route, a point a second: latitude, longitude, altitude, course, speed."""
    timed = speed is None and all(p[3] is not None for p in points) and all(a[3] <= b[3] for a, b in zip(points, points[1:]))
    speed = speed or 1.4
    at, legs = 0.0, []
    for a, b in zip(points, points[1:]):
        length, course = leg(a, b)
        time = b[3] - a[3] if timed else length / speed
        if time > 0:
            legs.append((at, time, a, b, course if length else -1, length / time))
            at += time
    if not legs:
        sys.exit('the route has no length')
    if at > LONGEST:
        sys.exit(f'the route takes {at / 3600:.1f} hours; the longest is {LONGEST // 3600}. --speed makes it shorter')
    rows, i = [], 0
    for t in range(math.ceil(at) + 1):
        t = min(t, at)
        while i + 1 < len(legs) and t >= legs[i + 1][0]:
            i += 1
        start, time, a, b, course, fast = legs[i]
        part = (t - start) / time
        across = (b[1] - a[1] + 540) % 360 - 180       # the short way over the 180th meridian
        rows.append([a[0] + (b[0] - a[0]) * part, (a[1] + across * part + 540) % 360 - 180, a[2] + (b[2] - a[2]) * part, course, fast])
    return rows


def main():
    arguments = sys.argv[1:]
    # A latitude south of the equator starts with "-", like an option.
    args = parser.parse_args([' ' + a if a[:1] == '-' and a[1:2].isdigit() else a for a in arguments])
    if args.off:
        request, said = {}, 'no location'
    elif args.route:
        if args.speed is not None and args.speed <= 0:
            sys.exit('--speed is above 0')
        rows = seconds(track(args.route), args.speed)
        request, said = {'points': rows, 'repeat': args.repeat}, f'on the way for {len(rows) - 1} s' + (', again and again' if args.repeat else '')
    else:
        try:
            latitude, longitude = (float(x) for x in args.place.split(','))
        except ValueError:
            sys.exit('a place is LATITUDE,LONGITUDE, such as 31.2397,121.4998')
        coordinate(latitude, longitude)
        request, said = {'points': [[latitude, longitude, args.altitude, -1, 0]]}, f'at {latitude},{longitude}'
    with tempfile.NamedTemporaryFile('w', suffix='.json') as file:
        json.dump(request, file)
        file.flush()
        run = ['--run', str(args.run)] if args.run else []
        done = subprocess.run([sys.executable, str(HERE / 'guest-agent.py'), *run, 'location', file.name], capture_output=True, text=True)
    if done.returncode:
        sys.exit(done.stderr.strip() or 'the guest did not take it')
    print(said)
    if done.stdout.strip() != 'True' and not args.off:
        print('Location Services are off in the guest: Settings > Privacy & Security > Location Services')


if __name__ == '__main__':
    main()
