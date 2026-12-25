#!/usr/bin/env python3
"""Talk to the development helper of the guest that run-qemu.py --net local --agent is running (package/GuestAgent/GuestAgent.m).

  guest-agent.py [--run RUN_DIR] log [--match TEXT] [--seconds N] [--debug]
  guest-agent.py ls PATH | get PATH [FILE] | put FILE PATH [MODE] | push DIRECTORY PATH | remove PATH
  guest-agent.py preference DOMAIN KEY [FILE]                        the mobile user's preference, set to the property list FILE first
  guest-agent.py encoders                                            the video encoders, and a trial of each codec
  guest-agent.py gestalt KEY...                                      what the device says of itself (MobileGestalt)
  guest-agent.py services CLASS                                      the I/O registry's services of a class
  guest-agent.py extensions POINT | signal PID [NUMBER [SECONDS]]   an extension point's extensions; kill(2) as mobile
  guest-agent.py volume PATH                                         the volume of a path
  guest-agent.py database                                            LaunchServices' database as text
  guest-agent.py crashes [PROCESS]                                   crash reports, the crashed thread's frames
  guest-agent.py apps | open BUNDLE_ID | record BUNDLE_ID | refresh  LaunchServices; refresh: look through /Applications again
  guest-agent.py register APPLICATION [ENTITLEMENTS] | unregister APPLICATION   one application there; the entitlements, by bundle identifier, as JSON
  guest-agent.py terminate NAME                                      the mobile user's processes of that name
  guest-agent.py location [FILE]                                     the iPad's location (scripts/qemu-location.py writes FILE)
  guest-agent.py history [--seconds N] [--match TEXT]               unified log entries already written (OSLogStore)
  guest-agent.py exec PATH [ARG...]                                  run a program as mobile; prints its output and exit status"""
import argparse
import base64
import json
import os
import select
import socket
import sys
import time
from pathlib import Path

from qemu_run import run_directory

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('--run', type=Path)
parser.add_argument('--match', default='')
parser.add_argument('--seconds', type=float, default=20)
parser.add_argument('--debug', action='store_true', help='log: the messages of level Info and Debug too (the first log of a boot decides)')
parser.add_argument('op', choices=('log', 'history', 'exec', 'ls', 'get', 'put', 'push', 'remove', 'volume', 'database', 'extensions', 'signal', 'preference', 'services', 'gestalt', 'encoders', 'crashes', 'apps', 'open', 'record', 'refresh', 'register', 'unregister', 'terminate', 'location'))
parser.add_argument('arguments', nargs='*')
args = parser.parse_args()
run = run_directory(args.run)
connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    connection.connect(str(run / 'agent.sock'))
except OSError as error:
    sys.exit(f'no helper to talk to: is a guest running with --agent, and no other tool using it? ({error.strerror})')
held = b''


def line(deadline):
    global held
    while b'\n' not in held:
        left = deadline - time.time()
        if left <= 0:
            return None
        connection.settimeout(left)
        try:
            data = connection.recv(1 << 20)
        except socket.timeout:
            return None
        if not data:
            sys.exit('the guest is gone')
        held += data
    first, held = held.split(b'\n', 1)
    return json.loads(first)


def send(data):
    """Send while taking what the guest sends: QEMU stands still, and the guest with it, until its lines to this socket are read."""
    global held
    left = memoryview(data)
    connection.setblocking(False)
    while left:
        readable, writable, _ = select.select([connection], [connection], [], 30)
        if not readable and not writable:
            sys.exit('the guest does not take the request')
        if readable:
            came = connection.recv(1 << 20)
            if not came:
                sys.exit('the guest is gone')
            held += came
        if writable:
            left = left[connection.send(left):]


def ask(op, **fields):
    send(json.dumps(dict(op=op, **fields)).encode() + b'\n')
    deadline = time.time() + 30
    while reply := line(deadline):
        # Log lines of an earlier caller and the greeting are not answers.
        if 'log' not in reply and 'hello' not in reply:
            if 'error' in reply:
                raise RuntimeError(reply['error'])
            return reply
    sys.exit('no answer from the guest: is the helper connected?')


given = args.arguments
try:
    if args.op == 'log':
        ask('log', match=args.match, debug=args.debug, seconds=args.seconds)
        end = time.time() + args.seconds
        while reply := line(end):
            if 'log' in reply:
                kind = {1: 'I', 2: 'D', 16: 'E', 17: 'F'}.get(reply['type'], ' ')
                print(f'{kind} {reply["process"]}[{reply["pid"]}] {reply["subsystem"]}:{reply["category"]} {reply["log"]}', flush=True)
    elif args.op == 'history':
        for reply in ask('history', seconds=args.seconds, match=args.match)['entries']:
            kind = {1: 'I', 2: 'D', 16: 'E', 17: 'F'}.get(reply['type'], ' ')
            print(f'{kind} {reply["process"]}[{reply["pid"]}] {reply["subsystem"]}:{reply["category"]} {reply["log"]}', flush=True)
    elif args.op == 'exec':
        reply = ask('exec', path=given[0], args=given[1:])
        sys.stdout.write(reply.get('output', ''))
        print(f'\n[exit {reply.get("status")}]', file=sys.stderr)
    elif args.op == 'ls':
        for name, directory, size, mode, owner, modified in ask('ls', path=given[0])['entries']:
            print(f'{mode:04o} {owner:>4} {size:>10} {time.strftime("%m-%d %H:%M:%S", time.localtime(modified))} {name}{"/" if directory else ""}')
    elif args.op == 'get':
        data = base64.b64decode(ask('get', path=given[0])['data'])
        Path(given[1]).write_bytes(data) if len(given) > 1 else sys.stdout.buffer.write(data)
    elif args.op == 'put':
        ask('put', path=given[1], data=base64.b64encode(Path(given[0]).read_bytes()).decode(), mode=int(given[2], 8) if len(given) > 2 else 0o644)
    elif args.op == 'push':
        for path in sorted(p for p in Path(given[0]).rglob('*') if p.is_file()):
            ask('put', path=f'{given[1]}/{path.relative_to(given[0])}', data=base64.b64encode(path.read_bytes()).decode(),
                mode=0o755 if os.access(path, os.X_OK) else 0o644)
    elif args.op == 'crashes':
        for directory in ('/private/var/mobile/Library/Logs/CrashReporter', '/private/var/root/Library/Logs/CrashReporter', '/private/var/logs/CrashReporter'):
            try:
                names = [e[0] for e in ask('ls', path=directory)['entries'] if e[0].endswith('.ips')]
            except RuntimeError:
                continue
            for name in names:
                if not given:
                    print(f'{directory}/{name}')
                    continue
                if not name.startswith(given[0]):
                    continue
                report = json.loads(base64.b64decode(ask('get', path=f'{directory}/{name}')['data']).decode().split('\n', 1)[1])
                print(f'== {name}: {report.get("exception")} {json.dumps(report.get("asi", ""), ensure_ascii=False)[:1200]}')
                images = report.get('usedImages', [])
                crashed = next((t['frames'] for t in report.get('threads', []) if t.get('triggered')), [])
                for number, frame in enumerate((report.get('lastExceptionBacktrace') or crashed)[:30]):
                    print(f'  #{number} {images[frame["imageIndex"]].get("name", "?")}+0x{frame["imageOffset"]:x} {frame.get("symbol", "")}')
    elif args.op == 'apps':
        print('\n'.join(sorted(ask('apps')['apps'])))
    elif args.op == 'open':
        ask('open', bundle=given[0])
    elif args.op == 'volume':
        print(ask('volume', path=given[0])['volume'])
    elif args.op == 'extensions':
        print('\n'.join(sorted(ask('extensions', point=given[0])['extensions'])))
    elif args.op == 'preference':
        value = {'value': base64.b64encode(Path(given[2]).read_bytes()).decode()} if len(given) > 2 else {}
        print(ask('preference', domain=given[0], key=given[1], **value)['value'])
    elif args.op == 'encoders':
        reply = ask('encoders')
        print('\n'.join(reply['encoders']))
        for key, value in sorted(reply['tried'].items()):
            print(f'{key}: {value}')
    elif args.op == 'gestalt':
        for key, value in sorted(ask('gestalt', keys=given)['gestalt'].items()):
            print(f'{key} = {value}')
    elif args.op == 'services':
        print('\n'.join(ask('services', **{'class': given[0]})['services']))
    elif args.op == 'signal':
        ask('signal', pid=int(given[0]), signal=int(given[1]) if len(given) > 1 else 15, after=float(given[2]) if len(given) > 2 else 0)
    elif args.op == 'refresh':
        ask('refresh')
    elif args.op == 'register':
        ask('register', path=given[0], entitlements=json.loads(Path(given[1]).read_text()) if len(given) > 1 else {})
    elif args.op == 'location':
        print(ask('location', **(json.loads(Path(given[0]).read_text()) if given else {}))['services'])
    elif args.op == 'terminate':
        ask('terminate', name=given[0])
    elif args.op == 'database':
        ask('database', path='/private/var/tmp/launchservices.txt')
        sys.stdout.buffer.write(base64.b64decode(ask('get', path='/private/var/tmp/launchservices.txt')['data']))
    elif args.op == 'record':
        for name, text in sorted(ask('record', bundle=given[0])['record'].items()):
            print(f'{name}: {text}')
    else:
        ask(args.op, path=given[0])
except RuntimeError as error:
    sys.exit(str(error))
