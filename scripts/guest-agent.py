#!/usr/bin/env python3
"""Talk to the development helper of the guest that run-qemu.py --net local --agent is running (package/GuestAgent/GuestAgent.m).

  guest-agent.py [--run RUN_DIR] log [--match TEXT] [--seconds N]    the guest's unified log
  guest-agent.py ls PATH | get PATH [FILE] | put FILE PATH [MODE] | push DIRECTORY PATH | remove PATH
  guest-agent.py crashes [PROCESS]                                   crash reports, the crashed thread's frames
  guest-agent.py apps | open BUNDLE_ID | register PATH               LaunchServices"""
import argparse
import base64
import json
import os
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('--run', type=Path)
parser.add_argument('--match', default='')
parser.add_argument('--seconds', type=float, default=20)
parser.add_argument('op', choices=('log', 'ls', 'get', 'put', 'push', 'remove', 'crashes', 'apps', 'open', 'register'))
parser.add_argument('arguments', nargs='*')
args = parser.parse_args()
run = args.run or max((ROOT.parent / 'run').iterdir())
connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
connection.connect(str(run / 'agent.sock'))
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


def ask(op, **fields):
    connection.sendall(json.dumps(dict(op=op, **fields)).encode() + b'\n')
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
        ask('log', match=args.match)
        end = time.time() + args.seconds
        while reply := line(end):
            if 'log' in reply:
                kind = {1: 'I', 2: 'D', 16: 'E', 17: 'F'}.get(reply['type'], ' ')
                print(f'{kind} {reply["process"]}[{reply["pid"]}] {reply["subsystem"]}:{reply["category"]} {reply["log"]}', flush=True)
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
    else:
        ask(args.op, path=given[0])
except RuntimeError as error:
    sys.exit(str(error))
