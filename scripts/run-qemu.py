#!/usr/bin/env python3
"""Boot the qemu board's payload in QEMU virt (GICv3, Cortex-A710, 6 GiB, ramfb).

Run in the build tree (out/qemu/tree) after "unixnu build package kernel payload". The script stages an ESP from
UniXNU (as BOOTAA64.EFI), the files of the payload volume and DarwinBoot (scripts/build-darwinboot-efi.py), boots it,
keeps the serial log and takes a screenshot over QMP at a fixed interval. Output goes to out/qemu/run/<time>/.
"""
import argparse
import atexit
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT.parent
MEMORY_MIB = 6144                    # [payload] dram_size of board.toml
SHARED_WINDOW = 0x40000000 + (MEMORY_MIB << 20)   # --shared-window: guest physical, after QEMU virt's RAM

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--seconds', type=int, default=300, help='stop QEMU after this long')
parser.add_argument('--every', type=int, default=20, help='seconds between screenshots')
parser.add_argument('--display', default='none', help='none, or cocoa for a window on this Mac')
parser.add_argument('--native-user', action='store_true',
                    help="boot UniXNU's static test process (build-native-user-fixture.py) as launchd from mockfs on md0 "
                         'and read its results before QEMU stops')
parser.add_argument('--os-root', action='store_true',
                    help='attach the OS disk image of the IPSW read-only as a VirtIO block device, the root of a kernel '
                         'built with qemu_root_defconfig (scripts/build-os-root.py)')
parser.add_argument('--screen', default='2732x2048',
                    help='the size of QEMU\'s frame buffer (package/QemuRamfbPkg sets it before the menu), or "firmware" for '
                         'the 800x600 of QEMU\'s firmware. The default is that of the 12.9-inch iPad Pro this guest is, which iPadOS '
                         'lays the lock screen and the home screen out for; 1440x1080 costs less and has no wallpaper')
parser.add_argument('--scale', type=int, choices=(1, 2), default=None,
                    help='pixels to a point. Default: 2 for a screen 2000 pixels wide or more, as that iPad has (its wallpapers exist '
                         'for 2 only), else 1')
parser.add_argument('--shared-window', type=int, default=0, metavar='MIB',
                    help='add MIB of guest memory, shared with this Mac through RUN_DIR/shared.bin, as a second memory '
                         'node after the 6 GiB (guest physical 0x1c0000000); scripts/guest-ram.py maps it. The file '
                         'is removed when QEMU stops')
parser.add_argument('--shared-window-cache', choices=('wb', 'device'), default='wb',
                    help='how package/SharedWindow.cpp maps the window in the guest: write-back cacheable, as this '
                         'Mac maps the file, or device memory')
parser.add_argument('--metal', action='store_true',
                    help='give the guest a Metal device whose work runs on this Mac\'s GPU (package/QemuMetal): a 5 GiB '
                         'window unless --shared-window says otherwise, and qemu-metal-host serving it (build-qemu-metal.py '
                         'host), with its log in RUN_DIR/metal-host.log. The payload carries the plugin (build-qemu-metal.py guest)')
parser.add_argument('--metal-clients', default='iconservicesagent,CollectionsPoster,PosterBoard,WidgetRenderer_Default,com.apple.WebKit.GPU,MobileNotes,'
                                                   'MobileSlideShow,Freeform,mediaserverd,videocodecd,Camera,Photo Booth,CameraTest',
                    help='with --metal, the processes besides the render server that get a device, separated by commas (at most '
                         'twelve at a time): the kernel grants each its connection, which its sandbox would refuse. Core Image '
                         'without Metal crashes the icon service, and Settings waits on it')
parser.add_argument('--metal-verbose', action='store_true',
                    help='with --metal, log every request and command of the processes besides the render server (qemu-metal-host '
                         '--verbose for slots 1-12)')
parser.add_argument('--net', choices=('none', 'local', 'user'), default='none',
                    help='a VirtIO network card (package/VirtioNet.cpp, en0) on QEMU\'s user network. local: closed, only the test '
                         'page of scripts/guest-page.py answers, at http://10.0.2.100/, and its requests go to RUN_DIR/page.log. '
                         'user: the guest reaches the internet through this Mac and its address')
parser.add_argument('--agent', action='store_true',
                    help='with --net, let the guest\'s development helper (package/GuestAgent) reach scripts/guest-agent.py through '
                         'RUN_DIR/agent.sock: its log, files and applications')
parser.add_argument('--no-keyboard', action='store_true',
                    help='no hardware keyboard in the guest, so that iPadOS shows its own on the screen. Otherwise the keys typed into '
                         'the window (or scripts/qemu-input.py key) are a USB keyboard\'s (package/HidDevices.cpp)')
parser.add_argument('--camera', metavar='BACK[,FRONT]',
                    help='with --metal, what the guest\'s cameras see (package/Camera): a picture, a film, which repeats, or "mac" for '
                         'this Mac\'s camera, which macOS asks permission for and which only runs while the guest uses it. A camera '
                         'without a source shows a test picture; scripts/qemu-camera.py changes the source of a running guest')
parser.add_argument('--sound', choices=('mac', 'off'), default='mac',
                    help='play the guest\'s sound on this Mac (with a window: --display cocoa); scripts/qemu-sound.py records it either way')
parser.add_argument('--microphone', choices=('off', 'mac'), default='off',
                    help='what the guest\'s microphone hears: nothing, or this Mac\'s, which macOS asks you to allow; scripts/qemu-sound.py '
                         'plays a file to it')
parser.add_argument('--data', type=Path, metavar='FILE',
                    help='keep the Data volume (applications, photos, settings, documents) in FILE from one run to the next. A new file starts from the '
                         'payload\'s seed, and so does one of another seed with --data-reset. Default: a file of this run, removed at its end')
parser.add_argument('--data-reset', action='store_true', help='with --data, start again from the seed')
parser.add_argument('--accel', choices=('tcg', 'hvf'), default='tcg',
                    help='tcg emulates a Cortex-A710; hvf runs the guest on this Mac\'s CPU (Hypervisor.framework). The '
                         'payload must be built for the same accelerator: UNIXNU_QEMU_ACCEL=hvf for hvf')
parser.add_argument('--smp', type=int, default=None, metavar='N',
                    help='CPUs of the guest, up to the count of the payload\'s device tree (board.toml cpu_regs); more than one '
                         'adds smp=1 and armcpu-self-ipi=1 to the kernel arguments. Default: 4 for --os-root under hvf, else 1')
args = parser.parse_args()
if args.smp is None:
    args.smp = 4 if args.os_root and args.accel == 'hvf' else 1
if args.scale is None:
    args.scale = 2 if args.screen != 'firmware' and int(args.screen.split('x')[0]) >= 2000 else 1
if args.native_user and args.os_root:
    parser.error('--native-user boots from md0; leave out --os-root')
if args.metal and not args.shared_window:
    args.shared_window = 5120
metal_host = ROOT / 'build/qemu-metal/qemu-metal-host'
if args.metal and not metal_host.is_file():
    raise SystemExit(f'{metal_host} missing (scripts/build-qemu-metal.py host)')

qemu = shutil.which('qemu-system-aarch64')
if not qemu:
    raise SystemExit('qemu-system-aarch64 not found (brew install qemu)')
code = Path(qemu).resolve().parents[1] / 'share/qemu/edk2-aarch64-code.fd'
payload = WORK / 'payload/payload.img'
unixnu = WORK / 'package/Build/Out/AARCH64-DEBUG/UniXNU.efi'
for path, step in ((code, 'brew install qemu'), (payload, 'unixnu build payload'), (unixnu, 'unixnu build package')):
    if not path.is_file():
        raise SystemExit(f'{path} missing ({step})')
darwinboot = ROOT / 'build/darwinboot-efi/DarwinBoot.efi'
if not darwinboot.is_file():
    subprocess.run(['python3', ROOT / 'scripts/build-darwinboot-efi.py'], check=True)

out = WORK / 'run' / datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
esp = out / 'esp'
esp.mkdir(parents=True)
subprocess.run(['mcopy', '-s', '-n', '-i', payload, '::/EFI', esp], check=True, env=dict(os.environ, MTOOLS_SKIP_CHECK='1'))
(esp / 'EFI/BOOT').mkdir(parents=True, exist_ok=True)
shutil.copyfile(unixnu, esp / 'EFI/BOOT/BOOTAA64.EFI')
config = (esp / 'EFI/UniXNU/unixnu.toml').read_text()
if 'Payloads/DarwinBoot.efi' not in config:
    raise SystemExit('the payload does not load DarwinBoot as a driver; board.toml [payload] loader must not be "firmware"')
shutil.copyfile(darwinboot, esp / 'EFI/UniXNU/Payloads/DarwinBoot.efi')
if args.screen != 'firmware':
    if not re.fullmatch(r'\d{3,4}x\d{3,4}', args.screen):
        parser.error('--screen takes WIDTHxHEIGHT or "firmware"')
    # Loaded before DarwinBoot, so UniXNU's menu and the kernel's frame buffer have the new size.
    ramfb = ROOT / 'build/qemu-ramfb-efi/QemuRamfb.efi'
    if not ramfb.is_file():
        subprocess.run(['python3', ROOT / 'scripts/build-qemu-ramfb-efi.py'], check=True)
    shutil.copyfile(ramfb, esp / 'EFI/UniXNU/Payloads/QemuRamfb.efi')
    config = config.replace('[[driver]]\npath = "Payloads/DarwinBoot.efi"',
                            '[[driver]]\npath = "Payloads/QemuRamfb.efi"\n\n[[driver]]\npath = "Payloads/DarwinBoot.efi"', 1)
    config = config.replace('offline-legacy-unit-scale=1', f'offline-legacy-unit-scale={args.scale}', 1)
    (esp / 'EFI/UniXNU/unixnu.toml').write_text(config)

spec = importlib.util.spec_from_file_location('make_qemu_adt', ROOT / 'scripts/make-qemu-adt.py')
adt_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adt_tool)
adt = esp / 'EFI/UniXNU/Payloads/kernel.macho.adt'
tree, _ = adt_tool.parse(adt.read_bytes())


def node(entry, name):
    if entry[0] == name:
        return entry
    return next((found for child in entry[2] if (found := node(child, name))), None)


# The kernel's timer runs at the device tree's timebase: TCG's counter is 62.5 MHz, under HVF it is the host's.
timebase = struct.unpack('<I', dict(node(tree, 'cpu0')[1])['timebase-frequency'])[0]
expected = 62500000 if args.accel == 'tcg' else int(subprocess.check_output(['sysctl', '-n', 'hw.tbfrequency'], text=True))
if timebase != expected:
    raise SystemExit(f'the payload\'s device tree has a {timebase} Hz timebase, {args.accel} needs {expected} Hz: rebuild '
                     f'the payload with UNIXNU_QEMU_ACCEL={args.accel}')

described = sum(re.fullmatch(r'cpu\d+', child[0]) is not None for child in node(tree, 'cpus')[2])
if not 1 <= args.smp <= described:
    raise SystemExit(f'--smp {args.smp}: the payload\'s device tree describes {described} CPUs (board.toml cpu_regs)')
# The Data volume's changes (package/DataStore.cpp): a sparse file as large as the volume with the store's own blocks. The first use of a
# file tells the kernel to make the store (data-reset=1); a store of another seed the kernel leaves alone and could then not write.
data_file, data_new = None, True
if args.os_root:
    seed = next(iter(sorted((esp / 'EFI/UniXNU/Payloads').glob('*.dbr')) + sorted((esp / 'EFI/UniXNU/Payloads').glob('*data*'))), None)
    data_file = args.data.expanduser().resolve() if args.data else out / 'data.img'
    note = data_file.with_name(data_file.name + '.json')
    identity = dict(seed=hashlib.sha256(seed.read_bytes()).hexdigest()) if seed else {}
    if data_file.exists() and not args.data_reset:
        if not note.exists() or json.loads(note.read_text()) != identity:
            raise SystemExit(f'{data_file} belongs to another build of the Data seed: --data-reset starts it again, and what is in it is lost')
        data_new = False
    else:
        data_file.unlink(missing_ok=True)
        with data_file.open('wb') as handle:
            handle.truncate((16 << 30) + (64 << 20))
        note.write_text(json.dumps(identity))
    if args.data:
        # What install-app.py installs, for the next start's trust cache: it writes to this name in the run directory.
        applications = data_file.with_name(data_file.name + '.applications.json')
        if data_new:
            applications.unlink(missing_ok=True)
        (out / 'applications.json').symlink_to(applications)
    if data_new:
        config = config.replace('args = "', 'args = "data-reset=1 ', 1)
        (esp / 'EFI/UniXNU/unixnu.toml').write_text(config)


def data_disk():
    # What the guest has written is in the Mac's file cache, which outlives QEMU; clean() sends the file of --data to the disk. Doing that at
    # each flush of the guest's (F_FULLFSYNC) took up to 50 s on a busy Mac, and the whole guest waited.
    return ['-blockdev', json.dumps({'driver': 'raw', 'node-name': 'data', 'cache': {'no-flush': True}, 'discard': 'unmap',
                                     'file': {'driver': 'file', 'filename': str(data_file), 'cache': {'no-flush': True}, 'discard': 'unmap'}}),
            '-device', 'virtio-blk-device,drive=data,serial=owner-data']


if args.smp > 1:
    # The secondary CPUs start through PSCI CPU_ON (ArmCpu), which QEMU answers on the hvc conduit. XNU sends a CPU no IPI
    # until it has taken one, so each sends itself the first (armcpu-self-ipi=1); without it no IPI is ever sent, and the
    # CPUs spin on tens of thousands of timer interrupts a second instead.
    # The CPUs are threads of this Mac, which leaves one waiting when it is busy; the others then wait for the lock whose turn is that CPU's.
    # The kernel calls it a deadlock and panics after 0.125 s ("Ticket spinlock timeout"), or 0.25 s for its other spin locks: 10 s here.
    config = config.replace('args = "', 'args = "smp=1 armcpu-self-ipi=1 slto_us=10000000 tlto_us=10000000 ', 1)
    (esp / 'EFI/UniXNU/unixnu.toml').write_text(config)

fixture = ROOT / 'build/native-user-fixture'
if args.native_user:
    # The test process is the whole md0 image (a single Mach-O, which mockfs serves as /sbin/launchd); its own trust
    # cache admits it under the platform-only AMFI policy.
    if not (fixture / 'launchd.macho').is_file():
        subprocess.run(['python3', ROOT / 'scripts/build-native-user-fixture.py'], check=True)
    payloads = esp / 'EFI/UniXNU/Payloads'
    shutil.copyfile(fixture / 'launchd.macho', payloads / 'launchd.macho')
    shutil.copyfile(fixture / 'trustcache.bundle', payloads / 'kernel.macho.trustcache')
    if 'initrd = ' in config:
        raise SystemExit('the payload already has an initrd; build it without --data-ramdisk for --native-user')
    (esp / 'EFI/UniXNU/unixnu.toml').write_text(
        config.replace('args = "', 'initrd = "Payloads/launchd.macho"\nargs = "rd=md0 ', 1))
    chosen = adt_tool.child(tree, 'chosen')
    chosen[1] = [item for item in chosen[1] if item[0] != 'root-matching']   # a memory root, not a matched volume
    memory_map = adt_tool.child(chosen, 'memory-map')
    for key in ('RAMDisk', 'TrustCache'):                                      # DarwinBoot fills these placeholders
        adt_tool.put(memory_map, key, bytes(16))
    adt.write_bytes(adt_tool.serialize(tree))

work = Path(tempfile.mkdtemp(prefix='unixnu-qemu-'))   # short path: a QMP socket name is limited to 104 bytes
variables = work / 'vars.fd'
with variables.open('wb') as f:
    f.truncate(code.stat().st_size)
sock = work / 'qmp.sock'
command = [qemu, '-M', 'virt,virtualization=off,secure=off,gic-version=3', '-accel', args.accel,
           '-cpu', 'cortex-a710' if args.accel == 'tcg' else 'host',
           '-m', str(MEMORY_MIB), '-smp', str(args.smp),
           '-drive', f'if=pflash,format=raw,readonly=on,file={code}', '-drive', f'if=pflash,format=raw,file={variables}',
           '-drive', f'if=none,id=esp,format=raw,readonly=on,file=fat:{esp}', '-device', 'virtio-blk-pci,drive=esp',
           '-device', 'ramfb', '-device', 'qemu-xhci', '-device', 'usb-kbd', '-nic', 'none',
           # A cocoa window scales the frame buffer to its size (package/QemuWindow gives it one; drag its corner for
           # another, or View > Zoom To Fit) and keeps the Mac pointer visible: with the absolute tablet QEMU would hide it, and iPadOS draws none for a
           # touch screen.
           '-display', args.display + (',zoom-to-fit=on,show-cursor=on' if args.display == 'cocoa' else ''), '-no-reboot',
           '-serial', f'file:{out / "serial.log"}', '-qmp', f'unix:{sock},server=on,wait=off']
if args.screen != 'firmware':
    command += ['-fw_cfg', f'name=opt/org.unixnu/ramfb-size,string={args.screen}']
shared_ram = out / 'shared.bin'
if args.shared_window:
    # Node 0 is the guest's ordinary memory; node 1 follows it and is this file, mapped shared by QEMU (and HVF).
    # Sharing all of the guest's memory instead stopped the userland at launchd, spinning. The kernel only manages
    # DarwinBoot's window, so it leaves node 1 to whoever maps it.
    at = command.index('-m')
    command[at + 1] = str(MEMORY_MIB + args.shared_window)
    command += ['-object', f'memory-backend-ram,id=ram0,size={MEMORY_MIB}M',
                '-object', f'memory-backend-file,id=ram1,size={args.shared_window}M,mem-path={shared_ram},share=on',
                '-numa', f'node,nodeid=0,cpus=0-{args.smp - 1},memdev=ram0', '-numa', 'node,nodeid=1,memdev=ram1',
                # package/SharedWindow.cpp finds the window here: BASE:SIZE:MODE in hexadecimal.
                '-fw_cfg', f'name=opt/org.unixnu/shared-window,string={SHARED_WINDOW:x}:{args.shared_window << 20:x}:'
                           f'{args.shared_window_cache}']
    if args.metal and args.metal_clients:
        # package/QemuMetal/QemuMetalPublish.cpp publishes a grant for each. QEMU reads a doubled comma as a literal one.
        clients = args.metal_clients.replace(',', ',,')
        command += ['-fw_cfg', f'name=opt/org.unixnu/metal-clients,string={clients}']
if args.os_root:
    # The whole disk image as the host sees it, read through its read-only attachment; the policy that
    # build-owner-os-policy.py signed covers exactly these bytes.
    image = ROOT / '.cache/firmware/target-volumes/044-76040-038.dmg'
    if not image.is_file():
        raise SystemExit(f'{image} missing (scripts/build-os-root.py)')
    attached = [i for i in plistlib.loads(subprocess.check_output(['hdiutil', 'info', '-plist']))['images']
                if Path(i['image-path']).resolve() == image.resolve() and i.get('writeable') is False]
    if not attached:
        attached = [plistlib.loads(subprocess.check_output(['hdiutil', 'attach', '-nomount', '-readonly', '-noverify',
                                                            '-noautofsck', '-plist', image]))]
    disk = next(e['dev-entry'] for e in attached[0]['system-entities'] if e.get('content-hint') == 'GUID_partition_scheme')
    # The SystemOS member is a plain APFS container; its policy (build-owner-systemos-policy.py) covers the file.
    systemos = ROOT / '.cache/firmware/target-volumes/044-76034-038.dmg'
    if not systemos.is_file():
        raise SystemExit(f'{systemos} missing (scripts/build-os-root.py)')
    command += ['-global', 'virtio-mmio.force-legacy=false', '-blockdev', json.dumps({
                    'driver': 'raw', 'node-name': 'os', 'read-only': True,
                    'file': {'driver': 'host_device', 'filename': '/dev/r' + Path(disk).name, 'read-only': True,
                             'locking': 'off'}}),
                '-device', 'virtio-blk-device,drive=os',
                '-blockdev', json.dumps({'driver': 'raw', 'node-name': 'systemos', 'read-only': True,
                                         'file': {'driver': 'file', 'filename': str(systemos), 'read-only': True,
                                                  'locking': 'off'}}),
                '-device', 'virtio-blk-device,drive=systemos',
                *data_disk(),
                # The pointer and keyboard of the QEMU window for package/VirtioInput.cpp: a click and drag is a touch,
                # with Option held a stroke of the Apple Pencil; Home or F1 is the Home button. QEMU sends its input to them once the
                # driver has started them.
                '-device', 'virtio-tablet-device', '-device', 'virtio-keyboard-device',
                '-fw_cfg', f'name=opt/org.unixnu/keyboard,string={int(not args.no_keyboard)}']
if args.net != 'none':
    if not args.os_root:
        raise SystemExit('--net needs --os-root')
    network = 'user,id=net0'
    if args.net == 'local':
        # restrict=on: nothing leaves QEMU but the forward below, which runs the page's script once per connection.
        page = shlex.join([sys.executable, str(ROOT / 'scripts/guest-page.py'), str(out / 'page.log')])
        network += ',restrict=on,guestfwd=tcp:10.0.2.100:80-cmd:' + page.replace(',', ',,')
    if args.agent:
        command += ['-chardev', f'socket,id=agent,path={out / "agent.sock"},server=on,wait=off']
        network += ',guestfwd=tcp:10.0.2.101:7000-chardev:agent'
    command += ['-netdev', network, '-device', 'virtio-net-device,netdev=net0']
(out / 'command.txt').write_text(' '.join(str(part) for part in command) + '\n')
hosts, process = [], None


def clean():
    # However this script ends: no QEMU, no host and no window file is left behind.
    if process and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
    for host in hosts:
        host.terminate()
    for host in hosts:
        host.wait(timeout=30)
    shared_ram.unlink(missing_ok=True)
    if args.data and data_file and data_file.exists():
        with data_file.open('rb') as handle:
            os.fsync(handle.fileno())
    if data_file and not args.data:
        data_file.unlink(missing_ok=True)
        data_file.with_name(data_file.name + '.json').unlink(missing_ok=True)
    shutil.rmtree(work, ignore_errors=True)


atexit.register(clean)
for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):   # a closed terminal, Ctrl-C
    signal.signal(number, lambda *_: sys.exit(1))
if args.metal:
    # The window file exists before QEMU starts, so the hosts map the same file QEMU then backs the window with: one host for each slot
    # (package/QemuMetal/QemuMetalWire.h), each the device of one guest process.
    with shared_ram.open('wb') as handle:
        handle.truncate(args.shared_window << 20)
    hosts = [subprocess.Popen([str(metal_host), '--window', str(shared_ram), '--slot', str(slot), '--log', str(out / 'metal-host.log')]
                              + (['--verbose'] if args.metal_verbose and slot else []))
             for slot in range(13)]
    hosts.append(subprocess.Popen([str(metal_host.with_name('qemu-video-host')), '--window', str(shared_ram)], stderr=open(out / 'video-host.log', 'w')))
    if args.camera:
        sources = [part for pair in zip(('--back', '--front'), args.camera.split(',')) for part in pair if pair[1]]
        hosts.append(subprocess.Popen([str(metal_host.with_name('qemu-camera-host')), '--window', str(shared_ram), *sources],
                                      stderr=open(out / 'camera-host.log', 'w')))
# A window of a useful size that shows whole frames (package/QemuWindow), where the library is built.
fitter = ROOT / 'build/qemu-metal/qemu-window.dylib'
environment = dict(os.environ, DYLD_INSERT_LIBRARIES=str(fitter)) if args.display == 'cocoa' and fitter.exists() else None
if environment and args.shared_window:
    environment['QEMU_WINDOW_SHARED'] = str(shared_ram)
    if args.sound == 'mac':
        environment['QEMU_WINDOW_SOUND'] = '1'
    if args.microphone == 'mac':
        environment['QEMU_WINDOW_MICROPHONE'] = '1'
process = subprocess.Popen([str(part) for part in command], stdout=open(out / 'qemu.log', 'w'), stderr=subprocess.STDOUT, env=environment)
if args.data and not data_new and args.agent and args.shared_window and (out / 'applications.json').exists():
    hosts.append(subprocess.Popen([sys.executable, str(ROOT / 'scripts/install-app.py'), '--run', str(out), '--restore'],
                                  stdout=open(out / 'restore.log', 'w'), stderr=subprocess.STDOUT))


def png(ppm, target):
    data = ppm.read_bytes()
    fields, at = [], 0
    while len(fields) < 4:
        while data[at:at + 1].isspace():
            at += 1
        end = at
        while not data[end:end + 1].isspace():
            end += 1
        fields.append(data[at:end])
        at = end
    width, height = int(fields[1]), int(fields[2])
    pixels = data[at + 1:]
    rows = b''.join(b'\0' + pixels[y * width * 3:(y + 1) * width * 3] for y in range(height))

    def chunk(tag, body):
        return struct.pack('>I', len(body)) + tag + body + struct.pack('>I', zlib.crc32(tag + body) & 0xffffffff)
    target.write_bytes(b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)) +
                       chunk(b'IDAT', zlib.compress(rows, 6)) + chunk(b'IEND', b''))


def qmp(name, **arguments):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(str(sock))
        stream = s.makefile('rwb', buffering=0)
        stream.readline()
        for request in ({'execute': 'qmp_capabilities'}, {'execute': name, 'arguments': arguments}):
            stream.write((json.dumps(request) + '\n').encode())
            while True:
                reply = json.loads(stream.readline())
                if 'return' in reply or 'error' in reply:
                    break
        return reply


start, shots = time.time(), []
stop, shot = start + args.seconds, start
while process.poll() is None and time.time() < stop:
    shot = min(shot + args.every, stop)
    try:
        process.wait(timeout=max(0, shot - time.time()))
        break
    except subprocess.TimeoutExpired:
        pass
    ppm = work / 'screen.ppm'
    try:
        if 'error' not in qmp('screendump', filename=str(ppm)):
            shots.append(out / f'screen-{int(time.time() - start):03d}s.png')
            png(ppm, shots[-1])
    except OSError as error:
        print('screendump failed:', error)
if args.native_user and process.poll() is None:
    # Where the CPU is and what the test process stored: getpid() of the first process is 1, and hw.pagesize is
    # 4096 on the native 4 KiB user ABI. QEMU's "x" reads virtual addresses through the current translation.
    addresses = json.loads((fixture / 'addresses.json').read_text())

    def hmp(line):
        reply = qmp('human-monitor-command', **{'command-line': line})
        return reply.get('return', json.dumps(reply.get('error')))

    registers = hmp('info registers')
    results = hmp(f'x /4gx {addresses["_results"]:#x}')
    page = hmp(f'x /1gx {addresses["_user_page_size"]:#x}')
    (out / 'native-user.txt').write_text(registers + '\n' + results + '\n' + page)
    pc = re.search(r'\bPC=([0-9a-f]+)', registers)
    level = re.search(r'\bEL(\d)[th]\b', registers)
    words = [int(value, 16) for value in re.findall(r'0x([0-9a-f]{16})', results)]
    size = re.findall(r'0x([0-9a-f]{16})', page)
    print(f'native user: PC {pc.group(1) if pc else "?"} (checkpoint {addresses["_checkpoint"]:x}), '
          f'EL{level.group(1) if level else "?"}, getpid {words[0] if words else "?"}, '
          f'sysctl status {words[1] if len(words) > 1 else "?"}, hw.pagesize {int(size[0], 16) if size else "?"}')
if process.poll() is None:
    try:
        qmp('quit')
    except OSError:
        process.kill()
process.wait(timeout=30)
clean()
log = (out / 'serial.log').read_bytes().decode('utf-8', 'replace')
for line in [line for line in log.splitlines() if line.startswith(('UNIXNU:', 'DARWINBOOT:'))][-4:]:
    print(line)
print(f'qemu exit {process.returncode}; {len(shots)} screenshots in {out}')
if shots:
    print(f'last screen: {shots[-1]}')
