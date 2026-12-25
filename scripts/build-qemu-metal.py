#!/usr/bin/env python3
"""Build the Metal device whose work runs on this Mac (package/QemuMetal), for the run-qemu.py --metal guest.

  build-qemu-metal.py host         qemu-metal-host, the Mac side (QemuMetalHost.mm)
  build-qemu-metal.py instruments  the guest side built for this Mac, against qemu-metal-host: NativeMetal's frontend over
                                   QemuMetalRemote.cpp, and the comparison instrument (QemuMetalCheck.mm)
  build-qemu-metal.py check        both, then the instrument against a host on a scratch window file: this Mac's QuartzCore
                                   renders a layer tree through the frontend, the window and the host, and the pixels are checked
  build-qemu-metal.py guest        the plugin bundle for iPadOS (QemuMetal.bundle, 4 KiB-signed), the owner trust cache that adds its
                                   CDHash to the two original modules, and a copy of the 1 GiB Data seed that carries the bundle in
                                   /private/var/ngpu/addons (the kernel's addon mount, gpu-addon=1) and the render server's
                                   framebuffer preferences, the default wallpaper with PNG images (/private/var/ngpu/wallpaper: ImageIO
                                   has no HEIC decoder here) and the application cryptex (/private/var/ngpu/preboot/Cryptexes/App, which
                                   the kernel shows at /System/Cryptexes/App; Safari's lists and daemons are in it)

Output stays under build/qemu-metal. The frontend is UniXNU's (drivers/QemuMetalFrontend/NativeBridgeMetalFrontend.mm), unchanged; only
the bridge under it (bridge/NativeMetalObjects.h) is this board's.
"""
import contextlib
import hashlib
import json
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / 'kits/qemu/QemuMetal'
METAL = ROOT / 'drivers/QemuMetalFrontend'
OUT = ROOT / 'build/qemu-metal'
FLAGS = ['-std=c++17', '-O1', '-g', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter', '-Wno-deprecated-declarations']


def run(command, **kwargs):
    subprocess.run([str(part) for part in command], check=True, **kwargs)


VIDEO = ['-fobjc-arc', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter']
VIDEO_FRAMEWORKS = [part for name in ('CoreMedia', 'CoreVideo', 'VideoToolbox', 'CoreFoundation', 'Foundation', 'IOKit') for part in ('-framework', name)]


WINDOW_READY = struct.pack('<Q', 0x314e495753584e55)   # package/WindowHost.h: here no kernel says it


def host():
    OUT.mkdir(parents=True, exist_ok=True)
    run(['xcrun', 'clang', '-O1', '-g', '-c', ROOT / 'kits/AirNir/Library.c', '-o', OUT / 'Library.o'])
    run(['xcrun', 'clang++', *FLAGS, '-fobjc-arc', '-I', KIT, '-I', ROOT / 'kits/AirNir', KIT / 'QemuMetalHost.mm', OUT / 'Library.o',
         '-framework', 'Foundation', '-framework', 'Metal', '-framework', 'IOSurface', '-o', OUT / 'qemu-metal-host'])
    # The cameras' pictures (package/Camera); macOS shows the reason when it asks for permission to use the Mac's camera.
    information = OUT / 'camera-host-Info.plist'
    information.write_bytes(plistlib.dumps(dict(CFBundleIdentifier='tech.xvanturing.camera-host', CFBundleName='UniXNU QEMU Camera',
                                                NSCameraUsageDescription='The guest in QEMU sees the pictures of this camera.')))
    run(['xcrun', 'clang', '-fobjc-arc', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter', ROOT / 'kits/qemu/Camera/CameraHost.m',
         '-framework', 'AVFoundation', '-framework', 'CoreImage', '-framework', 'CoreMedia', '-framework', 'CoreVideo', '-framework', 'VideoToolbox',
         '-framework', 'QuartzCore', '-framework', 'CoreGraphics', '-framework', 'Foundation', f'-Wl,-sectcreate,__TEXT,__info_plist,{information}',
         '-o', OUT / 'qemu-camera-host'])
    # The encoder behind the guest's own (package/Video).
    run(['xcrun', 'clang', *VIDEO, ROOT / 'kits/qemu/Video/VideoHost.m', *VIDEO_FRAMEWORKS, '-o', OUT / 'qemu-video-host'])
    # The size of QEMU's window (package/QemuWindow), for run-qemu.py --display cocoa.
    run(['xcrun', 'clang', '-fobjc-arc', '-O2', '-Wall', '-Wextra', '-Werror', '-dynamiclib', ROOT / 'kits/qemu/QemuWindow/QemuWindow.m',
         '-framework', 'AppKit', '-framework', 'Metal', '-framework', 'QuartzCore', '-framework', 'AudioToolbox',
         '-framework', 'AVFoundation', '-framework', 'CoreMedia', '-framework', 'Hypervisor', '-o', OUT / 'qemu-window.dylib'])
    # Its sound (Speaker.h) against pauses as on a busy Mac; nothing is played.
    run(['xcrun', 'clang', '-O2', '-Wall', '-Wextra', '-Werror', ROOT / 'kits/qemu/QemuWindow/SpeakerCheck.c', '-o', OUT / 'speaker-check'])
    run([OUT / 'speaker-check'])
    return OUT / 'qemu-metal-host'


def instruments():
    OUT.mkdir(parents=True, exist_ok=True)
    includes = ['-I', METAL, '-I', METAL / 'bridge', '-I', KIT]
    run(['xcrun', 'clang++', *FLAGS, *includes, '-c', KIT / 'QemuMetalRemote.cpp', '-o', OUT / 'QemuMetalRemote-mac.o'])
    run(['xcrun', 'clang++', *FLAGS, '-fobjc-arc', *includes, METAL / 'NativeBridgeMetalFrontend.mm', KIT / 'QemuMetalCheck.mm',
         KIT / 'QemuMetalLibraries.mm', KIT / 'QemuMetalGaps.mm', OUT / 'QemuMetalRemote-mac.o', '-framework', 'Foundation', '-framework', 'Metal',
         '-framework', 'QuartzCore',
         '-framework', 'CoreGraphics', '-framework', 'CoreImage', '-framework', 'ImageIO', '-framework', 'IOSurface',
         '-o', OUT / 'qemu-metal-check'])
    return OUT / 'qemu-metal-check'


def check():
    server, instrument = host(), instruments()
    window = OUT / 'check-window.bin'
    with window.open('wb') as f:
        f.write(WINDOW_READY)
        f.truncate(2048 << 20)
    log = OUT / 'check-host.log'
    log.unlink(missing_ok=True)
    process = subprocess.Popen([str(server), '--window', str(window), '--log', str(log)])
    try:
        time.sleep(0.5)
        result = subprocess.run([str(instrument), str(OUT)], capture_output=True, text=True, timeout=300,
                                env=dict(os.environ, QEMU_METAL_WINDOW=str(window)))
    finally:
        process.terminate()
        process.wait()
        window.unlink(missing_ok=True)
    (OUT / 'qemu-metal-check.log').write_text(result.stdout + result.stderr)
    print('\n'.join(line for line in (result.stdout + result.stderr).splitlines()
                    if line.startswith(('PASS', 'FAIL', 'missing', 'frontend', '%')) or 'pixels differ' in line or 'native-metal' in line))
    print(f'pictures: {OUT / "check-mac.png"}, {OUT / "check-remote.png"}; host log: {log}')
    if result.returncode or 'PASS' not in result.stdout:
        sys.exit(f'the CARenderer check failed (exit {result.returncode}); see {OUT / "qemu-metal-check.log"}')


def check_video():
    # The guest's encoder plug-in on this Mac, whose VideoToolbox has the same interface, with the program that serves it.
    host()
    run(['xcrun', 'clang', *VIDEO, '-DVIDEO_CHECK', ROOT / 'kits/qemu/Video/VideoCheck.m', ROOT / 'kits/qemu/Video/VideoEncoder.m', *VIDEO_FRAMEWORKS,
         '-o', OUT / 'qemu-video-check'])
    window = OUT / 'check-video-window.bin'
    with window.open('wb') as f:
        f.write(WINDOW_READY)
        f.truncate(512 << 20)
    process = subprocess.Popen([str(OUT / 'qemu-video-host'), '--window', str(window)])
    try:
        time.sleep(0.5)
        result = subprocess.run([str(OUT / 'qemu-video-check'), str(window)], timeout=120)
    finally:
        process.terminate()
        process.wait()
        window.unlink(missing_ok=True)
    if result.returncode:
        sys.exit('the video encoder check failed')


IDENTIFIER = 'tech.xvanturing.QemuMetal'
BUNDLE = OUT / 'QemuMetal.bundle'
OS_IMAGE, APP_IMAGE = '044-76040-038.dmg', '044-75188-038.dmg'
SEED = ROOT / '.cache/firmware/owner-data/owner-data-1g.dbr'
ORIGINAL_TRUST = ROOT / 'build/original-static-system-trust/original-static-system.bundle'


def bundle():
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    ios = ['-target', 'arm64-apple-ios17.0', '-isysroot', sdk]
    includes = ['-I', METAL, '-I', METAL / 'bridge', '-I', KIT]
    shutil.rmtree(BUNDLE, ignore_errors=True)
    BUNDLE.mkdir(parents=True)
    run(['xcrun', 'clang++', *ios, *FLAGS, *includes, '-c', KIT / 'QemuMetalRemote.cpp', '-o', OUT / 'QemuMetalRemote-ios.o'])
    executable = BUNDLE / 'QemuMetal'
    run(['xcrun', 'clang++', *ios, *FLAGS, '-fobjc-arc', *includes, METAL / 'NativeBridgeMetalFrontend.mm', KIT / 'QemuMetalPlugin.mm',
         KIT / 'QemuMetalLibraries.mm', KIT / 'QemuMetalGaps.mm', OUT / 'QemuMetalRemote-ios.o', '-bundle', '-Wl,-dead_strip', '-lobjc', '-framework', 'Foundation', '-framework', 'Metal',
         '-framework', 'IOSurface', '-framework', 'CoreFoundation', '-o', executable])
    run(['strip', '-x', executable])
    (BUNDLE / 'Info.plist').write_bytes(plistlib.dumps(dict(
        CFBundleIdentifier=IDENTIFIER, CFBundleExecutable='QemuMetal', CFBundlePackageType='BNDL', CFBundleVersion='1',
        CFBundleShortVersionString='1', NSPrincipalClass='QemuMetalDevice', MinimumOSVersion='17.0'), fmt=plistlib.FMT_XML))
    # The kernel's code signing takes 4 KiB pages here (as sheng's plugin, build-adreno-metal-plugin.py).
    run(['codesign', '--force', '--sign', '-', '--pagesize', '4096', '--identifier', IDENTIFIER, BUNDLE])
    run(['codesign', '--verify', '--strict', BUNDLE])
    detail = subprocess.run(['codesign', '--display', '--verbose=4', BUNDLE], capture_output=True, text=True, check=True).stderr
    if not re.search(r'^Page size=4096$', detail, re.M):
        sys.exit('the signature must use 4 KiB pages')
    cdhash = re.search(r'^CDHash=([a-f0-9]{40})$', detail, re.M)[1]
    (OUT / 'trust.json').write_text(json.dumps(dict(cdhash=cdhash, bundle=BUNDLE.name), indent=2) + '\n')
    print('bundle', BUNDLE, 'CDHash', cdhash)
    return cdhash


@contextlib.contextmanager
def volume(name):
    # The APFS volume of a disk image of the IPSW (scripts/build-os-root.py extracts them), read-only. An image a guest is running from
    # is attached already and cannot be attached again: its volume is mounted from the device it has.
    image = ROOT / '.cache/firmware/target-volumes' / name
    images = plistlib.loads(subprocess.check_output(['hdiutil', 'info', '-plist']))['images']
    entities = next((i['system-entities'] for i in images if Path(i['image-path']).resolve() == image.resolve()), None)
    owned = entities is None
    if owned:
        entities = plistlib.loads(subprocess.check_output(['hdiutil', 'attach', '-readonly', '-nomount', '-noverify', '-noautofsck',
                                                           '-plist', str(image)]))['system-entities']
    slices = [e['dev-entry'] for e in entities if re.fullmatch(r'/dev/disk\d+s\d+', e['dev-entry']) and
              e.get('content-hint', '').startswith('41504653')]
    try:
        mounted = re.search(rf'^{re.escape(slices[-1])} on (.+) \(', subprocess.check_output(['mount'], text=True), re.M)
        if mounted:
            yield Path(mounted[1])
            return
        with tempfile.TemporaryDirectory(prefix='volume-') as mount:
            run(['mount_apfs', '-o', 'rdonly,nobrowse', slices[-1], mount])
            try:
                yield Path(mount)
            finally:
                run(['umount', mount])
    finally:
        if owned:
            subprocess.run(['hdiutil', 'detach', entities[0]['dev-entry']], check=True, stdout=subprocess.DEVNULL)


def overlays():
    # Copies made once from the unchanged images: (directory, its place below the Data volume's ngpu).
    wallpaper, app = OUT / 'wallpaper', OUT / 'app-cryptex'
    if not wallpaper.is_dir():
        with volume(OS_IMAGE) as mount:
            run([sys.executable, ROOT / 'scripts/make-wallpaper-overlay.py', mount, wallpaper])
    if not app.is_dir():
        if not (ROOT / '.cache/firmware/target-volumes' / APP_IMAGE).is_file():
            run([sys.executable, ROOT / 'scripts/extract-target-volume.py', 'Cryptex1,AppOS', '--ipsw', os.environ['UNIXNU_IPSW']])
        with volume(APP_IMAGE) as mount:
            work = OUT / 'app-cryptex.partial'
            shutil.rmtree(work, ignore_errors=True)
            work.mkdir()
            for top in ('System', 'usr'):
                shutil.copytree(mount / top, work / top, symlinks=True)
            work.rename(app)
    return [(wallpaper, 'wallpaper'), (app, 'preboot/Cryptexes/App')]


def app_trust_module():
    # The application cryptex's own trust cache: the version-2 module in its IM4P, byte for byte.
    with zipfile.ZipFile(os.environ['UNIXNU_IPSW']) as archive:
        data = archive.read(f'Firmware/{APP_IMAGE}.trustcache')
    for at in range(len(data) - 24):
        version, count = struct.unpack_from('<I', data, at)[0], struct.unpack_from('<I', data, at + 20)[0]
        if version == 2 and 0 < count < 4096 and at + 24 + 24 * count == len(data):
            return data[at:]
    sys.exit('No version-2 module in the application trust cache')


AGENT = OUT / 'guest-agent'
AGENT_PLACE = 'preboot/Cryptexes/App/usr/libexec/webbookmarksd'


def agent():
    # The development helper (package/GuestAgent), idle unless run-qemu.py --agent answers it. It starts in the place of a daemon of the
    # application cryptex and hands over to it (GuestAgent.m).
    shutil.rmtree(AGENT, ignore_errors=True)
    AGENT.mkdir(parents=True)
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    executable = AGENT / 'guestagent'
    run(['xcrun', 'clang', '-target', 'arm64-apple-ios17.0', '-isysroot', sdk, '-fobjc-arc', '-O1', '-Wall', '-Wextra', '-Werror',
         '-Wno-unused-parameter', ROOT / 'kits/qemu/GuestAgent/GuestAgent.m', '-framework', 'IOKit', '-framework', 'CoreFoundation', '-framework', 'Foundation',
         '-framework', 'CoreMedia', '-framework', 'CoreVideo', '-framework', 'VideoToolbox', '-framework', 'CoreLocation', '-o', executable])
    entitlements = AGENT / 'entitlements.plist'
    entitlements.write_bytes(plistlib.dumps({
        'platform-application': True, 'com.apple.private.security.storage.AppDataContainers': True,
        'com.apple.private.security.storage.AppBundles': True, 'com.apple.private.security.no-container': True, 'com.apple.private.security.no-sandbox': True,
        'com.apple.private.logging.admin': True, 'com.apple.private.logging.diagnostic': True, 'com.apple.private.logging.stream': True,
        'com.apple.private.coreservices.canmaplsdatabase': True, 'com.apple.lsapplicationworkspace.rebuildappdatabases': True,
        'com.apple.private.mobileinstall.allowedSPI': ['InstallForLaunchServices', 'Install', 'UninstallForLaunchServices', 'Uninstall'],
        'com.apple.locationd.simulation': True, 'com.apple.locationd.authorizeapplications': True,
        'com.apple.springboard.launchapplications': True, 'com.apple.frontboard.launchapplications': True}))
    run(['codesign', '--force', '--sign', '-', '--pagesize', '4096', '--identifier', 'org.unixnu.guestagent', '--entitlements', entitlements, executable])
    detail = subprocess.run(['codesign', '--display', '--verbose=4', executable], capture_output=True, text=True, check=True).stderr
    return re.search(r'^CDHash=([a-f0-9]{40})$', detail, re.M)[1]


LIBEXEC = OUT / 'libexec'


def camera():
    # The camera service (package/Camera), shown over /usr/libexec in the place of continuitycaptured. CoreMediaIO takes the extension's
    # identity from its Info.plist, which a program without a bundle carries in a section.
    shutil.rmtree(LIBEXEC, ignore_errors=True)
    LIBEXEC.mkdir(parents=True)
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    information, entitlements, executable = OUT / 'camera-Info.plist', OUT / 'camera-entitlements.plist', LIBEXEC / 'continuitycaptured'
    information.write_bytes(plistlib.dumps(dict(
        CFBundleIdentifier='tech.xvanturing.camera', CFBundleExecutable='continuitycaptured', CFBundleName='Camera', CFBundleVersion='1',
        CFBundleShortVersionString='1.0', CFBundlePackageType='SYSX', CFBundleInfoDictionaryVersion='6.0',
        CMIOExtension={'CMIOExtensionMachServiceName': 'tech.xvanturing.camera'})))
    # The iPhone SDK links the framework but has none of its headers; the interface is that of the Mac's, whose headers
    # say that iOS has it not.
    include = OUT / 'camera-include/CoreMediaIO'
    shutil.rmtree(include, ignore_errors=True)
    include.mkdir(parents=True)
    mac = Path(subprocess.check_output(['xcrun', '--sdk', 'macosx', '--show-sdk-path'], text=True).strip())
    for header in (mac / 'System/Library/Frameworks/CoreMediaIO.framework/Headers').glob('CMIOExtension*.h'):
        (include / header.name).write_text(re.sub(r'\bAPI_(UN)?AVAILABLE(_BEGIN|_END)?\b(\((?:[^()]|\([^()]*\))*\))?', '', header.read_text()))
    run(['xcrun', 'clang', '-target', 'arm64-apple-ios17.0', '-isysroot', sdk, '-I', include.parent, '-fobjc-arc', '-O2', '-Wall', '-Wextra', '-Werror',
         '-Wno-unused-parameter', ROOT / 'kits/qemu/Camera/Camera.m', '-framework', 'CoreMediaIO', '-framework', 'CoreMedia',
         '-framework', 'CoreVideo', '-framework', 'CoreFoundation', '-framework', 'IOKit', '-framework', 'Accelerate', '-framework', 'Foundation',
         f'-Wl,-sectcreate,__TEXT,__info_plist,{information}', '-o', executable])
    entitlements.write_bytes(plistlib.dumps({'platform-application': True, 'com.apple.private.security.no-container': True,
                                             'com.apple.private.security.no-sandbox': True, 'com.apple.private.memorystatus': True}))
    run(['codesign', '--force', '--sign', '-', '--pagesize', '4096', '--identifier', 'tech.xvanturing.camera', '--entitlements', entitlements, executable])
    detail = subprocess.run(['codesign', '--display', '--verbose=4', executable], capture_output=True, text=True, check=True).stderr
    return re.search(r'^CDHash=([a-f0-9]{40})$', detail, re.M)[1]


MEDIACAPTURE = OUT / 'mediacapture'


def camera_plugin():
    # package/Camera/CameraPlugin.m, shown in /System/Library/MediaCapture.
    shutil.rmtree(MEDIACAPTURE, ignore_errors=True)
    MEDIACAPTURE.mkdir(parents=True)
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    library = MEDIACAPTURE / 'H16ISP.mediacapture'
    run(['xcrun', 'clang', '-target', 'arm64-apple-ios17.0', '-isysroot', sdk, '-dynamiclib', '-fobjc-arc', '-O1', '-Wall', '-Wextra', '-Werror',
         '-Wno-unused-parameter', '-fvisibility=hidden', '-install_name', '/System/Library/MediaCapture/H16ISP.mediacapture',
         ROOT / 'kits/qemu/Camera/CameraPlugin.m', '-framework', 'Foundation', '-framework', 'CoreFoundation', '-o', library])
    run(['codesign', '--force', '--sign', '-', '--pagesize', '4096', '--identifier', 'tech.xvanturing.camera.plugin', library])
    detail = subprocess.run(['codesign', '--display', '--verbose=4', library], capture_output=True, text=True, check=True).stderr
    return re.search(r'^CDHash=([a-f0-9]{40})$', detail, re.M)[1]


VIDEOENCODERS = OUT / 'videoencoders'


def video_encoder():
    # package/Video/VideoEncoder.m, shown in /System/Library/VideoEncoders under the one name of VideoToolbox's list that the system leaves free.
    shutil.rmtree(VIDEOENCODERS, ignore_errors=True)
    VIDEOENCODERS.mkdir(parents=True)
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    library = VIDEOENCODERS / 'ExampleIPB.videoencoder'
    run(['xcrun', 'clang', '-target', 'arm64-apple-ios17.4', '-isysroot', sdk, '-dynamiclib', *VIDEO, '-fvisibility=hidden',
         '-install_name', '/System/Library/VideoEncoders/ExampleIPB.videoencoder', ROOT / 'kits/qemu/Video/VideoEncoder.m', *VIDEO_FRAMEWORKS, '-o', library])
    run(['codesign', '--force', '--sign', '-', '--pagesize', '4096', '--identifier', 'tech.xvanturing.videoencoder', library])
    detail = subprocess.run(['codesign', '--display', '--verbose=4', library], capture_output=True, text=True, check=True).stderr
    return re.search(r'^CDHash=([a-f0-9]{40})$', detail, re.M)[1]


# package/Camera/Camera.m, in this order: from the smallest size, as mediaserverd sorts them. The camera has each in video range ('420v') and
# in full range ('420f'), the table only the first: mediaserverd adds the second to it itself, with the first one's number, which
# package/Camera/CameraPlugin.m puts right.
CAMERA_FORMATS = [(640, 480), (1280, 720), (1440, 1080), (1920, 1080)]


def camera_sources():
    # mediaserverd's table of cameras, the preference CaptureSourceInfo of com.apple.cameracapture.volatile. It makes one itself for the
    # camera hardware it finds and lists a camera extension's as external ones, which Camera and most applications leave alone. This one
    # has the extension's two as the iPad's back and front wide-angle camera: the keys and values are those it makes for them itself, but
    # for the kind (DeviceType 2, not 15), the position and the names. It takes the table for its own while the OS build and the model
    # fit. H264Settings are those of this model (CMCapture.framework/J120/AVCaptureSession.plist): the most a film may have, without which it has
    # no size and no pictures.
    presets = {
        (640, 480): ['AVCaptureSessionPreset640x480'], (1280, 720): ['AVCaptureSessionPresetiFrame1280x720', 'AVCaptureSessionPreset1280x720'],
        (1920, 1080): ['AVCaptureSessionPreset1920x1080', 'AVCaptureSessionPresetHigh'], (1440, 1080): ['AVCaptureSessionPresetPhoto']}
    formats = []
    for index, (width, height) in enumerate(CAMERA_FORMATS):
        names, code = presets[width, height], int.from_bytes(b'420v', 'big')
        formats.append({
            'Index': 2 * index, 'Name': f'{width}x{height}_30', 'Width': width, 'Height': height, 'SensorWidth': width, 'SensorHeight': height,
            'PixelFormatType': code, 'NativeFormatCodecType': code, 'VideoMinFrameRate': 1, 'VideoMaxFrameRate': 30,
            'CaptureStillsFromVideoStream': True, 'MultiCamSupported': True, 'AVCaptureSessionPresets': names,
            'VideoDefaultMinFrameRatesForPresets': {n: 15 if n.endswith('Photo') else 24 for n in names},
            'VideoDefaultMaxFrameRatesForPresets': {n: 30 for n in names}})
        if (width, height) == (1920, 1080):
            formats[-1]['DefaultActiveFormat'] = True
    sources = []
    for place, (name, device) in enumerate([('Back Camera', '7D2C6B0A-5C1E-4C0B-9B53-51454D550001'), ('Front Camera', '7D2C6B0A-5C1E-4C0B-9B53-51454D550002')]):
        identifier = f'com.apple.avfoundation.avcapturedevice.built-in_video:{place}'
        sources.append({'MediaType': 'vide', 'Formats': formats, 'Attributes': {
            'CaptureDeviceID': device, 'UniqueID': identifier, 'ModelID': identifier, 'Manufacturer': 'Apple Inc.', 'LocalizedName': name,
            'NonLocalizedName': name, 'DeviceType': 2, 'SourceType': 1, 'Position': place + 1, 'HEVC': False, 'PrefersHEVC': False, 'HEIF': False, 'Exposure': 0,
            'Focus': 0, 'ManualFocus': 0, 'WhiteBalance': 0, 'DefaultWhiteBalanceGains': struct.pack('<3f', 1, 1, 1), 'Flash': False}})
    # The microphone, as mediaserverd makes its entry from this model's AVCaptureSession.plist: without it films have no sound.
    microphone = 'com.apple.avfoundation.avcapturedevice.built-in_audio:0'
    usual = {'PreferredSampleRate': 44100, 'BitRatePerChannelForPreferredSampleRate': 96000, 'VBRCodecQualityForPreferredSampleRate': 91,
             'BitRateStrategyForPreferredSampleRate': 'AVAudioBitRateStrategy_Variable'}
    small = {'RequiredNumChannels': 1, 'RequiredSampleRate': 22050, 'RequiredBitRatePerChannel': 24000}
    sources.append({'MediaType': 'soun', 'Attributes': {
        'UniqueID': microphone, 'ModelID': microphone, 'NonLocalizedName': 'Microphone', 'LocalizedName': 'iPad Microphone', 'Manufacturer': 'Apple Inc.',
        'DeviceType': 1, 'SourceType': 2, 'PrefersDecoupledIO': True, 'AudioSettingsForPresetsMap': {
            **{'AVCaptureSessionPreset' + name: usual for name in ('High', 'High60', 'Medium', 'Photo', 'Photo2592x1936', 'InputPriority', 'VoicemailGreeting', '640x480',
                                                                   '1280x720', '1920x1080', '3840x2160', 'iFrame960x540', 'iFrame1280x720')},
            **{'AVCaptureSessionPreset' + name: {**usual, **small} for name in ('Low', '352x288')}}}})
    return {'VolatileDomainMigrationCompleted': True, 'CaptureSourceInfo': {
        'Version': 197, 'BuildVersion': '21H461', 'DeviceModel': 'J120', 'ExperimentsEnabled': False, 'Sources': sources,
        'H264Settings': {'Video': {'MaxWidth': 4096, 'MaxHeight': 4096}, 'Photo': {'MaxWidth': 4096, 'MaxHeight': 4096},
                         'MinMacroblocksForHighProfileUpTo30fps': 3600, 'MinMacroblocksForHighProfileAbove30fps': 1201,
                         'UsesQuantizationScalingMatrix_H264_Steep_16_48': True},
        'CommonSettings': {'HEVCPreferred': False, 'wideColorSupported': True}}}


APPLICATIONS = OUT / 'applications'


def applications():
    # This board's own applications (package/PencilTest, package/CameraTest), for /Applications in the guest: Info.plist, the strings of each language, the
    # executable and an ad-hoc signature, which the owner trust cache then makes good.
    shutil.rmtree(APPLICATIONS, ignore_errors=True)
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    hashes = []
    for name, identifier, frameworks in [('PencilTest', 'tech.xvanturing.penciltest', []),
                                         ('CameraTest', 'tech.xvanturing.cameratest', ['AVFoundation', 'CoreMedia', 'CoreVideo', 'QuartzCore'])]:
        source, bundle_path = ROOT / 'kits/qemu' / name, APPLICATIONS / f'{name}.app'
        bundle_path.mkdir(parents=True)
        run(['xcrun', 'clang', '-target', 'arm64-apple-ios17.0', '-isysroot', sdk, '-fobjc-arc', '-O1', '-Wall', '-Wextra', '-Werror',
             '-Wno-unused-parameter', source / f'{name}.m', '-framework', 'UIKit', '-framework', 'CoreGraphics', '-framework', 'Foundation',
             *(x for framework in frameworks for x in ('-framework', framework)),
             '-o', bundle_path / name])
        for language in source.glob('*.lproj'):
            shutil.copytree(language, bundle_path / language.name)
        (bundle_path / 'Info.plist').write_bytes(plistlib.dumps(dict(
            CFBundleIdentifier=identifier, CFBundleExecutable=name, CFBundleName=name, CFBundlePackageType='APPL', CFBundleVersion='1',
            CFBundleShortVersionString='1.0', CFBundleDevelopmentRegion='en', CFBundleLocalizations=['en', 'zh-Hans'],
            CFBundleInfoDictionaryVersion='6.0', CFBundleSupportedPlatforms=['iPhoneOS'], DTPlatformName='iphoneos', LSRequiresIPhoneOS=True,
            MinimumOSVersion='17.0', UIDeviceFamily=[2], UILaunchScreen={}, UIRequiresFullScreen=True, UIStatusBarHidden=True,
            UISupportedInterfaceOrientations=['UIInterfaceOrientationPortrait', 'UIInterfaceOrientationPortraitUpsideDown',
                                              'UIInterfaceOrientationLandscapeLeft', 'UIInterfaceOrientationLandscapeRight']),
            fmt=plistlib.FMT_BINARY))
        entitlements = OUT / f'{name}-entitlements.plist'
        entitlements.write_bytes(plistlib.dumps({'application-identifier': identifier, 'platform-application': True,
                                                 # What an application's own sandbox would allow it.
                                                 'com.apple.security.iokit-user-client-class': ['IOSurfaceRootUserClient', 'AGXDeviceUserClient'],
                                                 'com.apple.private.security.no-container': True, 'com.apple.private.security.no-sandbox': True}))
        run(['codesign', '--force', '--sign', '-', '--pagesize', '4096', '--entitlements', entitlements, bundle_path])
        detail = subprocess.run(['codesign', '--display', '--verbose=4', bundle_path], capture_output=True, text=True, check=True).stderr
        hashes.append(re.search(r'^CDHash=([a-f0-9]{40})$', detail, re.M)[1])
    return hashes


def trust(*cdhashes):
    # The owner module of make-owner-trust-bundle.py with the CDHashes of this board's binaries, then the original modules byte for byte: the OS volume's,
    # SystemOS's and the application cryptex's.
    original = ORIGINAL_TRUST.read_bytes()
    if hashlib.sha256(original).hexdigest() != '7416ca4f8377146626bb284e2133c76bee6cb4e3ee0af5d648b186235a7323a7':
        sys.exit(f'{ORIGINAL_TRUST} is not the original static/System trust bundle')
    offsets = struct.unpack_from('<2I', original, 4)
    originals = [original[offsets[0]:offsets[1]], original[offsets[1]:]]
    hashes = sorted(bytes.fromhex(h) for h in cdhashes)
    identifier = uuid.uuid5(uuid.NAMESPACE_URL, IDENTIFIER + ':' + ''.join(h.hex() for h in hashes))
    own = struct.pack('<I16sI', 2, identifier.bytes, len(hashes)) + b''.join(h + bytes([2, 0, 0, 0]) for h in hashes)
    modules = [own, *originals, app_trust_module()]
    starts, cursor = [], 4 + 4 * len(modules)
    for module in modules:
        starts.append(cursor)
        cursor += len(module)
    out = OUT / 'owner-trust.bundle'
    out.write_bytes(struct.pack(f'<{1 + len(modules)}I', len(modules), *starts) + b''.join(modules))
    print('owner trust cache', out, hashlib.sha256(out.read_bytes()).hexdigest())
    return out


DATA_GIB = 16


def seed():
    sys.path.insert(0, str(ROOT / 'drivers/DarwinBoot/Test'))
    import packed_ramdisk
    output = OUT / 'owner-data-metal.dbr'
    output.unlink(missing_ok=True)
    extra = overlays()
    logical, extents = packed_ramdisk.regions(SEED.read_bytes())
    with tempfile.TemporaryDirectory(prefix='metal-seed-', dir=OUT) as work:
        raw = Path(work) / 'seed.raw'
        with raw.open('wb') as f:
            f.truncate(logical)
            for offset, data in extents:
                f.seek(offset)
                f.write(data)
        mount = Path(work) / 'mount'
        mount.mkdir()
        attached = plistlib.loads(subprocess.check_output(['hdiutil', 'attach', '-imagekey', 'diskimage-class=CRawDiskImage', '-nobrowse',
                                                           '-owners', 'off', '-mountpoint', str(mount), '-plist', str(raw)]))
        try:
            if not (mount / 'mobile').is_dir():
                sys.exit('The Data seed has no /mobile')
            target = mount / 'ngpu/addons' / BUNDLE.name
            shutil.rmtree(target, ignore_errors=True)
            target.parent.mkdir(parents=True, exist_ok=True)
            for directory in (mount / 'ngpu', mount / 'ngpu/addons'):
                os.chmod(directory, 0o755)
            shutil.copytree(BUNDLE, target, symlinks=False)
            for path in [target, *target.rglob('*')]:
                os.chmod(path, 0o755 if path.is_dir() or path.name == 'QemuMetal' else 0o644)
            for source, place in [*extra, (APPLICATIONS, 'applications'), (LIBEXEC, 'libexec'),
                                  (MEDIACAPTURE, 'mediacapture'), (VIDEOENCODERS, 'videoencoders')]:
                target = mount / 'ngpu' / place
                shutil.rmtree(target, ignore_errors=True)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(source, target, symlinks=True)
                for path in [target, *target.rglob('*')]:
                    if not path.is_symlink():
                        os.chmod(path, 0o755 if path.is_dir() or os.access(path, os.X_OK) else 0o644)
            # AppleAuthStore: the injected library shows over /usr/lib (zzyj), the Anisette daemon over /usr/libexec (applications-union=1). launchd starts
            # only its signed cache's jobs, so the daemons take the place of unused existing ones: /usr/libexec/misd (com.apple.MobileInternetSharing) and
            # /usr/libexec/studentd (com.apple.studentd, mobile, started at boot, with network access).
            auth = ROOT / 'build/apple-auth'
            for source, place in [(auth / 'lib/libunixnu_apple_auth_store.dylib', 'usrlib/libunixnu_apple_auth_store.dylib'),
                                  (auth / 'libexec/unixnu-anisetted', 'libexec/unixnu-anisetted'),
                                  (auth / 'libexec/unixnu-anisetted', 'libexec/misd'),
                                  (auth / 'libexec/unixnu-sapd', 'libexec/studentd')]:
                target = mount / 'ngpu' / place
                target.parent.mkdir(parents=True, exist_ok=True)
                os.chmod(target.parent, 0o755)
                os.chmod(target.parent.parent, 0o755)
                shutil.copyfile(source, target)
                os.chmod(target, 0o755 if os.access(source, os.X_OK) else 0o644)
            engines = mount / 'ngpu/libexec/unixnu-fp-engines'
            shutil.copytree(auth / 'libexec/unixnu-fp-engines', engines)
            for path in [engines, *engines.rglob('*')]:
                os.chmod(path, 0o755 if path.is_dir() else 0o644)
            shutil.copyfile(TOOL, mount / 'ngpu/libexec/guesttool')
            os.chmod(mount / 'ngpu/libexec/guesttool', 0o755)
            place = mount / 'ngpu' / AGENT_PLACE
            place.rename(place.with_name(place.name + '.original'))
            shutil.copyfile(AGENT / 'guestagent', place)
            os.chmod(place, 0o755)
            # The log's <private> fields in full, for the helper.
            logging = mount / 'preferences/Logging'
            logging.mkdir(parents=True, exist_ok=True)
            (logging / 'com.apple.system.logging.plist').write_bytes(plistlib.dumps({'Enable-Private-Data': True}))
            # UNIXNU_QEMU_DEBUG_LOG: subsystems, separated by commas, whose debug messages guest-agent.py log --debug then shows.
            for subsystem in filter(None, os.environ.get('UNIXNU_QEMU_DEBUG_LOG', '').split(',')):
                (logging / 'Subsystems').mkdir(exist_ok=True)
                (logging / f'Subsystems/{subsystem}.plist').write_bytes(
                    plistlib.dumps({'DEFAULT-OPTIONS': {'Level': {'Enable': 'Debug', 'Persist': 'Debug'}}}))
            # The table of cameras, and Settings > Camera > Formats > Most Compatible (JPEG and H.264). SpringBoard hides the applications in
            # /Applications that are not of the system, as those of install-app.py, unless told to show them.
            for domain, values in (('com.apple.cameracapture.volatile', camera_sources()),
                                   ('com.apple.springboard', {'SBShowNonDefaultSystemApps': True}),
                                   ('com.apple.camera', {'CAMUserPreferenceCaptureEncodingBehavior': 1,
                                                         'CAMUserPreferenceDidPerformSpatialOverCaptureHighEfficiencyUpgrade': True})):
                preference = mount / f'mobile/Library/Preferences/{domain}.plist'
                preference.parent.mkdir(parents=True, exist_ok=True)
                if preference.exists():         # SpringBoard's, of build-os-root.py
                    values = {**plistlib.loads(preference.read_bytes()), **values}
                preference.write_bytes(plistlib.dumps(values, fmt=plistlib.FMT_BINARY))
                os.chmod(preference, 0o644)
            # The jobs that launchd does not start. FairPlay's daemon stays on: its kernel extension is there (board.toml).
            jobs = mount / 'db/com.apple.xpc.launchd/disabled.plist'
            jobs.parent.mkdir(parents=True, exist_ok=True)
            # launchd makes this list itself at its first start (the other three entries), over any there is, unless the marker is there.
            jobs.write_bytes(plistlib.dumps({'com.apple.bootpd': True, 'com.apple.dhcp6d': True, 'com.apple.ftp-proxy-embedded': False,
                                             'com.apple.fairplayd.A2': False}))
            jobs.with_name('disabled.migrated').touch()
            for file in (jobs, jobs.with_name('disabled.migrated')):
                os.chmod(file, 0o644)
            for directory in (mount / 'ngpu/preboot', mount / 'ngpu/preboot/Cryptexes'):
                os.chmod(directory, 0o755)
            # The render server picks a 10-bit "deep" and a compressed framebuffer unless told not to, and reads that when it starts,
            # before the plugin runs: the preferences of its user (mobile) and root, its own domain and the global one, as on sheng.
            for home, name in [(h, n) for h in ('mobile', 'root') for n in ('backboardd.plist', '.GlobalPreferences.plist')]:
                directory = mount / home / 'Library/Preferences'
                directory.mkdir(parents=True, exist_ok=True)
                file = directory / name
                values = plistlib.loads(file.read_bytes()) if file.exists() else {}
                values.update(CAEnableDeepFramebuffer=False, CAEnableFramebufferCompression=False, CAEnableIOSurfaceCompression=False)
                file.write_bytes(plistlib.dumps(values, fmt=plistlib.FMT_BINARY))
                os.chmod(file, 0o644)
        finally:
            subprocess.run(['hdiutil', 'detach', attached['system-entities'][0]['dev-entry']], check=True)
        small = Path(work) / 'seed.dbr'
        run([sys.executable, ROOT / 'drivers/DarwinBoot/Test/packed_ramdisk.py', raw, small])
        # 16 GiB: above 2 GiB the volume keeps what changes in a file on the Mac, not in memory (package/DataStore.cpp). The seed holds the
        # pages that are not empty only, so it is no larger than before.
        subprocess.run([sys.executable, str(ROOT / 'scripts/seed-data-grow.py'), '--gib', str(DATA_GIB), str(small), str(output)], check=True,
                       stdout=subprocess.DEVNULL)
    print('Data seed', output)
    return output


def apple_auth():
    # The AppleAuthStore compatibility layer (scripts/build-apple-auth-store.py): the injected library and the Anisette daemon show
    # over /usr/libexec, the daemon's plist over /System/Library/LaunchDaemons as com.apple.bluetoothd (launchd starts only its cache).
    out = ROOT / 'build/apple-auth'
    run([sys.executable, ROOT / 'scripts/build-apple-auth-store.py', '--output', out])
    return json.loads((out / 'report.json').read_text())


TOOL = OUT / 'guesttool'


def guest_tool():
    # scripts/guest-agent.py exec: an HTTP GET over TCP, kill by name, list processes, spawn a detached program.
    OUT.mkdir(parents=True, exist_ok=True)
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    run(['xcrun', 'clang', '-target', 'arm64-apple-ios17.0', '-isysroot', sdk, '-fobjc-arc', '-O1', '-Wall', '-Wextra', '-Werror',
         '-Wno-unused-parameter', ROOT / 'kits/qemu/GuestTool/GuestTool.m', '-framework', 'Foundation', '-o', TOOL])
    run(['codesign', '--force', '--sign', '-', '--pagesize', '4096', '--identifier', 'tech.xvanturing.guesttool', TOOL])
    detail = subprocess.run(['codesign', '--display', '--verbose=4', TOOL], capture_output=True, text=True, check=True).stderr
    return re.search(r'^CDHash=([a-f0-9]{40})$', detail, re.M)[1]


def guest():
    OUT.mkdir(parents=True, exist_ok=True)
    auth = apple_auth()
    trust(bundle(), agent(), camera(), camera_plugin(), video_encoder(), *applications(), guest_tool(), *auth['cdhashes'].values())
    seed()


if __name__ == '__main__':
    action = sys.argv[1] if len(sys.argv) > 1 else 'check'
    {'host': host, 'instruments': instruments, 'check': check, 'check-video': check_video, 'guest': guest}[action]()
