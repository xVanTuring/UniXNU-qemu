# UniXNU-qemu

> **Work in progress.** iPadOS 17 runs on four CPUs and draws on the Mac's GPU, with an Apple Pencil, a keyboard, cameras and a network; see [State](#state) for what works and what does not yet.

Device repository for the QEMU AArch64 `virt` machine, laid out like [UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng). QEMU stands in for a tablet: the kernel, DarwinBoot and UniXNU are the same as on the boards, so they can be brought up here before a device is at hand. The kernel configuration is kept the same as `pipa_defconfig` of [UniXNU-pipa](https://github.com/xVanTuring/UniXNU-pipa).

What QEMU replaces:

| On a tablet | Here |
| --- | --- |
| Mu-Silicium firmware with DarwinBoot inside | QEMU's EDK II AArch64 firmware; the payload loads DarwinBoot as a driver |
| Payload volume in the boot image ramdisk | The payload volume's files on a read-only FAT drive |
| Board device tree (`make-<board>-adt.py`) | `make-qemu-adt.py`, around UniXNU's `scripts/qemu-entry/make-dt.py` |
| Board GIC, timer, panel | QEMU GICv3, the architected timer at 62.5 MHz, ramfb |

What QEMU does not cover: the stock bootloader, the board firmware, UFS, the panel, and the drivers of a tablet's own GPU, touch controller, pen and cameras.

What is done, what is not and what comes next is in [PROGRESS.md](PROGRESS.md) (in Chinese).

## Files

| File | Contents |
| --- | --- |
| `board.toml` | Board, IPSW, kernel, payload and ADT settings |
| `configs/qemu_defconfig` | Kernel configuration up to the root mount, and the mockfs test root |
| `configs/qemu_root_defconfig` | `qemu_defconfig` plus the verified VirtIO block driver, the owner root chain, the SystemOS union mount, the Data mount and the frame buffer display: the original iPadOS userland |
| `feeds.toml` | IOStorageFamily ([UniXNU#7](https://github.com/UniXNU/UniXNU/issues/7)) and dyld 1165.3 (for `audit-target-display-query.py`), which UniXNU's feeds do not list |
| `scripts/make-qemu-adt.py` | Device tree: `make-dt.py` (GICv3, NVRAM proxy, memory window, SHA2-384, platform-only AMFI, root matching, the VirtIO MMIO windows of QEMU's own device tree, `vmm-present`) plus the platform seed and the iPad7,1 identity of the board trees; the UFS test nodes of `make-dt.py` are removed |
| `scripts/build-darwinboot-efi.py` | DarwinBoot as a standalone driver image |
| `scripts/run-qemu.py` | Stage the ESP, boot, keep the serial log and take screenshots; `--native-user` boots UniXNU's static test process from mockfs, `--os-root` attaches the OS and SystemOS images and adds the VirtIO tablet and keyboard, `--accel hvf` runs on this Mac's CPU, `--screen` sets the screen size (default 2732x2048, two pixels to a point, `--scale`), `--smp N` sets the CPUs (4 for `--os-root` under HVF), `--shared-window MIB` adds memory shared with this Mac, `--metal` gives the guest the Mac's GPU (`--metal-clients`, `--metal-verbose`), `--net` a network card, `--camera` pictures for its cameras, `--agent` a way to talk to its helper, `--no-keyboard` takes the hardware keyboard away |
| `package/QemuWindow` | Loaded into QEMU with `--display cocoa`: fits the window to this Mac's screen until the user resizes it, draws each whole new frame of the guest with this Mac's GPU, turns the trackpad's gestures into fingers, plays the guest's sound (`Speaker.h`), and gives the threads of the guest's CPUs the priority of what the user is doing |
| `package/SharedWindow.cpp`, `scripts/guest-ram.py` | The memory window of `--shared-window`: guest physical memory after the 6 GiB, which QEMU maps from `RUN_DIR/shared.bin` and the kernel does not manage. The kernel finds it through the fw_cfg item `opt/org.unixnu/shared-window`, maps it write-back cacheable and answers a mailbox at its start every 1 ms; `guest-ram.py` checks both directions and times the round trip. The first step of a Metal device whose work runs on this Mac |
| `package/QemuMetal`, `scripts/build-qemu-metal.py` | A Metal device whose work runs on this Mac's GPU (see [Metal](#metal)): `QemuMetalRemote.cpp` implements the Metal frontend's bridge ABI over the window under UniXNU's frontend, `QemuMetalHost.mm` (`qemu-metal-host`) executes it with this Mac's Metal, `QemuMetalAccelerator.cpp` and `QemuMetalPublish.cpp` publish the accelerator and the per-process grants in the kernel, `QemuMetalPlugin.mm` is the plugin bundle the original discovery loads, `QemuMetalLibraries.mm` and `QemuMetalGaps.mm` add what the frontend lacks and log a crash of a process with a device, `QemuMetalCheck.mm` compares this Mac's CARenderer on the device with the Mac's own |
| `scripts/qemu-input.py` | Taps, swipes, Home, keys, typed text and screenshots in a running `run-qemu.py` guest through its QMP socket (the VirtIO tablet and keyboard) |
| `package/HidDevices.cpp`, `scripts/qemu-pencil.py`, `scripts/check-pencil.py`, `package/PencilTest` | The Apple Pencil and the hardware keyboard (see [Pencil and keyboard](#pencil-and-keyboard)): two HID devices under the original IOHIDEventDriver, a tool that draws strokes with force, altitude and azimuth, an application that logs what UIKit gives it, and the check that compares the two |
| `package/Camera`, `scripts/qemu-camera.py`, `package/CameraTest` | The cameras (see [Cameras](#cameras)): the camera extension in the guest, `CameraPlugin.m` which makes its two cameras the iPad's own, the program that supplies the pictures on this Mac, and a test application |
| `package/Video` | The video encoder (see [Video](#video)): the plug-in for iPadOS's VideoToolbox, the program that encodes on this Mac, and a check of both together (`build-qemu-metal.py check-video`) |
| `package/VirtioNet.cpp`, `scripts/guest-page.py` | The network card (see [Network](#network)) as en0, and the page that answers on the closed network: what WebKit draws, transfer speed, `/layers`, `/cores` |
| `scripts/install-app.py` | Installs applications into the running guest (see [Applications from the Mac](#applications-from-the-mac)) |
| `package/Battery.cpp`, `scripts/qemu-battery.py` | A battery, full and plugged in; the script sets another level (`qemu-battery.py 15 --unplugged`), to try applications with little left |
| `scripts/qemu-location.py` | Where the iPad is, or a route it takes (see [Location](#location)) |
| `package/Clock.cpp` | The time of day at the start, from QEMU's real-time clock |
| `scripts/qemu_run.py` | How the tools find the running guest, from this repository as well as from the build tree |
| `package/Sound.cpp`, `scripts/qemu-sound.py` | The speaker and the microphone, of UniXNU's NativeIOA2Audio; the script records what iPadOS plays to a file, and plays a file to its microphone |
| `package/DataStore.cpp` | Where the Data volume keeps its changes: a writable VirtIO disk, a file on the Mac, as the store of UniXNU's RamBlock |
| `package/GuestAgent`, `scripts/guest-agent.py` | A development helper in the guest, reached over the closed network (`--agent`): the system's log, files, preferences, crash reports, applications, device capabilities |
| `package/QemuRamfbPkg`, `scripts/build-qemu-ramfb-efi.py` | A UEFI driver that `run-qemu.py` loads before DarwinBoot: it switches ramfb to the size of the fw_cfg item `opt/org.unixnu/ramfb-size` and makes it the only mode of every GOP instance, so UniXNU, DarwinBoot and the kernel use it. The firmware's ramfb driver offers 640x480, 800x600 and 1024x768 only |
| `scripts/qemu-ps.py` | The guest's processes (PID, state, name) of a running `run-qemu.py`, read from the kernel's `allproc` through the QEMU monitor; `--value` reads kernel globals such as the display's counters, `--log` saves the kernel log |
| `scripts/qemu_esp.py` | The ESP of a QEMU observation with UniXNU's `gdb-stop.py`: the payload with the kernel step's kernel and extra arguments |
| `scripts/build-display-abi.py` | The inputs of UniXNU's `audit-mobile-graphics-legacy.py`: this board's kernel as the candidate and the original `IOMobileFramebufferLegacy` observed in QEMU |
| `scripts/build-native-legacy-display.py`, `package/LegacyDisplayProbe.cpp`, `package/KeyStoreProbe.cpp`, `package/HidInputProbe.cpp` | The display archive: UniXNU-sheng's builder and probes reduced to NativeLegacyDisplay, its probe, NativeGOPPresenter, the AppleKeyStore stand-in (sheng's `KeyStoreProbe.cpp`, unchanged, and AppleKeyStoreState) and the HID device (sheng's `HidInputProbe.cpp`, unchanged, and ShengHidInput), without sheng's touch panel, CPU frequency, GPU power, log and reset objects |
| `package/VirtioInput.cpp`, `package/TouchState.cpp` | QEMU's VirtIO tablet and keyboard as the touch screen, the Home button, the pencil (Option held) and the keyboard; the finger set NativeHidInput reports |
| `scripts/live-input.py` | Home, touches and screenshots through UniXNU's live HID mailbox under `gdb-stop.py`, without the VirtIO devices |
| `scripts/trace-render.py` | Stops at sites of QuartzCore's render path in backboardd (UniXNU's `prepare-original-cpu-render-observer.py` plans) and records registers and memory |
| `scripts/snapshot-ui-threads.py` | Stops the userland once, after some seconds or when a named process crashes, and reads the threads of the UI processes (saved user registers and frame records) |
| `scripts/build-storage-abi.py` | The original block storage ABI (`build/storage-abi/interface-audit.json`): makes the inputs of UniXNU's `audit-storage-interface.py` from this board's kernel and runs it |
| `scripts/build-owner-systemos-policy.py` | The owner-signed SystemOS policy, which no UniXNU script makes ([UniXNU#7](https://github.com/UniXNU/UniXNU/issues/7)) |
| `scripts/build-os-root.py` | Everything `qemu_root_defconfig` and its payload need besides the kernel step: the storage ABI, the OS and SystemOS images, the owner key, both policies, the policy archive, the verified VirtIO and RAM block drivers, the Data seed, the display archive and the original trust cache bundle |
| `scripts/build-platform-power.py`, `package/ShengPlatformPower.cpp` | The original-PMGR bridge of UniXNU-sheng (no hardware access) |
| `scripts/build-link-stubs.py`, `package/LinkStubs.c` | No-op hooks for probes of left-out components |

## Build and run

**Host platform:** This repository currently targets macOS (Apple Silicon). The base kernel (`qemu_defconfig`) and a headless TCG run do not require macOS-specific runtime tools, but the full iPadOS userland and host integrations depend on macOS (`hdiutil` to attach the OS image and grow the APFS Data seed, Hypervisor.framework `hvf` and `sysctl hw.tbfrequency`, Cocoa windowing, Metal, and VideoToolbox). Linux host compatibility is not implemented yet and will be addressed later.

Needs QEMU (`brew install qemu`) besides the [host tools](https://unixnu.com/guide/requirements). Clone [UniXNU](https://github.com/UniXNU/UniXNU) (with `--recurse-submodules`) and this repository side by side, and work in UniXNU:

```sh
cd UniXNU
export UNIXNU_IPSW=$PWD/out/ipsw/iPad_Pro_HFR_17.7.11_21H461_Restore.ipsw   # a local copy of [ipsw] url, or leave it unset
export UNIXNU_UEFI=<a UEFI tree with the panic screen font>                 # only for the panic screen font of the payload step

./unixnu defconfig qemu_defconfig -D ../UniXNU-qemu
./unixnu ipsw fetch -D ../UniXNU-qemu
./unixnu build package kernel -D ../UniXNU-qemu
./unixnu build payload -D ../UniXNU-qemu --unique-chip-id "$(cat ../UniXNU-qemu/.cache/platform-seed)"

python3 out/qemu/tree/scripts/run-qemu.py --display cocoa
```

`run-qemu.py` writes `out/qemu/run/<time>/` with the serial log, the QEMU command and the screenshots. `--seconds` and `--every` set the run time and the screenshot interval; without `--display cocoa` it runs without a window.

TCG emulates a Cortex-A710 and is slow: the userland below needs about 5 minutes to SpringBoard. `--accel hvf` runs the guest on this Mac's CPU through Hypervisor.framework (tried on an M3 Max: SpringBoard within 100 seconds). The device tree must carry the timer frequency of the accelerator (62.5 MHz under TCG, the host's `hw.tbfrequency` under HVF), so build the payload with `UNIXNU_QEMU_ACCEL=hvf` for it; `run-qemu.py` refuses a payload built for the other one.

The kernel log appears neither on the screen nor on the serial port. `qemu-ps.py --log FILE` saves the kernel's message buffer (the last 128 KiB) of a running VM.

The platform seed in `.cache/platform-seed` is created once per checkout and stays out of Git.

On a new tree the PMGR bridge has no reference kernel yet: the first `build kernel` links a no-op in its place and says so, and the second links the bridge.

### Test process from mockfs

```sh
python3 out/qemu/tree/scripts/run-qemu.py --native-user --display cocoa
```

`--native-user` builds UniXNU's static test process (`build-native-user-fixture.py`) if needed and loads it as the ramdisk; XNU's mockfs (`CONFIG_XNU_SOURCE_MOCKFS`) mounts it on `md0` (`rd=md0`) and serves it as `/sbin/launchd`. The process's own trust cache replaces `kernel.macho.trustcache`, and the run removes `root-matching` from the device tree. The process calls `getpid` and `sysctl hw.pagesize`, stores the results and then loops. Before stopping QEMU the script reads the CPU state and those results through the QEMU monitor:

```
native user: PC 00000001000003d4 (checkpoint 1000003d4), EL0, getpid 1, sysctl status 0, hw.pagesize 4096
```

The screen keeps the three entry probe bars over the UniXNU menu: the kernel draws nothing unless it panics.

### iPadOS userland

After the build above (`qemu_defconfig`):

```sh
cd out/qemu/tree && python3 scripts/build-os-root.py && cd ../../..
export XNU_OWNER_DATA_VOLUME_UUID=$(python3 -c "import json; print(json.load(open('../UniXNU-qemu/.cache/firmware/owner-data/seed.json'))['volume_uuid'])")
./unixnu defconfig qemu_root_defconfig -D ../UniXNU-qemu
./unixnu build kernel -D ../UniXNU-qemu
UNIXNU_QEMU_ACCEL=hvf ./unixnu build payload -D ../UniXNU-qemu --unique-chip-id "$(cat ../UniXNU-qemu/.cache/platform-seed)" \
  --trust-cache out/qemu/tree/build/original-static-system-trust/original-static-system.bundle \
  --data-ramdisk ../UniXNU-qemu/.cache/firmware/owner-data/owner-data-1g.dbr

python3 out/qemu/tree/scripts/run-qemu.py --os-root --accel hvf --display cocoa --seconds 1800
python3 out/qemu/tree/scripts/qemu-ps.py          # in a second shell, while it runs
```

`build-os-root.py` skips each step whose output exists. The first run boots the `qemu_defconfig` kernel in QEMU once (for the storage ABI), signs and checks the 1,483,785 blocks of the OS disk image and the 806,400 blocks of the SystemOS image, and attaches the OS image read-only for the time of the OS policy and the Data seed. The owner private key stays in `out/qemu/tree/build/verified-root-host/keys`; a new key needs new policies, a new kernel and payload. The Data seed and its volume UUID stay in `.cache/firmware/owner-data` of this repository; `qemu_root_defconfig` takes the UUID from the environment because every seed has its own. This seed is grown to 1 GiB (the one with Metal to 16 GiB, see [State](#state)): the userland fills 32 MiB within two minutes (backboardd then crashes with ENOSPC), and RamBlock accepts writes to a seed above 2 GiB only through sheng's UFS store. Pages are allocated as they are written and never given back: after 2.5 minutes about 260 MiB are, after half an hour of use the whole GiB, which is the kernel zone of 4 KiB elements that a memory report then names as the largest.

`--os-root` attaches the OS disk image read-only (without mounting it) and gives QEMU the raw device and the SystemOS image file as two VirtIO block devices. The kernel picks each disk's policy by its size and checks every block it reads, mounts the OS volume by its UUID and accepts it as the root, mounts SystemOS read-only as a union over `/`, mounts the Data ramdisk at `/private/var` and starts the original `/sbin/launchd`. `qemu-ps.py` shows the userland: under HVF after 2.5 minutes about 210 processes (logd, configd, securityd, lockdownd, usermanagerd, backboardd, SpringBoard and the rest of the system daemons). Memory is tight: the kernel manages the 4 GiB DarwinBoot window only, and about 17 MiB stay free. Without the display (an earlier state of `qemu_root_defconfig`) there were about 120 and no SpringBoard, and no panic in a 30-minute run.

The display: under `offline-mobile-graphics-load=1` the kernel loads IOMobileGraphicsFamily, and the probe creates NativeLegacyDisplay, a subclass of the original `IOMobileFramebufferLegacy`, on the UEFI frame buffer (ramfb) and publishes it under `/arm-io` as the system display. Without `--metal` there is no Metal device, and QuartzCore's original CPU renderer draws the frames, which the display copies to the frame buffer. Under HVF the iPadOS welcome screen ("Hello" in turn in each language, with the status bar) appears between 105 and 120 seconds after the start.

What it takes, found with `trace-render.py` and `snapshot-ui-threads.py`, in order from the screen backwards:

1. The render server ignores every update of the built-in display until a client creates a context with `definesDisplayBounds` for it: `CA::WindowServer::IOMFBDisplay::ignore_update_p` returns true while the display mode is the sentinel -1 (a built-in display without `TimingElements`/`ColorElements` has no other mode, as on the hardware) and no update has carried such a context. Until then the screen keeps the boot image.
2. SpringBoard creates it once it has finished starting. Its main thread waited, in `-[SpringBoard _completeStartupAfterMainSceneConnect:]` → `-[SBHIconManager init]`, on a synchronous XPC request to chronod.
3. chronod's main thread waited, in its ActivityKit setup, on liveactivitiesd.
4. liveactivitiesd crashed at every start: `SessionSyncEngine`'s `Keybag.shared` force-unwraps the result of `MKBEventsRegister`, which is NULL without an AppleKeyStore service.
5. sheng's display archive carries an AppleKeyStore stand-in (AppleKeyStoreState, started by `KeyStoreProbe.cpp` with `offline-key-events=1` and `aks=1`); this repository first left it out as sheng hardware code. With it, the chain completes.

Input: `run-qemu.py --os-root` adds `virtio-tablet-device` and `virtio-keyboard-device`. `package/VirtioInput.cpp` starts both from the late probe and polls their event queues every 8 ms: in the QEMU window a left click and drag is a one-finger touch (the finger set of `TouchState.cpp`, which NativeHidInput reports to the original IOHIDEventDriver), Home or F1 is the Home button, and the other keys type ([Pencil and keyboard](#pencil-and-keyboard)). Register accesses are plain `ldr`/`str` in inline assembly: under HVF, QEMU cannot emulate a device access by a load with writeback or a pair and aborts (`Assertion failed: (isv)`), and the compiler emitted one for a volatile read.

The display's counters:

```sh
python3 out/qemu/tree/scripts/qemu-ps.py --value native_legacy_stage --value native_legacy_client_calls \
  --value native_legacy_swap_validation_calls --value native_legacy_frame_count
```

`native_legacy_stage` 10 is a started phase-4 display.

Without input, iPadOS would turn the display off about 30 seconds later and sleep the system: `IOPMrootDomain::powerChangeDone` → `IOCPUSleepKernel` → `ArmCpu::haltCPU`, and ArmCpu panics with `unsupported quiesce requested before timer/GIC disable` under `armcpu-diagnostics=1`. Under HVF the panic loop keeps the virtual CPU from exiting, so QEMU's monitor (screenshots, `qemu-ps.py`) stops answering as well. `build-os-root.py` therefore puts SpringBoard's `SBDisableAutoDim`, `SBDontDimOrLockOnAC` and `SBDisableIdleSleep` into the Data seed (`mobile/Library/Preferences/com.apple.springboard.plist`, owned by uid 501, which is mobile); the display then stays on (checked for 6 minutes).

Each missing piece stops the boot with its own panic:

| Missing | Panic |
| --- | --- |
| `--trust-cache` | `unexpected SIGKILL of launchd`, namespace 9 (EXEC) code 0x8 (SECURITY_POLICY): AMFI refuses launchd |
| SystemOS | `initproc failed to start`, namespace 6 (DYLD): `Library not loaded: /usr/lib/libSystem.B.dylib ... no dyld cache` |
| Data | `tzinit[17] exited ... exit status 30` (EROFS) |
| `vmm-present` | `watchdogd exited`, namespace 2 (SIGNAL) subcode 5 (SIGTRAP): without a VM, the original watchdogd traps when no watchdog service exists ([`check-watchdogd-branches.py`](../UniXNU/scripts/check-watchdogd-branches.py) of UniXNU) |

sheng disables watchdogd with `sheng-disable-watchdogd=1` instead: its boot progress archive writes launchd's `disabled.plist` from the kernel. A copy written into the Data seed on this Mac does not work: launchd only takes the file from uid 0, and the seed's files belong to the user who made it.

Gaps of a clean tree that this repository fills:

- `audit-storage-interface.py` reads a candidate kernel, a live observation and the AES audit's metaclass layout, which no UniXNU script produces; `build-storage-abi.py` makes them (see its header).
- No UniXNU script makes the SystemOS policy that `build-verified-root-probe.py --include-systemos` reads; `build-owner-systemos-policy.py` does.
- `build-verified-root-probe.py` compiles with the bsd compile record and `-Werror`; the record names `build/xnu/ios-obj/EXPORT_HDRS/libsa`, which the kernel build does not create (it creates the one under `build/xnu/obj`).
- `build-original-system-trust.py` reads `.cache/firmware/target-volumes/static-trustcache.bin`, the payload of the StaticTrustCache IM4P, and the IPSW from `refer/`; neither is produced or linked.
- The verified VirtioMmioBlock and RamBlock reference NativeUfs hooks (`native_ufs_block_authenticates`, the `native_ufs_store_*` Data store), and the display references sheng's boot progress screen (`boot_progress_*`). They are declared weak, but a static kernel link still needs them: `package/LinkStubs.c` defines them (weak as well) as "not a UFS window", "no store" and "no boot progress screen".
- The display archive's builder exists only in UniXNU-sheng and compiles sheng's board probes; `audit-mobile-graphics-legacy.py` reads a candidate kernel and an observation of the original class that no script produces, and writes to `build/display-analysis` without creating it. `build-native-legacy-display.py` and `build-display-abi.py` of this repository cover them.
- `audit-target-display-query.py`, which makes the process layout of the user-space observations, checks `refer/dyld`, which `unixnu` neither fetches nor links; this repository's `feeds.toml` fetches it and `qemu_esp.py` links it.

### Metal

The guest renders on this Mac's GPU. The render server's plugin, and that of each process `--metal-clients` names (by default the icon and wallpaper services, widgets, WebKit, the media server and the applications that draw with Metal themselves), gets a Metal device whose objects live on this Mac: `qemu-metal-host` executes their work with the Mac's Metal, and both sides share a memory window (`--shared-window`, 5 GiB by default, of which this Mac only fills what is used), one slot per process and at most twelve besides the render server's, so buffers are never copied and IOSurfaces only once each way. iPadOS's own shader libraries are compiled from their AIR slices on this Mac.

```sh
cd out/qemu/tree && python3 scripts/build-qemu-metal.py check && python3 scripts/build-qemu-metal.py guest && cd ../../..
UNIXNU_QEMU_ACCEL=hvf ./unixnu build payload -D ../UniXNU-qemu --unique-chip-id "$(cat ../UniXNU-qemu/.cache/platform-seed)" \
  --owner-trust-cache out/qemu/tree/build/qemu-metal/owner-trust.bundle \
  --data-ramdisk out/qemu/tree/build/qemu-metal/owner-data-metal.dbr --skip-setup --kernel-arg gpu-addon=1

python3 out/qemu/tree/scripts/run-qemu.py --os-root --accel hvf --display cocoa --metal --seconds 3600
```

`build-qemu-metal.py check` first compares this Mac's CARenderer on the device with the Mac's own device; `guest` builds the 4 KiB-signed plugin bundle, an owner trust cache with its CDHash and a Data seed that carries it (the kernel's addon mount, `gpu-addon=1`, presents it in `/System/Library/Extensions`). `RUN_DIR/metal-host.log` has the host's log and the guest's (the plugin's own lines, every selector the frontend lacks, refusals); `--metal-verbose` adds every request and command of the other processes. A crash of a process with a device is there too, with the instruction and the frames.

There is no OpenGL ES: Apple's renderer over Metal starts on this device, but hands Metal its functions as a compiler's module in memory, which cannot go to the Mac. Photo Booth, which draws with it, quits.

### System applications

The kernel needs the patches of this port that are not in UniXNU yet: `native-non-cprotect-compat`, `zzyd-native-applications-union`, `zzye-native-launchd-jobs-owner`, `zzyf-native-union-volume-identity`, `zzyg-native-owner-runtime-trust` and `zzyk-native-applications-root-volume`. With `applications-union=1` the applications that iPadOS keeps in `/private/var/staged_system_apps`, and this board's own, appear in `/Applications`; the same mechanism puts the camera service into `/usr/libexec`, where launchd starts it for a job of its signed cache, and the camera plug-in into `/System/Library/MediaCapture`.

### Applications from the Mac

`scripts/install-app.py` puts an application that Xcode has built for a device into the running guest (`run-qemu.py --metal --net ... --agent`):

```sh
xcodebuild -scheme NAME -destination generic/platform=iOS -derivedDataPath build CODE_SIGNING_ALLOWED=NO
python3 out/qemu/tree/scripts/install-app.py --open build/Build/Products/Debug-iphoneos/NAME.app     # or an .ipa, an .xcarchive
python3 out/qemu/tree/scripts/install-app.py --list
python3 out/qemu/tree/scripts/install-app.py --remove BUNDLE_ID
```

It signs a copy with 4 KiB pages, asks the kernel through the shared window to trust the new CDHashes (`owner-runtime-trust=1` and `zzyg-native-owner-runtime-trust.patch`, which is not in UniXNU yet), copies the bundle over the helper's connection into the directory shown in `/Applications`, and registers it with LaunchServices. Its icon is on the home screen at once. The application has a data container of its own, which a new version keeps, and a Metal device. `--open` starts it, which takes an unlocked guest. A build for the simulator and an application from the App Store, which is encrypted, are refused. Xcode and Finder do not list the guest: that takes Apple's pairing over USB.

### Location

```sh
python3 out/qemu/tree/scripts/qemu-location.py 31.2397,121.4998 --altitude 10
python3 out/qemu/tree/scripts/qemu-location.py --route walk.gpx --speed 1.4     # --repeat: again and again
python3 out/qemu/tree/scripts/qemu-location.py --off
```

This is the simulated location that Xcode sets on a device: every application and the system get it, a point a second with course and speed, and the time zone follows. An application can tell that it is simulated (`CLLocationSourceInformation`). The first call turns Location Services on; each application still asks for its permission. The Mac's own location is never used.

### Trackpad

Over the window, scrolling with two fingers drags one finger across the guest's screen, so everything that scrolls on an iPad does; with Shift held it is two fingers, for a canvas on which one finger draws. Pinching and turning are two fingers, a mouse's wheel scrolls. The content moves as it would on this Mac; View > Reverse Scrolling turns the direction round. `package/QemuWindow` leaves the fingers in a ring of the shared window, which `VirtioInput.cpp` reports beside the pointer's.

### Pencil and keyboard

In QEMU's window, holding Option while dragging makes the pointer the Apple Pencil; the digit keys set its force, minus and equals its altitude, comma and period its azimuth. `scripts/qemu-pencil.py` draws strokes in which all of them change, at 240 samples a second paced by the guest:

```sh
python3 out/qemu/tree/scripts/qemu-pencil.py 300,300,900,300,p=0.05:1,alt=90:20,s=1
python3 out/qemu/tree/scripts/check-pencil.py        # needs --agent; the screen must be unlocked
```

`check-pencil.py` draws known strokes in PencilTest and compares them with what UIKit reported to it: type, position (0.70 points at most), force (0.007 of the full force), altitude (0.07 degrees), azimuth (0.33 degrees), number of samples and rate.

The keyboard is a HID keyboard; `--no-keyboard` leaves it out, and iPadOS shows its own on the screen.

### Network

`--net local` is closed: QEMU gives the guest an address, and only the test page answers, at `http://10.0.2.100/`. `--net user` lets the guest reach the internet through this Mac, with this Mac's address. The card is en0 of a wired connection in either case.

### Cameras

The iPad's back and front camera show what `--camera BACK[,FRONT]` names: a picture, a film, which repeats, or `mac` for this Mac's camera, which macOS asks permission for and which only runs while the guest uses it. Without a source they show a test picture; `scripts/qemu-camera.py` changes the sources of a running guest.

```sh
python3 out/qemu/tree/scripts/run-qemu.py --os-root --accel hvf --display cocoa --metal --camera film.mov,face.jpg --seconds 3600
```

`package/Camera/Camera.m` is a camera extension (CoreMediaIO) in the guest. mediaserverd would list its cameras as external ones, which Camera ignores, so it gets a table of cameras of its own that names them as the built-in wide-angle cameras, a driver object by the name it looks for, and a plug-in that keeps the two devices known until the extension has reported. The device tree has the hardware model (J120AP), the camera nodes and the interface properties of the original J120 tree: AVFoundation and MobileGestalt answer from them what the device can do.

Camera switches between the two, zooms and saves photos (JPEG) to Photos. It records films with sound, H.264 at 1920x1080 and 30 frames a second (see [Video](#video)).

### Video

iPadOS's own encoders drive a part of an iPad's chip that is not here. VideoToolbox loads its encoders from a fixed list of files; one of them, `ExampleIPB.videoencoder`, is not in the system, and `package/Video/VideoEncoder.m` is built under that name and shown in `/System/Library/VideoEncoders`. It registers an H.264 and a HEVC encoder that hand each picture through the shared memory to `qemu-video-host`, which encodes it with this Mac's own encoder. Every process that asks VideoToolbox gets it: Camera, AVAssetWriter, AVAssetExportSession.

## State

| Stage | Result |
| --- | --- |
| UniXNU menu, configuration, DarwinBoot as a driver | works |
| DarwinBoot hand-off, 4 GiB window, kernel entry, MMU and 4 KiB page tables | works |
| Platform expert, IOKit start | works |
| AMFI | starts with the PMGR bridge (`pmgr=2`); without it the kernel panics with `AMFI: No PMGR?` |
| BSD start, root mount (`qemu_defconfig`) | stops with `Failed to mount root device`: no storage driver |
| mockfs root on `md0`, first user process (`--native-user`) | works: the test process runs at EL0 as PID 1 and reads a 4 KiB `hw.pagesize` |
| Verified VirtIO block, OS volume as the root (`qemu_root_defconfig`, `--os-root`) | works: the owner-signed root is mounted and accepted |
| AMFI, original `/sbin/launchd` from the OS volume | starts with the original trust cache bundle |
| SystemOS union mount, dyld shared cache | works |
| Data ramdisk at `/private/var` (RamBlock) | works |
| System daemons | about 120 processes, no panic in a 30-minute run |
| Frame buffer display (NativeLegacyDisplay) | registered as the system display; backboardd opens it |
| AppleKeyStore stand-in (AppleKeyStoreState) | liveactivitiesd, chronod and SpringBoard finish starting |
| CPU-rendered screen (without `--metal`) | the iPadOS welcome screen, about 2 minutes after the start under HVF |
| Idle sleep | kept off by SpringBoard preferences in the Data seed; without them the system sleeps and ArmCpu panics (`unsupported quiesce`) |
| Touch (QEMU tablet), Home (Home or F1) | works |
| Apple Pencil | works: force, altitude and azimuth reach UIKit and PencilKit (`check-pencil.py`) |
| Typing | works, with the hardware keyboard or the one on the screen |
| Screen size | 2732x2048 at two pixels to a point, the 12.9-inch iPad Pro's, which iPadOS lays its lock and home screen out for; the rows in memory are four pixels longer, as they have to be a multiple of 64 bytes. `--screen 1440x1080` costs less and has no wallpaper; at 2048x1536 the icons lie over each other. For a few seconds after the start, until the wallpaper is there, the time on the lock screen lies over the date |
| A busy Mac | the guest's CPUs are threads of this Mac and may have to wait. The kernel took that for a deadlock after 0.125 s (`Ticket spinlock timeout`), and the disk driver took the system disk offline after 1 s. `run-qemu.py` gives the locks 10 s (`slto_us`, `tlto_us`), the driver waits 30 s (a VirtioMmioBlock commit that is not in UniXNU yet): 60 pauses of 0.4 s of one CPU at a time pass, where the first few stopped the kernel before |
| Vnodes | `kern.maxvnodes` 66560 in the device tree; the BCM2837 configuration's 1024 made the kernel kill apps, backboardd and SpringBoard |
| Setup | skipped (`unixnu build payload --skip-setup`) |
| FairPlay and the App Store | Apple's own extension, unchanged, stays in the kernel, and the App Store's content loads with the AppleAuthStore compatibility layer (see PROGRESS.md): the injected library (`zzyh`/`zzyi`), the loopback Anisette daemon `unixnu-anisetted` and the Mescal signing daemon `unixnu-sapd` (scripts/build-apple-auth-store.py), installed through the /usr/lib and /usr/libexec owner overlays. Signing in reaches the password step and creating an Apple Account is refused by Apple's server (too many accounts on this device); downloading and encrypted store apps are not tested |
| Icons, wallpaper, widgets | drawn as on an iPad, by Core Image, CollectionsPoster and WidgetRenderer on the Mac's GPU. The News and Weather widgets have no data without the internet |
| System applications | 33 open and stay open; Measure needs motion sensors and Photo Booth OpenGL ES, and both quit |
| Metal on this Mac's GPU (`--metal`) | composites the whole interface and draws for up to twelve other processes. Measured on an M3 Max at 2732x2048 while a finger swipes through Settings and the home screen: 57 and 59 frames a second in the guest, and the same in the window, each a whole frame. This Mac's CARenderer on the device matches the Mac's own picture (2 of 65536 pixels differ by at most 9) |
| CPUs | four (`--smp`). JavaScript workers on `http://10.0.2.100/cores` compute 2.00, 2.90 and 3.91 times as much on two, three and four CPUs as on one |
| Safari | works, with WebKit's GPU process on the Mac's GPU: text, images, canvas, WebGL, layers at 59 frames a second |
| Network (`--net`) | works; 70 MiB/s from the closed network. With `--net user` iPadOS downloads what it wants for itself (voices, dictionaries, Siri), about a gigabyte in the first minutes |
| Cameras (`--camera`) | Camera and other applications see a back and a front camera, 1920x1080 at 30 frames a second; photos and films arrive in Photos |
| Memory, disk | the kernel manages 4 GiB. The Data volume has 16 GiB; what the system writes goes to a sparse file on the Mac (`package/DataStore.cpp`), which is removed when QEMU stops. `--data FILE` keeps it: after a restart all 191 applications, the home screen, a film in Photos and the applications of `install-app.py` were there. What the guest has written is safe from its own crash and QEMU's, not from the Mac's until QEMU has ended. A new build of the Data seed starts anew |
| QEMU's version | tried with 11.1.3 and 11.2.0. The firmware of 11.2 loads the kernel's file into the memory shared with the Mac, so the programs there wait for the guest's kernel (`package/WindowHost.h`) |
| Sound | the speaker: 48 kHz stereo, a test tone came through whole (3.00 s, no break, each channel its own), 40 ms late. The microphone: a 1000 Hz tone is recorded whole on a Mac with a load of 60; iPadOS's own tuning of an iPad's microphone sets its level. `run-qemu.py` plays the sound on the Mac (`--sound off` does not): listened to, clean also at a load of 100, where it comes at most 5 ms late; before the guest's CPUs had their priority it stood still for up to 174 ms there. `--microphone mac` gives the guest this Mac's microphone, not tried yet: its tests used files (`scripts/qemu-sound.py`) |
| Video encoding | H.264 and HEVC, by the Mac's encoder. An application's films of 1280x720 (AVAssetWriter, from 4:2:0 and from BGRA, and an export to 960x540) came out with every one of 60 pictures right, at 100 pictures a second or more |
| Applications of others | the packages that their developers publish: iSH (build 813) runs commands and writes files, PPSSPP 2.0.2, which draws with Metal, shows its menus and settings (no game was run) |
| Location (`scripts/qemu-location.py`) | places and routes arrive in an application as set, to a millionth of a degree, a point a second; the time zone changed with them |
| Clock | the Mac's, from QEMU's PL031 (`package/Clock.cpp`), with a network or without |
| Not there | Bluetooth, motion sensors, OpenGL ES |
| Memory shared with the Mac | `--shared-window 512` under HVF: 20 rounds of 4 MiB each way correct, round trip 0.3-1.4 ms (the kernel polls every 1 ms), the kernel reads and writes 8 MiB in 0.31 ms. Sharing all of the guest's memory instead (a file backing for the 6 GiB) stopped the userland at launchd, spinning, while the Mac wrote the file at about 26 MB/s |

## License

BSD-2-Clause-Patent. See [LICENSE](LICENSE). The copied and adapted scripts, `KeyStoreProbe.cpp`, `HidInputProbe.cpp` and `LegacyDisplayProbe.cpp` come from UniXNU-sheng under the same license; `ShengPlatformPower.cpp` comes from it under MIT (its SPDX header).
