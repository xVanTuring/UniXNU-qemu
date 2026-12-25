#!/usr/bin/env python3
"""The sound of a guest that run-qemu.py --metal is running (package/Sound.cpp), through the memory it shares with this Mac.

  qemu-sound.py [--run RUN_DIR] --record FILE.wav [--seconds N]    what iPadOS plays, whether or not the Mac plays it
  qemu-sound.py [--run RUN_DIR] --microphone FILE.wav              what iPadOS hears: 16 bits, 48 kHz, one or two channels
  qemu-sound.py [--run RUN_DIR] --status

--record writes the frames that came while the speaker ran, one after another; --microphone plays the file once, at its own pace, from the
moment an application starts to record."""
import argparse
import mmap
import struct
import sys
import time
import wave
from pathlib import Path

from qemu_run import run_directory

STATE, MIC, SPEAKER, MAGIC = 0xb800, 0xc000, 0xd000, 0x31444e554f535145     # package/Sound.cpp
MIC_FRAMES, SPEAKER_FRAMES, RATE = 2048, 3072, 48000

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('--run', type=Path, help='run directory (default: the newest)')
parser.add_argument('--record', type=Path)
parser.add_argument('--microphone', type=Path)
parser.add_argument('--seconds', type=float, default=10)
parser.add_argument('--status', action='store_true')
args = parser.parse_args()
with open(run_directory(args.run) / 'shared.bin', 'r+b') as handle:
    window = mmap.mmap(handle.fileno(), 0x10000)


def state():
    return dict(zip(('magic', 'playing', 'recording', 'written', 'mic_written', 'mic_read', 'volume'), struct.unpack_from('<QIIQQQI', window, STATE)))


if state()['magic'] != MAGIC:
    sys.exit('the guest has no sound yet: is it still starting, or its kernel older?')
if args.record:
    done, frames, lost, end = state()['written'], [], 0, time.time() + args.seconds
    while time.time() < end:
        time.sleep(0.008)
        written = state()['written']
        if written - done > SPEAKER_FRAMES:
            lost += written - done - SPEAKER_FRAMES
            done = written - SPEAKER_FRAMES
        while done < written:
            first = done % SPEAKER_FRAMES
            count = min(written - done, SPEAKER_FRAMES - first)
            frames.append(window[SPEAKER + 4 * first:SPEAKER + 4 * (first + count)])
            done += count
    data = b''.join(frames)
    with wave.open(str(args.record), 'wb') as out:
        out.setnchannels(2), out.setsampwidth(2), out.setframerate(RATE)
        out.writeframes(data)
    print(f'{len(data) // 4 / RATE:.2f} s of sound in {args.seconds:g} s, {lost} frames lost')
if args.microphone:
    with wave.open(str(args.microphone), 'rb') as source:
        if (source.getsampwidth(), source.getframerate()) != (2, RATE) or source.getnchannels() > 2:
            sys.exit('16 bits, 48 kHz, one or two channels, please (afconvert -f WAVE -d LEI16@48000)')
        data = source.readframes(source.getnframes())
        samples = struct.unpack(f'<{len(data) // 2}h', data)[::source.getnchannels()]
    end = time.time() + 60
    while not state()['recording']:
        if time.time() > end:
            sys.exit('no application records')
        time.sleep(0.02)
    began, done = time.time(), 0
    while done < len(samples) and state()['recording']:
        now = state()
        room = MIC_FRAMES - (now['mic_written'] - now['mic_read'])
        due = min(int((time.time() - began + 0.03) * RATE), len(samples))   # 30 ms ahead
        for sample in samples[done:min(due, done + max(room, 0))]:
            struct.pack_into('<h', window, MIC + 2 * (now['mic_written'] % MIC_FRAMES), sample)
            now['mic_written'] += 1
            done += 1
        struct.pack_into('<Q', window, STATE + 24, now['mic_written'])
        time.sleep(0.005)
    print(f'{done / RATE:.2f} s given to the microphone')
if args.status or not (args.record or args.microphone):
    print(', '.join(f'{name} {value}' for name, value in state().items() if name != 'magic'))
