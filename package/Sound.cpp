// SPDX-License-Identifier: BSD-2-Clause-Patent
// The guest's speaker and microphone. The devices are UniXNU's NativeIOA2Audio, subclasses of the original IOAudio2Device, whose table of
// functions is the same in iPadOS 17.7.11 as in the 27.0.1 it was written for (scripts/build-native-legacy-display.py has the addresses).
// CoreAudio mixes into the speaker's ring and reads the microphone's by the clock that both follow, the time base; this takes what was
// due to be played to a ring in the window shared with the Mac, and what the Mac has put there to the microphone's.
//
// package/QemuWindow plays the first ring on the Mac; scripts/qemu-sound.py records it to a file or feeds the microphone from one.
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <mach/mach_time.h>
#include "NativeIOA2Audio.h"

extern "C" {
void *native_shared_window_page(uint64_t offset, uint64_t bytes);
void native_qemu_sound_probe(void);
volatile uint32_t native_qemu_sound_stage, native_qemu_sound_skips, native_qemu_sound_named;         // stage: 1 started, 2 published, 3 the ring is there
volatile int native_qemu_sound_status;
volatile uint64_t native_qemu_sound_frames, native_qemu_sound_mic_frames;
}

namespace {
// In the kernel's page of the window: the state, the microphone's ring and the speaker's.
constexpr uint64_t kState = 0xb800, kMic = 0xc000, kSpeaker = 0xd000, kMagic = 0x31444e554f535145;     // "EQSOUND1"
constexpr uint32_t kMicFrames = 2048, kSpeakerFrames = 3072;                // mono; stereo; 48 kHz, 16 bits
constexpr uint32_t kMicReserve = 960;                                       // 20 ms, for what comes to the microphone in portions
constexpr uint32_t kRing = NATIVE_IOA2_RING_FRAMES;
struct State {
    uint64_t magic;            // guest, once both rings are in use
    uint32_t playing;          // guest: CoreAudio runs the speaker
    uint32_t recording;        // guest: and the microphone
    uint64_t written;          // guest: frames put into the speaker's ring so far
    uint64_t micWritten;       // host: frames put into the microphone's
    uint64_t micRead;          // guest: and taken
    uint32_t volume;           // guest: 0 to 100, already in the frames
};
static_assert(kMic + kMicFrames * 2 == kSpeaker && kSpeaker + kSpeakerFrames * 4 == 0x10000, "the rings fill the page");

NativeIOA2SharedState sound;

// The frame that is due now, by the clock of the zero timestamps.
uint64_t due(uint64_t anchor) {
    const uint64_t now = mach_absolute_time();
    uint64_t nanoseconds = 0;
    if (now > anchor) absolutetime_to_nanoseconds(now - anchor, &nanoseconds);
    return nanoseconds / 1000000000 * NATIVE_IOA2_RATE + nanoseconds % 1000000000 * NATIVE_IOA2_RATE / 1000000000;
}

// iPadOS 17 knows the audio devices of an iPad7,1 by these identifiers: "Speaker" and "Codec", the chip that the microphones hang on
// (/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin). "HPMic" is that of later models; it makes no port of it. The audio service looks at the
// devices long after this.
void nameMicrophone() {
    for (int i = 0; i < 200 && !native_qemu_sound_named; i++, IOSleep(10)) {    // found once its registration is through
        OSDictionary *matching = IOService::serviceMatching("NativeIOA2Device");
        OSIterator *devices = matching ? IOService::getMatchingServices(matching) : nullptr;
        OSSafeReleaseNULL(matching);
        while (IOService *device = devices ? OSDynamicCast(IOService, devices->getNextObject()) : nullptr) {
            OSString *name = OSDynamicCast(OSString, device->getProperty("device UID"));
            if (!name || !name->isEqualTo("HPMic")) continue;
            device->setProperty("device UID", "Codec");
            device->setProperty("model UID", "Codec");
            device->setProperty("device name", "Codec");
            native_qemu_sound_named = 1;
        }
        OSSafeReleaseNULL(devices);
    }
}

void follow(void *, wait_result_t) {
    NativeIOA2Config config;
    native_ioa2_config_init_defaults(&config);
    config.endpoint_mask = NATIVE_IOA2_EP_SPEAKER | NATIVE_IOA2_EP_MIC;
    config.out_latency_frames = 1920;                                       // 40 ms: this thread, the Mac's reserve and its output
    config.in_latency_frames = 480;
    config.in_safety_frames = 960;                                          // 20 ms: CoreAudio read frames that this thread, late on a busy Mac, had not put there yet
    native_qemu_sound_status = native_ioa2_audio_publish_into(&config, &sound);
    if (native_qemu_sound_status) return;
    nameMicrophone();
    native_qemu_sound_stage = 2;
    volatile State *state = static_cast<volatile State *>(native_shared_window_page(kState, sizeof(State)));
    int16_t *speaker = static_cast<int16_t *>(native_shared_window_page(kSpeaker, kSpeakerFrames * 4));
    int16_t *mic = static_cast<int16_t *>(native_shared_window_page(kMic, kMicFrames * 2));
    if (!state || !speaker || !mic) return;
    state->playing = 0; state->recording = 0;
    state->micRead = state->micWritten;
    __asm__ volatile("dmb ish" ::: "memory");
    state->magic = kMagic;
    native_qemu_sound_stage = 3;
    uint32_t outEpoch = 0, inEpoch = 0;
    uint64_t played = 0, recorded = 0;
    bool heard = false;                                                     // the microphone's reserve is there
    uint32_t gap = 0;                                                       // empty frames that tell the Mac of a jump (QemuWindow/Speaker.h)
    for (;; IOSleep(state->playing || state->recording ? 4 : 40)) {
        const bool playing = __atomic_load_n(&sound.speaker_running, __ATOMIC_ACQUIRE), recording = __atomic_load_n(&sound.mic_running, __ATOMIC_ACQUIRE);
        if (playing) {
            if (outEpoch != sound.output_epoch) {outEpoch = sound.output_epoch; played = 0;}
            const uint64_t end = due(sound.speaker_anchor_host);
            if (end > played + kRing - 512) {native_qemu_sound_skips = native_qemu_sound_skips + 1; played = end - (kRing - 512); gap = 8;}
            const int32_t scale = (int32_t)native_ioa2_volume_q15(sound.speaker_volume);
            uint64_t written = state->written;
            for (; played < end; played++, written++) {
                int16_t *from = sound.speaker_ring + played % kRing * 2, *to = speaker + written % kSpeakerFrames * 2;
                const bool empty = gap && gap--;
                for (unsigned side = 0; side < 2; side++) {
                    to[side] = empty ? 0 : (int16_t)(from[side] * scale >> 15);
                    from[side] = 0;                                         // nothing plays twice when CoreAudio is late
                }
            }
            __asm__ volatile("dmb ish" ::: "memory");
            state->written = written;
            native_qemu_sound_frames = written;
        }
        if (recording) {
            if (inEpoch != sound.input_epoch) {inEpoch = sound.input_epoch; recorded = 0; heard = false; state->micRead = state->micWritten;}
            const uint64_t end = due(sound.mic_anchor_host), written = state->micWritten;
            if (end > recorded + kRing) recorded = end - kRing;
            uint64_t read = state->micRead;
            if (written - read > kMicFrames - 256) read = written - kMicReserve;                 // too much has gathered
            if (!heard) heard = written - read >= kMicReserve;
            __asm__ volatile("dmb ish" ::: "memory");
            for (; recorded < end; recorded++) {
                if (read == written) heard = false;
                sound.mic_ring[recorded % kRing] = heard ? mic[read++ % kMicFrames] : 0;
            }
            state->micRead = read;
            native_qemu_sound_mic_frames = read;
        }
        state->volume = sound.speaker_volume;
        state->playing = playing; state->recording = recording;
    }
}
}

// After native_shared_window_probe (LegacyDisplayProbe.cpp).
void native_qemu_sound_probe(void) {
    if (native_qemu_sound_stage) return;
    native_qemu_sound_stage = 1;
    thread_t thread = nullptr;
    native_qemu_sound_status = kernel_thread_start(follow, nullptr, &thread);
    if (!native_qemu_sound_status) thread_deallocate(thread);
}
