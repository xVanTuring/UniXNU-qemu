// SPDX-License-Identifier: BSD-2-Clause-Patent
// The video encoder's part of the memory window (run-qemu.py --shared-window): the encoder plug-in in a guest process (VideoEncoder.m) puts a
// picture into its channel, qemu-video-host on the Mac (VideoHost.m) encodes it with the Mac's encoder and puts the result there. The kernel
// gives a connection a channel of its own (QemuMetalAccelerator.cpp). One request at a time: the guest fills in the request and then counts
// VideoChannel.request up; the host answers and then writes the same number into VideoChannel.answered.
#pragma once
#include <stdint.h>

#define QM_VIDEO_MAGIC 0x314f45444956514dull // "MQVIDEO1"
#define QM_VIDEO_CHANNELS 4u
#define QM_VIDEO_CHANNEL_BYTES 0x1400000ull  // 20 MiB
#define QM_VIDEO_BYTES (QM_VIDEO_CHANNELS * QM_VIDEO_CHANNEL_BYTES)
// Within a channel: the structure, the settings, the encoded picture, the picture itself.
#define QM_VIDEO_SETTINGS 0x1000ull          // a property list
#define QM_VIDEO_SETTINGS_BYTES 0x7000ull
#define QM_VIDEO_OUTPUT 0x8000ull            // first the parameter sets (the contents of the avcC or hvcC atom), then the data
#define QM_VIDEO_OUTPUT_BYTES 0x5f8000ull    // 6 MiB less the above
#define QM_VIDEO_INPUT 0x600000ull           // 14 MiB: 4:2:0 of up to 3840x2160 in rows without padding, luma, then CbCr
#define QM_VIDEO_INPUT_BYTES (QM_VIDEO_CHANNEL_BYTES - QM_VIDEO_INPUT)

enum {QM_VIDEO_START = 1, QM_VIDEO_ENCODE = 2, QM_VIDEO_END = 3};

typedef struct {
    uint64_t magic;                          // Mac: QM_VIDEO_MAGIC while it serves
    volatile uint64_t request, answered;
    // The request. START: the codec, the size and the format of the pictures; ENCODE: a picture. Either may bring settings, properties of a
    // VTCompressionSession, which the host passes to its own.
    uint32_t operation, codec, width, height, format;
    uint32_t settings;                       // their length, 0 for none
    uint32_t key;                            // ENCODE: this one stands alone
    int32_t timescale, durationTimescale;
    uint32_t reserved;
    int64_t time, duration;
    // The answer.
    int32_t status;
    uint32_t dropped, isKey, disposable;
    uint32_t parameters, bytes;              // lengths; no parameters: those before still hold
} VideoChannel;

static inline uint64_t qm_video_picture_bytes(uint32_t width, uint32_t height) {
    return (uint64_t)width * height + (uint64_t)((width + 1) / 2) * 2 * ((height + 1) / 2);
}
