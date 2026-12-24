// SPDX-License-Identifier: BSD-2-Clause-Patent
// The camera's part of the memory window (run-qemu.py --shared-window): scripts/qemu-camera on the Mac writes pictures into it, the camera
// service in the guest (Camera.m) reads them. One feed for each camera, the back one first; a feed is this header and kFeedPictures
// pictures after it, each 4:2:0 in two planes (luma, then CbCr, full range), rows of `width` bytes. The writer fills the picture that is
// neither the newest nor held and then names it the newest, so the reader never sees half a picture.
#pragma once
#include <stdint.h>

#define CAMERA_FEED_MAGIC 0x314d414358494e55ull // "UNIXCAM1"
#define CAMERA_FEEDS 2u
#define CAMERA_FEED_PICTURES 4u
#define CAMERA_FEED_WIDTH 1920u
#define CAMERA_FEED_HEIGHT 1080u
#define CAMERA_FEED_HEADER 0x4000ull

// The feeds are the last 64 MiB of the window.
#define QM_CAMERA_BYTES 0x4000000ull
static inline uint64_t qm_camera(uint64_t window) {return window - QM_CAMERA_BYTES;}

typedef struct {
    uint64_t magic;             // Mac: CAMERA_FEED_MAGIC while a source runs, 0 otherwise
    uint32_t width, height;     // Mac: of the pictures, at most CAMERA_FEED_WIDTH x CAMERA_FEED_HEIGHT, both even
    volatile uint32_t wanted;   // guest: 1 while a program uses this camera
    volatile uint32_t held;     // guest: 1 + the picture being read, 0 for none
    volatile uint64_t newest;   // Mac: the number of pictures written; the newest one is in place (newest - 1) % CAMERA_FEED_PICTURES
    volatile uint64_t taken;    // guest: the number of pictures read
} CameraFeed;

static inline uint64_t camera_feed_offset(unsigned feed) {
    const uint64_t each = CAMERA_FEED_HEADER + CAMERA_FEED_PICTURES * ((uint64_t)CAMERA_FEED_WIDTH * CAMERA_FEED_HEIGHT * 3 / 2);
    return feed * ((each + 0x3fff) & ~0x3fffull);
}
static inline uint64_t camera_feed_picture(const CameraFeed *feed, unsigned place) {
    return CAMERA_FEED_HEADER + place * ((uint64_t)feed->width * feed->height * 3 / 2);
}
