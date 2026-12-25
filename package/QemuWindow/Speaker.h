// SPDX-License-Identifier: BSD-2-Clause-Patent
// Between the guest's speaker (its ring of 64 ms in the shared window, package/Sound.cpp) and this Mac's output. The guest puts frames in every
// 4 ms, by a clock that is not the output's, and later than that when the Mac is busy: 174 ms once in 20 s at a load of 110. So a thread copies
// them to a longer ring, the output starts when a reserve is there, and the reserve grows each time it has run out. The sound fades where it
// breaks off and where it goes on, since a jump is heard as a click, and is played up to 0.2 % faster or slower to keep the reserve. Holes in the
// guest's sound itself, which CoreAudio leaves when it mixes too late, get the same soft edges.
#pragma once
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

enum {
    kSpeakerFrames = 3072,      // the guest's ring
    kHeldFrames = 16384,        // this one
    kLeastReserve = 1440, kMostReserve = 5760, kReserveStep = 960,      // 30 ms, 120 ms, 20 ms
    kFade = 144,                // 3 ms
};
typedef struct {
    int16_t held[kHeldFrames][2];
    _Atomic uint64_t copied;    // frames in the ring so far, by the guest's count
    uint64_t read;              // and taken by the output
    uint32_t reserve;
    bool ready;                 // the output is playing
    float level;                // of the sound that begins, 0 to 1
    uint32_t tailLeft;          // of what broke off: it goes from its last frame to nothing
    float tail[2], out[2];
    double there;               // frames between the two, on average
    uint64_t breaks;
    bool hole;                  // of the copying thread: in a hole
    uint32_t left;              // frames until the last edge is smooth
    float last[2], edge[2];     // the last frame, and the height of the edge
} Speaker;

// Before the output starts. What the last time needed stays by half.
static inline void speakerStart(Speaker *s, uint64_t written) {
    s->reserve = s->reserve > kLeastReserve ? kLeastReserve + (s->reserve - kLeastReserve) / 2 : kLeastReserve;
    s->read = written;
    s->ready = false;
    atomic_store_explicit(&s->copied, written, memory_order_release);
}
// One frame into the ring, or null where there is none.
static inline void speakerPut(Speaker *s, uint64_t at, const int16_t *frame, bool hole) {
    int16_t *to = s->held[at % kHeldFrames];
    const float now[2] = {frame && !hole ? frame[0] : 0, frame && !hole ? frame[1] : 0};
    if (hole != s->hole) {
        s->hole = hole;
        s->left = kFade;
        for (unsigned side = 0; side < 2; side++) s->edge[side] = s->last[side] - now[side];
    }
    for (unsigned side = 0; side < 2; side++) {
        const float value = now[side] + s->edge[side] * (float)s->left / kFade;
        s->last[side] = value > 32767 ? 32767 : value < -32768 ? -32768 : value;
        to[side] = (int16_t)s->last[side];
    }
    if (s->left) s->left--;
}
// The copying thread, every few milliseconds.
static inline void speakerTake(Speaker *s, const int16_t *ring, uint64_t written) {
    uint64_t at = atomic_load_explicit(&s->copied, memory_order_relaxed);
    if (written < at || written - at > kHeldFrames / 2) at = written > kHeldFrames / 2 ? written - kHeldFrames / 2 : 0;
    for (; at < written; at++) {
        if (written - at > kSpeakerFrames) {speakerPut(s, at, NULL, true); continue;}   // gone before this thread came
        bool hole = true;       // eight empty frames in a row
        for (uint64_t k = at; hole && k < written && k < at + (s->hole ? 1 : 8); k++) hole = !ring[2 * (k % kSpeakerFrames)] && !ring[2 * (k % kSpeakerFrames) + 1];
        speakerPut(s, at, ring + 2 * (at % kSpeakerFrames), hole);
    }
    atomic_store_explicit(&s->copied, written, memory_order_release);
}
static inline void speakerBreak(Speaker *s) {
    s->tail[0] = s->out[0];
    s->tail[1] = s->out[1];
    s->tailLeft = kFade;
    s->level = 0;
}
// The output's callback; playing: whether the guest still does, else the end is no break. False: silence.
static inline bool speakerRender(Speaker *s, int16_t *to, uint32_t count, bool playing) {
    const uint64_t copied = atomic_load_explicit(&s->copied, memory_order_acquire);
    uint64_t there = copied > s->read ? copied - s->read : 0;
    const bool sounds = s->ready || s->tailLeft;
    if (s->ready ? there > kHeldFrames / 2 : there >= s->reserve) {     // too far behind, or time to begin
        if (s->ready) speakerBreak(s);
        s->read = copied - s->reserve;
        s->there = there = s->reserve;
        s->ready = true;
    }
    if (!s->ready) there = 0;
    s->there += ((double)there - s->there) * 0.02;
    const bool last = s->ready && there <= count;
    const double pace = there < count + count / 256 + 2 ? 1 : s->there > s->reserve + 480 ? 1.002 : s->there < s->reserve - 480 ? 0.998 : 1;
    double at = 0;
    for (uint32_t i = 0; i < count; i++, at += pace) {
        const uint64_t k = (uint64_t)at;
        const float part = (float)(at - (double)k);
        if (last && k == there) speakerBreak(s);
        if (k < there) s->level = s->level + 1.0f / kFade < 1 ? s->level + 1.0f / kFade : 1;
        for (unsigned side = 0; side < 2; side++) {
            const float a = k < there ? s->held[(s->read + k) % kHeldFrames][side] : 0, b = k + 1 < there ? s->held[(s->read + k + 1) % kHeldFrames][side] : a;
            const float value = (a + (b - a) * part) * s->level + s->tail[side] * (float)s->tailLeft / kFade;
            s->out[side] = value > 32767 ? 32767 : value < -32768 ? -32768 : value;
            to[2 * i + side] = (int16_t)s->out[side];
        }
        if (s->tailLeft) s->tailLeft--;
    }
    if (last) {
        if (there == count) speakerBreak(s);        // to be heard the next time
        s->read += there;
        s->ready = false;
        if (playing) {
            s->breaks++;
            s->reserve = s->reserve + kReserveStep < kMostReserve ? s->reserve + kReserveStep : kMostReserve;
        }
    } else if (s->ready) s->read += (uint64_t)at;
    return sounds || s->ready;
}
