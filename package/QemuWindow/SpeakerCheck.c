// SPDX-License-Identifier: BSD-2-Clause-Patent
// Checks Speaker.h without a sound: a tone comes as from a guest, evenly and with pauses as measured on a busy Mac, while an output takes it by a
// clock that is a little off. A click is a step between two samples larger than the tone and the fades make.
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include "Speaker.h"

int main(void) {
    int bad = 0;
    const struct {const char *name; double every, longest, clock; unsigned most, holes;} runs[] = {  // a pause every so many seconds, up to so long
        {"even", 0, 0, 1, 0, 0}, {"output 0.01 % fast", 0, 0, 1.0001, 0, 0}, {"output 0.01 % slow", 0, 0, 0.9999, 0, 0},
        {"pauses to 60 ms", 0.8, 0.060, 1.0001, 4, 0}, {"pauses to 170 ms", 1.5, 0.170, 0.9999, 60, 0}, {"holes of 11 ms", 0, 0, 1, 0, 1},
    };
    for (unsigned r = 0; r < sizeof runs / sizeof *runs; r++) {
        static Speaker s; static int16_t ring[2 * kSpeakerFrames];
        memset(&s, 0, sizeof s); srandom(7);
        speakerStart(&s, 0);
        const double seconds = 120, step = 512 / (48000.0 * runs[r].clock);
        double next = 0, held = 0, pause = runs[r].every; uint64_t written = 0;
        int before = 0, largest = 0; uint64_t silent = 0, sounding = 0; bool begun = false;
        for (double t = 0; t < seconds; t += 0.001) {
            if (runs[r].every && t > pause) {held = t + runs[r].longest * (random() % 1000) / 1000; pause = held + runs[r].every * (0.5 + (random() % 1000) / 1000.0);}
            if (t >= held && (uint64_t)(t * 1000) % 4 == 0)
                for (; written < (uint64_t)(t * 48000); written++)
                    ring[2 * (written % kSpeakerFrames)] = ring[2 * (written % kSpeakerFrames) + 1] =
                        runs[r].holes && written % 20011 < 512 ? 0 : (int16_t)(16000 * sin(2 * M_PI * 440 * (double)written / 48000 + 1));
            if ((uint64_t)(t * 1000) % 3 == 0) speakerTake(&s, ring, written);
            while (next <= t) {
                int16_t out[1024];
                next += step;
                const bool on = speakerRender(&s, out, 512, true);
                begun |= on;
                if (begun) {if (on) sounding++; else silent++;}
                for (int i = 0; i < 512; i++) {if (abs(out[2 * i] - before) > largest) largest = abs(out[2 * i] - before); before = out[2 * i];}
            }
        }
        // The tone's own step is 922.
        const bool right = sounding && largest < 1300 && s.breaks <= runs[r].most;
        printf("%s %s: %llu breaks in %.0f s, reserve %u ms, %.2f %% silent, largest step %d\n", right ? "PASS" : "FAIL", runs[r].name, (unsigned long long)s.breaks,
               seconds, s.reserve / 48, 100.0 * (double)silent / (double)(silent + sounding), largest);
        bad |= !right;
    }
    return bad;
}
