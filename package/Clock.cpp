// SPDX-License-Identifier: BSD-2-Clause-Patent
// The time of day at the start, from the real-time clock of QEMU virt (Arm's PL031), which follows the Mac's. The kernel has no driver for it, so
// without a network, whose time server iPadOS asks later, the guest began at a time of the past each time.
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>

extern "C" {
void native_qemu_clock_probe(void);
vm_offset_t ml_io_map(vm_offset_t physical, vm_size_t size);
void clock_set_calendar_microtime(clock_sec_t seconds, clock_usec_t microseconds);
volatile uint32_t native_qemu_clock_seconds;       // what it said, or 0
}

namespace {
constexpr uintptr_t kClock = 0x09010000;            // QEMU virt
constexpr uint32_t kData = 0x000, kPart = 0xfe0, kPL031 = 0x31, kEarliest = 1735689600;     // 2025
// One plain load each: QEMU emulates the device and needs the fault syndrome of the access under HVF.
uint32_t read(uintptr_t at) { uint32_t value; __asm__ volatile("ldr %w0, [%1]" : "=r"(value) : "r"(at) : "memory"); return value; }
}

// Before launchd starts (LegacyDisplayProbe.cpp).
void native_qemu_clock_probe(void) {
    const uintptr_t clock = ml_io_map(kClock, 0x1000);
    if (!clock || (read(clock + kPart) & 0xff) != kPL031) return;
    const uint32_t seconds = read(clock + kData);
    if (seconds < kEarliest) return;
    native_qemu_clock_seconds = seconds;
    clock_set_calendar_microtime(seconds, 0);
}
