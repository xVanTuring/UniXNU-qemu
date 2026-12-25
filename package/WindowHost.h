// SPDX-License-Identifier: BSD-2-Clause-Patent
// For the programs on the Mac that share the memory window with the guest (qemu-metal-host, qemu-camera-host, qemu-video-host): the window is the
// firmware's memory until the guest's kernel has started. The firmware of QEMU 11.2 reads the kernel's file into the window's end, where a
// program that wrote its first word there damaged it. The kernel (SharedWindow.cpp) empties their parts and then says so in the mailbox.
#pragma once
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

#define WINDOW_READY 0x314e495753584e55ull // "UNXSWIN1"

// Wait for the kernel; false if the file cannot be mapped.
static inline bool window_wait(int file) {
    volatile const uint64_t *mailbox = (volatile const uint64_t *)mmap(NULL, 0x4000, PROT_READ, MAP_SHARED, file, 0);
    if (mailbox == (volatile const uint64_t *)MAP_FAILED) {perror("mmap"); return false;}
    while (*mailbox != WINDOW_READY) usleep(5000);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    munmap((void *)(uintptr_t)mailbox, 0x4000);
    return true;
}
