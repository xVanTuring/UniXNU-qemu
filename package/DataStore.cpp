// SPDX-License-Identifier: BSD-2-Clause-Patent
// Where the Data volume keeps what the system writes: a disk of QEMU's, a file on the Mac (run-qemu.py, serial number "owner-data").
//
// The Data volume is RamBlock's disk over the seed in the payload. A disk of up to 2 GiB it keeps in memory; a larger one keeps the pages that
// change in a store that the board provides (drivers/RamBlock/PersistOverlay.h), which on the tablets is a part of their flash memory. This is
// the store of this board, the interface NativeUfs has there: blocks of 4096 bytes from the start of the disk. OASIS VirtIO 1.2 sections 4.2
// (MMIO transport) and 5.2 (block device). The one request at a time is polled, as in VirtioMmioBlock, which leaves this disk alone: it takes
// read-only ones.
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <kern/clock.h>
#include <kern/task.h>
#include <mach/mach_time.h>

extern "C" {
struct NativeUfsStoreRun {uint64_t rel; uint32_t blocks; void *dst;};
unsigned native_ufs_store_mode(void);
int native_ufs_store_open(uint64_t blocks, uint64_t *first, const char **why);
int native_ufs_store_read(uint64_t block, uint32_t count, void *to);
int native_ufs_store_readv(const NativeUfsStoreRun *runs, uint32_t count);
int native_ufs_store_write(uint64_t block, uint32_t count, const void *from);
int native_ufs_store_write_cached(uint64_t block, uint32_t count, const void *from);
int native_ufs_store_sync(void);
unsigned native_ufs_store_gpt_check(void);
volatile uint32_t native_data_store_stage, native_data_store_failures;   // stage: 1 looked for, 2 found, 3 running
volatile uint64_t native_data_store_reads, native_data_store_writes, native_data_store_flushes, native_data_store_bytes;
}

namespace {
constexpr uint32_t kBlock = 4096, kTransfer = 512 * 1024;
constexpr unsigned kQueueSize = 8;
enum Operation : uint32_t {kRead = 0, kWrite = 1, kFlush = 4, kIdentify = 8};
struct Descriptor {uint64_t address; uint32_t length; uint16_t flags, next;};
struct Request {uint32_t operation, reserved; uint64_t sector;};
inline void dmaBarrier() {__asm__ volatile("dmb osh" ::: "memory");}

// Plain loads and stores: under HVF, QEMU emulates a register access from the fault syndrome (VirtioInput.cpp).
uintptr_t registers;
uint32_t read32(unsigned at) {uint32_t value; __asm__ volatile("ldr %w0, [%1]" : "=r"(value) : "r"(registers + at) : "memory"); return value;}
void write32(unsigned at, uint32_t value) {__asm__ volatile("str %w0, [%1]\n\tdsb oshst" :: "r"(value), "r"(registers + at) : "memory");}
void writeAddress(unsigned at, uint64_t value) {write32(at, (uint32_t)value); write32(at + 4, (uint32_t)(value >> 32));}

IOLock *lock;
IOBufferMemoryDescriptor *queueMemory, *transferMemory;
uint64_t queuePhysical, transferPhysical, sectors;
uint16_t availableIndex, usedIndex;
bool running, flushes;

bool request(Operation operation, uint64_t sector, uint32_t bytes) {
    auto *queue = static_cast<unsigned char *>(queueMemory->getBytesNoCopy());
    auto *descriptors = reinterpret_cast<Descriptor *>(queue);
    volatile uint8_t *status = queue + 528;
    *reinterpret_cast<Request *>(queue + 512) = {operation, 0, sector};
    *status = 0xff;
    descriptors[0] = {queuePhysical + 512, sizeof(Request), 1, (uint16_t)(bytes ? 1 : 2)};
    descriptors[1] = {transferPhysical, bytes, (uint16_t)(operation == kWrite ? 1 : 3), 2};
    descriptors[2] = {queuePhysical + 528, 1, 2, 0};
    auto *available = reinterpret_cast<volatile uint16_t *>(queue + 128);
    available[2 + availableIndex % kQueueSize] = 0;
    dmaBarrier();
    available[1] = ++availableIndex;
    dmaBarrier();
    write32(0x50, 0);
    auto *used = reinterpret_cast<volatile uint16_t *>(queue + 256);
    uint64_t deadline;
    clock_interval_to_deadline(30, kSecondScale, &deadline);   // a busy or sleeping Mac answers late
    while (used[1] == usedIndex) {
        if (mach_absolute_time() >= deadline) {
            running = false;                                   // the request may still be carried out: the queue is not used again
            native_data_store_failures = native_data_store_failures + 1;
            return false;
        }
        IODelay(1);
    }
    dmaBarrier();
    ++usedIndex;
    const uint32_t interrupts = read32(0x60) & 3;
    if (interrupts) write32(0x64, interrupts);
    if (*status) native_data_store_failures = native_data_store_failures + 1;
    return *status == 0;
}

// The transport at `base` if it is the disk; its registers are left reset otherwise.
bool start(uintptr_t base) {
    registers = base;
    if (read32(0) != 0x74726976 || read32(4) != 2 || read32(8) != 2) return false;
    write32(0x14, 0);
    const uint32_t low = read32(0x10);
    write32(0x14, 1);
    if (low & 1u << 5 || !(read32(0x10) & 1)) return false;    // read-only: VirtioMmioBlock's
    write32(0x70, 0);
    for (unsigned i = 0; read32(0x70) && i < 1000; i++) IODelay(10);
    write32(0x70, 1); write32(0x70, 3);
    flushes = low >> 9 & 1;
    write32(0x24, 0); write32(0x20, low & 1u << 9);
    write32(0x24, 1); write32(0x20, 1);
    write32(0x70, 11);
    bool good = read32(0x70) & 8;
    write32(0x30, 0);
    good = good && !read32(0x44) && read32(0x34) >= kQueueSize;
    if (good) {
        bzero(queueMemory->getBytesNoCopy(), kBlock);
        *reinterpret_cast<volatile uint16_t *>(static_cast<unsigned char *>(queueMemory->getBytesNoCopy()) + 128) = 1;   // polled
        availableIndex = usedIndex = 0;
        dmaBarrier();
        write32(0x38, kQueueSize);
        writeAddress(0x80, queuePhysical); writeAddress(0x90, queuePhysical + 128); writeAddress(0xa0, queuePhysical + 256);
        write32(0x44, 1);
        sectors = read32(0x100) | (uint64_t)read32(0x104) << 32;
        write32(0x70, 15);
        running = good = (read32(0x70) & 15) == 15;
    }
    char *name = static_cast<char *>(transferMemory->getBytesNoCopy());
    bzero(name, 20);
    if (good && request(kIdentify, 0, 20) && !strncmp(name, "owner-data", 20)) return true;
    running = false;
    write32(0x70, 0);
    return false;
}

void find() {
    if (native_data_store_stage) return;
    native_data_store_stage = 1;
    const IOOptionBits options = static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous);
    lock = IOLockAlloc();
    queueMemory = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, options, kBlock, kBlock);
    transferMemory = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, options, kTransfer, kBlock);
    if (!lock || !queueMemory || !transferMemory) return;
    IOByteCount length = 0;
    queuePhysical = queueMemory->getPhysicalSegment(0, &length);
    transferPhysical = transferMemory->getPhysicalSegment(0, &length);
    if (!queuePhysical || !transferPhysical || length < kTransfer) return;
    OSDictionary *matching = IOService::nameMatching("virtio,mmio");
    OSIterator *services = matching ? IOService::getMatchingServices(matching) : nullptr;
    OSSafeReleaseNULL(matching);
    if (!services) return;
    while (IOService *provider = OSDynamicCast(IOService, services->getNextObject())) {
        IOMemoryMap *mapping = provider->mapDeviceMemoryWithIndex(0);
        if (!mapping) continue;
        if (mapping->getLength() >= 0x200 && start(mapping->getVirtualAddress())) {
            native_data_store_bytes = sectors * 512;
            native_data_store_stage = 2;
            break;                                             // the mapping stays
        }
        mapping->release();
    }
    services->release();
}

int transfer(Operation operation, uint64_t block, uint32_t count, void *memory) {
    if (!count || block > sectors / 8 || count > sectors / 8 - block) return 0;
    bool good = true;
    IOLockLock(lock);
    for (uint32_t done = 0; good && done < count;) {
        const uint32_t blocks = min(count - done, kTransfer / kBlock), bytes = blocks * kBlock;
        void *here = static_cast<uint8_t *>(memory) + (uint64_t)done * kBlock;
        if (operation == kWrite) memcpy(transferMemory->getBytesNoCopy(), here, bytes);
        good = running && request(operation, (block + done) * 8, bytes);
        if (good && operation == kRead) memcpy(here, transferMemory->getBytesNoCopy(), bytes);
        done += blocks;
    }
    IOLockUnlock(lock);
    return good;
}
}

// 2: read and written. 0 without the disk: RamBlock then keeps a small volume in memory.
unsigned native_ufs_store_mode(void) {
    find();
    return native_data_store_stage >= 2 ? 2 : 0;
}
int native_ufs_store_open(uint64_t blocks, uint64_t *first, const char **why) {
    find();
    if (!running || blocks > sectors / 8) {
        if (why) *why = running ? "the file is smaller than the Data volume" : "no disk";
        return 0;
    }
    if (first) *first = 0;
    native_data_store_stage = 3;
    return 1;
}
int native_ufs_store_read(uint64_t block, uint32_t count, void *to) {
    native_data_store_reads = native_data_store_reads + 1;
    return transfer(kRead, block, count, to);
}
int native_ufs_store_readv(const NativeUfsStoreRun *runs, uint32_t count) {
    for (uint32_t i = 0; i < count; i++)
        if (!native_ufs_store_read(runs[i].rel, runs[i].blocks, runs[i].dst)) return 0;
    return 1;
}
int native_ufs_store_write_cached(uint64_t block, uint32_t count, const void *from) {
    native_data_store_writes = native_data_store_writes + 1;
    return transfer(kWrite, block, count, const_cast<void *>(from));
}
int native_ufs_store_sync(void) {
    if (!running) return 0;
    if (!flushes) return 1;
    native_data_store_flushes = native_data_store_flushes + 1;
    IOLockLock(lock);
    const bool good = running && request(kFlush, 0, 0);
    IOLockUnlock(lock);
    return good;
}
int native_ufs_store_write(uint64_t block, uint32_t count, const void *from) {
    return native_ufs_store_write_cached(block, count, from) && native_ufs_store_sync();
}
unsigned native_ufs_store_gpt_check(void) {return 0;}   // the disk has no partitions to protect
