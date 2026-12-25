// unixnu_sapd.mm — On-device FairPlay SAP (Mescal) + Absinthe/NAC signing daemon for fuxi iOS 27.
//
// Dual-engine Unicorn v2.1.1 (strict W^X) sandbox on 127.0.0.1:8099:
//   1. Absinthe/NAC (Apple ID / iCloud sign-in):
//      Runs Apple OS X 10.9 AOSKit x86-64 Mach-O slice inside Unicorn x86-64,
//      performs live setup.icloud.com/setup/qualify/{cert,session} handshake,
//      and serves GET /absinthe-healthz (/healthz) + POST /absinthe-sign (/absinthe).
//   2. FairPlay SAP (App Store / Media Services Mescal, optional when .so staged):
//      Runs Apple Music arm64-v8a libstoreapi.so + libCoreFP.so inside Unicorn arm64,
//      performs live FairPlay SAP v1 (mode 200) handshake, and serves
//      POST /sign (/mescal-sign, /mescal), plus account-creation priming on the same session:
//      POST /prime (FairPlaySAPPrimeForAction, action 100), POST /verify-prime
//      (FairPlaySAPProcessResponse) and GET /warmup (establish the session off the caller's thread).
//   3. GET /health -> unified JSON status for both engines (zero boot-time network I/O).
//
// Compiled as standard arm64 (NOT arm64e) so Unicorn JIT calls do not emit PAC.

#import <Foundation/Foundation.h>
#include <CommonCrypto/CommonDigest.h>
#include <os/log.h>
#include <zlib.h>
#include <unicorn/unicorn.h>
#include <unicorn/x86.h>

#define FUXI_NAC_USE_UNICORN_HEADERS 1
#include "absinthe_nac.h"

static_assert(sizeof(fuxi_uc_hook) == sizeof(uc_hook), "fuxi_uc_hook must match uc_hook");

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <map>
#include <string>
#include <vector>

#include "../anisetted/anisetted_http.h"

static os_log_t g_log = NULL;
static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int /*sig*/) { g_stop = 1; }

static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)ts.tv_nsec / 1000000LL;
}

static void set_socket_flags(int fd) {
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    int fl = fcntl(fd, F_GETFD, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}

// ============================================================================
// ELF64 structures (AArch64)
// ============================================================================
struct Elf64_Ehdr {
    uint8_t  e_ident[16];
    uint16_t e_type, e_machine;
    uint32_t e_version;
    uint64_t e_entry, e_phoff, e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
};
struct Elf64_Phdr {
    uint32_t p_type, p_flags;
    uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
};
struct Elf64_Shdr {
    uint32_t sh_name, sh_type;
    uint64_t sh_flags, sh_addr, sh_offset, sh_size;
    uint32_t sh_link, sh_info;
    uint64_t sh_addralign, sh_entsize;
};
struct Elf64_Sym {
    uint32_t st_name;
    uint8_t  st_info, st_other;
    uint16_t st_shndx;
    uint64_t st_value, st_size;
};
struct Elf64_Rela {
    uint64_t r_offset, r_info;
    int64_t  r_addend;
};

static constexpr uint32_t PT_LOAD = 1;
static constexpr uint32_t R_AARCH64_ABS64 = 257;
static constexpr uint32_t R_AARCH64_GLOB_DAT = 1025;
static constexpr uint32_t R_AARCH64_JUMP_SLOT = 1026;
static constexpr uint32_t R_AARCH64_RELATIVE = 1027;

// Linux AArch64 struct stat (128 bytes)
struct linux_aarch64_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint64_t __pad1;
    int64_t  st_size;
    int32_t  st_blksize;
    int32_t  __pad2;
    int64_t  st_blocks;
    int64_t  st_atim_sec, st_atim_nsec;
    int64_t  st_mtim_sec, st_mtim_nsec;
    int64_t  st_ctim_sec, st_ctim_nsec;
    uint32_t __pad3[2];
};

static uint64_t page_align_down(uint64_t x) { return x & ~0xFFFULL; }
static uint64_t page_align_up(uint64_t x) { return (x + 0xFFFULL) & ~0xFFFULL; }

// ============================================================================
// Unicorn ARM64 Guest Runtime with Free-List Heap Allocator
// ============================================================================
static constexpr uint64_t kHeapBase    = 0x30000000ULL;
static constexpr uint64_t kHeapSize    = 0x01000000ULL; // 16 MiB
static constexpr uint64_t kStackBase   = 0x40000000ULL;
static constexpr uint64_t kStackSize   = 0x00200000ULL; // 2 MiB
static constexpr uint64_t kTlsBase     = 0x42000000ULL;
static constexpr uint64_t kTlsSize     = 0x00010000ULL;
static constexpr uint64_t kErrnoAddr   = 0x42001000ULL;
static constexpr uint64_t kStubBase        = 0x50000000ULL;
static constexpr uint64_t kStubSize        = 0x00020000ULL;
static constexpr uint64_t kOnceRetSentinel = 0x5001FFE0ULL;
static constexpr uint64_t kRetSentinel     = 0x5001FFF0ULL;

struct HeapBlock {
    uint64_t addr;
    size_t   size;
    bool     used;
};

struct LoadedElf {
    std::string name;
    uint64_t base = 0;
    uint64_t size = 0;
    std::map<std::string, uint64_t> exports;
    std::vector<uint64_t> init_funcs;
};

struct GuestEngine {
    uc_engine *uc = nullptr;
    uc_hook stub_hook = 0;
    uc_hook unmapped_hook = 0;
    std::string lib_dir;
    std::string fallback_lib_dir;
    std::string active_lib_dir;
    std::string serial = "FUXI24A4460001";

    uint64_t next_elf_base = 0x10000000ULL;
    std::vector<HeapBlock> heap_blocks;
    std::map<std::string, LoadedElf> elfs;
    std::map<uint64_t, std::string> dl_handles;
    uint64_t next_dl_handle = 0x70000001ULL;

    std::vector<std::string> stub_names;
    std::map<std::string, uint64_t> stub_addrs;
    std::map<uint32_t, uint64_t> tls_keys;
    std::vector<uint64_t> once_lr_stack;
    uint32_t next_tls_key = 1;

    void init_heap() {
        heap_blocks.clear();
        heap_blocks.push_back({kHeapBase, (size_t)kHeapSize, false});
    }

    uint64_t gmalloc(size_t sz) {
        if (sz == 0) sz = 16;
        sz = (sz + 15ULL) & ~15ULL;
        for (size_t i = 0; i < heap_blocks.size(); ++i) {
            if (!heap_blocks[i].used && heap_blocks[i].size >= sz) {
                uint64_t addr = heap_blocks[i].addr;
                size_t rem = heap_blocks[i].size - sz;
                heap_blocks[i].size = sz;
                heap_blocks[i].used = true;
                if (rem >= 16) {
                    heap_blocks.insert(heap_blocks.begin() + (ptrdiff_t)i + 1, {addr + sz, rem, false});
                }
                return addr;
            }
        }
        return 0;
    }

    uint64_t gcalloc(size_t n, size_t sz) {
        if (n != 0 && sz > SIZE_MAX / n) return 0;
        size_t total = n * sz;
        uint64_t addr = gmalloc(total);
        if (addr && total) {
            std::vector<uint8_t> zeros(total, 0);
            uc_mem_write(uc, addr, zeros.data(), total);
        }
        return addr;
    }

    size_t gsize(uint64_t addr) const {
        for (const auto &b : heap_blocks) {
            if (b.used && b.addr == addr) return b.size;
        }
        return 0;
    }

    void gfree(uint64_t addr) {
        if (!addr) return;
        for (size_t i = 0; i < heap_blocks.size(); ++i) {
            if (heap_blocks[i].addr == addr && heap_blocks[i].used) {
                heap_blocks[i].used = false;
                if (i + 1 < heap_blocks.size() && !heap_blocks[i + 1].used) {
                    heap_blocks[i].size += heap_blocks[i + 1].size;
                    heap_blocks.erase(heap_blocks.begin() + (ptrdiff_t)i + 1);
                }
                if (i > 0 && !heap_blocks[i - 1].used) {
                    heap_blocks[i - 1].size += heap_blocks[i].size;
                    heap_blocks.erase(heap_blocks.begin() + (ptrdiff_t)i);
                }
                return;
            }
        }
    }

    uint64_t grealloc(uint64_t old_addr, size_t new_sz) {
        if (!old_addr) return gmalloc(new_sz);
        if (new_sz == 0) {
            gfree(old_addr);
            return 0;
        }
        size_t old_sz = gsize(old_addr);
        if (old_sz >= new_sz) return old_addr;
        uint64_t fresh = gmalloc(new_sz);
        if (!fresh) return 0;
        if (old_sz > 0) {
            std::vector<uint8_t> tmp(old_sz);
            uc_mem_read(uc, old_addr, tmp.data(), old_sz);
            uc_mem_write(uc, fresh, tmp.data(), old_sz);
        }
        gfree(old_addr);
        return fresh;
    }

    std::string read_cstr(uint64_t addr, size_t maxLen = 4096) {
        if (!addr) return "";
        std::string s;
        char buf[256];
        while (s.size() < maxLen) {
            size_t chunk = std::min(sizeof(buf), maxLen - s.size());
            if (uc_mem_read(uc, addr + s.size(), buf, chunk) != UC_ERR_OK) break;
            for (size_t i = 0; i < chunk; ++i) {
                if (buf[i] == '\0') return s;
                s.push_back(buf[i]);
            }
        }
        return s;
    }

    uint64_t alloc_cstr(const std::string &s) {
        uint64_t addr = gmalloc(s.size() + 1);
        if (addr) uc_mem_write(uc, addr, s.c_str(), s.size() + 1);
        return addr;
    }

    uint64_t get_or_create_stub(const std::string &name) {
        auto it = stub_addrs.find(name);
        if (it != stub_addrs.end()) return it->second;
        uint64_t idx = stub_names.size();
        uint64_t addr = kStubBase + idx * 4;
        stub_names.push_back(name);
        stub_addrs[name] = addr;
        uint32_t ret_insn = 0xd65f03c0U;
        uc_mem_write(uc, addr, &ret_insn, 4);
        return addr;
    }

    uint64_t resolve_symbol(const std::string &name) {
        for (auto &kv : elfs) {
            auto it = kv.second.exports.find(name);
            if (it != kv.second.exports.end()) return it->second;
        }
        return get_or_create_stub(name);
    }

    bool load_elf(const std::string &filename, LoadedElf **out = nullptr) {
        auto existing = elfs.find(filename);
        if (existing != elfs.end()) {
            if (out) *out = &existing->second;
            return true;
        }
        const std::string &dir = active_lib_dir.empty() ? lib_dir : active_lib_dir;
        std::string full = (filename.find('/') != std::string::npos) ? filename : (dir + "/" + filename);
        FILE *f = fopen(full.c_str(), "rb");
        if (!f) {
            os_log_error(g_log, "unixnu-sapd: failed to open ELF %{public}s errno=%d", full.c_str(), errno);
            return false;
        }
        fseek(f, 0, SEEK_END);
        long fsz = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (fsz <= 0) {
            fclose(f);
            return false;
        }
        std::vector<uint8_t> data((size_t)fsz);
        if (fread(data.data(), 1, data.size(), f) != data.size()) {
            fclose(f);
            return false;
        }
        fclose(f);

        if (data.size() < sizeof(Elf64_Ehdr) || memcmp(data.data(), "\x7f""ELF", 4) != 0) return false;
        const auto *eh = (const Elf64_Ehdr *)data.data();

        uint64_t min_va = UINT64_MAX, max_va = 0;
        for (uint16_t i = 0; i < eh->e_phnum; ++i) {
            const auto *ph = (const Elf64_Phdr *)(data.data() + eh->e_phoff + i * eh->e_phentsize);
            if (ph->p_type == PT_LOAD) {
                if (ph->p_vaddr < min_va) min_va = ph->p_vaddr;
                if (ph->p_vaddr + ph->p_memsz > max_va) max_va = ph->p_vaddr + ph->p_memsz;
            }
        }
        uint64_t base = next_elf_base;
        uint64_t map_size = page_align_up(max_va - page_align_down(min_va));
        next_elf_base = page_align_up(base + map_size + 0x01000000ULL);

        uc_err err = uc_mem_map(uc, base, map_size, UC_PROT_ALL);
        if (err != UC_ERR_OK) {
            os_log_error(g_log, "unixnu-sapd: uc_mem_map(%{public}s) failed: %{public}s",
                         filename.c_str(), uc_strerror(err));
            return false;
        }

        for (uint16_t i = 0; i < eh->e_phnum; ++i) {
            const auto *ph = (const Elf64_Phdr *)(data.data() + eh->e_phoff + i * eh->e_phentsize);
            if (ph->p_type == PT_LOAD && ph->p_filesz > 0) {
                uc_mem_write(uc, base + ph->p_vaddr, data.data() + ph->p_offset, ph->p_filesz);
            }
        }

        LoadedElf &elf = elfs[filename];
        elf.name = filename;
        elf.base = base;
        elf.size = map_size;

        const auto *shs = (const Elf64_Shdr *)(data.data() + eh->e_shoff);
        const char *shstr = (const char *)(data.data() + shs[eh->e_shstrndx].sh_offset);
        const Elf64_Shdr *dynsym_sh = nullptr, *dynstr_sh = nullptr;
        std::vector<const Elf64_Shdr *> rela_shs;
        for (uint16_t i = 0; i < eh->e_shnum; ++i) {
            const char *sn = shstr + shs[i].sh_name;
            if (shs[i].sh_type == 11) dynsym_sh = &shs[i];
            else if (!strcmp(sn, ".dynstr")) dynstr_sh = &shs[i];
            else if (shs[i].sh_type == 4) rela_shs.push_back(&shs[i]);
            else if (shs[i].sh_type == 14) {
                // Note: Android arm64 libraries such as libstoreservicescore.so store zeroed
                // .init_array slots populated only via R_AARCH64_RELATIVE; skip unrelocated
                // entries here (and avoid executing unrelated C++ module constructors).
                for (uint64_t o = 0; o + 8 <= shs[i].sh_size; o += 8) {
                    uint64_t fn = 0;
                    memcpy(&fn, data.data() + shs[i].sh_offset + o, 8);
                    if (fn && fn != UINT64_MAX) elf.init_funcs.push_back(base + fn);
                }
            }
        }

        const auto *syms = dynsym_sh ? (const Elf64_Sym *)(data.data() + dynsym_sh->sh_offset) : nullptr;
        size_t nsyms = dynsym_sh ? (dynsym_sh->sh_size / sizeof(Elf64_Sym)) : 0;
        const char *dynstr = dynstr_sh ? (const char *)(data.data() + dynstr_sh->sh_offset) : "";

        for (size_t i = 0; i < nsyms; ++i) {
            if (syms[i].st_name && syms[i].st_shndx != 0 && syms[i].st_value != 0) {
                elf.exports[dynstr + syms[i].st_name] = base + syms[i].st_value;
            }
        }

        for (const auto *rsh : rela_shs) {
            size_t count = rsh->sh_size / sizeof(Elf64_Rela);
            const auto *relas = (const Elf64_Rela *)(data.data() + rsh->sh_offset);
            for (size_t i = 0; i < count; ++i) {
                uint32_t rtype = (uint32_t)(relas[i].r_info & 0xFFFFFFFFULL);
                uint32_t rsym  = (uint32_t)(relas[i].r_info >> 32);
                uint64_t target_addr = base + relas[i].r_offset;
                uint64_t val = 0;
                if (rtype == R_AARCH64_RELATIVE) {
                    val = base + (uint64_t)relas[i].r_addend;
                } else if (rtype == R_AARCH64_GLOB_DAT || rtype == R_AARCH64_JUMP_SLOT || rtype == R_AARCH64_ABS64) {
                    if (rsym < nsyms) {
                        const char *sname = dynstr + syms[rsym].st_name;
                        if (syms[rsym].st_shndx != 0 && syms[rsym].st_value != 0) {
                            val = base + syms[rsym].st_value + (uint64_t)relas[i].r_addend;
                        } else {
                            val = resolve_symbol(sname) + (uint64_t)relas[i].r_addend;
                        }
                    }
                } else {
                    continue;
                }
                uc_mem_write(uc, target_addr, &val, 8);
            }
        }

        os_log_error(g_log, "unixnu-sapd: loaded %{public}s @ 0x%llx (size=0x%llx, exports=%zu)",
                     filename.c_str(), (unsigned long long)base, (unsigned long long)map_size, elf.exports.size());
        if (out) *out = &elf;
        return true;
    }

    uint64_t call(uint64_t fn, uint64_t a0 = 0, uint64_t a1 = 0, uint64_t a2 = 0,
                  uint64_t a3 = 0, uint64_t a4 = 0, uint64_t a5 = 0, uint64_t a6 = 0,
                  uint64_t a7 = 0) {
        once_lr_stack.clear();
        uint64_t sp = kStackBase + kStackSize - 0x4000;
        uint64_t lr = kRetSentinel;
        uc_reg_write(uc, UC_ARM64_REG_SP, &sp);
        uc_reg_write(uc, UC_ARM64_REG_LR, &lr);
        uc_reg_write(uc, UC_ARM64_REG_X0, &a0);
        uc_reg_write(uc, UC_ARM64_REG_X1, &a1);
        uc_reg_write(uc, UC_ARM64_REG_X2, &a2);
        uc_reg_write(uc, UC_ARM64_REG_X3, &a3);
        uc_reg_write(uc, UC_ARM64_REG_X4, &a4);
        uc_reg_write(uc, UC_ARM64_REG_X5, &a5);
        uc_reg_write(uc, UC_ARM64_REG_X6, &a6);
        uc_reg_write(uc, UC_ARM64_REG_X7, &a7);

        uc_err err = uc_emu_start(uc, fn, kRetSentinel, 0, 0);
        if (err != UC_ERR_OK) {
            uint64_t pc = 0;
            uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
            os_log_error(g_log, "unixnu-sapd: uc_emu_start(0x%llx) error=%{public}s pc=0x%llx",
                         (unsigned long long)fn, uc_strerror(err), (unsigned long long)pc);
        }
        uint64_t ret = 0;
        uc_reg_read(uc, UC_ARM64_REG_X0, &ret);
        return ret;
    }
};

// ============================================================================
// Linux <-> Darwin helpers & HLE Stub Dispatcher
// ============================================================================
static int translate_linux_oflags(int lf) {
    int df = lf & 3;
    if (lf & 0x0040) df |= O_CREAT;
    if (lf & 0x0080) df |= O_EXCL;
    if (lf & 0x0200) df |= O_TRUNC;
    if (lf & 0x0400) df |= O_APPEND;
    if (lf & 0x0800) df |= O_NONBLOCK;
    if (lf & 0x80000) df |= O_CLOEXEC;
    return df;
}

static void fill_linux_stat(const struct stat &st, linux_aarch64_stat &lst) {
    memset(&lst, 0, sizeof(lst));
    lst.st_dev = (uint64_t)st.st_dev;
    lst.st_ino = (uint64_t)st.st_ino;
    lst.st_mode = (uint32_t)st.st_mode;
    lst.st_nlink = (uint32_t)st.st_nlink;
    lst.st_uid = (uint32_t)st.st_uid;
    lst.st_gid = (uint32_t)st.st_gid;
    lst.st_rdev = (uint64_t)st.st_rdev;
    lst.st_size = (int64_t)st.st_size;
    lst.st_blksize = (int32_t)st.st_blksize;
    lst.st_blocks = (int64_t)st.st_blocks;
    lst.st_atim_sec = st.st_atimespec.tv_sec;
    lst.st_atim_nsec = st.st_atimespec.tv_nsec;
    lst.st_mtim_sec = st.st_mtimespec.tv_sec;
    lst.st_mtim_nsec = st.st_mtimespec.tv_nsec;
    lst.st_ctim_sec = st.st_ctimespec.tv_sec;
    lst.st_ctim_nsec = st.st_ctimespec.tv_nsec;
}

static void set_guest_errno(GuestEngine *eng, int e) {
    int32_t v = e;
    uc_mem_write(eng->uc, kErrnoAddr, &v, 4);
}

static void stub_dispatcher(uc_engine *uc, uint64_t address, uint32_t /*size*/, void *user_data) {
    auto *eng = (GuestEngine *)user_data;
    if (address == kRetSentinel) {
        uc_emu_stop(uc);
        return;
    }
    if (address == kOnceRetSentinel) {
        uint64_t saved_lr = kRetSentinel;
        if (!eng->once_lr_stack.empty()) {
            saved_lr = eng->once_lr_stack.back();
            eng->once_lr_stack.pop_back();
        }
        // POSIX pthread_once() must return 0 once the init routine finishes.
        uint64_t zero = 0;
        uc_reg_write(uc, UC_ARM64_REG_X0, &zero);
        uc_reg_write(uc, UC_ARM64_REG_LR, &saved_lr);
        uc_reg_write(uc, UC_ARM64_REG_PC, &saved_lr);
        return;
    }
    uint64_t idx = (address - kStubBase) / 4;
    if (idx >= eng->stub_names.size()) return;
    const std::string &sym = eng->stub_names[idx];

    uint64_t x[8];
    int regs[8] = {UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                   UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7};
    for (int i = 0; i < 8; ++i) uc_reg_read(uc, regs[i], &x[i]);
    uint64_t ret = 0;

    if (sym == "malloc") {
        ret = eng->gmalloc((size_t)x[0]);
    } else if (sym == "calloc") {
        ret = eng->gcalloc((size_t)x[0], (size_t)x[1]);
    } else if (sym == "realloc") {
        ret = eng->grealloc(x[0], (size_t)x[1]);
    } else if (sym == "free") {
        eng->gfree(x[0]);
    } else if (sym == "posix_memalign") {
        uint64_t ptr = eng->gmalloc((size_t)x[2]);
        uc_mem_write(uc, x[0], &ptr, 8);
        ret = ptr ? 0 : ENOMEM;
    } else if (sym == "memcpy" || sym == "memmove" || sym == "__memcpy_chk") {
        if (x[2] > 0) {
            std::vector<uint8_t> buf((size_t)x[2]);
            uc_mem_read(uc, x[1], buf.data(), buf.size());
            uc_mem_write(uc, x[0], buf.data(), buf.size());
        }
        ret = x[0];
    } else if (sym == "memset" || sym == "__memset_chk") {
        if (x[2] > 0) {
            std::vector<uint8_t> buf((size_t)x[2], (uint8_t)(x[1] & 0xFF));
            uc_mem_write(uc, x[0], buf.data(), buf.size());
        }
        ret = x[0];
    } else if (sym == "memcmp") {
        std::vector<uint8_t> a((size_t)x[2]), b((size_t)x[2]);
        uc_mem_read(uc, x[0], a.data(), a.size());
        uc_mem_read(uc, x[1], b.data(), b.size());
        ret = (uint64_t)(int64_t)memcmp(a.data(), b.data(), a.size());
    } else if (sym == "memchr" || sym == "__memchr_chk") {
        std::vector<uint8_t> a((size_t)x[2]);
        uc_mem_read(uc, x[0], a.data(), a.size());
        void *p = memchr(a.data(), (int)(x[1] & 0xFF), a.size());
        ret = p ? (x[0] + (uint64_t)((uint8_t *)p - a.data())) : 0;
    } else if (sym == "strncpy") {
        std::string src = eng->read_cstr(x[1], (size_t)x[2]);
        std::vector<char> dst((size_t)x[2], 0);
        memcpy(dst.data(), src.data(), std::min(src.size(), dst.size()));
        uc_mem_write(uc, x[0], dst.data(), dst.size());
        ret = x[0];
    } else if (sym == "strlcpy") {
        std::string src = eng->read_cstr(x[1], 65536);
        size_t cap = (size_t)x[2];
        if (cap > 0) {
            size_t copy = std::min(src.size(), cap - 1);
            std::vector<char> dst(copy + 1, 0);
            memcpy(dst.data(), src.data(), copy);
            uc_mem_write(uc, x[0], dst.data(), dst.size());
        }
        ret = src.size();
    } else if (sym == "strlen") {
        ret = eng->read_cstr(x[0], 65536).size();
    } else if (sym == "strnlen") {
        ret = eng->read_cstr(x[0], (size_t)x[1]).size();
    } else if (sym == "strcmp") {
        ret = (uint64_t)(int64_t)strcmp(eng->read_cstr(x[0]).c_str(), eng->read_cstr(x[1]).c_str());
    } else if (sym == "strncmp") {
        ret = (uint64_t)(int64_t)strncmp(eng->read_cstr(x[0], (size_t)x[2]).c_str(),
                                         eng->read_cstr(x[1], (size_t)x[2]).c_str(), (size_t)x[2]);
    } else if (sym == "arc4random") {
        ret = arc4random();
    } else if (sym == "arc4random_buf") {
        if (x[0] && x[1] > 0) {
            std::vector<uint8_t> buf((size_t)x[1]);
            arc4random_buf(buf.data(), buf.size());
            uc_mem_write(uc, x[0], buf.data(), buf.size());
        }
        ret = 0;
    } else if (sym == "getrandom") {
        if (x[0] && x[1] > 0) {
            std::vector<uint8_t> buf((size_t)x[1]);
            arc4random_buf(buf.data(), buf.size());
            uc_mem_write(uc, x[0], buf.data(), buf.size());
        }
        ret = x[1];
    } else if (sym == "rand") {
        ret = (uint64_t)(arc4random() & 0x7fffffffU);
    } else if (sym == "srand") {
        ret = 0;
    } else if (sym == "time") {
        time_t t = time(nullptr);
        if (x[0]) {
            int64_t v = (int64_t)t;
            uc_mem_write(uc, x[0], &v, 8);
        }
        ret = (uint64_t)(int64_t)t;
    } else if (sym == "gettimeofday") {
        struct timeval tv;
        int rc = gettimeofday(&tv, nullptr);
        if (rc == 0 && x[0]) {
            int64_t out[2] = { (int64_t)tv.tv_sec, (int64_t)tv.tv_usec };
            uc_mem_write(uc, x[0], out, sizeof(out));
        }
        ret = (uint64_t)(int64_t)rc;
    } else if (sym == "clock_gettime") {
        struct timespec ts;
        int rc = clock_gettime(CLOCK_REALTIME, &ts);
        if (rc == 0 && x[1]) {
            int64_t out[2] = { (int64_t)ts.tv_sec, (int64_t)ts.tv_nsec };
            uc_mem_write(uc, x[1], out, sizeof(out));
        }
        ret = (uint64_t)(int64_t)rc;
    } else if (sym == "__errno") {
        ret = kErrnoAddr;
    } else if (sym == "__system_property_get") {
        std::string prop = eng->read_cstr(x[0]);
        std::string val = "";
        if (prop == "ro.product.model") val = "Xiaomi 13";
        else if (prop == "ro.build.version.release") val = "14";
        else if (prop == "ro.build.version.sdk") val = "34";
        else if (prop == "ro.serialno" || prop == "ro.boot.serialno" || prop == "ril.serialnumber") val = eng->serial;
        uc_mem_write(uc, x[1], val.c_str(), val.size() + 1);
        ret = val.size();
    } else if (sym == "open") {
        std::string path = eng->read_cstr(x[0]);
        int flags = translate_linux_oflags((int)x[1]);
        mode_t mode = (mode_t)(x[2] & 0777);
        int fd = ::open(path.c_str(), flags, mode ? mode : 0644);
        if (fd < 0) set_guest_errno(eng, errno);
        ret = (uint64_t)(int64_t)fd;
    } else if (sym == "close") {
        int rc = ::close((int)x[0]);
        if (rc < 0) set_guest_errno(eng, errno);
        ret = (uint64_t)(int64_t)rc;
    } else if (sym == "read") {
        std::vector<uint8_t> buf((size_t)x[2]);
        ssize_t n = ::read((int)x[0], buf.data(), buf.size());
        if (n > 0) uc_mem_write(uc, x[1], buf.data(), (size_t)n);
        if (n < 0) set_guest_errno(eng, errno);
        ret = (uint64_t)(int64_t)n;
    } else if (sym == "pread") {
        std::vector<uint8_t> buf((size_t)x[2]);
        ssize_t n = ::pread((int)x[0], buf.data(), buf.size(), (off_t)x[3]);
        if (n > 0) uc_mem_write(uc, x[1], buf.data(), (size_t)n);
        if (n < 0) set_guest_errno(eng, errno);
        ret = (uint64_t)(int64_t)n;
    } else if (sym == "write") {
        std::vector<uint8_t> buf((size_t)x[2]);
        uc_mem_read(uc, x[1], buf.data(), buf.size());
        ssize_t n = ::write((int)x[0], buf.data(), buf.size());
        if (n < 0) set_guest_errno(eng, errno);
        ret = (uint64_t)(int64_t)n;
    } else if (sym == "fstat") {
        struct stat st;
        int rc = ::fstat((int)x[0], &st);
        if (rc == 0 && x[1]) {
            linux_aarch64_stat lst;
            fill_linux_stat(st, lst);
            uc_mem_write(uc, x[1], &lst, sizeof(lst));
        } else if (rc < 0) set_guest_errno(eng, errno);
        ret = (uint64_t)(int64_t)rc;
    } else if (sym == "lstat" || sym == "stat") {
        std::string path = eng->read_cstr(x[0]);
        struct stat st;
        int rc = (sym == "lstat") ? ::lstat(path.c_str(), &st) : ::stat(path.c_str(), &st);
        if (rc == 0 && x[1]) {
            linux_aarch64_stat lst;
            fill_linux_stat(st, lst);
            uc_mem_write(uc, x[1], &lst, sizeof(lst));
        } else if (rc < 0) set_guest_errno(eng, errno);
        ret = (uint64_t)(int64_t)rc;
    } else if (sym == "mkdir") {
        std::string path = eng->read_cstr(x[0]);
        int rc = ::mkdir(path.c_str(), (mode_t)(x[1] ? x[1] : 0755));
        if (rc < 0) set_guest_errno(eng, errno);
        ret = (uint64_t)(int64_t)rc;
    } else if (sym == "chmod") {
        std::string path = eng->read_cstr(x[0]);
        int rc = ::chmod(path.c_str(), (mode_t)x[1]);
        if (rc < 0) set_guest_errno(eng, errno);
        ret = (uint64_t)(int64_t)rc;
    } else if (sym == "ftruncate") {
        int rc = ::ftruncate((int)x[0], (off_t)x[1]);
        if (rc < 0) set_guest_errno(eng, errno);
        ret = (uint64_t)(int64_t)rc;
    } else if (sym == "unlink") {
        std::string path = eng->read_cstr(x[0]);
        int rc = ::unlink(path.c_str());
        if (rc < 0) set_guest_errno(eng, errno);
        ret = (uint64_t)(int64_t)rc;
    } else if (sym == "umask") {
        ret = (uint64_t)::umask((mode_t)x[0]);
    } else if (sym == "getpagesize") {
        ret = 4096;
    } else if (sym == "dlopen") {
        std::string path = eng->read_cstr(x[0]);
        std::string baseName = path;
        auto slash = path.rfind('/');
        if (slash != std::string::npos) baseName = path.substr(slash + 1);
        LoadedElf *loaded = nullptr;
        if (eng->load_elf(baseName, &loaded)) {
            uint64_t h = eng->next_dl_handle++;
            eng->dl_handles[h] = baseName;
            ret = h;
        } else {
            ret = 0;
        }
    } else if (sym == "dlsym") {
        std::string sname = eng->read_cstr(x[1]);
        auto hit = eng->dl_handles.find(x[0]);
        if (hit != eng->dl_handles.end()) {
            auto &elf = eng->elfs[hit->second];
            auto sit = elf.exports.find(sname);
            if (sit != elf.exports.end()) ret = sit->second;
        }
        if (!ret) ret = eng->resolve_symbol(sname);
    } else if (sym == "dlclose" || sym == "dlerror") {
        ret = 0;
    } else if (sym == "pthread_key_create") {
        uint32_t k = eng->next_tls_key++;
        eng->tls_keys[k] = 0;
        if (x[0]) uc_mem_write(uc, x[0], &k, 4);
        ret = 0;
    } else if (sym == "pthread_getspecific") {
        ret = eng->tls_keys[(uint32_t)x[0]];
    } else if (sym == "pthread_setspecific") {
        eng->tls_keys[(uint32_t)x[0]] = x[1];
        ret = 0;
    } else if (sym == "pthread_once") {
        uint32_t ctrl = 0;
        uc_mem_read(uc, x[0], &ctrl, 4);
        if (ctrl == 0 && x[1] != 0) {
            ctrl = 1;
            uc_mem_write(uc, x[0], &ctrl, 4);
            uint64_t caller_lr = 0;
            uc_reg_read(uc, UC_ARM64_REG_LR, &caller_lr);
            eng->once_lr_stack.push_back(caller_lr);
            uint64_t tramp = kOnceRetSentinel;
            uc_reg_write(uc, UC_ARM64_REG_LR, &tramp);
            uc_reg_write(uc, UC_ARM64_REG_PC, &x[1]);
            return;
        }
        ret = 0;
    } else if (sym.rfind("pthread_", 0) == 0 || sym == "__cxa_atexit" || sym == "__cxa_finalize" ||
               sym == "__register_atfork" || sym == "flock" || sym == "openlog" || sym == "closelog" ||
               sym == "__android_log_vprint") {
        ret = 0;
    } else if (sym == "atoi") {
        ret = (uint64_t)(int64_t)atoi(eng->read_cstr(x[0]).c_str());
    } else if (sym == "atoll") {
        ret = (uint64_t)(int64_t)atoll(eng->read_cstr(x[0]).c_str());
    } else {
        os_log_error(g_log, "unixnu-sapd: unhandled stub %{public}s(0x%llx, 0x%llx)",
                     sym.c_str(), (unsigned long long)x[0], (unsigned long long)x[1]);
        ret = 0;
    }

    uc_reg_write(uc, UC_ARM64_REG_X0, &ret);
}

static bool unmapped_mem_hook(uc_engine *uc, uc_mem_type type, uint64_t address,
                              int size, int64_t value, void * /*user_data*/) {
    uint64_t pc = 0, lr = 0;
    uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
    uc_reg_read(uc, UC_ARM64_REG_LR, &lr);
    os_log_error(g_log, "unixnu-sapd: UNMAPPED type=%d addr=0x%llx size=%d val=0x%llx pc=0x%llx lr=0x%llx",
                 (int)type, (unsigned long long)address, size, (unsigned long long)value,
                 (unsigned long long)pc, (unsigned long long)lr);
    return false;
}

// ============================================================================
// FairPlay SAP Session Manager (serialized under g_sap_mu)
// ============================================================================
struct FairPlayHWInfo {
    uint32_t idLength;
    uint8_t  id[20];
};

static constexpr int64_t kSapSessionTtlMs = 40LL * 60LL * 1000LL; // 40 min
static NSString *const kSapCertURL   = @"https://s.mzstatic.com/sap/setupCert.plist";
static NSString *const kSapSetupURL1 = @"https://fpinit.itunes.apple.com/v1/signSapSetup/legacy";
static NSString *const kSapSetupURL2 = @"https://fpinit.itunes.apple.com/v1/signSapSetup";
static NSString *const kSapUserAgent = @"AppStore/3.0 iOS/27.0.1 model/iPhone18,3 hwp/t8150 build/24A446 (6; dt:370) AMS/1";

struct SapService {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    GuestEngine eng;
    std::string state_dir = "/private/var/db/unixnu-auth/adi";
    bool engine_ready = false;

    uint64_t fn_load = 0;
    uint64_t fn_init = 0;
    uint64_t fn_exch = 0;
    uint64_t fn_sign = 0;
    uint64_t fn_tear = 0;
    uint64_t fn_prime = 0;   // FairPlaySAPPrimeForAction (account-creation priming)
    uint64_t fn_proc = 0;    // FairPlaySAPProcessResponse (verify server priming reply)

    uint64_t hw_g = 0;
    uint64_t sap_ctx = 0;
    int64_t  sap_established_ms = 0;
    std::vector<uint8_t> cached_cert;

    uint64_t signed_count = 0;
    uint64_t handshake_count = 0;
    uint64_t prime_count = 0;

    void load_or_create_hwid(FairPlayHWInfo &hw) {
        memset(&hw, 0, sizeof(hw));
        hw.idLength = 6;
        uint8_t def[6] = { 0x3c, 0x22, 0xfb, 0xd4, 0xf2, 0x12 };
        memcpy(hw.id, def, 6);

        std::string path = state_dir + "/sap_hwid.bin";
        FILE *f = fopen(path.c_str(), "rb");
        if (f) {
            uint8_t buf[6];
            if (fread(buf, 1, 6, f) == 6) {
                memcpy(hw.id, buf, 6);
                fclose(f);
                return;
            }
            fclose(f);
        }
        uint8_t fresh[6];
        arc4random_buf(fresh, 6);
        fresh[0] = (fresh[0] & 0xfe) | 0x02; // locally administered unicast MAC shape
        memcpy(hw.id, fresh, 6);
        (void)mkdir(state_dir.c_str(), 0755);
        FILE *wf = fopen(path.c_str(), "wb");
        if (wf) {
            (void)fwrite(fresh, 1, 6, wf);
            fclose(wf);
        }
    }

    static bool dir_has_sap_libs(const std::string &dir) {
        if (dir.empty()) return false;
        std::string core = dir + "/libCoreFP.so";
        std::string store = dir + "/libstoreapi.so";
        return access(core.c_str(), R_OK) == 0 && access(store.c_str(), R_OK) == 0;
    }

    std::string resolve_lib_dir() const {
        if (dir_has_sap_libs(eng.lib_dir)) return eng.lib_dir;
        if (dir_has_sap_libs(eng.fallback_lib_dir)) return eng.fallback_lib_dir;
        return "";
    }

    bool libs_available() const {
        return !resolve_lib_dir().empty();
    }

    bool ensure_engine_locked() {
        if (engine_ready) return true;
        std::string resolved_dir = resolve_lib_dir();
        if (resolved_dir.empty()) {
            return false;
        }
        eng.active_lib_dir = resolved_dir;
        uc_err err = uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &eng.uc);
        if (err != UC_ERR_OK) {
            os_log_error(g_log, "unixnu-sapd: uc_open failed: %{public}s", uc_strerror(err));
            return false;
        }
        uint64_t cpacr = (3ULL << 20);
        uc_reg_write(eng.uc, UC_ARM64_REG_CPACR_EL1, &cpacr);
        uc_mem_map(eng.uc, kHeapBase, kHeapSize, UC_PROT_READ | UC_PROT_WRITE);
        uc_mem_map(eng.uc, kStackBase, kStackSize, UC_PROT_READ | UC_PROT_WRITE);
        uc_mem_map(eng.uc, kTlsBase, kTlsSize, UC_PROT_READ | UC_PROT_WRITE);
        uc_mem_map(eng.uc, kStubBase, kStubSize, UC_PROT_READ | UC_PROT_EXEC);
        uint64_t tpidr = kTlsBase + 0x100;
        uc_reg_write(eng.uc, UC_ARM64_REG_TPIDR_EL0, &tpidr);
        uint32_t ret_insn = 0xd65f03c0U;
        uc_mem_write(eng.uc, kOnceRetSentinel, &ret_insn, 4);
        uc_mem_write(eng.uc, kRetSentinel, &ret_insn, 4);
        uc_hook_add(eng.uc, &eng.stub_hook, UC_HOOK_CODE, (void *)stub_dispatcher, &eng, kStubBase, kStubBase + kStubSize - 1);
        uc_hook_add(eng.uc, &eng.unmapped_hook, UC_HOOK_MEM_UNMAPPED, (void *)unmapped_mem_hook, &eng, 1, 0);
        eng.init_heap();

        LoadedElf *corefp = nullptr, *storeapi = nullptr;
        if (!eng.load_elf("libCoreFP.so", &corefp) || !eng.load_elf("libstoreapi.so", &storeapi)) {
            return false;
        }
        for (uint64_t fn : corefp->init_funcs) eng.call(fn);
        for (uint64_t fn : storeapi->init_funcs) eng.call(fn);

        fn_load = storeapi->exports["N8jdR29h"];
        fn_init = storeapi->exports["cp2g1b9ro"];
        fn_exch = storeapi->exports["Mib5yocT"];
        fn_sign = storeapi->exports["Fc3vhtJDvr"];
        fn_tear = storeapi->exports["IPaI1oem5iL"];
        // Optional: account-creation priming (FairPlaySAPPrimeForAction / ...ProcessResponse).
        // Absent exports leave /prime and /verify-prime disabled; /sign keeps working.
        fn_prime = storeapi->exports["jfkdDAjba3jd"];
        fn_proc  = storeapi->exports["gLg1CWr7p"];
        if (!fn_load || !fn_init || !fn_exch || !fn_sign) {
            os_log_error(g_log, "unixnu-sapd: missing libstoreapi.so SAP exports");
            return false;
        }
        if (!fn_prime || !fn_proc) {
            os_log_error(g_log, "unixnu-sapd: SAP priming exports absent (prime=%llu proc=%llu); /prime disabled",
                         (unsigned long long)fn_prime, (unsigned long long)fn_proc);
        }

        uint64_t dir_g = eng.alloc_cstr(eng.active_lib_dir);
        int32_t lrc = (int32_t)eng.call(fn_load, dir_g);
        eng.gfree(dir_g);
        if (lrc != 0) {
            os_log_error(g_log, "unixnu-sapd: FairPlayLoadLibraryWithPath(%{public}s) failed rc=%d",
                         eng.active_lib_dir.c_str(), lrc);
            return false;
        }

        FairPlayHWInfo hw;
        load_or_create_hwid(hw);
        hw_g = eng.gmalloc(sizeof(hw));
        if (!hw_g) return false;
        uc_mem_write(eng.uc, hw_g, &hw, sizeof(hw));

        engine_ready = true;
        os_log_error(g_log, "unixnu-sapd: Unicorn ARM64 SAP engine ready (dir=%{public}s hwid=%02x%02x%02x%02x%02x%02x)",
                     eng.active_lib_dir.c_str(), hw.id[0], hw.id[1], hw.id[2], hw.id[3], hw.id[4], hw.id[5]);
        return true;
    }

    NSData *http_sync(NSString *urlStr, NSString *method, NSData *body, NSString *contentType, NSInteger *codeOut) {
        if (codeOut) *codeOut = 0;
        NSURL *url = [NSURL URLWithString:urlStr];
        if (!url) return nil;
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                       timeoutInterval:15.0];
        req.HTTPMethod = method;
        [req setValue:kSapUserAgent forHTTPHeaderField:@"User-Agent"];
        if (contentType) [req setValue:contentType forHTTPHeaderField:@"Content-Type"];
        if (body) req.HTTPBody = body;

        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.timeoutIntervalForRequest = 15.0;
        cfg.timeoutIntervalForResource = 20.0;
        NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg];

        __block NSData *respData = nil;
        __block NSInteger status = 0;
        __block NSError *respErr = nil;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        NSURLSessionDataTask *task = [sess dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            respData = d;
            respErr = e;
            if ([r isKindOfClass:NSHTTPURLResponse.class]) {
                status = [(NSHTTPURLResponse *)r statusCode];
            }
            dispatch_semaphore_signal(sem);
        }];
        [task resume];
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20 * NSEC_PER_SEC)));
        [sess finishTasksAndInvalidate];

        if (codeOut) *codeOut = status;
        if (respErr || status != 200 || respData.length == 0) {
            os_log_error(g_log, "unixnu-sapd: HTTP %{public}@ %{public}@ -> status=%ld err=%{public}@",
                         method, urlStr, (long)status, respErr.localizedDescription ?: @"");
            return nil;
        }
        return respData;
    }

    void teardown_sap_locked() {
        if (sap_ctx && fn_tear && engine_ready) {
            eng.call(fn_tear, sap_ctx);
        }
        sap_ctx = 0;
        sap_established_ms = 0;
    }

    bool ensure_sap_session_locked() {
        if (!ensure_engine_locked()) return false;
        int64_t now = monotonic_ms();
        if (sap_ctx != 0 && (now - sap_established_ms) < kSapSessionTtlMs) {
            return true;
        }
        teardown_sap_locked();

        int64_t t0 = monotonic_ms();
        if (cached_cert.empty()) {
            NSInteger code = 0;
            NSData *raw = http_sync(kSapCertURL, @"GET", nil, nil, &code);
            if (!raw) return false;
            id pl = [NSPropertyListSerialization propertyListWithData:raw options:0 format:NULL error:nil];
            NSData *certData = [pl isKindOfClass:NSDictionary.class] ? ((NSDictionary *)pl)[@"sign-sap-setup-cert"] : nil;
            if (![certData isKindOfClass:NSData.class] || certData.length == 0) {
                os_log_error(g_log, "unixnu-sapd: setupCert.plist missing sign-sap-setup-cert");
                return false;
            }
            cached_cert.assign((const uint8_t *)certData.bytes, (const uint8_t *)certData.bytes + certData.length);
        }

        uint64_t ctx_ptr = eng.gmalloc(8);
        uint64_t zero = 0;
        uc_mem_write(eng.uc, ctx_ptr, &zero, 8);
        int32_t rc = (int32_t)eng.call(fn_init, ctx_ptr, hw_g);
        uint64_t ctx = 0;
        uc_mem_read(eng.uc, ctx_ptr, &ctx, 8);
        eng.gfree(ctx_ptr);
        if (rc != 0 || !ctx) {
            os_log_error(g_log, "unixnu-sapd: FairPlaySAPInit failed rc=%d", rc);
            return false;
        }

        uint64_t cert_g = eng.gmalloc(cached_cert.size());
        uint64_t out_ptr_g = eng.gmalloc(8);
        uint64_t out_len_g = eng.gmalloc(4);
        uint64_t ret_val_g = eng.gmalloc(4);
        uc_mem_write(eng.uc, cert_g, cached_cert.data(), cached_cert.size());
        uc_mem_write(eng.uc, out_ptr_g, &zero, 8);
        uc_mem_write(eng.uc, out_len_g, &zero, 4);
        uc_mem_write(eng.uc, ret_val_g, &zero, 4);

        rc = (int32_t)eng.call(fn_exch, 200, hw_g, ctx, cert_g, cached_cert.size(), out_ptr_g, out_len_g, ret_val_g);
        uint64_t out1_p = 0;
        uint32_t out1_len = 0;
        int32_t rv1 = 0;
        uc_mem_read(eng.uc, out_ptr_g, &out1_p, 8);
        uc_mem_read(eng.uc, out_len_g, &out1_len, 4);
        uc_mem_read(eng.uc, ret_val_g, &rv1, 4);
        eng.gfree(cert_g);

        if (rc != 0 || !out1_p || out1_len == 0) {
            os_log_error(g_log, "unixnu-sapd: FairPlaySAPExchange step1 failed rc=%d len=%u rv=%d", rc, out1_len, rv1);
            eng.gfree(out_ptr_g);
            eng.gfree(out_len_g);
            eng.gfree(ret_val_g);
            if (fn_tear) eng.call(fn_tear, ctx);
            return false;
        }
        std::vector<uint8_t> req1(out1_len);
        uc_mem_read(eng.uc, out1_p, req1.data(), out1_len);
        eng.gfree(out1_p);

        NSData *reqPlist = [NSPropertyListSerialization dataWithPropertyList:@{
            @"sign-sap-setup-buffer": [NSData dataWithBytes:req1.data() length:req1.size()]
        } format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
        NSInteger code = 0;
        NSData *servRaw = http_sync(kSapSetupURL1, @"POST", reqPlist, @"application/x-apple-plist", &code);
        if (!servRaw) {
            servRaw = http_sync(kSapSetupURL2, @"POST", reqPlist, @"application/x-apple-plist", &code);
        }
        NSData *servBuf = nil;
        if (servRaw) {
            id pl = [NSPropertyListSerialization propertyListWithData:servRaw options:0 format:NULL error:nil];
            if ([pl isKindOfClass:NSDictionary.class]) {
                id v = ((NSDictionary *)pl)[@"sign-sap-setup-buffer"];
                if ([v isKindOfClass:NSData.class]) servBuf = (NSData *)v;
            }
        }
        if (!servBuf || servBuf.length == 0) {
            os_log_error(g_log, "unixnu-sapd: signSapSetup missing server buffer (status=%ld)", (long)code);
            eng.gfree(out_ptr_g);
            eng.gfree(out_len_g);
            eng.gfree(ret_val_g);
            if (fn_tear) eng.call(fn_tear, ctx);
            return false;
        }

        uint64_t serv_g = eng.gmalloc(servBuf.length);
        uc_mem_write(eng.uc, serv_g, servBuf.bytes, servBuf.length);
        uc_mem_write(eng.uc, out_ptr_g, &zero, 8);
        uc_mem_write(eng.uc, out_len_g, &zero, 4);
        uc_mem_write(eng.uc, ret_val_g, &zero, 4);
        rc = (int32_t)eng.call(fn_exch, 200, hw_g, ctx, serv_g, servBuf.length, out_ptr_g, out_len_g, ret_val_g);
        uint64_t out2_p = 0;
        int32_t rv2 = 0;
        uc_mem_read(eng.uc, out_ptr_g, &out2_p, 8);
        uc_mem_read(eng.uc, ret_val_g, &rv2, 4);
        eng.gfree(serv_g);
        if (out2_p) eng.gfree(out2_p);
        eng.gfree(out_ptr_g);
        eng.gfree(out_len_g);
        eng.gfree(ret_val_g);

        if (rc != 0 || rv2 != 0) {
            os_log_error(g_log, "unixnu-sapd: FairPlaySAPExchange step2 failed rc=%d rv=%d", rc, rv2);
            if (fn_tear) eng.call(fn_tear, ctx);
            return false;
        }

        sap_ctx = ctx;
        sap_established_ms = monotonic_ms();
        handshake_count++;
        os_log_error(g_log, "unixnu-sapd: SAP v1 handshake #%llu OK in %lld ms (cert=%zu req=%zu serv=%lu)",
                     (unsigned long long)handshake_count,
                     (long long)(sap_established_ms - t0),
                     cached_cert.size(), req1.size(), (unsigned long)servBuf.length);
        return true;
    }

    bool sign_bytes(const uint8_t *data, size_t len, std::vector<uint8_t> &sig_out) {
        sig_out.clear();
        pthread_mutex_lock(&mu);
        bool ok = false;
        for (int attempt = 0; attempt < 2 && !ok; ++attempt) {
            if (!ensure_sap_session_locked()) break;
            uint64_t msg_g = eng.gmalloc(len ? len : 1);
            if (len > 0 && msg_g) {
                uc_mem_write(eng.uc, msg_g, data, len);
            }
            uint64_t out_ptr_g = eng.gmalloc(8);
            uint64_t out_len_g = eng.gmalloc(4);
            uint64_t zero = 0;
            uc_mem_write(eng.uc, out_ptr_g, &zero, 8);
            uc_mem_write(eng.uc, out_len_g, &zero, 4);

            int32_t rc = (int32_t)eng.call(fn_sign, sap_ctx, msg_g, len, out_ptr_g, out_len_g);
            uint64_t sig_p = 0;
            uint32_t sig_len = 0;
            uc_mem_read(eng.uc, out_ptr_g, &sig_p, 8);
            uc_mem_read(eng.uc, out_len_g, &sig_len, 4);

            eng.gfree(msg_g);
            eng.gfree(out_ptr_g);
            eng.gfree(out_len_g);

            if (rc == 0 && sig_p && sig_len > 0) {
                sig_out.resize(sig_len);
                uc_mem_read(eng.uc, sig_p, sig_out.data(), sig_len);
                eng.gfree(sig_p);
                signed_count++;
                if (signed_count <= 10 || (signed_count % 25) == 0) {
                    os_log_error(g_log, "unixnu-sapd: signed #%llu (%zu B -> %u B)",
                                 (unsigned long long)signed_count, len, sig_len);
                }
                ok = true;
            } else {
                if (sig_p) eng.gfree(sig_p);
                os_log_error(g_log, "unixnu-sapd: FairPlaySAPSign attempt=%d failed rc=%d len=%u; resetting session",
                             attempt, rc, sig_len);
                teardown_sap_locked();
            }
        }
        pthread_mutex_unlock(&mu);
        return ok;
    }

    // Establish the SAP session off the caller's critical path (so a later /prime on
    // StoreKitUIService's main thread is a fast local call, not a full network handshake).
    bool warmup() {
        pthread_mutex_lock(&mu);
        bool ok = ensure_sap_session_locked();
        pthread_mutex_unlock(&mu);
        return ok;
    }

    // FairPlaySAPPrimeForAction on the live session: the priming signature the account-creation
    // request must carry. Shares sap_ctx with sign_bytes/process_response so the whole flow is one session.
    bool prime_bytes(int action, const uint8_t *data, size_t len, std::vector<uint8_t> &out) {
        out.clear();
        if (!fn_prime) return false;
        pthread_mutex_lock(&mu);
        bool ok = false;
        if (ensure_sap_session_locked()) {
            uint64_t msg_g = eng.gmalloc(len ? len : 1);
            if (len > 0 && msg_g) uc_mem_write(eng.uc, msg_g, data, len);
            uint64_t out_ptr_g = eng.gmalloc(8);
            uint64_t out_len_g = eng.gmalloc(4);
            uint64_t zero = 0;
            uc_mem_write(eng.uc, out_ptr_g, &zero, 8);
            uc_mem_write(eng.uc, out_len_g, &zero, 4);

            int32_t rc = (int32_t)eng.call(fn_prime, sap_ctx, (uint64_t)(uint32_t)action,
                                           msg_g, (uint64_t)len, out_ptr_g, out_len_g);
            uint64_t sig_p = 0;
            uint32_t sig_len = 0;
            uc_mem_read(eng.uc, out_ptr_g, &sig_p, 8);
            uc_mem_read(eng.uc, out_len_g, &sig_len, 4);
            eng.gfree(msg_g);
            eng.gfree(out_ptr_g);
            eng.gfree(out_len_g);

            if (rc == 0 && sig_p && sig_len > 0) {
                out.resize(sig_len);
                uc_mem_read(eng.uc, sig_p, out.data(), sig_len);
                eng.gfree(sig_p);
                prime_count++;
                os_log_error(g_log, "unixnu-sapd: primed #%llu action=%d (%zu B -> %u B)",
                             (unsigned long long)prime_count, action, len, sig_len);
                ok = true;
            } else {
                if (sig_p) eng.gfree(sig_p);
                os_log_error(g_log, "unixnu-sapd: FairPlaySAPPrimeForAction failed rc=%d action=%d len=%zu",
                             rc, action, len);
            }
        }
        pthread_mutex_unlock(&mu);
        return ok;
    }

    // FairPlaySAPProcessResponse: fold the server's priming reply back into the live session
    // so subsequent signs match. Never re-handshakes (that would orphan the primed session).
    bool process_response(const uint8_t *sig, size_t len) {
        if (!fn_proc) return false;
        pthread_mutex_lock(&mu);
        bool ok = false;
        if (sap_ctx != 0 || ensure_sap_session_locked()) {
            uint64_t sig_g = eng.gmalloc(len ? len : 1);
            if (len > 0 && sig_g) uc_mem_write(eng.uc, sig_g, sig, len);
            int32_t rc = (int32_t)eng.call(fn_proc, sap_ctx, sig_g, (uint64_t)len, 0, 0);
            eng.gfree(sig_g);
            ok = (rc == 0);
            if (!ok) {
                os_log_error(g_log, "unixnu-sapd: FairPlaySAPProcessResponse failed rc=%d len=%zu", rc, len);
            }
        }
        pthread_mutex_unlock(&mu);
        return ok;
    }

    void snapshot_stats(bool &avail_out, bool &loaded_out, bool &ready_out,
                        uint64_t &signed_out, uint64_t &hs_out) {
        pthread_mutex_lock(&mu);
        avail_out = libs_available();
        loaded_out = engine_ready;
        ready_out = (sap_ctx != 0);
        signed_out = signed_count;
        hs_out = handshake_count;
        pthread_mutex_unlock(&mu);
    }
};

static SapService g_sap;

// ============================================================================
// On-Device Absinthe / NAC Signing Manager (Unicorn x86-64 + AOSKit_x86_64)
// ============================================================================
static fuxi_uc_err nac_uc_open(int arch, int mode, fuxi_uc_engine **uc) {
    return (fuxi_uc_err)uc_open((uc_arch)arch, (uc_mode)mode, uc);
}
static fuxi_uc_err nac_uc_close(fuxi_uc_engine *uc) {
    return (fuxi_uc_err)uc_close(uc);
}
static fuxi_uc_err nac_uc_mem_map(fuxi_uc_engine *uc, uint64_t address, uint64_t size, uint32_t perms) {
    return (fuxi_uc_err)uc_mem_map(uc, address, (size_t)size, perms);
}
static fuxi_uc_err nac_uc_mem_write(fuxi_uc_engine *uc, uint64_t address, const void *bytes, uint64_t size) {
    return (fuxi_uc_err)uc_mem_write(uc, address, bytes, (size_t)size);
}
static fuxi_uc_err nac_uc_mem_read(fuxi_uc_engine *uc, uint64_t address, void *bytes, uint64_t size) {
    return (fuxi_uc_err)uc_mem_read(uc, address, bytes, (size_t)size);
}
static fuxi_uc_err nac_uc_reg_write(fuxi_uc_engine *uc, int regid, const void *value) {
    return (fuxi_uc_err)uc_reg_write(uc, regid, value);
}
static fuxi_uc_err nac_uc_reg_read(fuxi_uc_engine *uc, int regid, void *value) {
    return (fuxi_uc_err)uc_reg_read(uc, regid, value);
}
static fuxi_uc_err nac_uc_emu_start(fuxi_uc_engine *uc, uint64_t begin, uint64_t until,
                                    uint64_t timeout, size_t count) {
    return (fuxi_uc_err)uc_emu_start(uc, begin, until, timeout, count);
}
static fuxi_uc_err nac_uc_emu_stop(fuxi_uc_engine *uc) {
    return (fuxi_uc_err)uc_emu_stop(uc);
}
static fuxi_uc_err nac_uc_hook_add(fuxi_uc_engine *uc, fuxi_uc_hook *hh, int type, void *callback,
                                   void *user_data, uint64_t begin, uint64_t end, ...) {
    return (fuxi_uc_err)uc_hook_add(uc, (uc_hook *)hh, type, callback, user_data, begin, end);
}
static const char *nac_uc_strerror(fuxi_uc_err code) {
    return uc_strerror((uc_err)code);
}

static int nac_plat_fill_random(void * /*ctx*/, uint8_t *buf, size_t len) {
    if (buf && len > 0) arc4random_buf(buf, len);
    return 0;
}
static uint64_t nac_plat_now_unix_usec(void * /*ctx*/) {
    struct timeval tv;
    if (gettimeofday(&tv, nullptr) != 0) return 0;
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}
static void nac_plat_log_msg(void * /*ctx*/, const char *msg) {
    if (msg && g_log) {
        os_log_error(g_log, "fuxi-sapd[nac]: %{public}s", msg);
    }
}

static constexpr int64_t kNacSessionTtlMs = 540LL * 1000LL; // 9 minutes
static NSString *const kNacCertURL    = @"https://setup.icloud.com/setup/qualify/cert?ver=P3.13.0";
static NSString *const kNacSessionURL = @"https://setup.icloud.com/setup/qualify/session";
static NSString *const kNacUserAgent  = @"com.apple.iCloudHelper/1.0 (Macintosh; Mac OS X 26.6; 25F84)";

struct NacService {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::string lib_dir = "/private/var/db/unixnu-auth/fp-engines";
    std::string fallback_lib_dir = "/usr/libexec/unixnu-fp-engines";
    std::string state_dir = "/private/var/db/unixnu-auth/adi";
    fuxi_nac_engine_t *engine = nullptr;
    uint64_t nac_ctx = 0;
    int64_t  nac_established_ms = 0;
    std::vector<uint8_t> cached_cert;
    std::string client_info;

    uint64_t signed_count = 0;
    uint64_t handshake_count = 0;

    std::string resolve_aoskit_path(bool *is_zlib_out) const {
        const std::string dirs[2] = { lib_dir, fallback_lib_dir };
        for (const auto &d : dirs) {
            if (d.empty()) continue;
            std::string pz = d + "/AOSKit_x86_64.zlib";
            if (access(pz.c_str(), R_OK) == 0) {
                if (is_zlib_out) *is_zlib_out = true;
                return pz;
            }
            std::string p = d + "/AOSKit_x86_64";
            if (access(p.c_str(), R_OK) == 0) {
                if (is_zlib_out) *is_zlib_out = false;
                return p;
            }
        }
        return "";
    }

    bool aoskit_available() const {
        return !resolve_aoskit_path(nullptr).empty();
    }

    static bool read_file_bytes(const std::string &path, size_t max_bytes, std::vector<uint8_t> &out) {
        out.clear();
        FILE *f = fopen(path.c_str(), "rb");
        if (!f) return false;
        fseek(f, 0, SEEK_END);
        long fsz = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (fsz <= 0 || (size_t)fsz > max_bytes) {
            fclose(f);
            return false;
        }
        out.resize((size_t)fsz);
        if (fread(out.data(), 1, out.size(), f) != out.size()) {
            fclose(f);
            out.clear();
            return false;
        }
        fclose(f);
        return true;
    }

    static bool inflate_zlib_bytes(const std::vector<uint8_t> &src, size_t max_out, std::vector<uint8_t> &out) {
        out.clear();
        if (src.empty()) return false;
        z_stream zs;
        memset(&zs, 0, sizeof(zs));
        if (inflateInit(&zs) != Z_OK) return false;
        zs.next_in = (Bytef *)src.data();
        zs.avail_in = (uInt)src.size();

        uint8_t chunk[65536];
        out.reserve(3u * 1024u * 1024u);
        int zrc = Z_OK;
        while (zrc == Z_OK) {
            zs.next_out = chunk;
            zs.avail_out = (uInt)sizeof(chunk);
            zrc = inflate(&zs, Z_NO_FLUSH);
            size_t produced = sizeof(chunk) - (size_t)zs.avail_out;
            if (produced > 0u) {
                if (out.size() + produced > max_out) {
                    inflateEnd(&zs);
                    out.clear();
                    return false;
                }
                out.insert(out.end(), chunk, chunk + produced);
            }
        }
        inflateEnd(&zs);
        if (zrc != Z_STREAM_END || out.empty()) {
            out.clear();
            return false;
        }
        return true;
    }

    static bool verify_sha256_hex(const uint8_t *data, size_t len, const char *expected_hex, char out_hex[65]) {
        uint8_t digest[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(data, (CC_LONG)len, digest);
        static const char kHex[] = "0123456789abcdef";
        for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
            out_hex[i * 2]     = kHex[digest[i] >> 4];
            out_hex[i * 2 + 1] = kHex[digest[i] & 0x0f];
        }
        out_hex[64] = '\0';
        return strcmp(out_hex, expected_hex) == 0;
    }

    static bool parse_hex_bytes(const char *hex, uint8_t *out, size_t out_len) {
        if (!hex || strlen(hex) != out_len * 2u) return false;
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        for (size_t i = 0; i < out_len; ++i) {
            int hi = nib(hex[i * 2u]);
            int lo = nib(hex[i * 2u + 1u]);
            if (hi < 0 || lo < 0) return false;
            out[i] = (uint8_t)((hi << 4) | lo);
        }
        return true;
    }

    static NSDictionary *read_json_dict(const std::string &path) {
        std::vector<uint8_t> raw;
        if (!read_file_bytes(path, 65536u, raw)) return nil;
        NSData *data = [NSData dataWithBytes:raw.data() length:raw.size()];
        id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        return [obj isKindOfClass:NSDictionary.class] ? (NSDictionary *)obj : nil;
    }

    static void copy_json_str(NSDictionary *d, NSString *key, char *dst, size_t dst_sz, size_t min_len) {
        id v = d[key];
        if (![v isKindOfClass:NSString.class]) return;
        const char *s = [(NSString *)v UTF8String];
        if (!s || strlen(s) < min_len || strlen(s) >= dst_sz) return;
        snprintf(dst, dst_sz, "%s", s);
    }

    void load_identity(fuxi_nac_identity_t &id, std::string &src_out) const {
        fuxi_nac_identity_default(&id);
        src_out = "default";

        // 1. Align NAC identity with fuxi-anisetted's provisioned state.json
        //    so IOPlatformUUID == X-Mme-Device-Id and serial/MLB/MAC are per-device.
        NSDictionary *st = read_json_dict(state_dir + "/state.json");
        if (st) {
            NSString *devId = [st[@"device_id"] isKindOfClass:NSString.class] ? st[@"device_id"] : nil;
            NSString *hwHex = [st[@"hw_hex"] isKindOfClass:NSString.class] ? st[@"hw_hex"] : nil;
            if (devId.length >= 16 && devId.length < sizeof(id.platform_uuid)) {
                snprintf(id.platform_uuid, sizeof(id.platform_uuid), "%s", devId.UTF8String);
            }
            std::string seed;
            if (hwHex.length > 0) seed += hwHex.UTF8String;
            seed += ":";
            if (devId.length > 0) seed += devId.UTF8String;
            if (seed.size() > 1u) {
                uint8_t d[CC_SHA256_DIGEST_LENGTH];
                CC_SHA256(seed.data(), (CC_LONG)seed.size(), d);
                static const char kB34[] = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
                static const char kWk[]  = "123456789CDFGHJKLMNPQRSTVW";
                char yr_ser = (d[0] & 1u) ? 'T' : 'S';
                char wk_ser = kWk[d[1] % 26u];
                snprintf(id.serial_number, sizeof(id.serial_number), "C02%c%c%c%c%cGTFM",
                         yr_ser, wk_ser,
                         kB34[d[2] % 34u], kB34[d[3] % 34u], kB34[d[4] % 34u]);
                char yr_mlb = (yr_ser == 'T') ? '7' : '6';
                unsigned wk_mlb = 1u + (d[1] % 52u);
                snprintf(id.mlb, sizeof(id.mlb), "C02%c%02u%c%c%c%c%cGTFM%c%c",
                         yr_mlb, wk_mlb,
                         kB34[d[5] % 34u], kB34[d[6] % 34u], kB34[d[7] % 34u],
                         kB34[d[8] % 34u], kB34[d[9] % 34u],
                         kB34[d[10] % 34u], kB34[d[11] % 34u]);
                id.mac_address[0] = 0x3C;
                id.mac_address[1] = 0x22;
                id.mac_address[2] = 0xFB;
                id.mac_address[3] = d[12];
                id.mac_address[4] = d[13];
                id.mac_address[5] = d[14];
                memcpy(id.efi_rom, id.mac_address, sizeof(id.efi_rom));
                memcpy(id.volume_uuid, d + 16, sizeof(id.volume_uuid));
                id.volume_uuid[6] = (uint8_t)((id.volume_uuid[6] & 0x0Fu) | 0x40u);
                id.volume_uuid[8] = (uint8_t)((id.volume_uuid[8] & 0x3Fu) | 0x80u);
                uint8_t *smc_dsts[5] = {
                    id.iopower_gq, id.iopower_fyp, id.iopower_kbj, id.iopower_oyc, id.iopower_abk
                };
                for (int si = 0; si < 5; ++si) {
                    std::string sseed = seed + ":smc" + std::to_string(si);
                    uint8_t sd[CC_SHA256_DIGEST_LENGTH];
                    CC_SHA256(sseed.data(), (CC_LONG)sseed.size(), sd);
                    memcpy(smc_dsts[si], sd, 17u);
                }
                src_out = "state.json";
            }
        }

        // 2. Optional user-supplied SMBIOS override JSON (no rebuild needed).
        const std::string ov_paths[2] = {
            "/private/var/db/fuxi-nac-identity.json",
            state_dir + "/nac_identity.json",
        };
        for (const auto &ovp : ov_paths) {
            NSDictionary *ov = read_json_dict(ovp);
            if (!ov) continue;
            copy_json_str(ov, @"serial_number", id.serial_number, sizeof(id.serial_number), 8);
            copy_json_str(ov, @"mlb",           id.mlb,           sizeof(id.mlb),           12);
            copy_json_str(ov, @"platform_uuid", id.platform_uuid, sizeof(id.platform_uuid), 16);
            copy_json_str(ov, @"board_id",      id.board_id,      sizeof(id.board_id),      4);
            copy_json_str(ov, @"product_name",  id.product_name,  sizeof(id.product_name),  4);
            copy_json_str(ov, @"os_version",    id.os_version,    sizeof(id.os_version),    4);
            copy_json_str(ov, @"os_release",    id.os_release,    sizeof(id.os_release),    4);
            if ([ov[@"mac_hex"] isKindOfClass:NSString.class]) {
                uint8_t mac[6];
                if (parse_hex_bytes([(NSString *)ov[@"mac_hex"] UTF8String], mac, 6)) {
                    memcpy(id.mac_address, mac, 6);
                    memcpy(id.efi_rom, mac, 6);
                }
            }
            if ([ov[@"rom_hex"] isKindOfClass:NSString.class]) {
                uint8_t rom[6];
                if (parse_hex_bytes([(NSString *)ov[@"rom_hex"] UTF8String], rom, 6)) {
                    memcpy(id.efi_rom, rom, 6);
                }
            }
            if ([ov[@"volume_uuid_hex"] isKindOfClass:NSString.class]) {
                uint8_t vu[16];
                if (parse_hex_bytes([(NSString *)ov[@"volume_uuid_hex"] UTF8String], vu, 16)) {
                    memcpy(id.volume_uuid, vu, 16);
                }
            }
            if ([ov[@"no_smc"] isKindOfClass:NSNumber.class]) {
                if ([(NSNumber *)ov[@"no_smc"] boolValue]) {
                    id.flags |= FUXI_NAC_FLAG_NO_SMC;
                } else {
                    id.flags &= ~FUXI_NAC_FLAG_NO_SMC;
                }
            }
            const struct { const char *k; uint8_t *dst; } smc_fields[5] = {
                { "iopower_gq",  id.iopower_gq  },
                { "iopower_fyp", id.iopower_fyp },
                { "iopower_kbj", id.iopower_kbj },
                { "iopower_oyc", id.iopower_oyc },
                { "iopower_abk", id.iopower_abk },
            };
            for (const auto &sf : smc_fields) {
                NSString *key = [NSString stringWithUTF8String:sf.k];
                if (key && [ov[key] isKindOfClass:NSString.class]) {
                    parse_hex_bytes([(NSString *)ov[key] UTF8String], sf.dst, 17);
                }
            }
            src_out += "+override";
            break;
        }
    }

    bool ensure_engine_locked() {
        if (engine != nullptr) return true;
        bool is_zlib = false;
        std::string aoskit_path = resolve_aoskit_path(&is_zlib);
        if (aoskit_path.empty()) {
            os_log_error(g_log, "fuxi-sapd[nac]: failed to find AOSKit_x86_64(.zlib) in %{public}s or %{public}s",
                         lib_dir.c_str(), fallback_lib_dir.c_str());
            return false;
        }
        std::vector<uint8_t> buf;
        if (is_zlib) {
            std::vector<uint8_t> zraw;
            if (!read_file_bytes(aoskit_path, 16u * 1024u * 1024u, zraw)) {
                os_log_error(g_log, "fuxi-sapd[nac]: failed to read %{public}s errno=%d", aoskit_path.c_str(), errno);
                return false;
            }
            if (!inflate_zlib_bytes(zraw, 16u * 1024u * 1024u, buf)) {
                os_log_error(g_log, "fuxi-sapd[nac]: failed to inflate %{public}s (%zu B)", aoskit_path.c_str(), zraw.size());
                return false;
            }
        } else {
            if (!read_file_bytes(aoskit_path, 16u * 1024u * 1024u, buf)) {
                os_log_error(g_log, "fuxi-sapd[nac]: failed to read %{public}s errno=%d", aoskit_path.c_str(), errno);
                return false;
            }
        }

        char sha_hex[65] = {0};
        if (!verify_sha256_hex(buf.data(), buf.size(), FUXI_NAC_AOSKIT_SHA256, sha_hex)) {
            os_log_error(g_log, "fuxi-sapd[nac]: AOSKit_x86_64 sha256 mismatch got=%{public}.16s", sha_hex);
            return false;
        }

        fuxi_uc_api_t uc_api;
        memset(&uc_api, 0, sizeof(uc_api));
        uc_api.open      = nac_uc_open;
        uc_api.close     = nac_uc_close;
        uc_api.mem_map   = nac_uc_mem_map;
        uc_api.mem_write = nac_uc_mem_write;
        uc_api.mem_read  = nac_uc_mem_read;
        uc_api.reg_write = nac_uc_reg_write;
        uc_api.reg_read  = nac_uc_reg_read;
        uc_api.emu_start = nac_uc_emu_start;
        uc_api.emu_stop  = nac_uc_emu_stop;
        uc_api.hook_add  = nac_uc_hook_add;
        uc_api.strerror  = nac_uc_strerror;

        fuxi_nac_platform_t plat = { nullptr, nac_plat_fill_random, nac_plat_now_unix_usec, nac_plat_log_msg };
        fuxi_nac_identity_t id;
        std::string id_src;
        load_identity(id, id_src);

        const char *os_ver_num = (strncmp(id.os_version, "25", 2) == 0) ? "26.6" : "15.4";
        char ci[256];
        snprintf(ci, sizeof(ci), "<%s> <Mac OS X;%s;%s> <com.apple.AOSKit/282>",
                 id.product_name, os_ver_num, id.os_version);
        client_info = ci;

        int rc = fuxi_nac_engine_create(&uc_api, &plat, buf.data(), buf.size(), &id, &engine);
        if (rc != 0 || engine == nullptr) {
            os_log_error(g_log, "fuxi-sapd[nac]: fuxi_nac_engine_create failed rc=%d", rc);
            engine = nullptr;
            return false;
        }
        os_log_error(g_log, "fuxi-sapd[nac]: Unicorn x86-64 NAC engine ready (AOSKit=%zu B sha256=%{public}.16s model=%{public}s board=%{public}s os=%{public}s uuid=%{public}.8s no_smc=%u src=%{public}s)",
                     buf.size(), sha_hex, id.product_name, id.board_id, id.os_version,
                     id.platform_uuid, (unsigned)((id.flags & FUXI_NAC_FLAG_NO_SMC) != 0u), id_src.c_str());
        return true;
    }

    NSData *http_sync_once(NSString *urlStr, NSString *method,
                           NSDictionary<NSString *, NSString *> *headers,
                           NSInteger *codeOut) {
        if (codeOut) *codeOut = 0;
        NSURL *url = [NSURL URLWithString:urlStr];
        if (!url) return nil;
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                       timeoutInterval:15.0];
        req.HTTPMethod = method;
        [req setValue:kNacUserAgent forHTTPHeaderField:@"User-Agent"];
        for (NSString *k in headers) {
            [req setValue:headers[k] forHTTPHeaderField:k];
        }

        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.timeoutIntervalForRequest = 15.0;
        cfg.timeoutIntervalForResource = 20.0;
        cfg.HTTPCookieAcceptPolicy = NSHTTPCookieAcceptPolicyNever;
        NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg];

        __block NSData *respData = nil;
        __block NSInteger status = 0;
        __block NSError *respErr = nil;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        NSURLSessionDataTask *task = [sess dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            respData = d;
            respErr = e;
            if ([r isKindOfClass:NSHTTPURLResponse.class]) {
                status = [(NSHTTPURLResponse *)r statusCode];
            }
            dispatch_semaphore_signal(sem);
        }];
        [task resume];
        if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(21 * NSEC_PER_SEC))) != 0) {
            [task cancel];
        }
        [sess finishTasksAndInvalidate];

        if (codeOut) *codeOut = status;
        if (respErr || status != 200 || respData.length == 0) {
            os_log_error(g_log, "fuxi-sapd[nac]: HTTP %{public}@ %{public}@ -> status=%ld err=%{public}@",
                         method, urlStr, (long)status, respErr.localizedDescription ?: @"");
            return nil;
        }
        return respData;
    }

    NSData *http_sync(NSString *urlStr, NSString *method,
                      NSDictionary<NSString *, NSString *> *headers,
                      NSInteger *codeOut) {
        NSInteger code = 0;
        NSData *res = http_sync_once(urlStr, method, headers, &code);
        if (!res && code == 0) {
            // Retry once on transient transport/DNS/edge-IP timeout
            res = http_sync_once(urlStr, method, headers, &code);
        }
        if (codeOut) *codeOut = code;
        return res;
    }

    void teardown_session_locked() {
        if (nac_ctx != 0 && engine != nullptr) {
            fuxi_nac_dispose(engine, nac_ctx);
        }
        nac_ctx = 0;
        nac_established_ms = 0;
    }

    bool ensure_session_locked() {
        if (!ensure_engine_locked()) return false;
        int64_t now = monotonic_ms();
        if (nac_ctx != 0 && (now - nac_established_ms) < kNacSessionTtlMs) {
            return true;
        }
        teardown_session_locked();

        int64_t t0 = monotonic_ms();
        NSString *ciStr = [NSString stringWithUTF8String:client_info.c_str()] ?: @"<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AOSKit/282>";

        if (cached_cert.empty()) {
            NSInteger code = 0;
            NSData *certData = http_sync(kNacCertURL, @"GET", @{ @"X-MMe-Client-Info": ciStr }, &code);
            if (!certData || certData.length < 100) {
                os_log_error(g_log, "fuxi-sapd[nac]: qualify/cert failed status=%ld len=%lu",
                             (long)code, (unsigned long)certData.length);
                return false;
            }
            cached_cert.assign((const uint8_t *)certData.bytes,
                               (const uint8_t *)certData.bytes + certData.length);
        }

        uint64_t ctx = 0;
        uint8_t *req_bytes = nullptr;
        size_t req_len = 0;
        int rc = fuxi_nac_init(engine, cached_cert.data(), cached_cert.size(), &ctx, &req_bytes, &req_len);
        if (rc != 0 || ctx == 0 || !req_bytes || req_len == 0) {
            os_log_error(g_log, "fuxi-sapd[nac]: NACInit failed rc=%d req_len=%zu", rc, req_len);
            fuxi_nac_free_buf(req_bytes);
            cached_cert.clear();
            return false;
        }

        NSString *b64Req = [[NSData dataWithBytes:req_bytes length:req_len] base64EncodedStringWithOptions:0];
        fuxi_nac_free_buf(req_bytes);
        if (!b64Req.length) {
            fuxi_nac_dispose(engine, ctx);
            return false;
        }

        NSInteger code = 0;
        NSData *sessResp = http_sync(kNacSessionURL, @"POST", @{
            @"X-MMe-Client-Info": ciStr,
            @"X-MMe-Nas-Session": b64Req,
        }, &code);
        if (!sessResp || sessResp.length == 0) {
            os_log_error(g_log, "fuxi-sapd[nac]: qualify/session failed status=%ld", (long)code);
            fuxi_nac_dispose(engine, ctx);
            return false;
        }

        id parsed = [NSJSONSerialization JSONObjectWithData:sessResp options:0 error:nil];
        NSString *b64Sess = [parsed isKindOfClass:NSDictionary.class] ? ((NSDictionary *)parsed)[@"session-info"] : nil;
        if (![b64Sess isKindOfClass:NSString.class] || b64Sess.length == 0) {
            os_log_error(g_log, "fuxi-sapd[nac]: qualify/session missing session-info (len=%lu)",
                         (unsigned long)sessResp.length);
            fuxi_nac_dispose(engine, ctx);
            return false;
        }

        NSData *sessData = [[NSData alloc] initWithBase64EncodedString:b64Sess
                                                               options:NSDataBase64DecodingIgnoreUnknownCharacters];
        if (!sessData || sessData.length == 0) {
            os_log_error(g_log, "fuxi-sapd[nac]: invalid base64 session-info");
            fuxi_nac_dispose(engine, ctx);
            return false;
        }

        rc = fuxi_nac_key_establishment(engine, ctx, (const uint8_t *)sessData.bytes, sessData.length);
        if (rc != 0) {
            os_log_error(g_log, "fuxi-sapd[nac]: NACKeyEstablishment failed rc=%d (sess=%lu B)",
                         rc, (unsigned long)sessData.length);
            fuxi_nac_dispose(engine, ctx);
            cached_cert.clear();
            return false;
        }

        nac_ctx = ctx;
        nac_established_ms = monotonic_ms();
        handshake_count++;
        os_log_error(g_log, "fuxi-sapd[nac]: NAC handshake #%llu OK in %lld ms (cert=%zu req=%zu sess=%lu)",
                     (unsigned long long)handshake_count,
                     (long long)(nac_established_ms - t0),
                     cached_cert.size(), req_len, (unsigned long)sessData.length);
        return true;
    }

    bool sign_bytes(const uint8_t *data, size_t len, std::vector<uint8_t> &sig_out) {
        sig_out.clear();
        pthread_mutex_lock(&mu);
        bool ok = false;
        for (int attempt = 0; attempt < 2 && !ok; ++attempt) {
            if (!ensure_session_locked()) break;
            uint8_t *sig = nullptr;
            size_t sig_len = 0;
            int rc = fuxi_nac_sign(engine, nac_ctx, data, len, &sig, &sig_len);
            if (rc == 0 && sig != nullptr && sig_len > 0) {
                sig_out.assign(sig, sig + sig_len);
                fuxi_nac_free_buf(sig);
                signed_count++;
                unsigned sig_type = sig_out[0];
                if (signed_count <= 10 || (signed_count % 25) == 0) {
                    os_log_error(g_log, "fuxi-sapd[nac]: signed #%llu (%zu B -> %zu B, type=0x%02x)",
                                 (unsigned long long)signed_count, len, sig_len, sig_type);
                }
                ok = true;
            } else {
                fuxi_nac_free_buf(sig);
                os_log_error(g_log, "fuxi-sapd[nac]: NACSign attempt=%d failed rc=%d len=%zu; refreshing session",
                             attempt, rc, sig_len);
                teardown_session_locked();
                cached_cert.clear();
            }
        }
        pthread_mutex_unlock(&mu);
        return ok;
    }

    void snapshot_stats(bool &avail_out, bool &loaded_out, bool &ready_out,
                        uint64_t &signed_out, uint64_t &hs_out) {
        pthread_mutex_lock(&mu);
        avail_out = aoskit_available();
        loaded_out = (engine != nullptr);
        ready_out = (nac_ctx != 0);
        signed_out = signed_count;
        hs_out = handshake_count;
        pthread_mutex_unlock(&mu);
    }

    void shutdown() {
        pthread_mutex_lock(&mu);
        teardown_session_locked();
        if (engine != nullptr) {
            fuxi_nac_engine_destroy(engine);
            engine = nullptr;
        }
        pthread_mutex_unlock(&mu);
    }
};

static NacService g_nac;

static std::string build_unified_health_json() {
    bool sap_avail = false, sap_loaded = false, sap_ready = false;
    uint64_t sap_signed = 0, sap_hs = 0;
    g_sap.snapshot_stats(sap_avail, sap_loaded, sap_ready, sap_signed, sap_hs);

    bool nac_avail = false, nac_loaded = false, nac_ready = false;
    uint64_t nac_signed = 0, nac_hs = 0;
    g_nac.snapshot_stats(nac_avail, nac_loaded, nac_ready, nac_signed, nac_hs);

    char buf[512];
    snprintf(buf, sizeof(buf),
             "{\"ok\":true,\"sap_available\":%s,\"engine_loaded\":%s,\"sap_ready\":%s,"
             "\"signed\":%llu,\"handshakes\":%llu,"
             "\"nac_available\":%s,\"nac_engine_loaded\":%s,\"nac_ready\":%s,"
             "\"nac_signed\":%llu,\"nac_handshakes\":%llu}",
             sap_avail ? "true" : "false",
             sap_loaded ? "true" : "false",
             sap_ready ? "true" : "false",
             (unsigned long long)sap_signed,
             (unsigned long long)sap_hs,
             nac_avail ? "true" : "false",
             nac_loaded ? "true" : "false",
             nac_ready ? "true" : "false",
             (unsigned long long)nac_signed,
             (unsigned long long)nac_hs);
    return std::string(buf);
}

// ============================================================================
// Minimal Local HTTP Server on 127.0.0.1:8099
// ============================================================================
static void send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        sent += (size_t)n;
    }
}

static void send_http_response(int fd, int status, const char *reason,
                               const char *ctype, const void *body, size_t len) {
    char hdr[256];
    int hl = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                      status, reason, ctype, len);
    if (hl > 0) send_all(fd, hdr, (size_t)hl);
    if (body && len > 0) send_all(fd, body, len);
}

static bool recv_http_request(int cfd, std::string &method_out, std::string &path_out,
                              std::vector<uint8_t> &body_out, int &err_status_out) {
    method_out.clear();
    path_out.clear();
    body_out.clear();
    err_status_out = 400;

    std::vector<uint8_t> raw;
    raw.reserve(1024u);
    size_t hdr_end = 0u;
    char chunk[2048];

    while (!fuxi_ani_find_hdr_end((const char *)raw.data(), raw.size(), &hdr_end)) {
        if (raw.size() >= FUXI_ANI_MAX_HDR_BYTES) { err_status_out = 400; return false; }
        size_t want = std::min(sizeof(chunk), FUXI_ANI_MAX_HDR_BYTES - raw.size());
        ssize_t n = recv(cfd, chunk, want, 0);
        if (n < 0 && errno == EINTR) {
            if (g_stop) { err_status_out = 0; return false; }
            continue;
        }
        if (n <= 0) {
            err_status_out = (n == 0 && raw.empty()) ? 0 : 400;
            return false;
        }
        raw.insert(raw.end(), (const uint8_t *)chunk, (const uint8_t *)chunk + n);
    }

    size_t rl_end = 0u;
    while (rl_end + 1u < hdr_end && !(raw[rl_end] == '\r' && raw[rl_end + 1u] == '\n')) rl_end++;
    const char *rl = (const char *)raw.data();
    size_t sp1 = 0u;
    while (sp1 < rl_end && rl[sp1] != ' ') sp1++;
    if (sp1 == 0u || sp1 > 15u || sp1 + 1u >= rl_end) return false;
    size_t pstart = sp1 + 1u;
    size_t sp2 = pstart;
    while (sp2 < rl_end && rl[sp2] != ' ') sp2++;
    size_t plen = sp2 - pstart;
    if (plen == 0u || plen > 255u || rl[pstart] != '/') return false;

    method_out.assign(rl, sp1);
    path_out.assign(rl + pstart, plen);

    size_t content_len = 0u;
    if (!fuxi_ani_parse_content_length((const char *)raw.data(), hdr_end, &content_len, &err_status_out)) {
        return false;
    }

    size_t total_need = hdr_end + content_len;
    while (raw.size() < total_need) {
        size_t want = std::min(sizeof(chunk), total_need - raw.size());
        ssize_t n = recv(cfd, chunk, want, 0);
        if (n < 0 && errno == EINTR) {
            if (g_stop) { err_status_out = 0; return false; }
            continue;
        }
        if (n <= 0) { err_status_out = 400; return false; }
        raw.insert(raw.end(), (const uint8_t *)chunk, (const uint8_t *)chunk + n);
    }
    if (content_len > 0u) {
        body_out.assign(raw.begin() + (ptrdiff_t)hdr_end, raw.begin() + (ptrdiff_t)total_need);
    }
    return true;
}

static void handle_client(int cfd) {
    @autoreleasepool {
        struct timeval tv = {30, 0};
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        std::string method, path;
        std::vector<uint8_t> body;
        int err_st = 400;
        if (!recv_http_request(cfd, method, path, body, err_st)) {
            if (err_st != 0) {
                const char *msg = (err_st == 413) ? "{\"error\":\"payload_too_large\"}" : "{\"error\":\"bad_request\"}";
                send_http_response(cfd, err_st, "Error", "application/json", msg, strlen(msg));
            }
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path.c_str(), "/health")) {
            std::string h = build_unified_health_json();
            send_http_response(cfd, 200, "OK", "application/json", h.data(), h.size());
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path.c_str(), "/absinthe-healthz") ||
            fuxi_ani_path_is_endpoint(path.c_str(), "/healthz")) {
            bool nac_ok = g_nac.aoskit_available();
            bool mescal_ok = g_sap.libs_available();
            char buf[192];
            int n = snprintf(buf, sizeof(buf),
                             "{\"status\":\"%s\",\"engine\":\"fuxi-sapd-nac\",\"aoskit\":%s,\"mescal\":%s}",
                             nac_ok ? "ok" : "unavailable",
                             nac_ok ? "true" : "false",
                             mescal_ok ? "true" : "false");
            if (nac_ok) {
                send_http_response(cfd, 200, "OK", "application/json", buf, (size_t)n);
            } else {
                send_http_response(cfd, 503, "Service Unavailable", "application/json", buf, (size_t)n);
            }
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path.c_str(), "/absinthe-sign") ||
            fuxi_ani_path_is_endpoint(path.c_str(), "/absinthe")) {
            if (method != "POST") {
                const char *m = "{\"error\":\"method_not_allowed\"}";
                send_http_response(cfd, 405, "Method Not Allowed", "application/json", m, strlen(m));
                close(cfd);
                return;
            }
            std::vector<uint8_t> sig;
            if (g_nac.sign_bytes(body.data(), body.size(), sig) && !sig.empty()) {
                send_http_response(cfd, 200, "OK", "application/octet-stream", sig.data(), sig.size());
            } else {
                const char *m = "{\"error\":\"nac_sign_failed\"}";
                send_http_response(cfd, 503, "Service Unavailable", "application/json", m, strlen(m));
            }
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path.c_str(), "/warmup")) {
            bool ok = g_sap.warmup();
            const char *m = ok ? "{\"ok\":true}" : "{\"ok\":false}";
            send_http_response(cfd, ok ? 200 : 503, ok ? "OK" : "Service Unavailable",
                               "application/json", m, strlen(m));
            close(cfd);
            return;
        }

        // Account-creation priming: /prime returns the FairPlaySAPPrimeForAction signature,
        // /verify-prime folds the server's reply back into the session.
        if (fuxi_ani_path_is_endpoint(path.c_str(), "/prime")) {
            if (method != "POST") {
                const char *m = "{\"error\":\"method_not_allowed\"}";
                send_http_response(cfd, 405, "Method Not Allowed", "application/json", m, strlen(m));
                close(cfd);
                return;
            }
            std::vector<uint8_t> sig;
            if (g_sap.prime_bytes(100, body.data(), body.size(), sig) && !sig.empty()) {
                send_http_response(cfd, 200, "OK", "application/octet-stream", sig.data(), sig.size());
            } else {
                const char *m = "{\"error\":\"sap_prime_failed\"}";
                send_http_response(cfd, 503, "Service Unavailable", "application/json", m, strlen(m));
            }
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path.c_str(), "/verify-prime")) {
            if (method != "POST") {
                const char *m = "{\"error\":\"method_not_allowed\"}";
                send_http_response(cfd, 405, "Method Not Allowed", "application/json", m, strlen(m));
                close(cfd);
                return;
            }
            bool ok = g_sap.process_response(body.data(), body.size());
            const char *m = ok ? "{\"ok\":true}" : "{\"error\":\"sap_process_failed\"}";
            send_http_response(cfd, ok ? 200 : 503, ok ? "OK" : "Service Unavailable",
                               "application/json", m, strlen(m));
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path.c_str(), "/sign") ||
            fuxi_ani_path_is_endpoint(path.c_str(), "/mescal-sign") ||
            fuxi_ani_path_is_endpoint(path.c_str(), "/mescal")) {
            if (method != "POST") {
                const char *m = "{\"error\":\"method_not_allowed\"}";
                send_http_response(cfd, 405, "Method Not Allowed", "application/json", m, strlen(m));
                close(cfd);
                return;
            }
            std::vector<uint8_t> sig;
            if (g_sap.sign_bytes(body.data(), body.size(), sig) && !sig.empty()) {
                send_http_response(cfd, 200, "OK", "application/octet-stream", sig.data(), sig.size());
            } else {
                const char *m = "{\"error\":\"sap_sign_failed\"}";
                send_http_response(cfd, 503, "Service Unavailable", "application/json", m, strlen(m));
            }
            close(cfd);
            return;
        }

        const char *nf = "{\"error\":\"not_found\"}";
        send_http_response(cfd, 404, "Not Found", "application/json", nf, strlen(nf));
        close(cfd);
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa_term;
    memset(&sa_term, 0, sizeof(sa_term));
    sa_term.sa_handler = handle_signal;
    (void)sigaction(SIGTERM, &sa_term, NULL);
    (void)sigaction(SIGINT, &sa_term, NULL);

    g_log = os_log_create("org.unixnu.fuxi.sapd", "daemon");
    g_sap.eng.lib_dir = "/private/var/db/unixnu-auth/fp-engines";
    g_sap.eng.fallback_lib_dir = "/usr/libexec/unixnu-fp-engines";
    g_nac.lib_dir = "/private/var/db/unixnu-auth/fp-engines";
    g_nac.fallback_lib_dir = "/usr/libexec/unixnu-fp-engines";
    uint16_t port = 8099;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            unsigned long p = strtoul(argv[++i], NULL, 10);
            if (p > 0 && p <= 65535) port = (uint16_t)p;
        } else if (strcmp(argv[i], "--lib-dir") == 0 && i + 1 < argc) {
            g_sap.eng.lib_dir = argv[++i];
            g_nac.lib_dir = g_sap.eng.lib_dir;
        } else if (strcmp(argv[i], "--fallback-lib-dir") == 0 && i + 1 < argc) {
            g_sap.eng.fallback_lib_dir = argv[++i];
            g_nac.fallback_lib_dir = g_sap.eng.fallback_lib_dir;
        } else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
            g_sap.state_dir = argv[++i];
            g_nac.state_dir = g_sap.state_dir;
        }
    }

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        os_log_error(g_log, "unixnu-sapd: socket() failed errno=%d", errno);
        return 1;
    }
    set_socket_flags(lfd);
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        os_log_error(g_log, "unixnu-sapd: bind 127.0.0.1:%u failed errno=%d", (unsigned)port, errno);
        close(lfd);
        return 2;
    }
    if (listen(lfd, 16) != 0) {
        os_log_error(g_log, "unixnu-sapd: listen() failed errno=%d", errno);
        close(lfd);
        return 3;
    }

    os_log_error(g_log, "unixnu-sapd: listening on 127.0.0.1:%u lib_dir=%{public}s fallback=%{public}s nac=%d sap=%d",
                 (unsigned)port, g_sap.eng.lib_dir.c_str(), g_sap.eng.fallback_lib_dir.c_str(),
                 g_nac.aoskit_available() ? 1 : 0, g_sap.libs_available() ? 1 : 0);

    while (!g_stop) {
        struct pollfd pfd = { lfd, POLLIN, 0 };
        int pr = poll(&pfd, 1, -1);
        if (pr <= 0) continue;
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) break;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EMFILE || errno == ENFILE) {
                struct timespec nap = {0, 50000000L};
                (void)nanosleep(&nap, NULL);
            }
            continue;
        }
        set_socket_flags(cfd);
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            handle_client(cfd);
        });
    }

    close(lfd);
    g_nac.shutdown();
    os_log_error(g_log, "unixnu-sapd: clean shutdown");
    return 0;
}
