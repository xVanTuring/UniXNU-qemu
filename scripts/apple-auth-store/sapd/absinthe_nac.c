#include "absinthe_nac.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Memory layout inside Unicorn x86-64 */
#define NAC_IMG_BASE      0x100000000ULL
#define NAC_STUB_BASE     0x200000000ULL
#define NAC_STUB_SIZE     0x000100000ULL
#define NAC_RET_SENTINEL  0x20000FFF0ULL
#define NAC_TLS_BASE      0x210000000ULL
#define NAC_TLS_SIZE      0x000010000ULL
#define NAC_HEAP_BASE     0x300000000ULL
#define NAC_HEAP_SIZE     0x004000000ULL  /* 64 MiB */
#define NAC_STACK_BASE    0x700000000ULL
#define NAC_STACK_SIZE    0x000800000ULL  /* 8 MiB */

#define NAC_MAX_SEGS      32
#define NAC_MAX_STUBS     1024
#define NAC_MAX_CF_OBJS   256
#define NAC_MAX_IO_OBJS   128
#define NAC_MAX_DICT_KV   16
#define NAC_EMU_TIMEOUT_US 30000000ULL

/* Mach-O constants */
#define MH_MAGIC_64       0xFEEDFACFU
#define FAT_MAGIC         0xCAFEBABEU
#define FAT_CIGAM         0xBEBAFECAU
#define CPU_TYPE_X86_64   0x01000007U
#define LC_SYMTAB         0x02U
#define LC_SEGMENT_64     0x19U
#define LC_DYLD_INFO      0x22U
#define LC_DYLD_INFO_ONLY 0x80000022U

/* CFTypeID tags */
#define CF_TYPE_NONE      0
#define CF_TYPE_STRING    7
#define CF_TYPE_DATA      19
#define CF_TYPE_UUID      25
#define CF_TYPE_DICT      29
#define CF_TYPE_DA_SESS   31
#define CF_TYPE_DA_DISK   32

typedef struct guest_blk {
    uint64_t addr;
    uint64_t size;
    int used;
    struct guest_blk *next;
} guest_blk_t;

typedef struct macho_seg {
    char name[17];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
} macho_seg_t;

typedef enum stub_id {
    STUB_UNKNOWN = 0,
    STUB_MALLOC,
    STUB_CALLOC,
    STUB_REALLOC,
    STUB_FREE,
    STUB_MEMCPY,
    STUB_MEMMOVE,
    STUB_MEMSET,
    STUB_BZERO,
    STUB_MEMCMP,
    STUB_STRLEN,
    STUB_STRCMP,
    STUB_STRNCMP,
    STUB_STRCPY,
    STUB_STRNCPY,
    STUB_ARC4RANDOM,
    STUB_ARC4RANDOM_BUF,
    STUB_GETTIMEOFDAY,
    STUB_TIME,
    STUB_MACH_ABS_TIME,
    STUB_SYSCTLBYNAME,
    STUB_SYSCTL,
    STUB_GETHOSTUUID,
    STUB_STATFS64,
    STUB_IOSERVICE_MATCHING,
    STUB_IOSERVICE_GET_MATCHING_SVC,
    STUB_IOSERVICE_GET_MATCHING_SVCS,
    STUB_IOITERATOR_NEXT,
    STUB_IOREG_FROM_PATH,
    STUB_IOREG_GET_PARENT,
    STUB_IOREG_CREATE_CFPROP,
    STUB_IOOBJECT_RELEASE,
    STUB_CFSTR_CREATE_CSTR,
    STUB_CFSTR_GET_CSTR,
    STUB_CFSTR_GET_LEN,
    STUB_CFSTR_MAX_SIZE,
    STUB_CFSTR_TYPE_ID,
    STUB_CFDATA_TYPE_ID,
    STUB_CFDATA_GET_LEN,
    STUB_CFDATA_GET_PTR,
    STUB_CFDATA_GET_BYTES,
    STUB_CFUUID_CREATE_STR,
    STUB_CFUUID_GET_BYTES,
    STUB_CFUUID_TYPE_ID,
    STUB_CF_GET_TYPE_ID,
    STUB_CF_RELEASE,
    STUB_CF_RETAIN,
    STUB_CFDICT_CREATE_MUT,
    STUB_CFDICT_SET_VAL,
    STUB_CFDICT_GET_VAL,
    STUB_DA_SESSION_CREATE,
    STUB_DA_DISK_CREATE_BSD,
    STUB_DA_DISK_COPY_DESC,
    STUB_PTHREAD_NOOP,
    STUB_PTHREAD_SELF,
    STUB_STACK_CHK_FAIL,
    STUB_DLOPEN,
    STUB_OPEN
} stub_id_t;

typedef struct stub_entry {
    uint64_t addr;
    stub_id_t id;
    char name[96];
} stub_entry_t;

typedef struct cf_dict_kv {
    char key[64];
    uint64_t val;
} cf_dict_kv_t;

typedef struct cf_obj {
    int in_use;
    int immortal;
    int type_id;
    uint64_t guest_addr;
    size_t len;
    uint8_t *host_bytes;
    int kv_count;
    cf_dict_kv_t kvs[NAC_MAX_DICT_KV];
} cf_obj_t;

typedef struct io_obj {
    int in_use;
    uint64_t handle;
    int is_iter;
    int iter_idx;
    char name[96];
} io_obj_t;

struct fuxi_nac_engine {
    fuxi_uc_api_t uc_api;
    fuxi_nac_platform_t plat;
    fuxi_nac_identity_t id;
    fuxi_uc_engine *uc;
    fuxi_uc_hook code_hook;
    fuxi_uc_hook unmapped_hook;

    uint64_t img_size;
    uint64_t fn_nac_init;
    uint64_t fn_nac_key_est;
    uint64_t fn_nac_sign;
    uint64_t fn_nac_free;
    uint64_t fn_nac_dispose;

    guest_blk_t *heap_head;
    stub_entry_t stubs[NAC_MAX_STUBS];
    size_t stub_count;
    uint64_t next_stub_addr;

    cf_obj_t cf_objs[NAC_MAX_CF_OBJS];
    io_obj_t io_objs[NAC_MAX_IO_OBJS];
    uint64_t next_io_handle;

    uint64_t vol_uuid_key_cf;
    int faulted;
    uint64_t prng_state;
};

static uint32_t rd32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint32_t rd32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static uint64_t rd64_le(const uint8_t *p) {
    return (uint64_t)rd32_le(p) | ((uint64_t)rd32_le(p + 4) << 32);
}

static void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr64_le(uint8_t *p, uint64_t v) {
    wr32_le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr32_le(p + 4, (uint32_t)(v >> 32));
}

static void nac_log(fuxi_nac_engine_t *eng, const char *msg) {
    if (eng && eng->plat.log_msg) {
        eng->plat.log_msg(eng->plat.user_ctx, msg);
    }
}

static void nac_fill_random(fuxi_nac_engine_t *eng, uint8_t *buf, size_t len) {
    if (eng->plat.fill_random && eng->plat.fill_random(eng->plat.user_ctx, buf, len) == 0) {
        return;
    }
    /* SplitMix64 fallback only if caller omitted fill_random */
    for (size_t i = 0; i < len; ++i) {
        eng->prng_state += 0x9E3779B97F4A7C15ULL;
        uint64_t z = eng->prng_state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        z ^= (z >> 31);
        buf[i] = (uint8_t)(z & 0xFFU);
    }
}

void fuxi_nac_identity_default(fuxi_nac_identity_t *id) {
    /* Genuine Apple OUI (3C:22:FB) + MacBookPro13,3 aligned with fuxi-anisetted (Mac OS X 26.6 / 25F84).
     * OS X 10.9 AOSKit NACInit requires all 5 IOPower SMC keys to be present (omitting them returns -44006). */
    static const uint8_t kMac[6]  = {0x3C, 0x22, 0xFB, 0x4A, 0x81, 0x6E};
    static const uint8_t kRom[6]  = {0x3C, 0x22, 0xFB, 0x4A, 0x81, 0x6E};
    static const uint8_t kVol[16] = {
        0x7B, 0x4E, 0x8A, 0x12, 0x3C, 0x5D, 0x49, 0xF0,
        0x9E, 0x2A, 0x6B, 0x8C, 0x1D, 0x3F, 0x50, 0x79
    };
    static const uint8_t kGq[17] = {
        0x4A, 0x7C, 0x91, 0x2E, 0x58, 0xB3, 0x0D, 0xE6,
        0x83, 0x19, 0xF4, 0x6B, 0xC2, 0x35, 0xA8, 0x71, 0x1E
    };
    static const uint8_t kFyp[17] = {
        0x92, 0x3F, 0xC4, 0x18, 0x6D, 0xE1, 0x54, 0xA9,
        0x07, 0xB6, 0x2C, 0x8F, 0xD3, 0x41, 0x7E, 0x5B, 0x29
    };
    static const uint8_t kKbj[17] = {
        0xD7, 0x14, 0x8B, 0x62, 0xF9, 0x30, 0xA5, 0x4E,
        0xC8, 0x53, 0x1D, 0xE2, 0x76, 0x9A, 0x0B, 0x4C, 0x37
    };
    static const uint8_t kOyc[17] = {
        0x63, 0xE8, 0x25, 0xB1, 0x09, 0x74, 0xDC, 0x3A,
        0x8F, 0x42, 0xA6, 0x17, 0x5E, 0xC9, 0x81, 0x2D, 0x44
    };
    static const uint8_t kAbk[17] = {
        0xB5, 0x49, 0x1F, 0x82, 0xE3, 0x6C, 0x28, 0xD1,
        0x5A, 0x97, 0x3E, 0x04, 0xC6, 0x7B, 0xF2, 0x18, 0x53
    };
    if (!id) return;
    memset(id, 0, sizeof(*id));
    snprintf(id->serial_number, sizeof(id->serial_number), "%s", "C02SM0A0GTFM");
    snprintf(id->mlb, sizeof(id->mlb), "%s", "C02646302QXGTFM1H");
    snprintf(id->platform_uuid, sizeof(id->platform_uuid), "%s", "D4A8C31E-6F2B-4E91-9A7C-5B8E2D1F4C63");
    snprintf(id->board_id, sizeof(id->board_id), "%s", "Mac-A5C67F76ED83108C");
    snprintf(id->product_name, sizeof(id->product_name), "%s", "MacBookPro13,3");
    snprintf(id->os_version, sizeof(id->os_version), "%s", "25F84");
    snprintf(id->os_release, sizeof(id->os_release), "%s", "25.6.0");
    id->os_revision = 199506U;
    id->flags = 0U;
    memcpy(id->mac_address, kMac, sizeof(kMac));
    memcpy(id->efi_rom, kRom, sizeof(kRom));
    memcpy(id->volume_uuid, kVol, sizeof(kVol));
    memcpy(id->iopower_gq, kGq, sizeof(kGq));
    memcpy(id->iopower_fyp, kFyp, sizeof(kFyp));
    memcpy(id->iopower_kbj, kKbj, sizeof(kKbj));
    memcpy(id->iopower_oyc, kOyc, sizeof(kOyc));
    memcpy(id->iopower_abk, kAbk, sizeof(kAbk));
}

/* ==================== Coalescing Guest Heap Allocator ==================== */

static int guest_heap_init(fuxi_nac_engine_t *eng) {
    guest_blk_t *blk = (guest_blk_t *)calloc(1, sizeof(guest_blk_t));
    if (!blk) return -1;
    blk->addr = NAC_HEAP_BASE;
    blk->size = NAC_HEAP_SIZE;
    blk->used = 0;
    blk->next = NULL;
    eng->heap_head = blk;
    return 0;
}

static void guest_heap_destroy(fuxi_nac_engine_t *eng) {
    guest_blk_t *cur = eng->heap_head;
    while (cur) {
        guest_blk_t *nxt = cur->next;
        free(cur);
        cur = nxt;
    }
    eng->heap_head = NULL;
}

static uint64_t guest_malloc(fuxi_nac_engine_t *eng, uint64_t req_size) {
    uint64_t sz = (req_size == 0) ? 16ULL : ((req_size + 15ULL) & ~15ULL);
    guest_blk_t *cur = eng->heap_head;
    while (cur) {
        if (!cur->used && cur->size >= sz) {
            if (cur->size >= sz + 32ULL) {
                guest_blk_t *rem = (guest_blk_t *)calloc(1, sizeof(guest_blk_t));
                if (rem) {
                    rem->addr = cur->addr + sz;
                    rem->size = cur->size - sz;
                    rem->used = 0;
                    rem->next = cur->next;
                    cur->size = sz;
                    cur->next = rem;
                }
            }
            cur->used = 1;
            return cur->addr;
        }
        cur = cur->next;
    }
    nac_log(eng, "[nac] ERROR: guest heap exhausted");
    return 0;
}

static uint64_t guest_alloc_size(const fuxi_nac_engine_t *eng, uint64_t addr) {
    const guest_blk_t *cur = eng->heap_head;
    while (cur) {
        if (cur->addr == addr && cur->used) return cur->size;
        cur = cur->next;
    }
    return 0;
}

static void guest_free(fuxi_nac_engine_t *eng, uint64_t addr) {
    if (addr == 0) return;
    guest_blk_t *prev = NULL;
    guest_blk_t *cur = eng->heap_head;
    while (cur) {
        if (cur->addr == addr) {
            if (!cur->used) return;
            cur->used = 0;
            /* Coalesce with next */
            if (cur->next && !cur->next->used) {
                guest_blk_t *nxt = cur->next;
                cur->size += nxt->size;
                cur->next = nxt->next;
                free(nxt);
            }
            /* Coalesce with prev */
            if (prev && !prev->used) {
                prev->size += cur->size;
                prev->next = cur->next;
                free(cur);
            }
            return;
        }
        prev = cur;
        cur = cur->next;
    }
}

static uint64_t guest_alloc_copy(fuxi_nac_engine_t *eng, const void *data, size_t len) {
    uint64_t p = guest_malloc(eng, len > 0 ? len : 16);
    if (!p) return 0;
    if (len > 0) {
        if (eng->uc_api.mem_write(eng->uc, p, data, len) != FUXI_UC_ERR_OK) {
            guest_free(eng, p);
            return 0;
        }
    }
    return p;
}

static void guest_memzero(fuxi_nac_engine_t *eng, uint64_t addr, uint64_t len) {
    uint8_t zeros[1024];
    memset(zeros, 0, sizeof(zeros));
    uint64_t off = 0;
    while (off < len) {
        uint64_t chunk = (len - off > sizeof(zeros)) ? sizeof(zeros) : (len - off);
        eng->uc_api.mem_write(eng->uc, addr + off, zeros, chunk);
        off += chunk;
    }
}

void fuxi_nac_heap_stats(const fuxi_nac_engine_t *eng,
                         size_t *out_used_bytes,
                         size_t *out_active_allocs) {
    size_t used = 0;
    size_t cnt = 0;
    if (eng) {
        for (const guest_blk_t *b = eng->heap_head; b; b = b->next) {
            if (b->used) {
                used += (size_t)b->size;
                cnt++;
            }
        }
    }
    if (out_used_bytes) *out_used_bytes = used;
    if (out_active_allocs) *out_active_allocs = cnt;
}

/* ==================== Guest String / CF / IO Helpers ==================== */

static size_t guest_read_cstr(fuxi_nac_engine_t *eng, uint64_t addr, char *out, size_t cap) {
    if (!out || cap == 0) return 0;
    out[0] = '\0';
    if (addr == 0) return 0;
    size_t i = 0;
    while (i + 1 < cap) {
        uint8_t b = 0;
        if (eng->uc_api.mem_read(eng->uc, addr + i, &b, 1) != FUXI_UC_ERR_OK) break;
        out[i] = (char)b;
        if (b == 0) return i;
        i++;
    }
    out[i] = '\0';
    return i;
}

static cf_obj_t *cf_find(fuxi_nac_engine_t *eng, uint64_t addr) {
    if (addr == 0) return NULL;
    for (size_t i = 0; i < NAC_MAX_CF_OBJS; ++i) {
        if (eng->cf_objs[i].in_use && eng->cf_objs[i].guest_addr == addr) {
            return &eng->cf_objs[i];
        }
    }
    return NULL;
}

static cf_obj_t *cf_alloc_slot(fuxi_nac_engine_t *eng) {
    for (size_t i = 0; i < NAC_MAX_CF_OBJS; ++i) {
        if (!eng->cf_objs[i].in_use) {
            memset(&eng->cf_objs[i], 0, sizeof(cf_obj_t));
            eng->cf_objs[i].in_use = 1;
            return &eng->cf_objs[i];
        }
    }
    nac_log(eng, "[nac] ERROR: CF object table full");
    return NULL;
}

static uint64_t cf_make_string(fuxi_nac_engine_t *eng, const char *s, int immortal) {
    size_t len = strlen(s);
    uint64_t gaddr = guest_alloc_copy(eng, s, len + 1);
    if (!gaddr) return 0;
    cf_obj_t *o = cf_alloc_slot(eng);
    if (!o) {
        guest_free(eng, gaddr);
        return 0;
    }
    o->immortal = immortal;
    o->type_id = CF_TYPE_STRING;
    o->guest_addr = gaddr;
    o->len = len;
    o->host_bytes = (uint8_t *)malloc(len + 1);
    if (o->host_bytes) memcpy(o->host_bytes, s, len + 1);
    return gaddr;
}

static uint64_t cf_make_data(fuxi_nac_engine_t *eng, const uint8_t *buf, size_t len) {
    uint64_t gaddr = guest_alloc_copy(eng, buf, len > 0 ? len : 1);
    if (!gaddr) return 0;
    cf_obj_t *o = cf_alloc_slot(eng);
    if (!o) {
        guest_free(eng, gaddr);
        return 0;
    }
    o->type_id = CF_TYPE_DATA;
    o->guest_addr = gaddr;
    o->len = len;
    if (len > 0) {
        o->host_bytes = (uint8_t *)malloc(len);
        if (o->host_bytes) memcpy(o->host_bytes, buf, len);
    }
    return gaddr;
}

static uint64_t cf_make_uuid(fuxi_nac_engine_t *eng, const uint8_t uuid[16]) {
    uint64_t gaddr = guest_alloc_copy(eng, uuid, 16);
    if (!gaddr) return 0;
    cf_obj_t *o = cf_alloc_slot(eng);
    if (!o) {
        guest_free(eng, gaddr);
        return 0;
    }
    o->type_id = CF_TYPE_UUID;
    o->guest_addr = gaddr;
    o->len = 16;
    o->host_bytes = (uint8_t *)malloc(16);
    if (o->host_bytes) memcpy(o->host_bytes, uuid, 16);
    return gaddr;
}

static uint64_t cf_make_handle(fuxi_nac_engine_t *eng, int type_id) {
    uint64_t gaddr = guest_malloc(eng, 16);
    if (!gaddr) return 0;
    cf_obj_t *o = cf_alloc_slot(eng);
    if (!o) {
        guest_free(eng, gaddr);
        return 0;
    }
    o->type_id = type_id;
    o->guest_addr = gaddr;
    return gaddr;
}

static void cf_release_addr(fuxi_nac_engine_t *eng, uint64_t addr) {
    cf_obj_t *o = cf_find(eng, addr);
    if (!o || o->immortal) return;
    if (o->type_id == CF_TYPE_DICT) {
        for (int i = 0; i < o->kv_count; ++i) {
            if (o->kvs[i].val) {
                cf_obj_t *child = cf_find(eng, o->kvs[i].val);
                if (child && child->type_id == CF_TYPE_UUID) {
                    cf_release_addr(eng, child->guest_addr);
                }
            }
        }
    }
    free(o->host_bytes);
    guest_free(eng, o->guest_addr);
    memset(o, 0, sizeof(*o));
}

static size_t cf_read_string(fuxi_nac_engine_t *eng, uint64_t addr, char *out, size_t cap) {
    if (!out || cap == 0) return 0;
    out[0] = '\0';
    if (addr == 0) return 0;
    cf_obj_t *o = cf_find(eng, addr);
    if (o && o->type_id == CF_TYPE_STRING && o->host_bytes) {
        size_t cp = (o->len < cap - 1) ? o->len : (cap - 1);
        memcpy(out, o->host_bytes, cp);
        out[cp] = '\0';
        return cp;
    }
    /* Compiled __cfstring literal inside AOSKit __DATA: { isa, flags, cstr_ptr, len } */
    if (addr >= NAC_IMG_BASE && addr + 32 <= NAC_IMG_BASE + eng->img_size) {
        uint8_t raw[32];
        if (eng->uc_api.mem_read(eng->uc, addr, raw, sizeof(raw)) == FUXI_UC_ERR_OK) {
            uint64_t cptr = rd64_le(raw + 16);
            uint64_t slen = rd64_le(raw + 24);
            if (cptr >= NAC_IMG_BASE && cptr < NAC_IMG_BASE + eng->img_size && slen < 4096) {
                size_t cp = (slen < cap - 1) ? (size_t)slen : (cap - 1);
                if (eng->uc_api.mem_read(eng->uc, cptr, out, cp) == FUXI_UC_ERR_OK) {
                    out[cp] = '\0';
                    return cp;
                }
            }
        }
    }
    return guest_read_cstr(eng, addr, out, cap);
}

static io_obj_t *io_alloc(fuxi_nac_engine_t *eng, const char *name, int is_iter) {
    for (size_t i = 0; i < NAC_MAX_IO_OBJS; ++i) {
        if (!eng->io_objs[i].in_use) {
            io_obj_t *o = &eng->io_objs[i];
            memset(o, 0, sizeof(*o));
            o->in_use = 1;
            o->handle = eng->next_io_handle++;
            o->is_iter = is_iter;
            o->iter_idx = 0;
            if (name) snprintf(o->name, sizeof(o->name), "%s", name);
            return o;
        }
    }
    return NULL;
}

static io_obj_t *io_find(fuxi_nac_engine_t *eng, uint64_t handle) {
    for (size_t i = 0; i < NAC_MAX_IO_OBJS; ++i) {
        if (eng->io_objs[i].in_use && eng->io_objs[i].handle == handle) {
            return &eng->io_objs[i];
        }
    }
    return NULL;
}

static void io_release(fuxi_nac_engine_t *eng, uint64_t handle) {
    io_obj_t *o = io_find(eng, handle);
    if (o) memset(o, 0, sizeof(*o));
}

/* ==================== Symbol Classification & Stubs ==================== */

static stub_id_t classify_symbol(const char *sym) {
    if (strcmp(sym, "_malloc") == 0) return STUB_MALLOC;
    if (strcmp(sym, "_calloc") == 0) return STUB_CALLOC;
    if (strcmp(sym, "_realloc") == 0) return STUB_REALLOC;
    if (strcmp(sym, "_free") == 0) return STUB_FREE;
    if (strcmp(sym, "_memcpy") == 0 || strcmp(sym, "___memcpy_chk") == 0) return STUB_MEMCPY;
    if (strcmp(sym, "_memmove") == 0 || strcmp(sym, "___memmove_chk") == 0) return STUB_MEMMOVE;
    if (strcmp(sym, "_memset") == 0 || strcmp(sym, "___memset_chk") == 0) return STUB_MEMSET;
    if (strcmp(sym, "___bzero") == 0 || strcmp(sym, "_bzero") == 0) return STUB_BZERO;
    if (strcmp(sym, "_memcmp") == 0) return STUB_MEMCMP;
    if (strcmp(sym, "_strlen") == 0) return STUB_STRLEN;
    if (strcmp(sym, "_strcmp") == 0) return STUB_STRCMP;
    if (strcmp(sym, "_strncmp") == 0) return STUB_STRNCMP;
    if (strcmp(sym, "_strcpy") == 0 || strcmp(sym, "___strcpy_chk") == 0) return STUB_STRCPY;
    if (strcmp(sym, "_strncpy") == 0 || strcmp(sym, "___strncpy_chk") == 0) return STUB_STRNCPY;
    if (strcmp(sym, "_arc4random") == 0) return STUB_ARC4RANDOM;
    if (strcmp(sym, "_arc4random_buf") == 0) return STUB_ARC4RANDOM_BUF;
    if (strcmp(sym, "_gettimeofday") == 0) return STUB_GETTIMEOFDAY;
    if (strcmp(sym, "_time") == 0) return STUB_TIME;
    if (strcmp(sym, "_mach_absolute_time") == 0) return STUB_MACH_ABS_TIME;
    if (strcmp(sym, "_sysctlbyname") == 0) return STUB_SYSCTLBYNAME;
    if (strcmp(sym, "_sysctl") == 0) return STUB_SYSCTL;
    if (strcmp(sym, "_gethostuuid") == 0) return STUB_GETHOSTUUID;
    if (strcmp(sym, "_statfs$INODE64") == 0 || strcmp(sym, "_statfs") == 0) return STUB_STATFS64;
    if (strcmp(sym, "_IOServiceMatching") == 0) return STUB_IOSERVICE_MATCHING;
    if (strcmp(sym, "_IOServiceGetMatchingService") == 0) return STUB_IOSERVICE_GET_MATCHING_SVC;
    if (strcmp(sym, "_IOServiceGetMatchingServices") == 0) return STUB_IOSERVICE_GET_MATCHING_SVCS;
    if (strcmp(sym, "_IOIteratorNext") == 0) return STUB_IOITERATOR_NEXT;
    if (strcmp(sym, "_IORegistryEntryFromPath") == 0) return STUB_IOREG_FROM_PATH;
    if (strcmp(sym, "_IORegistryEntryGetParentEntry") == 0) return STUB_IOREG_GET_PARENT;
    if (strcmp(sym, "_IORegistryEntryCreateCFProperty") == 0) return STUB_IOREG_CREATE_CFPROP;
    if (strcmp(sym, "_IOObjectRelease") == 0) return STUB_IOOBJECT_RELEASE;
    if (strcmp(sym, "_CFStringCreateWithCString") == 0) return STUB_CFSTR_CREATE_CSTR;
    if (strcmp(sym, "_CFStringGetCString") == 0) return STUB_CFSTR_GET_CSTR;
    if (strcmp(sym, "_CFStringGetLength") == 0) return STUB_CFSTR_GET_LEN;
    if (strcmp(sym, "_CFStringGetMaximumSizeForEncoding") == 0) return STUB_CFSTR_MAX_SIZE;
    if (strcmp(sym, "_CFStringGetTypeID") == 0) return STUB_CFSTR_TYPE_ID;
    if (strcmp(sym, "_CFDataGetTypeID") == 0) return STUB_CFDATA_TYPE_ID;
    if (strcmp(sym, "_CFDataGetLength") == 0) return STUB_CFDATA_GET_LEN;
    if (strcmp(sym, "_CFDataGetBytePtr") == 0) return STUB_CFDATA_GET_PTR;
    if (strcmp(sym, "_CFDataGetBytes") == 0) return STUB_CFDATA_GET_BYTES;
    if (strcmp(sym, "_CFUUIDCreateString") == 0) return STUB_CFUUID_CREATE_STR;
    if (strcmp(sym, "_CFUUIDGetUUIDBytes") == 0) return STUB_CFUUID_GET_BYTES;
    if (strcmp(sym, "_CFUUIDGetTypeID") == 0) return STUB_CFUUID_TYPE_ID;
    if (strcmp(sym, "_CFGetTypeID") == 0) return STUB_CF_GET_TYPE_ID;
    if (strcmp(sym, "_CFRelease") == 0) return STUB_CF_RELEASE;
    if (strcmp(sym, "_CFRetain") == 0) return STUB_CF_RETAIN;
    if (strcmp(sym, "_CFDictionaryCreateMutable") == 0) return STUB_CFDICT_CREATE_MUT;
    if (strcmp(sym, "_CFDictionarySetValue") == 0 || strcmp(sym, "_CFDictionaryAddValue") == 0) {
        return STUB_CFDICT_SET_VAL;
    }
    if (strcmp(sym, "_CFDictionaryGetValue") == 0) return STUB_CFDICT_GET_VAL;
    if (strcmp(sym, "_DASessionCreate") == 0) return STUB_DA_SESSION_CREATE;
    if (strcmp(sym, "_DADiskCreateFromBSDName") == 0) return STUB_DA_DISK_CREATE_BSD;
    if (strcmp(sym, "_DADiskCopyDescription") == 0) return STUB_DA_DISK_COPY_DESC;
    if (strcmp(sym, "_pthread_mutex_lock") == 0 ||
        strcmp(sym, "_pthread_mutex_unlock") == 0 ||
        strcmp(sym, "_pthread_mutex_init") == 0 ||
        strcmp(sym, "_pthread_rwlock_wrlock") == 0 ||
        strcmp(sym, "_pthread_rwlock_rdlock") == 0 ||
        strcmp(sym, "_pthread_rwlock_unlock") == 0) {
        return STUB_PTHREAD_NOOP;
    }
    if (strcmp(sym, "_pthread_self") == 0) return STUB_PTHREAD_SELF;
    if (strcmp(sym, "___stack_chk_fail") == 0) return STUB_STACK_CHK_FAIL;
    if (strcmp(sym, "_dlopen") == 0) return STUB_DLOPEN;
    if (strcmp(sym, "_open") == 0) return STUB_OPEN;
    return STUB_UNKNOWN;
}

static uint64_t get_or_create_stub(fuxi_nac_engine_t *eng, const char *sym) {
    for (size_t i = 0; i < eng->stub_count; ++i) {
        if (strcmp(eng->stubs[i].name, sym) == 0) {
            return eng->stubs[i].addr;
        }
    }
    if (eng->stub_count >= NAC_MAX_STUBS) return 0;
    stub_entry_t *e = &eng->stubs[eng->stub_count++];
    e->addr = eng->next_stub_addr;
    eng->next_stub_addr += 16ULL;
    e->id = classify_symbol(sym);
    snprintf(e->name, sizeof(e->name), "%s", sym);
    /* Write RET (0xC3) instruction at stub address */
    uint8_t ret_insn = 0xC3;
    eng->uc_api.mem_write(eng->uc, e->addr, &ret_insn, 1);
    return e->addr;
}

static const stub_entry_t *find_stub(const fuxi_nac_engine_t *eng, uint64_t addr) {
    if (addr < NAC_STUB_BASE + 0x100ULL) return NULL;
    uint64_t idx = (addr - (NAC_STUB_BASE + 0x100ULL)) / 16ULL;
    if (idx < eng->stub_count && eng->stubs[idx].addr == addr) {
        return &eng->stubs[idx];
    }
    return NULL;
}

static void hook_code_stub(fuxi_uc_engine *uc, uint64_t address, uint32_t size, void *user_data) {
    (void)size;
    fuxi_nac_engine_t *eng = (fuxi_nac_engine_t *)user_data;
    if (address == NAC_RET_SENTINEL) {
        eng->uc_api.emu_stop(uc);
        return;
    }
    const stub_entry_t *st = find_stub(eng, address);
    if (!st) {
        char msg[128];
        snprintf(msg, sizeof(msg), "[nac] unknown stub addr=0x%llx", (unsigned long long)address);
        nac_log(eng, msg);
        eng->faulted = 1;
        eng->uc_api.emu_stop(uc);
        return;
    }

    uint64_t rdi = 0, rsi = 0, rdx = 0, rcx = 0, rax = 0;
    eng->uc_api.reg_read(uc, FUXI_UC_X86_REG_RDI, &rdi);
    eng->uc_api.reg_read(uc, FUXI_UC_X86_REG_RSI, &rsi);
    eng->uc_api.reg_read(uc, FUXI_UC_X86_REG_RDX, &rdx);
    eng->uc_api.reg_read(uc, FUXI_UC_X86_REG_RCX, &rcx);

    switch (st->id) {
    case STUB_MALLOC:
        rax = guest_malloc(eng, rdi);
        if (rax && rdi > 0) guest_memzero(eng, rax, rdi);
        break;
    case STUB_CALLOC: {
        uint64_t total = rdi * rsi;
        rax = guest_malloc(eng, total);
        if (rax && total > 0) guest_memzero(eng, rax, total);
        break;
    }
    case STUB_REALLOC: {
        if (rdi == 0) {
            rax = guest_malloc(eng, rsi);
        } else if (rsi == 0) {
            guest_free(eng, rdi);
            rax = 0;
        } else {
            uint64_t old_sz = guest_alloc_size(eng, rdi);
            if (old_sz >= rsi) {
                rax = rdi;
            } else {
                uint64_t np = guest_malloc(eng, rsi);
                if (np && old_sz > 0) {
                    uint8_t *tmp = (uint8_t *)malloc((size_t)old_sz);
                    if (tmp) {
                        eng->uc_api.mem_read(uc, rdi, tmp, old_sz);
                        eng->uc_api.mem_write(uc, np, tmp, old_sz);
                        free(tmp);
                    }
                    guest_free(eng, rdi);
                }
                rax = np;
            }
        }
        break;
    }
    case STUB_FREE:
        guest_free(eng, rdi);
        rax = 0;
        break;
    case STUB_MEMCPY:
    case STUB_MEMMOVE:
        if (rdx > 0 && rdx <= NAC_HEAP_SIZE) {
            uint8_t *tmp = (uint8_t *)malloc((size_t)rdx);
            if (tmp) {
                if (eng->uc_api.mem_read(uc, rsi, tmp, rdx) == FUXI_UC_ERR_OK) {
                    eng->uc_api.mem_write(uc, rdi, tmp, rdx);
                }
                free(tmp);
            }
        }
        rax = rdi;
        break;
    case STUB_MEMSET:
        if (rdx > 0 && rdx <= NAC_HEAP_SIZE) {
            uint8_t chunk[1024];
            memset(chunk, (int)(rsi & 0xFFU), sizeof(chunk));
            uint64_t off = 0;
            while (off < rdx) {
                uint64_t n = (rdx - off > sizeof(chunk)) ? sizeof(chunk) : (rdx - off);
                eng->uc_api.mem_write(uc, rdi + off, chunk, n);
                off += n;
            }
        }
        rax = rdi;
        break;
    case STUB_BZERO:
        if (rsi > 0 && rsi <= NAC_HEAP_SIZE) guest_memzero(eng, rdi, rsi);
        rax = 0;
        break;
    case STUB_MEMCMP: {
        int cmp = 0;
        if (rdx > 0 && rdx <= NAC_HEAP_SIZE) {
            uint8_t *a = (uint8_t *)malloc((size_t)rdx);
            uint8_t *b = (uint8_t *)malloc((size_t)rdx);
            if (a && b) {
                eng->uc_api.mem_read(uc, rdi, a, rdx);
                eng->uc_api.mem_read(uc, rsi, b, rdx);
                cmp = memcmp(a, b, (size_t)rdx);
            }
            free(a);
            free(b);
        }
        rax = (uint64_t)(uint32_t)cmp;
        break;
    }
    case STUB_STRLEN: {
        char buf[1024];
        rax = guest_read_cstr(eng, rdi, buf, sizeof(buf));
        break;
    }
    case STUB_STRCMP: {
        char a[512], b[512];
        guest_read_cstr(eng, rdi, a, sizeof(a));
        guest_read_cstr(eng, rsi, b, sizeof(b));
        rax = (uint64_t)(uint32_t)strcmp(a, b);
        break;
    }
    case STUB_STRNCMP: {
        char a[512], b[512];
        size_t lim = (rdx < sizeof(a) - 1) ? (size_t)rdx : (sizeof(a) - 1);
        guest_read_cstr(eng, rdi, a, lim + 1);
        guest_read_cstr(eng, rsi, b, lim + 1);
        rax = (uint64_t)(uint32_t)strncmp(a, b, lim);
        break;
    }
    case STUB_STRCPY: {
        char s[1024];
        size_t len = guest_read_cstr(eng, rsi, s, sizeof(s));
        eng->uc_api.mem_write(uc, rdi, s, len + 1);
        rax = rdi;
        break;
    }
    case STUB_STRNCPY: {
        char s[1024];
        size_t lim = (rdx < sizeof(s)) ? (size_t)rdx : sizeof(s);
        size_t len = guest_read_cstr(eng, rsi, s, sizeof(s));
        uint8_t out[1024];
        memset(out, 0, lim);
        memcpy(out, s, (len < lim) ? len : lim);
        eng->uc_api.mem_write(uc, rdi, out, lim);
        rax = rdi;
        break;
    }
    case STUB_ARC4RANDOM: {
        uint8_t rbuf[4];
        nac_fill_random(eng, rbuf, 4);
        rax = rd32_le(rbuf);
        break;
    }
    case STUB_ARC4RANDOM_BUF:
        if (rsi > 0 && rsi <= 65536) {
            uint8_t *rbuf = (uint8_t *)malloc((size_t)rsi);
            if (rbuf) {
                nac_fill_random(eng, rbuf, (size_t)rsi);
                eng->uc_api.mem_write(uc, rdi, rbuf, rsi);
                free(rbuf);
            }
        }
        rax = 0;
        break;
    case STUB_GETTIMEOFDAY: {
        uint64_t now_us = eng->plat.now_unix_usec ? eng->plat.now_unix_usec(eng->plat.user_ctx) : 1700000000000000ULL;
        uint8_t tv[16];
        wr64_le(tv, now_us / 1000000ULL);
        wr64_le(tv + 8, now_us % 1000000ULL);
        if (rdi) eng->uc_api.mem_write(uc, rdi, tv, 16);
        if (rsi) {
            uint8_t tz[8] = {0};
            eng->uc_api.mem_write(uc, rsi, tz, 8);
        }
        rax = 0;
        break;
    }
    case STUB_TIME: {
        uint64_t now_us = eng->plat.now_unix_usec ? eng->plat.now_unix_usec(eng->plat.user_ctx) : 1700000000000000ULL;
        uint64_t sec = now_us / 1000000ULL;
        if (rdi) {
            uint8_t b[8];
            wr64_le(b, sec);
            eng->uc_api.mem_write(uc, rdi, b, 8);
        }
        rax = sec;
        break;
    }
    case STUB_MACH_ABS_TIME: {
        uint64_t now_us = eng->plat.now_unix_usec ? eng->plat.now_unix_usec(eng->plat.user_ctx) : 1700000000000000ULL;
        rax = now_us * 1000ULL;
        break;
    }
    case STUB_SYSCTLBYNAME: {
        char name[128];
        guest_read_cstr(eng, rdi, name, sizeof(name));
        uint8_t val[64];
        size_t vlen = 0;
        if (strcmp(name, "kern.osversion") == 0) {
            vlen = strlen(eng->id.os_version) + 1;
            memcpy(val, eng->id.os_version, vlen);
        } else if (strcmp(name, "kern.osrelease") == 0) {
            vlen = strlen(eng->id.os_release) + 1;
            memcpy(val, eng->id.os_release, vlen);
        } else if (strcmp(name, "kern.osrevision") == 0) {
            wr32_le(val, eng->id.os_revision);
            vlen = 4;
        } else if (strcmp(name, "hw.model") == 0) {
            vlen = strlen(eng->id.product_name) + 1;
            memcpy(val, eng->id.product_name, vlen);
        } else if (strcmp(name, "hw.machine") == 0) {
            memcpy(val, "x86_64", 7);
            vlen = 7;
        } else if (strcmp(name, "kern.ostype") == 0) {
            memcpy(val, "Darwin", 7);
            vlen = 7;
        }
        if (vlen > 0 && rdx) {
            uint8_t len_raw[8];
            eng->uc_api.mem_read(uc, rdx, len_raw, 8);
            uint64_t oldlen = rd64_le(len_raw);
            if (rsi) {
                uint64_t cp = (oldlen < vlen) ? oldlen : vlen;
                eng->uc_api.mem_write(uc, rsi, val, cp);
            }
            wr64_le(len_raw, (uint64_t)vlen);
            eng->uc_api.mem_write(uc, rdx, len_raw, 8);
            rax = 0;
        } else {
            rax = 0xFFFFFFFFULL;
        }
        break;
    }
    case STUB_SYSCTL:
        rax = 0xFFFFFFFFULL;
        break;
    case STUB_GETHOSTUUID:
        if (rdi) eng->uc_api.mem_write(uc, rdi, eng->id.volume_uuid, 16);
        rax = 0;
        break;
    case STUB_STATFS64: {
        uint8_t *buf = (uint8_t *)calloc(1, 2168);
        if (buf) {
            wr32_le(buf + 0, 4096U);       /* f_bsize */
            wr32_le(buf + 4, 1048576U);    /* f_iosize */
            wr64_le(buf + 8, 61000000ULL); /* f_blocks */
            wr64_le(buf + 16, 30000000ULL);/* f_bfree */
            wr64_le(buf + 24, 30000000ULL);/* f_bavail */
            wr64_le(buf + 32, 10000000ULL);/* f_files */
            wr64_le(buf + 40, 9000000ULL); /* f_ffree */
            wr32_le(buf + 48, 0x01000002U);/* f_fsid.val[0] */
            wr32_le(buf + 52, 0x00000011U);/* f_fsid.val[1] */
            wr32_le(buf + 60, 0x11U);      /* f_type */
            wr32_le(buf + 64, 0x0480D000U);/* f_flags */
            wr32_le(buf + 68, 1U);         /* f_fssubtype */
            memcpy(buf + 72, "apfs", 5);
            memcpy(buf + 88, "/", 2);
            memcpy(buf + 1112, "/dev/disk1s5s1", 15);
            if (rsi) eng->uc_api.mem_write(uc, rsi, buf, 2168);
            free(buf);
        }
        rax = 0;
        break;
    }
    case STUB_IOSERVICE_MATCHING: {
        char name[96];
        guest_read_cstr(eng, rdi, name, sizeof(name));
        uint64_t h = cf_make_handle(eng, CF_TYPE_DICT);
        cf_obj_t *o = cf_find(eng, h);
        if (o) {
            o->host_bytes = (uint8_t *)malloc(strlen(name) + 1);
            if (o->host_bytes) memcpy(o->host_bytes, name, strlen(name) + 1);
        }
        rax = h;
        break;
    }
    case STUB_IOSERVICE_GET_MATCHING_SVC: {
        cf_obj_t *m = cf_find(eng, rsi);
        const char *name = (m && m->host_bytes) ? (const char *)m->host_bytes : "IOService";
        io_obj_t *svc = io_alloc(eng, name, 0);
        if (m) cf_release_addr(eng, rsi);
        rax = svc ? svc->handle : 0;
        break;
    }
    case STUB_IOSERVICE_GET_MATCHING_SVCS: {
        cf_obj_t *m = cf_find(eng, rsi);
        const char *name = (m && m->host_bytes) ? (const char *)m->host_bytes : "IOService";
        io_obj_t *it = io_alloc(eng, name, 1);
        if (m) cf_release_addr(eng, rsi);
        if (rdx && it) {
            uint8_t b[4];
            wr32_le(b, (uint32_t)it->handle);
            eng->uc_api.mem_write(uc, rdx, b, 4);
        }
        rax = it ? 0 : 0xFFFFFFFFULL;
        break;
    }
    case STUB_IOITERATOR_NEXT: {
        io_obj_t *it = io_find(eng, (uint32_t)rdi);
        if (it && it->is_iter && it->iter_idx == 0) {
            it->iter_idx = 1;
            io_obj_t *svc = io_alloc(eng, it->name, 0);
            rax = svc ? svc->handle : 0;
        } else {
            rax = 0;
        }
        break;
    }
    case STUB_IOREG_FROM_PATH: {
        char path[128];
        guest_read_cstr(eng, rsi, path, sizeof(path));
        io_obj_t *e = io_alloc(eng, path, 0);
        rax = e ? e->handle : 0;
        break;
    }
    case STUB_IOREG_GET_PARENT: {
        io_obj_t *p = io_alloc(eng, "parent", 0);
        if (rdx && p) {
            uint8_t b[4];
            wr32_le(b, (uint32_t)p->handle);
            eng->uc_api.mem_write(uc, rdx, b, 4);
        }
        rax = p ? 0 : 0xFFFFFFFFULL;
        break;
    }
    case STUB_IOREG_CREATE_CFPROP: {
        char key[128];
        cf_read_string(eng, rsi, key, sizeof(key));
        if (strcmp(key, "IOPlatformSerialNumber") == 0) {
            rax = cf_make_string(eng, eng->id.serial_number, 0);
        } else if (strcmp(key, "IOPlatformUUID") == 0) {
            rax = cf_make_string(eng, eng->id.platform_uuid, 0);
        } else if (strcmp(key, "IOMACAddress") == 0) {
            rax = cf_make_data(eng, eng->id.mac_address, 6);
        } else if (strcmp(key, "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:ROM") == 0) {
            rax = cf_make_data(eng, eng->id.efi_rom, 6);
        } else if (strcmp(key, "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:MLB") == 0) {
            rax = cf_make_data(eng, (const uint8_t *)eng->id.mlb, strlen(eng->id.mlb));
        } else if (strcmp(key, "board-id") == 0) {
            rax = cf_make_data(eng, (const uint8_t *)eng->id.board_id, strlen(eng->id.board_id) + 1);
        } else if (strcmp(key, "model") == 0 || strcmp(key, "product-name") == 0) {
            rax = cf_make_data(eng, (const uint8_t *)eng->id.product_name, strlen(eng->id.product_name) + 1);
        } else if (strcmp(key, "Gq3489ugfi") == 0) {
            rax = (eng->id.flags & FUXI_NAC_FLAG_NO_SMC) ? 0 : cf_make_data(eng, eng->id.iopower_gq, 17);
        } else if (strcmp(key, "Fyp98tpgj") == 0) {
            rax = (eng->id.flags & FUXI_NAC_FLAG_NO_SMC) ? 0 : cf_make_data(eng, eng->id.iopower_fyp, 17);
        } else if (strcmp(key, "kbjfrfpoJU") == 0) {
            rax = (eng->id.flags & FUXI_NAC_FLAG_NO_SMC) ? 0 : cf_make_data(eng, eng->id.iopower_kbj, 17);
        } else if (strcmp(key, "oycqAZloTNDm") == 0) {
            rax = (eng->id.flags & FUXI_NAC_FLAG_NO_SMC) ? 0 : cf_make_data(eng, eng->id.iopower_oyc, 17);
        } else if (strcmp(key, "abKPld1EcMni") == 0) {
            rax = (eng->id.flags & FUXI_NAC_FLAG_NO_SMC) ? 0 : cf_make_data(eng, eng->id.iopower_abk, 17);
        } else {
            char msg[192];
            snprintf(msg, sizeof(msg), "[nac] unhandled IORegistry key: %s", key);
            nac_log(eng, msg);
            rax = 0;
        }
        break;
    }
    case STUB_IOOBJECT_RELEASE:
        io_release(eng, (uint32_t)rdi);
        rax = 0;
        break;
    case STUB_CFSTR_CREATE_CSTR: {
        char s[512];
        guest_read_cstr(eng, rsi, s, sizeof(s));
        rax = cf_make_string(eng, s, 0);
        break;
    }
    case STUB_CFSTR_GET_CSTR: {
        char s[512];
        size_t slen = cf_read_string(eng, rdi, s, sizeof(s));
        if (rsi && rdx > 0) {
            size_t cp = (slen < (size_t)rdx - 1) ? slen : ((size_t)rdx - 1);
            s[cp] = '\0';
            eng->uc_api.mem_write(uc, rsi, s, cp + 1);
            rax = 1;
        } else {
            rax = 0;
        }
        break;
    }
    case STUB_CFSTR_GET_LEN: {
        char s[512];
        rax = cf_read_string(eng, rdi, s, sizeof(s));
        break;
    }
    case STUB_CFSTR_MAX_SIZE:
        /* MacRoman (0) and ASCII (0x0600) are 1 byte/char. AOSKit uses
         * CFStringGetMaximumSizeForEncoding(len, 0) + 1 as the exact byte
         * length of IOPlatformSerialNumber, IOPlatformUUID, and DAVolumeUUID. */
        rax = (rsi == 0 || rsi == 0x0600ULL) ? rdi : (rdi * 3ULL);
        break;
    case STUB_CFSTR_TYPE_ID:
        rax = CF_TYPE_STRING;
        break;
    case STUB_CFDATA_TYPE_ID:
        rax = CF_TYPE_DATA;
        break;
    case STUB_CFDATA_GET_LEN: {
        cf_obj_t *o = cf_find(eng, rdi);
        rax = (o && o->type_id == CF_TYPE_DATA) ? (uint64_t)o->len : 0;
        break;
    }
    case STUB_CFDATA_GET_PTR:
        rax = rdi;
        break;
    case STUB_CFDATA_GET_BYTES: {
        cf_obj_t *o = cf_find(eng, rdi);
        if (o && o->type_id == CF_TYPE_DATA && o->host_bytes && rcx && rsi < o->len) {
            size_t avail = o->len - (size_t)rsi;
            size_t cp = ((size_t)rdx < avail) ? (size_t)rdx : avail;
            if (cp > 0) eng->uc_api.mem_write(uc, rcx, o->host_bytes + rsi, cp);
        }
        rax = 0;
        break;
    }
    case STUB_CFUUID_CREATE_STR: {
        cf_obj_t *o = cf_find(eng, rsi);
        const uint8_t *b = (o && o->type_id == CF_TYPE_UUID && o->host_bytes)
                               ? o->host_bytes
                               : eng->id.volume_uuid;
        char ustr[64];
        snprintf(ustr, sizeof(ustr),
                 "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                 b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                 b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
        rax = cf_make_string(eng, ustr, 0);
        break;
    }
    case STUB_CFUUID_GET_BYTES: {
        cf_obj_t *o = cf_find(eng, rdi);
        const uint8_t *b = (o && o->type_id == CF_TYPE_UUID && o->host_bytes)
                               ? o->host_bytes
                               : eng->id.volume_uuid;
        uint64_t lo = rd64_le(b);
        uint64_t hi = rd64_le(b + 8);
        eng->uc_api.reg_write(uc, FUXI_UC_X86_REG_RDX, &hi);
        rax = lo;
        break;
    }
    case STUB_CFUUID_TYPE_ID:
        rax = CF_TYPE_UUID;
        break;
    case STUB_CF_GET_TYPE_ID: {
        cf_obj_t *o = cf_find(eng, rdi);
        rax = o ? (uint64_t)o->type_id : 0;
        break;
    }
    case STUB_CF_RELEASE:
        cf_release_addr(eng, rdi);
        rax = 0;
        break;
    case STUB_CF_RETAIN:
        rax = rdi;
        break;
    case STUB_CFDICT_CREATE_MUT:
        rax = cf_make_handle(eng, CF_TYPE_DICT);
        break;
    case STUB_CFDICT_SET_VAL: {
        cf_obj_t *o = cf_find(eng, rdi);
        if (o && o->type_id == CF_TYPE_DICT && o->kv_count < NAC_MAX_DICT_KV) {
            char k[64];
            cf_read_string(eng, rsi, k, sizeof(k));
            int found = 0;
            for (int i = 0; i < o->kv_count; ++i) {
                if (strcmp(o->kvs[i].key, k) == 0) {
                    o->kvs[i].val = rdx;
                    found = 1;
                    break;
                }
            }
            if (!found) {
                snprintf(o->kvs[o->kv_count].key, sizeof(o->kvs[0].key), "%s", k);
                o->kvs[o->kv_count].val = rdx;
                o->kv_count++;
            }
        }
        rax = 0;
        break;
    }
    case STUB_CFDICT_GET_VAL: {
        cf_obj_t *o = cf_find(eng, rdi);
        rax = 0;
        if (o && o->type_id == CF_TYPE_DICT) {
            char k[64];
            cf_read_string(eng, rsi, k, sizeof(k));
            for (int i = 0; i < o->kv_count; ++i) {
                if (strcmp(o->kvs[i].key, k) == 0) {
                    rax = o->kvs[i].val;
                    break;
                }
            }
        }
        break;
    }
    case STUB_DA_SESSION_CREATE:
        rax = cf_make_handle(eng, CF_TYPE_DA_SESS);
        break;
    case STUB_DA_DISK_CREATE_BSD:
        rax = cf_make_handle(eng, CF_TYPE_DA_DISK);
        break;
    case STUB_DA_DISK_COPY_DESC: {
        uint64_t d = cf_make_handle(eng, CF_TYPE_DICT);
        uint64_t u = cf_make_uuid(eng, eng->id.volume_uuid);
        cf_obj_t *o = cf_find(eng, d);
        if (o && u) {
            snprintf(o->kvs[0].key, sizeof(o->kvs[0].key), "%s", "DAVolumeUUID");
            o->kvs[0].val = u;
            o->kv_count = 1;
        }
        rax = d;
        break;
    }
    case STUB_PTHREAD_NOOP:
        rax = 0;
        break;
    case STUB_PTHREAD_SELF:
        rax = 1;
        break;
    case STUB_DLOPEN:
        rax = 0;
        break;
    case STUB_OPEN:
        rax = 0xFFFFFFFFULL;
        break;
    case STUB_STACK_CHK_FAIL:
        nac_log(eng, "[nac] ERROR: ___stack_chk_fail triggered");
        eng->faulted = 1;
        eng->uc_api.emu_stop(uc);
        return;
    default: {
        char msg[160];
        snprintf(msg, sizeof(msg), "[nac] unhandled stub %s", st->name);
        nac_log(eng, msg);
        rax = 0;
        break;
    }
    }

    eng->uc_api.reg_write(uc, FUXI_UC_X86_REG_RAX, &rax);
}

static bool hook_mem_unmapped(fuxi_uc_engine *uc, int access, uint64_t address,
                              int size, int64_t value, void *user_data) {
    (void)value;
    fuxi_nac_engine_t *eng = (fuxi_nac_engine_t *)user_data;
    uint64_t rip = 0;
    eng->uc_api.reg_read(uc, FUXI_UC_X86_REG_RIP, &rip);
    char msg[192];
    snprintf(msg, sizeof(msg), "[nac] UNMAPPED access=%d addr=0x%llx size=%d rip=0x%llx",
             access, (unsigned long long)address, size, (unsigned long long)rip);
    nac_log(eng, msg);
    eng->faulted = 1;
    return false;
}

/* ==================== Mach-O Loader (x86-64 + Fat Slice) ==================== */

static int read_uleb128(const uint8_t *buf, size_t end, size_t *pos, uint64_t *out) {
    uint64_t res = 0;
    unsigned shift = 0;
    while (*pos < end) {
        uint8_t b = buf[(*pos)++];
        res |= (uint64_t)(b & 0x7FU) << shift;
        if ((b & 0x80U) == 0) {
            *out = res;
            return 0;
        }
        shift += 7;
        if (shift >= 64) return -1;
    }
    return -1;
}

static int read_sleb128(const uint8_t *buf, size_t end, size_t *pos, int64_t *out) {
    uint64_t res = 0;
    unsigned shift = 0;
    while (*pos < end) {
        uint8_t b = buf[(*pos)++];
        res |= (uint64_t)(b & 0x7FU) << shift;
        shift += 7;
        if ((b & 0x80U) == 0) {
            if ((b & 0x40U) && shift < 64) {
                res |= (~0ULL << shift);
            }
            *out = (int64_t)res;
            return 0;
        }
        if (shift >= 64) return -1;
    }
    return -1;
}

static int apply_rebases(fuxi_nac_engine_t *eng, const uint8_t *img, size_t img_len,
                         const macho_seg_t *segs, size_t nsegs,
                         uint32_t rebase_off, uint32_t rebase_sz) {
    if (rebase_sz == 0) return 0;
    if ((size_t)rebase_off + rebase_sz > img_len) return -1;
    size_t i = rebase_off;
    size_t end = (size_t)rebase_off + rebase_sz;
    uint32_t seg_idx = 0;
    uint64_t seg_off = 0;

    while (i < end) {
        uint8_t b = img[i++];
        uint8_t op = b & 0xF0U;
        uint8_t imm = b & 0x0FU;
        uint64_t d = 0, cnt = 0, skip = 0;
        if (op == 0x00) break;
        else if (op == 0x10) { /* type */ }
        else if (op == 0x20) {
            seg_idx = imm;
            if (read_uleb128(img, end, &i, &seg_off) != 0) return -1;
        } else if (op == 0x30) {
            if (read_uleb128(img, end, &i, &d) != 0) return -1;
            seg_off += d;
        } else if (op == 0x40) {
            seg_off += (uint64_t)imm * 8ULL;
        } else if (op == 0x50 || op == 0x60 || op == 0x70 || op == 0x80) {
            if (op == 0x50) { cnt = imm; skip = 0; }
            else if (op == 0x60) {
                if (read_uleb128(img, end, &i, &cnt) != 0) return -1;
                skip = 0;
            } else if (op == 0x70) {
                cnt = 1;
                if (read_uleb128(img, end, &i, &skip) != 0) return -1;
            } else {
                if (read_uleb128(img, end, &i, &cnt) != 0) return -1;
                if (read_uleb128(img, end, &i, &skip) != 0) return -1;
            }
            for (uint64_t k = 0; k < cnt; ++k) {
                if (seg_idx >= nsegs) return -1;
                uint64_t vm = segs[seg_idx].vmaddr + seg_off;
                uint8_t raw[8];
                if (eng->uc_api.mem_read(eng->uc, NAC_IMG_BASE + vm, raw, 8) != FUXI_UC_ERR_OK) return -1;
                uint64_t v = rd64_le(raw) + NAC_IMG_BASE;
                wr64_le(raw, v);
                if (eng->uc_api.mem_write(eng->uc, NAC_IMG_BASE + vm, raw, 8) != FUXI_UC_ERR_OK) return -1;
                seg_off += 8ULL + skip;
            }
        }
    }
    return 0;
}

typedef struct data_sym_map {
    const char *name;
    uint64_t addr;
} data_sym_map_t;

static int apply_binds(fuxi_nac_engine_t *eng, const uint8_t *img, size_t img_len,
                       const macho_seg_t *segs, size_t nsegs,
                       uint32_t bind_off, uint32_t bind_sz, int is_lazy,
                       const data_sym_map_t *data_syms, size_t ndata_syms) {
    if (bind_sz == 0) return 0;
    if ((size_t)bind_off + bind_sz > img_len) return -1;
    size_t i = bind_off;
    size_t end = (size_t)bind_off + bind_sz;
    uint32_t seg_idx = 0;
    uint64_t seg_off = 0;
    const char *sym = "";
    int64_t addend = 0;

    while (i < end) {
        uint8_t b = img[i++];
        uint8_t op = b & 0xF0U;
        uint8_t imm = b & 0x0FU;
        uint64_t d = 0, cnt = 0, skip = 0;
        if (op == 0x00) {
            if (!is_lazy) break;
        } else if (op == 0x10 || op == 0x30 || op == 0x50) {
            /* ordinal/type imm */
        } else if (op == 0x20) {
            if (read_uleb128(img, end, &i, &d) != 0) return -1;
        } else if (op == 0x40) {
            sym = (const char *)(img + i);
            while (i < end && img[i] != 0) i++;
            if (i >= end) return -1;
            i++;
        } else if (op == 0x60) {
            if (read_sleb128(img, end, &i, &addend) != 0) return -1;
        } else if (op == 0x70) {
            seg_idx = imm;
            if (read_uleb128(img, end, &i, &seg_off) != 0) return -1;
        } else if (op == 0x80) {
            if (read_uleb128(img, end, &i, &d) != 0) return -1;
            seg_off += d;
        } else if (op == 0x90 || op == 0xA0 || op == 0xB0 || op == 0xC0) {
            if (op == 0x90) { cnt = 1; skip = 0; }
            else if (op == 0xA0) {
                cnt = 1;
                if (read_uleb128(img, end, &i, &skip) != 0) return -1;
            } else if (op == 0xB0) {
                cnt = 1;
                skip = (uint64_t)imm * 8ULL;
            } else {
                if (read_uleb128(img, end, &i, &cnt) != 0) return -1;
                if (read_uleb128(img, end, &i, &skip) != 0) return -1;
            }
            uint64_t target = 0;
            int is_data = 0;
            for (size_t k = 0; k < ndata_syms; ++k) {
                if (strcmp(sym, data_syms[k].name) == 0) {
                    target = (uint64_t)((int64_t)data_syms[k].addr + addend);
                    is_data = 1;
                    break;
                }
            }
            if (!is_data) {
                target = get_or_create_stub(eng, sym);
                if (!target) return -1;
            }
            for (uint64_t k = 0; k < cnt; ++k) {
                if (seg_idx >= nsegs) return -1;
                uint64_t vm = segs[seg_idx].vmaddr + seg_off;
                uint8_t raw[8];
                wr64_le(raw, target);
                if (eng->uc_api.mem_write(eng->uc, NAC_IMG_BASE + vm, raw, 8) != FUXI_UC_ERR_OK) return -1;
                seg_off += 8ULL + skip;
            }
        }
    }
    return 0;
}

static int resolve_nac_symbols(fuxi_nac_engine_t *eng, const uint8_t *img, size_t img_len,
                               uint32_t symoff, uint32_t nsyms, uint32_t stroff, uint32_t strsize) {
    if ((size_t)symoff + (size_t)nsyms * 16 > img_len) return -1;
    if ((size_t)stroff + strsize > img_len) return -1;
    for (uint32_t i = 0; i < nsyms; ++i) {
        const uint8_t *nl = img + symoff + (size_t)i * 16;
        uint32_t strx = rd32_le(nl);
        uint64_t nval = rd64_le(nl + 8);
        if (strx >= strsize) continue;
        const char *name = (const char *)(img + stroff + strx);
        if (strcmp(name, "_KxmB0CKvgWt") == 0) eng->fn_nac_init = nval;
        else if (strcmp(name, "_nDYmeMqvWb") == 0) eng->fn_nac_key_est = nval;
        else if (strcmp(name, "_t1BoNctgaUu66") == 0) eng->fn_nac_sign = nval;
        else if (strcmp(name, "_Be81a395Bf0") == 0) eng->fn_nac_free = nval;
        else if (strcmp(name, "_IW1PcFszqNK") == 0) eng->fn_nac_dispose = nval;
    }
    if (!eng->fn_nac_init || !eng->fn_nac_key_est || !eng->fn_nac_sign ||
        !eng->fn_nac_free || !eng->fn_nac_dispose) {
        nac_log(eng, "[nac] ERROR: missing required NAC symbols in AOSKit Mach-O");
        return -1;
    }
    return 0;
}

int fuxi_nac_engine_create(const fuxi_uc_api_t *uc_api,
                           const fuxi_nac_platform_t *plat,
                           const uint8_t *aoskit_buf,
                           size_t aoskit_len,
                           const fuxi_nac_identity_t *id,
                           fuxi_nac_engine_t **out_engine) {
    if (!uc_api || !aoskit_buf || aoskit_len < 64 || !out_engine) return -1;
    *out_engine = NULL;

    /* Extract x86-64 slice if a fat/universal Mach-O was passed */
    const uint8_t *img = aoskit_buf;
    size_t img_len = aoskit_len;
    uint32_t magic_be = rd32_be(aoskit_buf);
    if (magic_be == FAT_MAGIC) {
        uint32_t nfat = rd32_be(aoskit_buf + 4);
        int found = 0;
        for (uint32_t i = 0; i < nfat && 8 + (size_t)(i + 1) * 20 <= aoskit_len; ++i) {
            const uint8_t *fa = aoskit_buf + 8 + (size_t)i * 20;
            uint32_t cputype = rd32_be(fa);
            uint32_t foff = rd32_be(fa + 8);
            uint32_t fsz = rd32_be(fa + 12);
            if (cputype == CPU_TYPE_X86_64 && (size_t)foff + fsz <= aoskit_len) {
                img = aoskit_buf + foff;
                img_len = fsz;
                found = 1;
                break;
            }
        }
        if (!found) return -2;
    }

    if (img_len < 64 || rd32_le(img) != MH_MAGIC_64 || rd32_le(img + 4) != CPU_TYPE_X86_64) {
        return -3;
    }

    fuxi_nac_engine_t *eng = (fuxi_nac_engine_t *)calloc(1, sizeof(fuxi_nac_engine_t));
    if (!eng) return -4;
    eng->uc_api = *uc_api;
    if (plat) eng->plat = *plat;
    if (id) eng->id = *id;
    else fuxi_nac_identity_default(&eng->id);
    eng->next_stub_addr = NAC_STUB_BASE + 0x100ULL;
    eng->next_io_handle = 0x1000ULL;
    eng->prng_state = 0x5A17C3E9B12D48F1ULL;

    if (eng->uc_api.open(FUXI_UC_ARCH_X86, FUXI_UC_MODE_64, &eng->uc) != FUXI_UC_ERR_OK) {
        free(eng);
        return -5;
    }

    /* Parse Mach-O load commands */
    uint32_t ncmds = rd32_le(img + 16);
    size_t off = 32;
    macho_seg_t segs[NAC_MAX_SEGS];
    size_t nsegs = 0;
    uint32_t dyld_rebase_off = 0, dyld_rebase_sz = 0;
    uint32_t dyld_bind_off = 0, dyld_bind_sz = 0;
    uint32_t dyld_lazy_off = 0, dyld_lazy_sz = 0;
    uint32_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    uint64_t max_vm = 0;

    for (uint32_t c = 0; c < ncmds && off + 8 <= img_len; ++c) {
        uint32_t cmd = rd32_le(img + off);
        uint32_t cmdsize = rd32_le(img + off + 4);
        if (cmdsize < 8 || off + cmdsize > img_len) {
            fuxi_nac_engine_destroy(eng);
            return -6;
        }
        if (cmd == LC_SEGMENT_64 && cmdsize >= 72 && nsegs < NAC_MAX_SEGS) {
            macho_seg_t *s = &segs[nsegs++];
            memset(s, 0, sizeof(*s));
            memcpy(s->name, img + off + 8, 16);
            s->vmaddr = rd64_le(img + off + 24);
            s->vmsize = rd64_le(img + off + 32);
            s->fileoff = rd64_le(img + off + 40);
            s->filesize = rd64_le(img + off + 48);
            if (strcmp(s->name, "__LINKEDIT") != 0 && s->vmaddr + s->vmsize > max_vm) {
                max_vm = s->vmaddr + s->vmsize;
            }
        } else if ((cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY) && cmdsize >= 48) {
            dyld_rebase_off = rd32_le(img + off + 8);
            dyld_rebase_sz = rd32_le(img + off + 12);
            dyld_bind_off = rd32_le(img + off + 16);
            dyld_bind_sz = rd32_le(img + off + 20);
            dyld_lazy_off = rd32_le(img + off + 32);
            dyld_lazy_sz = rd32_le(img + off + 36);
        } else if (cmd == LC_SYMTAB && cmdsize >= 24) {
            symoff = rd32_le(img + off + 8);
            nsyms = rd32_le(img + off + 12);
            stroff = rd32_le(img + off + 16);
            strsize = rd32_le(img + off + 20);
        }
        off += cmdsize;
    }

    if (max_vm == 0 || resolve_nac_symbols(eng, img, img_len, symoff, nsyms, stroff, strsize) != 0) {
        fuxi_nac_engine_destroy(eng);
        return -7;
    }

    eng->img_size = (max_vm + 0xFFFULL) & ~0xFFFULL;
    if (eng->uc_api.mem_map(eng->uc, NAC_IMG_BASE, eng->img_size, FUXI_UC_PROT_ALL) != FUXI_UC_ERR_OK ||
        eng->uc_api.mem_map(eng->uc, NAC_STUB_BASE, NAC_STUB_SIZE, FUXI_UC_PROT_ALL) != FUXI_UC_ERR_OK ||
        eng->uc_api.mem_map(eng->uc, NAC_HEAP_BASE, NAC_HEAP_SIZE, FUXI_UC_PROT_READ | FUXI_UC_PROT_WRITE) != FUXI_UC_ERR_OK ||
        eng->uc_api.mem_map(eng->uc, NAC_STACK_BASE, NAC_STACK_SIZE, FUXI_UC_PROT_READ | FUXI_UC_PROT_WRITE) != FUXI_UC_ERR_OK ||
        eng->uc_api.mem_map(eng->uc, NAC_TLS_BASE, NAC_TLS_SIZE, FUXI_UC_PROT_READ | FUXI_UC_PROT_WRITE) != FUXI_UC_ERR_OK) {
        fuxi_nac_engine_destroy(eng);
        return -8;
    }

    if (guest_heap_init(eng) != 0) {
        fuxi_nac_engine_destroy(eng);
        return -9;
    }

    /* Copy __TEXT / __DATA segments into guest memory */
    for (size_t s = 0; s < nsegs; ++s) {
        if (strcmp(segs[s].name, "__LINKEDIT") == 0) continue;
        if (segs[s].filesize > 0) {
            if (segs[s].fileoff + segs[s].filesize > img_len) {
                fuxi_nac_engine_destroy(eng);
                return -10;
            }
            if (eng->uc_api.mem_write(eng->uc, NAC_IMG_BASE + segs[s].vmaddr,
                                      img + segs[s].fileoff, segs[s].filesize) != FUXI_UC_ERR_OK) {
                fuxi_nac_engine_destroy(eng);
                return -11;
            }
        }
    }

    /* Initialize TLS stack canary + FS/GS base */
    uint8_t canary[8];
    wr64_le(canary, 0xDEADBEEFCAFEBABEULL);
    eng->uc_api.mem_write(eng->uc, NAC_TLS_BASE + 0x28, canary, 8);
    uint64_t tls = NAC_TLS_BASE;
    eng->uc_api.reg_write(eng->uc, FUXI_UC_X86_REG_GS_BASE, &tls);
    eng->uc_api.reg_write(eng->uc, FUXI_UC_X86_REG_FS_BASE, &tls);

    /* RET_SENTINEL NOP sled */
    uint8_t nops[4] = {0x90, 0x90, 0x90, 0x90};
    eng->uc_api.mem_write(eng->uc, NAC_RET_SENTINEL, nops, 4);

    /* Data symbol globals */
    eng->vol_uuid_key_cf = cf_make_string(eng, "DAVolumeUUID", 1);
    uint8_t v_guard[8], v_zero[8] = {0}, v_one[8], v_volkey[8];
    wr64_le(v_guard, 0x1122334455667788ULL);
    wr64_le(v_one, 1ULL);
    wr64_le(v_volkey, eng->vol_uuid_key_cf);

    data_sym_map_t data_syms[] = {
        {"___stack_chk_guard", guest_alloc_copy(eng, v_guard, 8)},
        {"_kCFAllocatorDefault", guest_alloc_copy(eng, v_zero, 8)},
        {"_kCFAllocatorNull", guest_alloc_copy(eng, v_zero, 8)},
        {"_kIOMasterPortDefault", guest_alloc_copy(eng, v_zero, 4)},
        {"_kCFBooleanTrue", guest_alloc_copy(eng, v_one, 8)},
        {"_kCFBooleanFalse", guest_alloc_copy(eng, v_zero, 8)},
        {"_kDADiskDescriptionVolumeUUIDKey", guest_alloc_copy(eng, v_volkey, 8)},
    };

    if (apply_rebases(eng, img, img_len, segs, nsegs, dyld_rebase_off, dyld_rebase_sz) != 0 ||
        apply_binds(eng, img, img_len, segs, nsegs, dyld_bind_off, dyld_bind_sz, 0,
                    data_syms, sizeof(data_syms) / sizeof(data_syms[0])) != 0 ||
        apply_binds(eng, img, img_len, segs, nsegs, dyld_lazy_off, dyld_lazy_sz, 1,
                    data_syms, sizeof(data_syms) / sizeof(data_syms[0])) != 0) {
        fuxi_nac_engine_destroy(eng);
        return -12;
    }

    if (eng->uc_api.hook_add(eng->uc, &eng->code_hook, FUXI_UC_HOOK_CODE,
                             (void *)hook_code_stub, eng,
                             NAC_STUB_BASE, NAC_STUB_BASE + NAC_STUB_SIZE - 1) != FUXI_UC_ERR_OK ||
        eng->uc_api.hook_add(eng->uc, &eng->unmapped_hook, FUXI_UC_HOOK_MEM_UNMAPPED,
                             (void *)hook_mem_unmapped, eng, 1, 0) != FUXI_UC_ERR_OK) {
        fuxi_nac_engine_destroy(eng);
        return -13;
    }

    *out_engine = eng;
    return 0;
}

void fuxi_nac_engine_destroy(fuxi_nac_engine_t *eng) {
    if (!eng) return;
    for (size_t i = 0; i < NAC_MAX_CF_OBJS; ++i) {
        if (eng->cf_objs[i].in_use) {
            free(eng->cf_objs[i].host_bytes);
        }
    }
    guest_heap_destroy(eng);
    if (eng->uc) eng->uc_api.close(eng->uc);
    free(eng);
}

static int nac_call5(fuxi_nac_engine_t *eng, uint64_t fn_off,
                     uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    eng->faulted = 0;
    uint64_t rsp = NAC_STACK_BASE + NAC_STACK_SIZE - 0x1000ULL - 8ULL;
    uint64_t rbp = 0;
    uint8_t ret_raw[8];
    wr64_le(ret_raw, NAC_RET_SENTINEL);
    eng->uc_api.mem_write(eng->uc, rsp, ret_raw, 8);
    eng->uc_api.reg_write(eng->uc, FUXI_UC_X86_REG_RSP, &rsp);
    eng->uc_api.reg_write(eng->uc, FUXI_UC_X86_REG_RBP, &rbp);
    eng->uc_api.reg_write(eng->uc, FUXI_UC_X86_REG_RDI, &a0);
    eng->uc_api.reg_write(eng->uc, FUXI_UC_X86_REG_RSI, &a1);
    eng->uc_api.reg_write(eng->uc, FUXI_UC_X86_REG_RDX, &a2);
    eng->uc_api.reg_write(eng->uc, FUXI_UC_X86_REG_RCX, &a3);
    eng->uc_api.reg_write(eng->uc, FUXI_UC_X86_REG_R8, &a4);

    fuxi_uc_err err = eng->uc_api.emu_start(eng->uc, NAC_IMG_BASE + fn_off,
                                            NAC_RET_SENTINEL, NAC_EMU_TIMEOUT_US, 0);
    if (err != FUXI_UC_ERR_OK || eng->faulted) {
        char msg[160];
        const char *es = eng->uc_api.strerror ? eng->uc_api.strerror(err) : "uc_err";
        snprintf(msg, sizeof(msg), "[nac] emu_start(0x%llx) failed: err=%d (%s) faulted=%d",
                 (unsigned long long)fn_off, err, es, eng->faulted);
        nac_log(eng, msg);
        return -99999;
    }
    uint64_t rax = 0;
    eng->uc_api.reg_read(eng->uc, FUXI_UC_X86_REG_RAX, &rax);
    return (int)(int32_t)(rax & 0xFFFFFFFFU);
}

int fuxi_nac_init(fuxi_nac_engine_t *eng,
                  const uint8_t *cert,
                  size_t cert_len,
                  uint64_t *out_ctx,
                  uint8_t **out_req,
                  size_t *out_req_len) {
    if (!eng || !cert || cert_len == 0 || !out_ctx || !out_req || !out_req_len) return -1;
    *out_ctx = 0;
    *out_req = NULL;
    *out_req_len = 0;

    uint64_t g_cert = guest_alloc_copy(eng, cert, cert_len);
    uint64_t g_ctx_out = guest_malloc(eng, 8);
    uint64_t g_req_out = guest_malloc(eng, 8);
    uint64_t g_len_out = guest_malloc(eng, 4);
    if (!g_cert || !g_ctx_out || !g_req_out || !g_len_out) {
        guest_free(eng, g_cert);
        guest_free(eng, g_ctx_out);
        guest_free(eng, g_req_out);
        guest_free(eng, g_len_out);
        return -2;
    }
    guest_memzero(eng, g_ctx_out, 8);
    guest_memzero(eng, g_req_out, 8);
    guest_memzero(eng, g_len_out, 4);

    int rc = nac_call5(eng, eng->fn_nac_init, g_cert, (uint64_t)cert_len,
                       g_ctx_out, g_req_out, g_len_out);
    if (rc == 0) {
        uint8_t b8[8], b4[4];
        eng->uc_api.mem_read(eng->uc, g_ctx_out, b8, 8);
        uint64_t ctx = rd64_le(b8);
        eng->uc_api.mem_read(eng->uc, g_req_out, b8, 8);
        uint64_t req_ptr = rd64_le(b8);
        eng->uc_api.mem_read(eng->uc, g_len_out, b4, 4);
        uint32_t req_len = rd32_le(b4);
        if (ctx != 0 && req_ptr != 0 && req_len > 0 && req_len <= 1048576U) {
            uint8_t *host_req = (uint8_t *)malloc(req_len);
            if (host_req && eng->uc_api.mem_read(eng->uc, req_ptr, host_req, req_len) == FUXI_UC_ERR_OK) {
                *out_ctx = ctx;
                *out_req = host_req;
                *out_req_len = req_len;
            } else {
                free(host_req);
                rc = -3;
            }
        } else {
            rc = -4;
        }
        if (req_ptr != 0) {
            nac_call5(eng, eng->fn_nac_free, req_ptr, 0, 0, 0, 0);
        }
    }

    guest_free(eng, g_cert);
    guest_free(eng, g_ctx_out);
    guest_free(eng, g_req_out);
    guest_free(eng, g_len_out);
    return rc;
}

int fuxi_nac_key_establishment(fuxi_nac_engine_t *eng,
                               uint64_t ctx,
                               const uint8_t *session_info,
                               size_t session_info_len) {
    if (!eng || ctx == 0 || !session_info || session_info_len == 0) return -1;
    uint64_t g_sess = guest_alloc_copy(eng, session_info, session_info_len);
    if (!g_sess) return -2;
    int rc = nac_call5(eng, eng->fn_nac_key_est, ctx, g_sess, (uint64_t)session_info_len, 0, 0);
    guest_free(eng, g_sess);
    return rc;
}

int fuxi_nac_sign(fuxi_nac_engine_t *eng,
                  uint64_t ctx,
                  const uint8_t *data,
                  size_t data_len,
                  uint8_t **out_sig,
                  size_t *out_sig_len) {
    if (!eng || ctx == 0 || !out_sig || !out_sig_len) return -1;
    *out_sig = NULL;
    *out_sig_len = 0;

    uint64_t g_data = 0;
    if (data && data_len > 0) {
        g_data = guest_alloc_copy(eng, data, data_len);
        if (!g_data) return -2;
    }
    uint64_t g_sig_out = guest_malloc(eng, 8);
    uint64_t g_len_out = guest_malloc(eng, 4);
    if (!g_sig_out || !g_len_out) {
        guest_free(eng, g_data);
        guest_free(eng, g_sig_out);
        guest_free(eng, g_len_out);
        return -3;
    }
    guest_memzero(eng, g_sig_out, 8);
    guest_memzero(eng, g_len_out, 4);

    int rc = nac_call5(eng, eng->fn_nac_sign, ctx, g_data, (uint64_t)data_len,
                       g_sig_out, g_len_out);
    if (rc == 0) {
        uint8_t b8[8], b4[4];
        eng->uc_api.mem_read(eng->uc, g_sig_out, b8, 8);
        uint64_t sig_ptr = rd64_le(b8);
        eng->uc_api.mem_read(eng->uc, g_len_out, b4, 4);
        uint32_t sig_len = rd32_le(b4);
        if (sig_ptr != 0 && sig_len > 0 && sig_len <= 8U * 1024U * 1024U) {
            uint8_t *host_sig = (uint8_t *)malloc(sig_len);
            if (host_sig && eng->uc_api.mem_read(eng->uc, sig_ptr, host_sig, sig_len) == FUXI_UC_ERR_OK) {
                *out_sig = host_sig;
                *out_sig_len = sig_len;
            } else {
                free(host_sig);
                rc = -4;
            }
        } else {
            rc = -5;
        }
        if (sig_ptr != 0) {
            nac_call5(eng, eng->fn_nac_free, sig_ptr, 0, 0, 0, 0);
        }
    }

    guest_free(eng, g_data);
    guest_free(eng, g_sig_out);
    guest_free(eng, g_len_out);
    return rc;
}

int fuxi_nac_dispose(fuxi_nac_engine_t *eng, uint64_t ctx) {
    if (!eng || ctx == 0) return 0;
    return nac_call5(eng, eng->fn_nac_dispose, ctx, 0, 0, 0, 0);
}

void fuxi_nac_free_buf(uint8_t *buf) {
    free(buf);
}
