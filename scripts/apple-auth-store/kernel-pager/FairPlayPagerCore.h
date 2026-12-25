/* SPDX-License-Identifier: MIT */
/*
 * FairPlayPagerCore.h -- Pure-integer (FP_ARITH=0), zero-hot-path-allocation
 * FairPlay 4 KB per-page decryption engine & bounded registry state machine
 * for XNU (apple_protect_pager / text_crypter_create).
 *
 * Shared single-source-of-truth between:
 *   1. XNU-12377 kernel pager glue (bsd/dev/FairPlayPager.c)
 *   2. Host dual-compiler (clang + gcc) ASan+strict-UBSan+LSan & 8-thread TSan
 *      verification suite (tests/test_fairplay_pager.c)
 *
 * Hard invariants:
 *   - Strictly FP_ARITH=0 (zero floating-point types or ops), zero 128-bit div.
 *   - Zero heap allocation, zero printf/IOLog, zero lock contention in the 4 KB
 *     page-in decryption hot path (peak stack < 600 bytes; supports src == dst).
 *   - Byte-exact SHA-256 parity with anisetted/fpdec.c across Thin
 *     (16K/32K cryptoff), FAT32, FAT64, and SUPF v3/v5 32-byte per-page records
 *     ([wrapped16 (16B) | page_iv (16B)]).
 *   - Supports both:
 *       (a) Opaque stable-handle + 2-phase snapshot API (unixnu_fp_snapshot_page
 *           under brief shared rwlock -> lock-free unixnu_fp_decrypt_page_with_snap),
 *           immune to XNU apple_protect_pager_setup crypt_ops dedup asymmetry;
 *       (b) Immutable reference-counted UnixnuFpEntry direct API
 *           (unixnu_fp_registry_attach -> lock-free unixnu_fp_decrypt_page).
 *   - Bounded registry (up to 512 slices, hard 64 MiB total record budget),
 *     idempotent re-registration preserving generation/handle, file_size
 *     anti-inode-reuse validation, and mandatory secure_zero wiping of secrets.
 */
#ifndef _UNIXNU_FAIRPLAY_PAGER_CORE_H_
#define _UNIXNU_FAIRPLAY_PAGER_CORE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if !defined(KERNEL) && !defined(UNIXNU_FP_NO_STDLIB)
#include <stdlib.h>
#endif

#if defined(UNIXNU_FP_USERSPACE)
#include <sys/ioctl.h>
#elif defined(KERNEL) && !defined(UNIXNU_FP_NO_IOCCOM)
#include <sys/ioccom.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__clang__) || defined(__GNUC__)
#define UNIXNU_FP_UNUSED __attribute__((unused))
#else
#define UNIXNU_FP_UNUSED
#endif

/* ============================================================================
 * Constants, Shared UAPI ABI Limits & Status Codes 
 * ============================================================================ */

#define UNIXNU_FP_ABI_MAGIC               0x554E4650u /* "UNFP" */
#define UNIXNU_FP_ABI_VERSION             1u

#define UNIXNU_FP_PAGE_SIZE               4096u
#define UNIXNU_FP_PAGE_SHIFT              12u
#define UNIXNU_FP_PAGE_MASK               4095u

#define UNIXNU_FP_KEY_BYTES               16u
#define UNIXNU_FP_IV_BYTES                16u
#define UNIXNU_FP_AES128_RK_BYTES         176u
#define UNIXNU_FP_RECORD_BYTES            32u         /* [0..15]=wrapped16, [16..31]=page_iv16 */

#define UNIXNU_FP_CPU_TYPE_ARM64          0x0100000Cu
#define UNIXNU_FP_SUBTYPE_MASK            0x00FFFFFFu

#define UNIXNU_FP_MAX_ENTRIES             512u        /* Main binary + Frameworks + PlugIns */
#define UNIXNU_FP_MAX_PAGES_PER_ENT       262144u     /* 1 GiB encrypted code = 8 MiB records */
#define UNIXNU_FP_MAX_PAGES_PER_ENTRY     UNIXNU_FP_MAX_PAGES_PER_ENT
#define UNIXNU_FP_MAX_TOTAL_REC_MEM       (64u * 1024u * 1024u) /* 64 MiB global ceiling */
#define UNIXNU_FP_MAX_TOTAL_RECORD_BYTES  UNIXNU_FP_MAX_TOTAL_REC_MEM
#define UNIXNU_FP_MAX_SUPF_ARCHS          32u
#define UNIXNU_FP_MAX_SUPF_BYTES          (64u * 1024u * 1024u)

#define UNIXNU_FP_REFCNT_MAX              0x7FFFFFFFu
#define UNIXNU_FP_GEN_MAX                 0x0000FFFFFFFFFFFFULL

/* Registration & entry flags (unknown bits are rejected fail-closed) */
#define UNIXNU_FP_FLAG_NONE               0u
#define UNIXNU_FP_FLAG_REPLACE            (1u << 0)   /* Allow replacing differing entry on same key */
#define UNIXNU_FP_FLAG_ZERO_IV            (1u << 1)   /* Force all-zero 16B CBC IV instead of rec.page_iv */
#define UNIXNU_FP_VALID_FLAGS             (UNIXNU_FP_FLAG_REPLACE | UNIXNU_FP_FLAG_ZERO_IV)
#define UNIXNU_FP_ENTRY_FLAGS_MASK        (UNIXNU_FP_FLAG_ZERO_IV)

typedef enum unixnu_fp_err {
	UNIXNU_FP_OK              =   0,
	UNIXNU_FP_ERR_INVAL       =  -1,
	UNIXNU_FP_ERR_BOUNDS      =  -2,
	UNIXNU_FP_ERR_NOT_FOUND   =  -3,
	UNIXNU_FP_ERR_FULL        =  -4,
	UNIXNU_FP_ERR_NOMEM       =  -5,
	UNIXNU_FP_ERR_FORMAT      =  -6,
	UNIXNU_FP_ERR_UNENCRYPTED =  -7,
	UNIXNU_FP_ERR_BUSY        =  -8,
	UNIXNU_FP_ERR_CRYPTO      =  -9,
	UNIXNU_FP_ERR_EXISTS      = -10,
	UNIXNU_FP_ERR_STALE       = -11,
} unixnu_fp_err_t;

/* ============================================================================
 * Shared Userspace-Kernel UAPI ioctl ABI (/dev/unixnu_fp)
 * ============================================================================ */

/* sizeof == 96 bytes, naturally aligned, zero implicit padding */
struct unixnu_fp_reg_req {
	uint32_t magic;             /* +0:  UNIXNU_FP_ABI_MAGIC */
	uint32_t version;           /* +4:  UNIXNU_FP_ABI_VERSION */
	uint32_t flags;             /* +8:  UNIXNU_FP_FLAG_* */
	uint32_t dev;               /* +12: stat.st_dev == va.va_fsid */
	uint64_t ino;               /* +16: stat.st_ino == va.va_fileid */
	uint64_t file_size;         /* +24: stat.st_size == va.va_data_size */
	uint64_t slice_offset;      /* +32: slice byte offset in file (Thin=0, 4K aligned) */
	uint32_t cpu_type;          /* +40: e.g. 0x0100000C (CPU_TYPE_ARM64) */
	uint32_t cpu_subtype;       /* +44: Mach-O header cpusubtype */
	uint32_t cryptoff;          /* +48: LC_ENCRYPTION_INFO_64.cryptoff (4K aligned) */
	uint32_t cryptsize;         /* +52: == page_count * 4096 && > 0 */
	uint32_t page_count;        /* +56: in [1, UNIXNU_FP_MAX_PAGES_PER_ENT] */
	uint32_t reserved0;         /* +60: must be 0 */
	uint8_t  work16[16];        /* +64: SINF-derived 16B working key */
	uint64_t records_user_addr; /* +80: userspace packed uint8_t[page_count][32] ptr */
	uint64_t records_bytes;     /* +88: must == (uint64_t)page_count * 32ULL */
};

/* sizeof == 32 bytes */
struct unixnu_fp_unreg_req {
	uint32_t magic;             /* +0:  UNIXNU_FP_ABI_MAGIC */
	uint32_t version;           /* +4:  UNIXNU_FP_ABI_VERSION */
	uint32_t dev;               /* +8:  stat.st_dev == va.va_fsid */
	uint32_t cpu_type;          /* +12: 0 = remove all slices for (dev, ino) */
	uint64_t ino;               /* +16: stat.st_ino == va.va_fileid */
	uint32_t cpu_subtype;       /* +24: Mach-O cpusubtype (when cpu_type != 0) */
	uint32_t reserved0;         /* +28: must be 0 */
};

/* sizeof == 80 bytes */
struct unixnu_fp_stats {
	uint32_t magic;
	uint32_t version;
	uint32_t reg_count;
	uint32_t max_entries;
	uint64_t total_pages;
	uint64_t total_rec_bytes;
	uint64_t hit_attach;
	uint64_t miss_attach;
	uint64_t pages_decrypted;
	uint64_t decrypt_errors;
	uint64_t idempotent_hits;
	uint64_t unreg_count;
};

#if defined(UNIXNU_FP_USERSPACE) || (defined(KERNEL) && !defined(UNIXNU_FP_NO_IOCCOM))
#define UNIXNU_FP_IOC_REGISTER   _IOW('F', 1, struct unixnu_fp_reg_req)
#define UNIXNU_FP_IOC_UNREGISTER _IOW('F', 2, struct unixnu_fp_unreg_req)
#define UNIXNU_FP_IOC_FLUSH_ALL  _IO('F', 3)
#define UNIXNU_FP_IOC_GET_STATS  _IOR('F', 4, struct unixnu_fp_stats)
#endif

/* ============================================================================
 * Core In-Kernel Engine Data Structures
 * ============================================================================ */

/*
 * Unique slice identity inside the kernel registry.
 * Supports either XNU (fsid_t.val[0], fsid_t.val[1], va_fileid, slice_offset)
 * or POSIX/XNU (st_dev/va_fsid -> fsid_val0, 0 -> fsid_val1, st_ino/va_fileid, slice_offset).
 */
typedef struct UnixnuFpSliceKey {
	int32_t  fsid_val0;
	int32_t  fsid_val1;
	uint64_t fileid;
	uint64_t slice_offset;
} UnixnuFpSliceKey;

/*
 * Contiguous 32-byte per-page SUPF v3/v5 record (indexed directly by page
 * index p = (page_file_off - (slice_offset + cryptoff)) >> 12).
 */
typedef struct UnixnuFpPageRecord {
	uint8_t wrapped16[UNIXNU_FP_KEY_BYTES];
	uint8_t page_iv[UNIXNU_FP_IV_BYTES];
} UnixnuFpPageRecord;

/*
 * Registration descriptor passed into unixnu_fp_registry_register().
 * Callers should wipe work16 after registration.
 */
typedef struct UnixnuFpRegParams {
	UnixnuFpSliceKey          key;
	uint64_t                  file_size;   /* 0 = unspecified; >0 enforces slice+crypt <= file_size */
	uint32_t                  cpu_type;
	uint32_t                  cpu_subtype;
	uint32_t                  cryptoff;    /* Relative to slice_offset, 4 KB aligned */
	uint32_t                  cryptsize;   /* > 0, multiple of 4096 */
	uint32_t                  flags;       /* UNIXNU_FP_FLAG_* */
	uint32_t                  page_count;  /* Must equal cryptsize >> 12 */
	uint8_t                   work16[UNIXNU_FP_KEY_BYTES];
	const UnixnuFpPageRecord *records;     /* Contiguous page_count * 32B array */
} UnixnuFpRegParams;

/*
 * Allocator dependency injection (used strictly on cold control-plane paths:
 * register / replace / unregister / destroy). Hot-path decrypt performs 0 allocs.
 * free_fn receives exact allocation size so XNU kfree_data(ptr, size) maps 1:1.
 */
typedef struct UnixnuFpMemOps {
	void *(*alloc_fn)(size_t bytes, void *ctx);
	void  (*free_fn)(void *ptr, size_t bytes, void *ctx);
	void   *ctx;
} UnixnuFpMemOps;

/*
 * Lock dependency injection for registry control-plane operations.
 * In XNU kernel: bind to lck_mtx_lock / lck_mtx_unlock (or external lck_rw_*
 * when calling the *_unlocked snapshot/lookup helpers).
 * When lock_fn == NULL: falls back to an internal atomic acquire/release spinlock.
 * Hot-path page decryption NEVER acquires this lock.
 */
typedef struct UnixnuFpLockOps {
	void (*lock_fn)(void *ctx);
	void (*unlock_fn)(void *ctx);
	void  *ctx;
} UnixnuFpLockOps;

/*
 * Atomic observability counters exposed to sysctl / telemetry.
 * All fields are updated strictly via compiler atomic builtins.
 */
typedef struct UnixnuFpStats {
	uint64_t reg_count;
	uint64_t reg_total;
	uint64_t reg_replaced;
	uint64_t reg_removed;
	uint64_t idempotent_hits;
	uint64_t hit_attach;
	uint64_t miss_attach;
	uint64_t pages_decrypted;
	uint64_t decrypt_errors;
	uint64_t total_pages;
	uint64_t total_record_bytes;
} UnixnuFpStats;

/*
 * Compact stack-allocated page snapshot (224 bytes) captured under a brief
 * shared read lock (~20 ns) for completely lock-free 4 KB page-in decryption.
 */
typedef struct UnixnuFpPageSnapshot {
	uint64_t           page_file_offset;
	uint32_t           flags;
	uint32_t           reserved0;
	uint8_t            work_rk[UNIXNU_FP_AES128_RK_BYTES];
	UnixnuFpPageRecord record;
} UnixnuFpPageSnapshot;

/*
 * Immutable, reference-counted per-slice decryption state.
 * Once published, all cryptographic & geometry fields are strictly read-only,
 * enabling lock-free concurrent 4 KB page-in decryption across all CPUs.
 * Destroyed with full secure_zero wipe when refcnt drops 1 -> 0.
 */
typedef struct UnixnuFpEntry {
	UnixnuFpSliceKey    key;
	uint64_t            file_size;
	uint32_t            cpu_type;
	uint32_t            cpu_subtype;
	uint32_t            cryptoff;
	uint32_t            cryptsize;
	uint32_t            page_count;
	uint32_t            flags;             /* Masked to UNIXNU_FP_ENTRY_FLAGS_MASK */
	uint64_t            crypt_file_start;  /* key.slice_offset + cryptoff */
	uint64_t            crypt_file_end;    /* crypt_file_start + cryptsize */
	uint64_t            generation;        /* Monotonic non-zero generation */
	uint64_t            handle;            /* ((generation << 16) | (slot_idx + 1)) */
	uint8_t             work_rk[UNIXNU_FP_AES128_RK_BYTES];
	UnixnuFpPageRecord *records;
	size_t              records_bytes;
	UnixnuFpMemOps      mem_ops;
	uint32_t            refcnt;            /* Atomic refcount (>= 1 while live) */
	uint32_t            pager_bound;       /* Atomic 0/1 helper for pager dedup */
	uint64_t            pages_decrypted;   /* Atomic per-entry success counter */
	uint64_t            decrypt_errors;    /* Atomic per-entry error counter */
} UnixnuFpEntry;

/*
 * Bounded in-kernel slice registry (fixed slot table; zero heap allocation to init).
 */
typedef struct UnixnuFpRegistry {
	UnixnuFpEntry  *slots[UNIXNU_FP_MAX_ENTRIES];
	UnixnuFpMemOps  mem_ops;
	UnixnuFpLockOps lock_ops;
	UnixnuFpStats   stats;
	uint64_t        next_generation;
	uint64_t        max_total_record_bytes;
	uint32_t        max_entries;
	uint32_t        spinlock;          /* Fallback atomic spinlock when lock_ops.lock_fn == NULL */
} UnixnuFpRegistry;

/*
 * Pure-integer, zero-allocation SUPF v3/v5 parsed metadata view.
 */
typedef struct UnixnuFpSupfArch {
	uint32_t cpu_type;
	uint32_t cpu_subtype;
	uint32_t page_count;
	size_t   records_offset;
	bool     has_sig_sha1;
	uint8_t  sig_sha1[20];
} UnixnuFpSupfArch;

typedef struct UnixnuFpSupf {
	uint8_t          variant; /* 3 or 5 */
	size_t           arch_count;
	UnixnuFpSupfArch archs[UNIXNU_FP_MAX_SUPF_ARCHS];
} UnixnuFpSupf;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct unixnu_fp_reg_req) == 96u,
    "struct unixnu_fp_reg_req must be exactly 96 bytes with zero padding");
_Static_assert(sizeof(struct unixnu_fp_unreg_req) == 32u,
    "struct unixnu_fp_unreg_req must be exactly 32 bytes with zero padding");
_Static_assert(sizeof(struct unixnu_fp_stats) == 80u,
    "struct unixnu_fp_stats must be exactly 80 bytes with zero padding");
_Static_assert(sizeof(UnixnuFpPageRecord) == UNIXNU_FP_RECORD_BYTES,
    "UnixnuFpPageRecord must be exactly 32 bytes with zero padding");
_Static_assert(sizeof(UnixnuFpSliceKey) == 24u,
    "UnixnuFpSliceKey must be exactly 24 bytes with zero padding");
_Static_assert(sizeof(UnixnuFpPageSnapshot) == 224u,
    "UnixnuFpPageSnapshot must be compact (224 bytes)");
#endif

/* ============================================================================
 * Secure Zeroization, Handle Encoding & Safe Endianness Helpers
 * ============================================================================ */

static inline void
unixnu_fp_secure_zero(void *ptr, size_t len)
{
	if (ptr == NULL || len == 0u) {
		return;
	}
	volatile uint8_t *p = (volatile uint8_t *)ptr;
	for (size_t i = 0u; i < len; i++) {
		p[i] = 0u;
	}
#if defined(__clang__) || defined(__GNUC__)
	__asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

static inline uint16_t
unixnu_fp_rd_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t
unixnu_fp_rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint32_t
unixnu_fp_rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void
unixnu_fp_wr_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xffu);
}

static inline void
unixnu_fp_wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)((v >> 16) & 0xffu);
	p[2] = (uint8_t)((v >> 8) & 0xffu);
	p[3] = (uint8_t)(v & 0xffu);
}

static inline void
unixnu_fp_wr_be64(uint8_t *p, uint64_t v)
{
	p[0] = (uint8_t)(v >> 56);
	p[1] = (uint8_t)((v >> 48) & 0xffu);
	p[2] = (uint8_t)((v >> 40) & 0xffu);
	p[3] = (uint8_t)((v >> 32) & 0xffu);
	p[4] = (uint8_t)((v >> 24) & 0xffu);
	p[5] = (uint8_t)((v >> 16) & 0xffu);
	p[6] = (uint8_t)((v >> 8) & 0xffu);
	p[7] = (uint8_t)(v & 0xffu);
}

static inline void
unixnu_fp_wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline uint32_t
unixnu_fp_rotl32(uint32_t x, unsigned n)
{
	return (x << n) | (x >> (32u - n));
}

static inline uint32_t
unixnu_fp_rotr32(uint32_t x, unsigned n)
{
	return (x >> n) | (x << (32u - n));
}

static inline uint64_t
unixnu_fp_handle_make(uint64_t generation, uint32_t slot_idx)
{
	if (generation == 0ULL || generation > UNIXNU_FP_GEN_MAX ||
	    slot_idx >= UNIXNU_FP_MAX_ENTRIES) {
		return 0ULL;
	}
	return (generation << 16) | (uint64_t)(slot_idx + 1u);
}

static inline bool
unixnu_fp_handle_decode(uint64_t handle, uint32_t *slot_idx_out, uint64_t *gen_out)
{
	uint32_t raw_slot = (uint32_t)(handle & 0xFFFFULL);
	uint64_t gen = handle >> 16;
	if (raw_slot == 0u || raw_slot > UNIXNU_FP_MAX_ENTRIES || gen == 0ULL) {
		return false;
	}
	if (slot_idx_out != NULL) {
		*slot_idx_out = raw_slot - 1u;
	}
	if (gen_out != NULL) {
		*gen_out = gen;
	}
	return true;
}

static inline UnixnuFpSliceKey
unixnu_fp_key_make(int32_t fsid_val0, int32_t fsid_val1, uint64_t fileid, uint64_t slice_offset)
{
	UnixnuFpSliceKey k;
	k.fsid_val0 = fsid_val0;
	k.fsid_val1 = fsid_val1;
	k.fileid = fileid;
	k.slice_offset = slice_offset;
	return k;
}

static inline UnixnuFpSliceKey
unixnu_fp_key_from_dev_ino(uint32_t dev, uint64_t ino, uint64_t slice_offset)
{
	return unixnu_fp_key_make((int32_t)dev, 0, ino, slice_offset);
}

static inline bool
unixnu_fp_key_equal(const UnixnuFpSliceKey *a, const UnixnuFpSliceKey *b)
{
	return (a->fsid_val0 == b->fsid_val0) &&
	       (a->fsid_val1 == b->fsid_val1) &&
	       (a->fileid == b->fileid) &&
	       (a->slice_offset == b->slice_offset);
}

/* ============================================================================
 * Clean-Room Pure-Integer FIPS-197 AES-128 (ECB + CBC, Zero Heap, FP_ARITH=0)
 * ============================================================================ */

static const uint8_t k_unixnu_fp_aes_sbox[256] UNIXNU_FP_UNUSED = {
	0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
	0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
	0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
	0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
	0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
	0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
	0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
	0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
	0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
	0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
	0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
	0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
	0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
	0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
	0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
	0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t k_unixnu_fp_aes_rsbox[256] UNIXNU_FP_UNUSED = {
	0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
	0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
	0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
	0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
	0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
	0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
	0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
	0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
	0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
	0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
	0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
	0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
	0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
	0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
	0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
	0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static const uint8_t k_unixnu_fp_aes_rcon[11] UNIXNU_FP_UNUSED = {
	0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static inline uint8_t
unixnu_fp_aes_xtime(uint8_t x)
{
	return (uint8_t)((((uint32_t)x << 1) ^ (((uint32_t)(x >> 7) & 1u) * 0x1bu)) & 0xffu);
}

static inline void
unixnu_fp_aes128_expand_key(const uint8_t key[UNIXNU_FP_KEY_BYTES],
    uint8_t rk[UNIXNU_FP_AES128_RK_BYTES])
{
	memcpy(rk, key, UNIXNU_FP_KEY_BYTES);
	for (unsigned i = 4u; i < 44u; i++) {
		uint8_t t[4];
		memcpy(t, rk + (i - 1u) * 4u, 4u);
		if ((i & 3u) == 0u) {
			uint8_t tmp = t[0];
			t[0] = (uint8_t)(k_unixnu_fp_aes_sbox[t[1]] ^ k_unixnu_fp_aes_rcon[i >> 2]);
			t[1] = k_unixnu_fp_aes_sbox[t[2]];
			t[2] = k_unixnu_fp_aes_sbox[t[3]];
			t[3] = k_unixnu_fp_aes_sbox[tmp];
		}
		for (unsigned j = 0u; j < 4u; j++) {
			rk[i * 4u + j] = (uint8_t)(rk[(i - 4u) * 4u + j] ^ t[j]);
		}
	}
}

static inline void
unixnu_fp_aes128_encrypt_block_rk(const uint8_t rk[UNIXNU_FP_AES128_RK_BYTES],
    const uint8_t in[16], uint8_t out[16])
{
	uint8_t s[16];
	uint8_t t[16];
	for (unsigned i = 0u; i < 16u; i++) {
		s[i] = (uint8_t)(in[i] ^ rk[i]);
	}
	for (unsigned r = 1u; r <= 10u; r++) {
		t[0]  = k_unixnu_fp_aes_sbox[s[0]];  t[4]  = k_unixnu_fp_aes_sbox[s[4]];
		t[8]  = k_unixnu_fp_aes_sbox[s[8]];  t[12] = k_unixnu_fp_aes_sbox[s[12]];
		t[1]  = k_unixnu_fp_aes_sbox[s[5]];  t[5]  = k_unixnu_fp_aes_sbox[s[9]];
		t[9]  = k_unixnu_fp_aes_sbox[s[13]]; t[13] = k_unixnu_fp_aes_sbox[s[1]];
		t[2]  = k_unixnu_fp_aes_sbox[s[10]]; t[6]  = k_unixnu_fp_aes_sbox[s[14]];
		t[10] = k_unixnu_fp_aes_sbox[s[2]];  t[14] = k_unixnu_fp_aes_sbox[s[6]];
		t[3]  = k_unixnu_fp_aes_sbox[s[15]]; t[7]  = k_unixnu_fp_aes_sbox[s[3]];
		t[11] = k_unixnu_fp_aes_sbox[s[7]];  t[15] = k_unixnu_fp_aes_sbox[s[11]];
		if (r < 10u) {
			for (unsigned c = 0u; c < 4u; c++) {
				uint8_t *col = t + c * 4u;
				uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
				uint8_t xr = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
				col[0] = (uint8_t)(a0 ^ xr ^ unixnu_fp_aes_xtime((uint8_t)(a0 ^ a1)));
				col[1] = (uint8_t)(a1 ^ xr ^ unixnu_fp_aes_xtime((uint8_t)(a1 ^ a2)));
				col[2] = (uint8_t)(a2 ^ xr ^ unixnu_fp_aes_xtime((uint8_t)(a2 ^ a3)));
				col[3] = (uint8_t)(a3 ^ xr ^ unixnu_fp_aes_xtime((uint8_t)(a3 ^ a0)));
			}
		}
		const uint8_t *rrk = rk + r * 16u;
		for (unsigned i = 0u; i < 16u; i++) {
			s[i] = (uint8_t)(t[i] ^ rrk[i]);
		}
	}
	memcpy(out, s, 16u);
	unixnu_fp_secure_zero(s, sizeof(s));
	unixnu_fp_secure_zero(t, sizeof(t));
}

/*
 * Fast branchless pure-integer FIPS-197 AES-128 block decrypt.
 * Uses the exact GF(2^8) polynomial factorization InvMixColumns = MixColumns * (4x^2 + 5)
 * mod (x^4 + 1), eliminating bit-serial GF multiply loops in the 4 KB page-in hot path.
 */
static inline void
unixnu_fp_aes128_decrypt_block_rk(const uint8_t rk[UNIXNU_FP_AES128_RK_BYTES],
    const uint8_t in[16], uint8_t out[16])
{
	uint8_t s[16];
	uint8_t t[16];
	for (unsigned i = 0u; i < 16u; i++) {
		s[i] = (uint8_t)(in[i] ^ rk[160u + i]);
	}
	for (unsigned r = 9u; ; r--) {
		t[0]  = k_unixnu_fp_aes_rsbox[s[0]];  t[4]  = k_unixnu_fp_aes_rsbox[s[4]];
		t[8]  = k_unixnu_fp_aes_rsbox[s[8]];  t[12] = k_unixnu_fp_aes_rsbox[s[12]];
		t[1]  = k_unixnu_fp_aes_rsbox[s[13]]; t[5]  = k_unixnu_fp_aes_rsbox[s[1]];
		t[9]  = k_unixnu_fp_aes_rsbox[s[5]];  t[13] = k_unixnu_fp_aes_rsbox[s[9]];
		t[2]  = k_unixnu_fp_aes_rsbox[s[10]]; t[6]  = k_unixnu_fp_aes_rsbox[s[14]];
		t[10] = k_unixnu_fp_aes_rsbox[s[2]];  t[14] = k_unixnu_fp_aes_rsbox[s[6]];
		t[3]  = k_unixnu_fp_aes_rsbox[s[7]];  t[7]  = k_unixnu_fp_aes_rsbox[s[11]];
		t[11] = k_unixnu_fp_aes_rsbox[s[15]]; t[15] = k_unixnu_fp_aes_rsbox[s[3]];
		const uint8_t *rrk = rk + r * 16u;
		for (unsigned i = 0u; i < 16u; i++) {
			t[i] ^= rrk[i];
		}
		if (r == 0u) {
			memcpy(out, t, 16u);
			unixnu_fp_secure_zero(s, sizeof(s));
			unixnu_fp_secure_zero(t, sizeof(t));
			return;
		}
		for (unsigned c = 0u; c < 4u; c++) {
			uint8_t *col = t + c * 4u;
			uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
			uint8_t u = unixnu_fp_aes_xtime(unixnu_fp_aes_xtime((uint8_t)(a0 ^ a2)));
			uint8_t v = unixnu_fp_aes_xtime(unixnu_fp_aes_xtime((uint8_t)(a1 ^ a3)));
			a0 ^= u;
			a1 ^= v;
			a2 ^= u;
			a3 ^= v;
			uint8_t xr = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
			s[c * 4u + 0u] = (uint8_t)(a0 ^ xr ^ unixnu_fp_aes_xtime((uint8_t)(a0 ^ a1)));
			s[c * 4u + 1u] = (uint8_t)(a1 ^ xr ^ unixnu_fp_aes_xtime((uint8_t)(a1 ^ a2)));
			s[c * 4u + 2u] = (uint8_t)(a2 ^ xr ^ unixnu_fp_aes_xtime((uint8_t)(a2 ^ a3)));
			s[c * 4u + 3u] = (uint8_t)(a3 ^ xr ^ unixnu_fp_aes_xtime((uint8_t)(a3 ^ a0)));
		}
	}
}

static inline int32_t
unixnu_fp_aes128_ecb_encrypt(const uint8_t key[UNIXNU_FP_KEY_BYTES],
    const uint8_t in[16], uint8_t out[16])
{
	if (key == NULL || in == NULL || out == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	uint8_t rk[UNIXNU_FP_AES128_RK_BYTES];
	unixnu_fp_aes128_expand_key(key, rk);
	unixnu_fp_aes128_encrypt_block_rk(rk, in, out);
	unixnu_fp_secure_zero(rk, sizeof(rk));
	return UNIXNU_FP_OK;
}

/*
 * Streaming AES-128-CBC decrypt with pre-expanded round keys.
 * Supports both in-place (in == out) and disjoint (in != out) buffers safely.
 * If iv == NULL, an all-zero 16-byte IV is used.
 */
static inline int32_t
unixnu_fp_aes128_cbc_decrypt_rk(const uint8_t rk[UNIXNU_FP_AES128_RK_BYTES],
    const uint8_t *iv, const uint8_t *in, uint8_t *out, size_t len)
{
	if (rk == NULL || in == NULL || out == NULL || len == 0u || (len & 15u) != 0u) {
		return UNIXNU_FP_ERR_INVAL;
	}
	uint8_t chain[16];
	uint8_t next_chain[16];
	uint8_t dec[16];
	if (iv != NULL) {
		memcpy(chain, iv, 16u);
	} else {
		memset(chain, 0, sizeof(chain));
	}
	for (size_t off = 0u; off < len; off += 16u) {
		memcpy(next_chain, in + off, 16u);
		unixnu_fp_aes128_decrypt_block_rk(rk, next_chain, dec);
		for (unsigned i = 0u; i < 16u; i++) {
			out[off + i] = (uint8_t)(dec[i] ^ chain[i]);
		}
		memcpy(chain, next_chain, 16u);
	}
	unixnu_fp_secure_zero(chain, sizeof(chain));
	unixnu_fp_secure_zero(next_chain, sizeof(next_chain));
	unixnu_fp_secure_zero(dec, sizeof(dec));
	return UNIXNU_FP_OK;
}

static inline int32_t
unixnu_fp_aes128_cbc_decrypt(const uint8_t key[UNIXNU_FP_KEY_BYTES],
    const uint8_t *iv, const uint8_t *in, uint8_t *out, size_t len)
{
	if (key == NULL || in == NULL || out == NULL || len == 0u || (len & 15u) != 0u) {
		return UNIXNU_FP_ERR_INVAL;
	}
	uint8_t rk[UNIXNU_FP_AES128_RK_BYTES];
	unixnu_fp_aes128_expand_key(key, rk);
	int32_t rc = unixnu_fp_aes128_cbc_decrypt_rk(rk, iv, in, out, len);
	unixnu_fp_secure_zero(rk, sizeof(rk));
	return rc;
}

/* ============================================================================
 * Clean-Room Pure-Integer RFC 1321 MD5, RFC 3174 SHA-1 & FIPS 180-4 SHA-256
 * ============================================================================ */

static inline void
unixnu_fp_md5_transform(uint32_t st[4], const uint8_t blk[64])
{
	static const uint32_t k_t[64] = {
		0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
		0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
		0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
		0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
		0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
		0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
		0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
		0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u
	};
	static const uint8_t k_s[64] = {
		7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
		5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
		4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
		6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
	};
	uint32_t m[16];
	for (unsigned i = 0u; i < 16u; i++) {
		m[i] = unixnu_fp_rd_le32(blk + i * 4u);
	}
	uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
	for (unsigned i = 0u; i < 64u; i++) {
		uint32_t f, g;
		if (i < 16u) {
			f = (b & c) | ((~b) & d);
			g = i;
		} else if (i < 32u) {
			f = (d & b) | ((~d) & c);
			g = (5u * i + 1u) & 15u;
		} else if (i < 48u) {
			f = b ^ c ^ d;
			g = (3u * i + 5u) & 15u;
		} else {
			f = c ^ (b | (~d));
			g = (7u * i) & 15u;
		}
		uint32_t tmp = d;
		d = c;
		c = b;
		b = b + unixnu_fp_rotl32(a + f + k_t[i] + m[g], k_s[i]);
		a = tmp;
	}
	st[0] += a;
	st[1] += b;
	st[2] += c;
	st[3] += d;
	unixnu_fp_secure_zero(m, sizeof(m));
}

static inline void
unixnu_fp_md5(const uint8_t *in, size_t len, uint8_t out[16])
{
	if (out == NULL || (in == NULL && len > 0u)) {
		return;
	}
	uint32_t st[4] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };
	size_t off = 0u;
	while (len - off >= 64u) {
		unixnu_fp_md5_transform(st, in + off);
		off += 64u;
	}
	uint8_t blk[64];
	memset(blk, 0, sizeof(blk));
	size_t rem = len - off;
	if (rem > 0u && in != NULL) {
		memcpy(blk, in + off, rem);
	}
	blk[rem] = 0x80u;
	if (rem >= 56u) {
		unixnu_fp_md5_transform(st, blk);
		memset(blk, 0, sizeof(blk));
	}
	uint64_t bits = (uint64_t)len << 3;
	unixnu_fp_wr_le32(blk + 56u, (uint32_t)(bits & 0xffffffffULL));
	unixnu_fp_wr_le32(blk + 60u, (uint32_t)(bits >> 32));
	unixnu_fp_md5_transform(st, blk);
	for (unsigned i = 0u; i < 4u; i++) {
		unixnu_fp_wr_le32(out + i * 4u, st[i]);
	}
	unixnu_fp_secure_zero(blk, sizeof(blk));
	unixnu_fp_secure_zero(st, sizeof(st));
}

static inline void
unixnu_fp_sha1_transform(uint32_t st[5], const uint8_t blk[64])
{
	uint32_t w[80];
	for (unsigned i = 0u; i < 16u; i++) {
		w[i] = unixnu_fp_rd_be32(blk + i * 4u);
	}
	for (unsigned i = 16u; i < 80u; i++) {
		w[i] = unixnu_fp_rotl32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
	}
	uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4];
	for (unsigned i = 0u; i < 80u; i++) {
		uint32_t f, k;
		if (i < 20u) {
			f = (b & c) | ((~b) & d);
			k = 0x5a827999u;
		} else if (i < 40u) {
			f = b ^ c ^ d;
			k = 0x6ed9eba1u;
		} else if (i < 60u) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8f1bbcdcu;
		} else {
			f = b ^ c ^ d;
			k = 0xca62c1d6u;
		}
		uint32_t tmp = unixnu_fp_rotl32(a, 5u) + f + e + k + w[i];
		e = d;
		d = c;
		c = unixnu_fp_rotl32(b, 30u);
		b = a;
		a = tmp;
	}
	st[0] += a;
	st[1] += b;
	st[2] += c;
	st[3] += d;
	st[4] += e;
	unixnu_fp_secure_zero(w, sizeof(w));
}

static inline void
unixnu_fp_sha1(const uint8_t *in, size_t len, uint8_t out[20])
{
	if (out == NULL || (in == NULL && len > 0u)) {
		return;
	}
	uint32_t st[5] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u };
	size_t off = 0u;
	while (len - off >= 64u) {
		unixnu_fp_sha1_transform(st, in + off);
		off += 64u;
	}
	uint8_t blk[64];
	memset(blk, 0, sizeof(blk));
	size_t rem = len - off;
	if (rem > 0u && in != NULL) {
		memcpy(blk, in + off, rem);
	}
	blk[rem] = 0x80u;
	if (rem >= 56u) {
		unixnu_fp_sha1_transform(st, blk);
		memset(blk, 0, sizeof(blk));
	}
	unixnu_fp_wr_be64(blk + 56u, (uint64_t)len << 3);
	unixnu_fp_sha1_transform(st, blk);
	for (unsigned i = 0u; i < 5u; i++) {
		unixnu_fp_wr_be32(out + i * 4u, st[i]);
	}
	unixnu_fp_secure_zero(blk, sizeof(blk));
	unixnu_fp_secure_zero(st, sizeof(st));
}

static inline void
unixnu_fp_sha256_transform(uint32_t st[8], const uint8_t blk[64])
{
	static const uint32_t k[64] = {
		0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
		0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
		0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
		0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
		0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
		0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
		0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
		0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
		0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
		0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
		0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
		0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
		0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
		0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
		0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
		0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
	};
	uint32_t w[64];
	for (unsigned i = 0u; i < 16u; i++) {
		w[i] = unixnu_fp_rd_be32(blk + i * 4u);
	}
	for (unsigned i = 16u; i < 64u; i++) {
		uint32_t s0 = unixnu_fp_rotr32(w[i - 15u], 7u) ^
		    unixnu_fp_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
		uint32_t s1 = unixnu_fp_rotr32(w[i - 2u], 17u) ^
		    unixnu_fp_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
		w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
	}
	uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
	uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
	for (unsigned i = 0u; i < 64u; i++) {
		uint32_t S1 = unixnu_fp_rotr32(e, 6u) ^
		    unixnu_fp_rotr32(e, 11u) ^ unixnu_fp_rotr32(e, 25u);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + S1 + ch + k[i] + w[i];
		uint32_t S0 = unixnu_fp_rotr32(a, 2u) ^
		    unixnu_fp_rotr32(a, 13u) ^ unixnu_fp_rotr32(a, 22u);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = S0 + maj;
		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}
	st[0] += a; st[1] += b; st[2] += c; st[3] += d;
	st[4] += e; st[5] += f; st[6] += g; st[7] += h;
	unixnu_fp_secure_zero(w, sizeof(w));
}

static inline void
unixnu_fp_sha256(const uint8_t *in, size_t len, uint8_t out[32])
{
	if (out == NULL || (in == NULL && len > 0u)) {
		return;
	}
	uint32_t st[8] = {
		0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
		0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
	};
	size_t off = 0u;
	while (len - off >= 64u) {
		unixnu_fp_sha256_transform(st, in + off);
		off += 64u;
	}
	uint8_t blk[64];
	memset(blk, 0, sizeof(blk));
	size_t rem = len - off;
	if (rem > 0u && in != NULL) {
		memcpy(blk, in + off, rem);
	}
	blk[rem] = 0x80u;
	if (rem >= 56u) {
		unixnu_fp_sha256_transform(st, blk);
		memset(blk, 0, sizeof(blk));
	}
	unixnu_fp_wr_be64(blk + 56u, (uint64_t)len << 3);
	unixnu_fp_sha256_transform(st, blk);
	for (unsigned i = 0u; i < 8u; i++) {
		unixnu_fp_wr_be32(out + i * 4u, st[i]);
	}
	unixnu_fp_secure_zero(blk, sizeof(blk));
	unixnu_fp_secure_zero(st, sizeof(st));
}

/* ============================================================================
 * FairPlay Per-Page Key Derivation (Squaring Fold + 3-Block AES-128-ECB)
 * Exact algorithmic parity with anisetted/fpdec.c
 * ============================================================================ */

static inline void
unixnu_fp_page_fold(const uint8_t in[16], uint8_t out[16])
{
	if (in == NULL || out == NULL) {
		return;
	}
	static const uint8_t k_perm[4][8] = {
		{ 0, 1, 2, 3, 4, 5, 6, 7 },
		{ 2, 1, 0, 3, 4, 7, 6, 5 },
		{ 2, 0, 4, 1, 6, 3, 7, 5 },
		{ 1, 2, 4, 0, 7, 3, 5, 6 },
	};
	static const uint32_t k_rconst[4] = {
		0x68547c2eu, 0x7e05e1deu, 0xd495038bu, 0x0ab24addu
	};
	static const uint8_t k_fquad[4][4] = {
		{ 0, 1, 2, 3 },
		{ 0, 2, 4, 6 },
		{ 0, 3, 5, 7 },
		{ 4, 5, 6, 7 },
	};
	static const uint32_t k_fconst[4] = {
		0x5b7198c7u, 0xeb5de22cu, 0x0f8aa8fau, 0xf6e1bb3fu
	};

	uint16_t init[8];
	uint16_t st[8];
	uint16_t nxt[8];
	for (unsigned i = 0u; i < 8u; i++) {
		init[i] = unixnu_fp_rd_be16(in + i * 2u);
		st[i] = init[i];
	}

	for (unsigned r = 0u; r < 4u; r++) {
		for (unsigned p = 0u; p < 4u; p++) {
			uint32_t sum = (uint32_t)st[k_perm[r][p * 2u]] +
			    (uint32_t)st[k_perm[r][p * 2u + 1u]];
			uint32_t sq32 = (uint32_t)((uint64_t)sum * (uint64_t)sum);
			uint32_t x = sq32 ^ (sum >> 16) ^ k_rconst[p];
			nxt[p * 2u] = (uint16_t)(x & 0xffffu);
			nxt[p * 2u + 1u] = (uint16_t)(x >> 16);
		}
		memcpy(st, nxt, sizeof(st));
	}

	for (unsigned p = 0u; p < 4u; p++) {
		uint32_t a = ((uint32_t)st[k_fquad[p][1]] << 16) | (uint32_t)st[k_fquad[p][0]];
		uint32_t b = ((uint32_t)st[k_fquad[p][3]] << 16) | (uint32_t)st[k_fquad[p][2]];
		uint32_t mixed = (uint32_t)((uint64_t)a + (uint64_t)b);
		uint64_t sq64 = (uint64_t)mixed * (uint64_t)mixed;
		uint32_t x = (uint32_t)(sq64 & 0xffffffffULL) ^
		    (uint32_t)(sq64 >> 32) ^ k_fconst[p];
		unixnu_fp_wr_be16(out + p * 4u,
		    (uint16_t)(init[p * 2u] ^ (uint16_t)(x & 0xffffu)));
		unixnu_fp_wr_be16(out + p * 4u + 2u,
		    (uint16_t)(init[p * 2u + 1u] ^ (uint16_t)(x >> 16)));
	}
	unixnu_fp_secure_zero(init, sizeof(init));
	unixnu_fp_secure_zero(st, sizeof(st));
	unixnu_fp_secure_zero(nxt, sizeof(nxt));
}

/*
 * Derive the 16-byte per-page AES-128 key using pre-expanded work16 round keys.
 * page_file_offset MUST be the absolute byte offset in the Mach-O file:
 *   page_file_offset = slice_offset + cryptoff + page_index * 4096
 * (For Thin Mach-O slice_offset == 0; for FAT32/FAT64 slice_offset > 0.)
 */
static inline int32_t
unixnu_fp_derive_page_key_rk(const uint8_t wrapped16[UNIXNU_FP_KEY_BYTES],
    uint64_t page_file_offset, const uint8_t work_rk[UNIXNU_FP_AES128_RK_BYTES],
    uint8_t page_key_out[UNIXNU_FP_KEY_BYTES])
{
	if (wrapped16 == NULL || work_rk == NULL || page_key_out == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	uint8_t src[3][16];
	uint8_t enc[3][16];
	uint8_t off_be[8];
	uint8_t s[16];

	unixnu_fp_wr_be64(off_be, page_file_offset);
	memcpy(src[0], wrapped16 + 8u, 8u);
	memcpy(src[0] + 8u, off_be, 8u);
	memcpy(src[1], wrapped16, 16u);
	memcpy(src[2], off_be, 8u);
	memcpy(src[2] + 8u, wrapped16, 8u);

	for (unsigned i = 0u; i < 3u; i++) {
		unixnu_fp_aes128_encrypt_block_rk(work_rk, src[i], enc[i]);
	}

	unixnu_fp_page_fold(enc[0], s);
	for (unsigned i = 0u; i < 16u; i++) {
		s[i] ^= enc[1][i];
	}
	unixnu_fp_page_fold(s, s);
	for (unsigned i = 0u; i < 16u; i++) {
		s[i] ^= enc[2][i];
	}
	unixnu_fp_page_fold(s, page_key_out);

	unixnu_fp_secure_zero(src, sizeof(src));
	unixnu_fp_secure_zero(enc, sizeof(enc));
	unixnu_fp_secure_zero(off_be, sizeof(off_be));
	unixnu_fp_secure_zero(s, sizeof(s));
	return UNIXNU_FP_OK;
}

static inline int32_t
unixnu_fp_derive_page_key(const uint8_t wrapped16[UNIXNU_FP_KEY_BYTES],
    uint64_t page_file_offset, const uint8_t work16[UNIXNU_FP_KEY_BYTES],
    uint8_t page_key_out[UNIXNU_FP_KEY_BYTES])
{
	if (wrapped16 == NULL || work16 == NULL || page_key_out == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	uint8_t work_rk[UNIXNU_FP_AES128_RK_BYTES];
	unixnu_fp_aes128_expand_key(work16, work_rk);
	int32_t rc = unixnu_fp_derive_page_key_rk(wrapped16, page_file_offset,
	    work_rk, page_key_out);
	unixnu_fp_secure_zero(work_rk, sizeof(work_rk));
	return rc;
}

/* ============================================================================
 * Pure-Integer, Zero-Allocation SUPF v3 / v5 Parser
 * ============================================================================ */

static inline int32_t
unixnu_fp_parse_supf(const uint8_t *buf, size_t len, UnixnuFpSupf *out)
{
	if (buf == NULL || out == NULL || len < 12u || len > UNIXNU_FP_MAX_SUPF_BYTES) {
		return UNIXNU_FP_ERR_INVAL;
	}
	memset(out, 0, sizeof(*out));
	uint8_t variant = buf[0];
	if (variant != 3u && variant != 5u) {
		return UNIXNU_FP_ERR_FORMAT;
	}
	uint32_t outer_payload = unixnu_fp_rd_be32(buf + 4u);
	if (outer_payload < 4u || (uint64_t)outer_payload > (uint64_t)len - 8ULL) {
		return UNIXNU_FP_ERR_BOUNDS;
	}
	size_t outer_end = 8u + (size_t)outer_payload;
	uint32_t arch_count = unixnu_fp_rd_be32(buf + 8u);
	if (arch_count == 0u || arch_count > UNIXNU_FP_MAX_SUPF_ARCHS) {
		return UNIXNU_FP_ERR_FORMAT;
	}

	out->variant = variant;
	size_t cur = 12u;
	for (uint32_t i = 0u; i < arch_count; i++) {
		if (outer_end - cur < 4u) {
			return UNIXNU_FP_ERR_BOUNDS;
		}
		uint32_t arch_len = unixnu_fp_rd_be32(buf + cur);
		size_t start = cur + 4u;
		if ((size_t)arch_len > outer_end - start || arch_len < 12u) {
			return UNIXNU_FP_ERR_BOUNDS;
		}
		size_t end = start + (size_t)arch_len;
		uint32_t cpu = unixnu_fp_rd_be32(buf + start);
		uint32_t sub = unixnu_fp_rd_be32(buf + start + 4u);
		for (size_t j = 0u; j < out->arch_count; j++) {
			if (out->archs[j].cpu_type == cpu && out->archs[j].cpu_subtype == sub) {
				return UNIXNU_FP_ERR_FORMAT;
			}
		}
		size_t payload = start + 8u;
		UnixnuFpSupfArch *a = &out->archs[out->arch_count];
		a->cpu_type = cpu;
		a->cpu_subtype = sub;
		if (variant == 3u) {
			if (end - payload < 24u) {
				return UNIXNU_FP_ERR_BOUNDS;
			}
			memcpy(a->sig_sha1, buf + payload, 20u);
			a->has_sig_sha1 = true;
			payload += 20u;
		}
		if (end - payload < 4u) {
			return UNIXNU_FP_ERR_BOUNDS;
		}
		uint32_t pages = unixnu_fp_rd_be32(buf + payload);
		size_t keys_off = payload + 4u;
		if (pages > (UNIXNU_FP_MAX_SUPF_BYTES >> 5) ||
		    ((uint64_t)pages << 5) != (uint64_t)(end - keys_off)) {
			return UNIXNU_FP_ERR_BOUNDS;
		}
		a->page_count = pages;
		a->records_offset = keys_off;
		out->arch_count++;
		cur = end;
	}
	if (cur != outer_end) {
		return UNIXNU_FP_ERR_FORMAT;
	}
	return UNIXNU_FP_OK;
}

static inline const UnixnuFpSupfArch *
unixnu_fp_supf_find_arch(const UnixnuFpSupf *supf, uint32_t cpu_type, uint32_t cpu_subtype)
{
	if (supf == NULL) {
		return NULL;
	}
	for (size_t i = 0u; i < supf->arch_count; i++) {
		if (supf->archs[i].cpu_type == cpu_type &&
		    supf->archs[i].cpu_subtype == cpu_subtype) {
			return &supf->archs[i];
		}
	}
	return NULL;
}

/* ============================================================================
 * UAPI Request Validation Helpers
 * ============================================================================ */

static inline int32_t
unixnu_fp_validate_reg_req(const struct unixnu_fp_reg_req *req)
{
	if (req == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	if (req->magic != UNIXNU_FP_ABI_MAGIC || req->version != UNIXNU_FP_ABI_VERSION) {
		return UNIXNU_FP_ERR_FORMAT;
	}
	if (req->reserved0 != 0u || (req->flags & ~UNIXNU_FP_VALID_FLAGS) != 0u) {
		return UNIXNU_FP_ERR_INVAL;
	}
	if (req->ino == 0ULL || req->file_size == 0ULL || req->records_user_addr == 0ULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	if ((req->slice_offset & (uint64_t)UNIXNU_FP_PAGE_MASK) != 0ULL ||
	    (req->cryptoff & UNIXNU_FP_PAGE_MASK) != 0u ||
	    req->cryptsize == 0u || (req->cryptsize & UNIXNU_FP_PAGE_MASK) != 0u) {
		return UNIXNU_FP_ERR_INVAL;
	}
	uint32_t expected_pages = req->cryptsize >> UNIXNU_FP_PAGE_SHIFT;
	if (req->page_count == 0u || req->page_count != expected_pages) {
		return UNIXNU_FP_ERR_INVAL;
	}
	if (req->page_count > UNIXNU_FP_MAX_PAGES_PER_ENT) {
		return UNIXNU_FP_ERR_BOUNDS;
	}
	uint64_t expected_rec_bytes = (uint64_t)req->page_count << 5;
	if (req->records_bytes != expected_rec_bytes ||
	    req->records_bytes > UNIXNU_FP_MAX_TOTAL_REC_MEM) {
		return UNIXNU_FP_ERR_BOUNDS;
	}
	if (req->slice_offset > UINT64_MAX - (uint64_t)req->cryptoff) {
		return UNIXNU_FP_ERR_BOUNDS;
	}
	uint64_t crypt_start = req->slice_offset + (uint64_t)req->cryptoff;
	if (crypt_start > UINT64_MAX - (uint64_t)req->cryptsize) {
		return UNIXNU_FP_ERR_BOUNDS;
	}
	uint64_t crypt_end = crypt_start + (uint64_t)req->cryptsize;
	if (crypt_end > req->file_size) {
		return UNIXNU_FP_ERR_BOUNDS;
	}
	return UNIXNU_FP_OK;
}

static inline int32_t
unixnu_fp_validate_unreg_req(const struct unixnu_fp_unreg_req *req)
{
	if (req == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	if (req->magic != UNIXNU_FP_ABI_MAGIC || req->version != UNIXNU_FP_ABI_VERSION) {
		return UNIXNU_FP_ERR_FORMAT;
	}
	if (req->reserved0 != 0u || req->ino == 0ULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	return UNIXNU_FP_OK;
}

static inline int32_t
unixnu_fp_reg_params_from_req(const struct unixnu_fp_reg_req *req,
    const UnixnuFpPageRecord *copied_records, UnixnuFpRegParams *out)
{
	if (out == NULL || copied_records == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	int32_t rc = unixnu_fp_validate_reg_req(req);
	if (rc != UNIXNU_FP_OK) {
		return rc;
	}
	memset(out, 0, sizeof(*out));
	out->key = unixnu_fp_key_from_dev_ino(req->dev, req->ino, req->slice_offset);
	out->file_size = req->file_size;
	out->cpu_type = req->cpu_type;
	out->cpu_subtype = req->cpu_subtype;
	out->cryptoff = req->cryptoff;
	out->cryptsize = req->cryptsize;
	out->flags = req->flags;
	out->page_count = req->page_count;
	memcpy(out->work16, req->work16, UNIXNU_FP_KEY_BYTES);
	out->records = copied_records;
	return UNIXNU_FP_OK;
}

/* ============================================================================
 * Internal Allocator, Lock & Refcount Helpers
 * ============================================================================ */

#if !defined(KERNEL) && !defined(UNIXNU_FP_NO_STDLIB)
static inline void *
unixnu_fp_default_alloc(size_t bytes, void *ctx)
{
	(void)ctx;
	return calloc(1u, bytes);
}

static inline void
unixnu_fp_default_free(void *ptr, size_t bytes, void *ctx)
{
	(void)bytes;
	(void)ctx;
	free(ptr);
}
#endif

static inline void
unixnu_fp_cpu_relax(void)
{
#if defined(__aarch64__) || defined(__arm64__)
	__asm__ __volatile__("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
	__asm__ __volatile__("pause" ::: "memory");
#else
	__asm__ __volatile__("" ::: "memory");
#endif
}

static inline void
unixnu_fp_reg_lock(UnixnuFpRegistry *reg)
{
	if (reg->lock_ops.lock_fn != NULL) {
		reg->lock_ops.lock_fn(reg->lock_ops.ctx);
		return;
	}
	while (__atomic_exchange_n(&reg->spinlock, 1u, __ATOMIC_ACQUIRE) != 0u) {
		while (__atomic_load_n(&reg->spinlock, __ATOMIC_RELAXED) != 0u) {
			unixnu_fp_cpu_relax();
		}
	}
}

static inline void
unixnu_fp_reg_unlock(UnixnuFpRegistry *reg)
{
	if (reg->lock_ops.unlock_fn != NULL) {
		reg->lock_ops.unlock_fn(reg->lock_ops.ctx);
		return;
	}
	__atomic_store_n(&reg->spinlock, 0u, __ATOMIC_RELEASE);
}

static inline void
unixnu_fp_entry_destroy_unlocked(UnixnuFpEntry *entry)
{
	if (entry == NULL) {
		return;
	}
	void (*free_fn)(void *, size_t, void *) = entry->mem_ops.free_fn;
	void *alloc_ctx = entry->mem_ops.ctx;
	UnixnuFpPageRecord *recs = entry->records;
	size_t recs_bytes = entry->records_bytes;

	if (recs != NULL) {
		unixnu_fp_secure_zero(recs, recs_bytes);
		if (free_fn != NULL) {
			free_fn(recs, recs_bytes, alloc_ctx);
		}
	}
	unixnu_fp_secure_zero(entry, sizeof(*entry));
	if (free_fn != NULL) {
		free_fn(entry, sizeof(*entry), alloc_ctx);
	}
}

/*
 * Atomically retain an entry reference. Refuses resurrection from 0 or overflow.
 */
static inline bool
unixnu_fp_entry_retain(UnixnuFpEntry *entry)
{
	if (entry == NULL) {
		return false;
	}
	uint32_t cur = __atomic_load_n(&entry->refcnt, __ATOMIC_RELAXED);
	for (;;) {
		if (cur == 0u || cur >= UNIXNU_FP_REFCNT_MAX) {
			return false;
		}
		if (__atomic_compare_exchange_n(&entry->refcnt, &cur, cur + 1u,
		    true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
			return true;
		}
	}
}

/*
 * Atomically release an entry reference. When refcnt drops 1 -> 0, securely
 * wipes all key material and page records before freeing.
 * Uses ACQ_REL so all concurrent readers happen-before final destruction under
 * both ARM64 weak ordering and host ThreadSanitizer.
 */
static inline void
unixnu_fp_entry_release(UnixnuFpEntry *entry)
{
	if (entry == NULL) {
		return;
	}
	uint32_t prev = __atomic_fetch_sub(&entry->refcnt, 1u, __ATOMIC_ACQ_REL);
	if (prev != 1u) {
		return;
	}
	unixnu_fp_entry_destroy_unlocked(entry);
}

/*
 * Idempotent pager-binding helpers (for refcount-mode callers).
 */
static inline bool
unixnu_fp_entry_bind_pager(UnixnuFpEntry *entry)
{
	if (entry == NULL) {
		return false;
	}
	uint32_t expected = 0u;
	if (__atomic_compare_exchange_n(&entry->pager_bound, &expected, 1u,
	    false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
		if (!unixnu_fp_entry_retain(entry)) {
			__atomic_store_n(&entry->pager_bound, 0u, __ATOMIC_RELEASE);
			return false;
		}
		return true;
	}
	return false;
}

static inline void
unixnu_fp_entry_unbind_pager(UnixnuFpEntry *entry)
{
	if (entry == NULL) {
		return;
	}
	uint32_t prev = __atomic_exchange_n(&entry->pager_bound, 0u, __ATOMIC_ACQ_REL);
	if (prev != 0u) {
		unixnu_fp_entry_release(entry);
	}
}

/* ============================================================================
 * Hot-Path 4 KB Page Decryption (O(1), 0 Heap Alloc, 0 printf, 0 Lock)
 * ============================================================================ */

static inline void
unixnu_fp_note_decrypt_ok(UnixnuFpEntry *entry, UnixnuFpStats *stats)
{
	if (entry != NULL) {
		(void)__atomic_fetch_add(&entry->pages_decrypted, 1ULL, __ATOMIC_RELAXED);
	}
	if (stats != NULL) {
		(void)__atomic_fetch_add(&stats->pages_decrypted, 1ULL, __ATOMIC_RELAXED);
	}
}

static inline void
unixnu_fp_note_decrypt_err(UnixnuFpEntry *entry, UnixnuFpStats *stats)
{
	if (entry != NULL) {
		(void)__atomic_fetch_add(&entry->decrypt_errors, 1ULL, __ATOMIC_RELAXED);
	}
	if (stats != NULL) {
		(void)__atomic_fetch_add(&stats->decrypt_errors, 1ULL, __ATOMIC_RELAXED);
	}
}

/*
 * Phase 1 (brief shared read-lock ~20 ns, caller holds lock):
 * Validate handle + 4 KB alignment + encrypted range and copy pre-expanded
 * work_rk[176] + 32B page record into caller's stack-local UnixnuFpPageSnapshot.
 */
static inline int32_t
unixnu_fp_snapshot_page_unlocked(const UnixnuFpRegistry *reg, uint64_t handle,
    uint64_t src_file_offset, UnixnuFpPageSnapshot *snap_out)
{
	if (reg == NULL || snap_out == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	if ((src_file_offset & (uint64_t)UNIXNU_FP_PAGE_MASK) != 0ULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	uint32_t slot_idx = 0u;
	uint64_t gen = 0ULL;
	if (!unixnu_fp_handle_decode(handle, &slot_idx, &gen)) {
		return UNIXNU_FP_ERR_STALE;
	}
	uint32_t limit = reg->max_entries;
	if (limit > UNIXNU_FP_MAX_ENTRIES) {
		limit = UNIXNU_FP_MAX_ENTRIES;
	}
	if (slot_idx >= limit) {
		return UNIXNU_FP_ERR_STALE;
	}
	const UnixnuFpEntry *e = reg->slots[slot_idx];
	if (e == NULL || e->generation != gen || e->records == NULL) {
		return UNIXNU_FP_ERR_STALE;
	}
	if (src_file_offset >= e->key.slice_offset && src_file_offset < e->crypt_file_start) {
		return UNIXNU_FP_ERR_UNENCRYPTED;
	}
	if (src_file_offset < e->crypt_file_start || src_file_offset >= e->crypt_file_end) {
		return UNIXNU_FP_ERR_BOUNDS;
	}
	uint32_t page_index = (uint32_t)((src_file_offset - e->crypt_file_start) >> UNIXNU_FP_PAGE_SHIFT);
	if (page_index >= e->page_count) {
		return UNIXNU_FP_ERR_BOUNDS;
	}
	snap_out->page_file_offset = src_file_offset;
	snap_out->flags = e->flags;
	snap_out->reserved0 = 0u;
	memcpy(snap_out->work_rk, e->work_rk, UNIXNU_FP_AES128_RK_BYTES);
	snap_out->record = e->records[page_index];
	return UNIXNU_FP_OK;
}

static inline int32_t
unixnu_fp_snapshot_page(UnixnuFpRegistry *reg, uint64_t handle,
    uint64_t src_file_offset, UnixnuFpPageSnapshot *snap_out)
{
	if (reg == NULL || snap_out == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	unixnu_fp_reg_lock(reg);
	int32_t rc = unixnu_fp_snapshot_page_unlocked(reg, handle, src_file_offset, snap_out);
	unixnu_fp_reg_unlock(reg);
	if (rc != UNIXNU_FP_OK && rc != UNIXNU_FP_ERR_UNENCRYPTED) {
		unixnu_fp_note_decrypt_err(NULL, &reg->stats);
	}
	return rc;
}

/*
 * Phase 2 (completely lock-free, 0 heap alloc, 0 printf, supports src4k == dst4k):
 * Decrypt one 4 KB page using a captured UnixnuFpPageSnapshot.
 */
static inline int32_t
unixnu_fp_decrypt_page_with_snap(const UnixnuFpPageSnapshot *snap,
    const uint8_t *src4k, uint8_t *dst4k, UnixnuFpStats *stats)
{
	if (snap == NULL || src4k == NULL || dst4k == NULL) {
		unixnu_fp_note_decrypt_err(NULL, stats);
		return UNIXNU_FP_ERR_INVAL;
	}
	uint8_t page_key[UNIXNU_FP_KEY_BYTES];
	uint8_t page_rk[UNIXNU_FP_AES128_RK_BYTES];
	int32_t rc = unixnu_fp_derive_page_key_rk(snap->record.wrapped16,
	    snap->page_file_offset, snap->work_rk, page_key);
	if (rc != UNIXNU_FP_OK) {
		unixnu_fp_secure_zero(page_key, sizeof(page_key));
		unixnu_fp_note_decrypt_err(NULL, stats);
		return rc;
	}
	unixnu_fp_aes128_expand_key(page_key, page_rk);
	unixnu_fp_secure_zero(page_key, sizeof(page_key));

	const uint8_t *iv = ((snap->flags & UNIXNU_FP_FLAG_ZERO_IV) != 0u)
	    ? NULL : snap->record.page_iv;
	rc = unixnu_fp_aes128_cbc_decrypt_rk(page_rk, iv, src4k, dst4k, UNIXNU_FP_PAGE_SIZE);
	unixnu_fp_secure_zero(page_rk, sizeof(page_rk));

	if (rc != UNIXNU_FP_OK) {
		unixnu_fp_note_decrypt_err(NULL, stats);
		return rc;
	}
	unixnu_fp_note_decrypt_ok(NULL, stats);
	return UNIXNU_FP_OK;
}

/*
 * Convenience variant that automatically wipes *snap on return so stack key
 * schedules and wrapped page records are never left resident on kernel stack.
 */
static inline int32_t
unixnu_fp_decrypt_page_with_snap_and_wipe(UnixnuFpPageSnapshot *snap,
    const uint8_t *src4k, uint8_t *dst4k, UnixnuFpStats *stats)
{
	int32_t rc = unixnu_fp_decrypt_page_with_snap(snap, src4k, dst4k, stats);
	if (snap != NULL) {
		unixnu_fp_secure_zero(snap, sizeof(*snap));
	}
	return rc;
}

/*
 * Core O(1) 4 KB page decrypt by zero-based encrypted page index (0..page_count-1)
 * on a retained immutable UnixnuFpEntry*.
 * Supports both in-place (src4k == dst4k) and out-of-place (src4k != dst4k).
 * Peak stack footprint: < 512 bytes; zero dynamic allocations; zero locks.
 */
static inline int32_t
unixnu_fp_decrypt_page_by_index(UnixnuFpEntry *entry, uint32_t page_index,
    const uint8_t *src4k, uint8_t *dst4k, UnixnuFpStats *stats)
{
	if (entry == NULL || src4k == NULL || dst4k == NULL || entry->records == NULL) {
		unixnu_fp_note_decrypt_err(entry, stats);
		return UNIXNU_FP_ERR_INVAL;
	}
	if (page_index >= entry->page_count) {
		unixnu_fp_note_decrypt_err(entry, stats);
		return UNIXNU_FP_ERR_BOUNDS;
	}
	uint64_t rel_bytes = (uint64_t)page_index << UNIXNU_FP_PAGE_SHIFT;
	if (rel_bytes > UINT64_MAX - entry->crypt_file_start) {
		unixnu_fp_note_decrypt_err(entry, stats);
		return UNIXNU_FP_ERR_BOUNDS;
	}
	uint64_t page_file_off = entry->crypt_file_start + rel_bytes;
	const UnixnuFpPageRecord *rec = &entry->records[page_index];

	uint8_t page_key[UNIXNU_FP_KEY_BYTES];
	uint8_t page_rk[UNIXNU_FP_AES128_RK_BYTES];
	int32_t rc = unixnu_fp_derive_page_key_rk(rec->wrapped16, page_file_off,
	    entry->work_rk, page_key);
	if (rc != UNIXNU_FP_OK) {
		unixnu_fp_secure_zero(page_key, sizeof(page_key));
		unixnu_fp_note_decrypt_err(entry, stats);
		return rc;
	}
	unixnu_fp_aes128_expand_key(page_key, page_rk);
	unixnu_fp_secure_zero(page_key, sizeof(page_key));

	const uint8_t *iv = ((entry->flags & UNIXNU_FP_FLAG_ZERO_IV) != 0u)
	    ? NULL : rec->page_iv;
	rc = unixnu_fp_aes128_cbc_decrypt_rk(page_rk, iv, src4k, dst4k, UNIXNU_FP_PAGE_SIZE);
	unixnu_fp_secure_zero(page_rk, sizeof(page_rk));

	if (rc != UNIXNU_FP_OK) {
		unixnu_fp_note_decrypt_err(entry, stats);
		return rc;
	}
	unixnu_fp_note_decrypt_ok(entry, stats);
	return UNIXNU_FP_OK;
}

/*
 * Decrypt a 4 KB page at byte offset page_rel_off relative to cryptoff
 * (valid offsets: 0, 4096, ..., cryptsize - 4096).
 * Computes exact FairPlay file offset = slice_offset + cryptoff + page_rel_off.
 */
static inline int32_t
unixnu_fp_decrypt_page_ex(UnixnuFpEntry *entry, uint64_t page_rel_off,
    const uint8_t *src4k, uint8_t *dst4k, UnixnuFpStats *stats)
{
	if (entry == NULL || src4k == NULL || dst4k == NULL) {
		unixnu_fp_note_decrypt_err(entry, stats);
		return UNIXNU_FP_ERR_INVAL;
	}
	if ((page_rel_off & (uint64_t)UNIXNU_FP_PAGE_MASK) != 0ULL) {
		unixnu_fp_note_decrypt_err(entry, stats);
		return UNIXNU_FP_ERR_INVAL;
	}
	if (page_rel_off >= (uint64_t)entry->cryptsize) {
		unixnu_fp_note_decrypt_err(entry, stats);
		return UNIXNU_FP_ERR_BOUNDS;
	}
	uint32_t page_index = (uint32_t)(page_rel_off >> UNIXNU_FP_PAGE_SHIFT);
	return unixnu_fp_decrypt_page_by_index(entry, page_index, src4k, dst4k, stats);
}

static inline int32_t
unixnu_fp_decrypt_page(UnixnuFpEntry *entry, uint64_t page_rel_off,
    const uint8_t *src4k, uint8_t *dst4k)
{
	return unixnu_fp_decrypt_page_ex(entry, page_rel_off, src4k, dst4k, NULL);
}

/*
 * Decrypt a 4 KB page addressed by absolute Mach-O file offset src_file_offset,
 * matching XNU apple_protect_pager_data_request()'s src_offset parameter:
 *   - [crypt_file_start, crypt_file_end): decrypts 4 KB page -> UNIXNU_FP_OK
 *   - [slice_offset, crypt_file_start):   unencrypted header -> UNIXNU_FP_ERR_UNENCRYPTED
 *   - outside slice / unaligned:          fails closed       -> UNIXNU_FP_ERR_BOUNDS / INVAL
 */
static inline int32_t
unixnu_fp_decrypt_page_at_file_offset(UnixnuFpEntry *entry, uint64_t src_file_offset,
    const uint8_t *src4k, uint8_t *dst4k, UnixnuFpStats *stats)
{
	if (entry == NULL || src4k == NULL || dst4k == NULL) {
		unixnu_fp_note_decrypt_err(entry, stats);
		return UNIXNU_FP_ERR_INVAL;
	}
	if ((src_file_offset & (uint64_t)UNIXNU_FP_PAGE_MASK) != 0ULL) {
		unixnu_fp_note_decrypt_err(entry, stats);
		return UNIXNU_FP_ERR_INVAL;
	}
	if (src_file_offset >= entry->key.slice_offset &&
	    src_file_offset < entry->crypt_file_start) {
		return UNIXNU_FP_ERR_UNENCRYPTED;
	}
	if (src_file_offset < entry->crypt_file_start ||
	    src_file_offset >= entry->crypt_file_end) {
		unixnu_fp_note_decrypt_err(entry, stats);
		return UNIXNU_FP_ERR_BOUNDS;
	}
	uint64_t rel = src_file_offset - entry->crypt_file_start;
	uint32_t page_index = (uint32_t)(rel >> UNIXNU_FP_PAGE_SHIFT);
	return unixnu_fp_decrypt_page_by_index(entry, page_index, src4k, dst4k, stats);
}

static inline int32_t
unixnu_fp_decrypt_page_at_slice_offset(UnixnuFpEntry *entry, uint64_t slice_rel_off,
    const uint8_t *src4k, uint8_t *dst4k, UnixnuFpStats *stats)
{
	if (entry == NULL || src4k == NULL || dst4k == NULL) {
		unixnu_fp_note_decrypt_err(entry, stats);
		return UNIXNU_FP_ERR_INVAL;
	}
	if (slice_rel_off > UINT64_MAX - entry->key.slice_offset) {
		unixnu_fp_note_decrypt_err(entry, stats);
		return UNIXNU_FP_ERR_BOUNDS;
	}
	return unixnu_fp_decrypt_page_at_file_offset(entry,
	    entry->key.slice_offset + slice_rel_off, src4k, dst4k, stats);
}

/*
 * XNU pager_crypt_info.page_decrypt adapter helper (entry-pointer mode):
 *   - Encrypted pages [crypt_file_start, crypt_file_end): decrypts in-place or out-of-place.
 *   - Unencrypted slice header pages [slice_offset, crypt_file_start): copies verbatim if src != dst.
 *   - Out-of-bounds or invalid args: fails closed with non-zero error and leaves dst untouched.
 */
static inline int
unixnu_fp_pager_decrypt_page(const void *src_vaddr, void *dst_vaddr,
    uint64_t src_file_offset, UnixnuFpEntry *entry, UnixnuFpStats *stats)
{
	const uint8_t *src4k = (const uint8_t *)src_vaddr;
	uint8_t *dst4k = (uint8_t *)dst_vaddr;
	int32_t rc = unixnu_fp_decrypt_page_at_file_offset(entry, src_file_offset,
	    src4k, dst4k, stats);
	if (rc == UNIXNU_FP_ERR_UNENCRYPTED) {
		if (src4k != dst4k) {
			memcpy(dst4k, src4k, UNIXNU_FP_PAGE_SIZE);
		}
		return 0;
	}
	return (int)rc;
}

/*
 * XNU pager_crypt_info.page_decrypt adapter helper (opaque-handle 2-phase mode):
 * Captures snapshot under reg lock, releases lock, then decrypts lock-free and wipes snapshot.
 */
static inline int
unixnu_fp_pager_decrypt_handle(UnixnuFpRegistry *reg, uint64_t handle,
    const void *src_vaddr, void *dst_vaddr, uint64_t src_file_offset)
{
	if (reg == NULL || src_vaddr == NULL || dst_vaddr == NULL) {
		if (reg != NULL) {
			unixnu_fp_note_decrypt_err(NULL, &reg->stats);
		}
		return (int)UNIXNU_FP_ERR_INVAL;
	}
	UnixnuFpPageSnapshot snap;
	int32_t rc = unixnu_fp_snapshot_page(reg, handle, src_file_offset, &snap);
	if (rc == UNIXNU_FP_ERR_UNENCRYPTED) {
		if (src_vaddr != dst_vaddr) {
			memcpy(dst_vaddr, src_vaddr, UNIXNU_FP_PAGE_SIZE);
		}
		return 0;
	}
	if (rc != UNIXNU_FP_OK) {
		return (int)rc;
	}
	return (int)unixnu_fp_decrypt_page_with_snap_and_wipe(
	    &snap, (const uint8_t *)src_vaddr, (uint8_t *)dst_vaddr, &reg->stats);
}

/* ============================================================================
 * Registry Validation & Lifecycle State Machine
 * ============================================================================ */

static inline int32_t
unixnu_fp_validate_reg_params(const UnixnuFpRegParams *p)
{
	if (p == NULL || p->records == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	if (p->key.fileid == 0ULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	if ((p->flags & ~UNIXNU_FP_VALID_FLAGS) != 0u) {
		return UNIXNU_FP_ERR_INVAL;
	}
	if ((p->key.slice_offset & (uint64_t)UNIXNU_FP_PAGE_MASK) != 0ULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	if ((p->cryptoff & UNIXNU_FP_PAGE_MASK) != 0u) {
		return UNIXNU_FP_ERR_INVAL;
	}
	if (p->cryptsize == 0u || (p->cryptsize & UNIXNU_FP_PAGE_MASK) != 0u) {
		return UNIXNU_FP_ERR_INVAL;
	}
	uint32_t expected_pages = p->cryptsize >> UNIXNU_FP_PAGE_SHIFT;
	if (p->page_count == 0u || p->page_count != expected_pages) {
		return UNIXNU_FP_ERR_INVAL;
	}
	if (p->page_count > UNIXNU_FP_MAX_PAGES_PER_ENT) {
		return UNIXNU_FP_ERR_BOUNDS;
	}
	if (p->key.slice_offset > UINT64_MAX - (uint64_t)p->cryptoff) {
		return UNIXNU_FP_ERR_BOUNDS;
	}
	uint64_t crypt_start = p->key.slice_offset + (uint64_t)p->cryptoff;
	if (crypt_start > UINT64_MAX - (uint64_t)p->cryptsize) {
		return UNIXNU_FP_ERR_BOUNDS;
	}
	if (p->file_size > 0ULL && crypt_start + (uint64_t)p->cryptsize > p->file_size) {
		return UNIXNU_FP_ERR_BOUNDS;
	}
	return UNIXNU_FP_OK;
}

static inline int32_t
unixnu_fp_registry_init(UnixnuFpRegistry *reg, const UnixnuFpMemOps *mem_ops,
    const UnixnuFpLockOps *lock_ops)
{
	if (reg == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	memset(reg, 0, sizeof(*reg));
	if (mem_ops != NULL && mem_ops->alloc_fn != NULL && mem_ops->free_fn != NULL) {
		reg->mem_ops = *mem_ops;
	} else if (mem_ops != NULL && (mem_ops->alloc_fn != NULL || mem_ops->free_fn != NULL)) {
		return UNIXNU_FP_ERR_INVAL;
	} else {
#if !defined(KERNEL) && !defined(UNIXNU_FP_NO_STDLIB)
		reg->mem_ops.alloc_fn = unixnu_fp_default_alloc;
		reg->mem_ops.free_fn = unixnu_fp_default_free;
		reg->mem_ops.ctx = NULL;
#else
		return UNIXNU_FP_ERR_INVAL;
#endif
	}
	if (lock_ops != NULL && lock_ops->lock_fn != NULL && lock_ops->unlock_fn != NULL) {
		reg->lock_ops = *lock_ops;
	} else if (lock_ops != NULL && (lock_ops->lock_fn != NULL || lock_ops->unlock_fn != NULL)) {
		return UNIXNU_FP_ERR_INVAL;
	}
	reg->max_entries = UNIXNU_FP_MAX_ENTRIES;
	reg->max_total_record_bytes = UNIXNU_FP_MAX_TOTAL_REC_MEM;
	reg->next_generation = 0ULL;
	reg->spinlock = 0u;
	return UNIXNU_FP_OK;
}

/*
 * Lock-free atomic snapshot of registry observability counters (for sysctl).
 */
static inline void
unixnu_fp_registry_get_stats(const UnixnuFpRegistry *reg, UnixnuFpStats *out)
{
	if (reg == NULL || out == NULL) {
		return;
	}
	out->reg_count = __atomic_load_n(&reg->stats.reg_count, __ATOMIC_ACQUIRE);
	out->reg_total = __atomic_load_n(&reg->stats.reg_total, __ATOMIC_RELAXED);
	out->reg_replaced = __atomic_load_n(&reg->stats.reg_replaced, __ATOMIC_RELAXED);
	out->reg_removed = __atomic_load_n(&reg->stats.reg_removed, __ATOMIC_RELAXED);
	out->idempotent_hits = __atomic_load_n(&reg->stats.idempotent_hits, __ATOMIC_RELAXED);
	out->hit_attach = __atomic_load_n(&reg->stats.hit_attach, __ATOMIC_RELAXED);
	out->miss_attach = __atomic_load_n(&reg->stats.miss_attach, __ATOMIC_RELAXED);
	out->pages_decrypted = __atomic_load_n(&reg->stats.pages_decrypted, __ATOMIC_RELAXED);
	out->decrypt_errors = __atomic_load_n(&reg->stats.decrypt_errors, __ATOMIC_RELAXED);
	out->total_pages = __atomic_load_n(&reg->stats.total_pages, __ATOMIC_RELAXED);
	out->total_record_bytes = __atomic_load_n(&reg->stats.total_record_bytes, __ATOMIC_RELAXED);
}

/*
 * Populate the 80-byte UAPI struct unixnu_fp_stats for UNIXNU_FP_IOC_GET_STATS / sysctl.
 */
static inline void
unixnu_fp_export_uapi_stats(const UnixnuFpRegistry *reg, struct unixnu_fp_stats *out)
{
	if (reg == NULL || out == NULL) {
		return;
	}
	UnixnuFpStats s;
	unixnu_fp_registry_get_stats(reg, &s);
	out->magic = UNIXNU_FP_ABI_MAGIC;
	out->version = UNIXNU_FP_ABI_VERSION;
	out->reg_count = (uint32_t)s.reg_count;
	out->max_entries = reg->max_entries;
	out->total_pages = s.total_pages;
	out->total_rec_bytes = s.total_record_bytes;
	out->hit_attach = s.hit_attach;
	out->miss_attach = s.miss_attach;
	out->pages_decrypted = s.pages_decrypted;
	out->decrypt_errors = s.decrypt_errors;
	out->idempotent_hits = s.idempotent_hits;
	out->unreg_count = s.reg_removed;
}

static inline bool
unixnu_fp_entry_content_identical(const UnixnuFpEntry *existing, const UnixnuFpEntry *cand)
{
	if (existing == NULL || cand == NULL) {
		return false;
	}
	if (!unixnu_fp_key_equal(&existing->key, &cand->key) ||
	    existing->file_size != cand->file_size ||
	    existing->cpu_type != cand->cpu_type ||
	    existing->cpu_subtype != cand->cpu_subtype ||
	    existing->cryptoff != cand->cryptoff ||
	    existing->cryptsize != cand->cryptsize ||
	    existing->page_count != cand->page_count ||
	    existing->flags != cand->flags ||
	    existing->records_bytes != cand->records_bytes) {
		return false;
	}
	if (memcmp(existing->work_rk, cand->work_rk, UNIXNU_FP_KEY_BYTES) != 0) {
		return false;
	}
	return memcmp(existing->records, cand->records, existing->records_bytes) == 0;
}

/*
 * Core register / idempotent-keep / replace implementation.
 * - If an existing slot has the exact same key AND byte-identical payload
 *   (geometry, work16, records): preserves existing generation & handle untouched
 *   (zero disruption to running apps) and increments idempotent_hits!
 * - If an existing slot has the same key with DIFFERENT payload:
 *   if require_replace_flag is true and !(params->flags & UNIXNU_FP_FLAG_REPLACE),
 *   fails closed with UNIXNU_FP_ERR_EXISTS; otherwise replaces atomically and
 *   releases the old entry OUTSIDE the registry lock.
 */
static inline int32_t
unixnu_fp_registry_register_impl(UnixnuFpRegistry *reg, const UnixnuFpRegParams *params,
    bool require_replace_flag, uint64_t *handle_out, uint64_t *generation_out)
{
	if (handle_out != NULL) {
		*handle_out = 0ULL;
	}
	if (generation_out != NULL) {
		*generation_out = 0ULL;
	}
	if (reg == NULL || reg->mem_ops.alloc_fn == NULL || reg->mem_ops.free_fn == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	int32_t verr = unixnu_fp_validate_reg_params(params);
	if (verr != UNIXNU_FP_OK) {
		return verr;
	}
	size_t rec_bytes = (size_t)params->page_count * sizeof(UnixnuFpPageRecord);
	if ((uint64_t)rec_bytes > reg->max_total_record_bytes) {
		return UNIXNU_FP_ERR_BOUNDS;
	}

	UnixnuFpEntry *entry = (UnixnuFpEntry *)reg->mem_ops.alloc_fn(
	    sizeof(UnixnuFpEntry), reg->mem_ops.ctx);
	if (entry == NULL) {
		return UNIXNU_FP_ERR_NOMEM;
	}
	memset(entry, 0, sizeof(*entry));

	UnixnuFpPageRecord *recs = (UnixnuFpPageRecord *)reg->mem_ops.alloc_fn(
	    rec_bytes, reg->mem_ops.ctx);
	if (recs == NULL) {
		reg->mem_ops.free_fn(entry, sizeof(UnixnuFpEntry), reg->mem_ops.ctx);
		return UNIXNU_FP_ERR_NOMEM;
	}
	memcpy(recs, params->records, rec_bytes);

	entry->key = params->key;
	entry->file_size = params->file_size;
	entry->cpu_type = params->cpu_type;
	entry->cpu_subtype = params->cpu_subtype;
	entry->cryptoff = params->cryptoff;
	entry->cryptsize = params->cryptsize;
	entry->page_count = params->page_count;
	entry->flags = params->flags & UNIXNU_FP_ENTRY_FLAGS_MASK;
	entry->crypt_file_start = params->key.slice_offset + (uint64_t)params->cryptoff;
	entry->crypt_file_end = entry->crypt_file_start + (uint64_t)params->cryptsize;
	unixnu_fp_aes128_expand_key(params->work16, entry->work_rk);
	entry->records = recs;
	entry->records_bytes = rec_bytes;
	entry->mem_ops = reg->mem_ops;
	__atomic_store_n(&entry->refcnt, 1u, __ATOMIC_RELAXED);
	__atomic_store_n(&entry->pager_bound, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&entry->pages_decrypted, 0ULL, __ATOMIC_RELAXED);
	__atomic_store_n(&entry->decrypt_errors, 0ULL, __ATOMIC_RELAXED);

	UnixnuFpEntry *old_entry = NULL;
	bool idempotent_hit = false;
	int32_t rc = UNIXNU_FP_OK;
	uint64_t assigned_gen = 0ULL;
	uint64_t assigned_handle = 0ULL;

	unixnu_fp_reg_lock(reg);
	uint32_t limit = reg->max_entries;
	if (limit > UNIXNU_FP_MAX_ENTRIES) {
		limit = UNIXNU_FP_MAX_ENTRIES;
	}
	int32_t match_idx = -1;
	int32_t free_idx = -1;
	for (uint32_t i = 0u; i < limit; i++) {
		UnixnuFpEntry *cur = reg->slots[i];
		if (cur == NULL) {
			if (free_idx < 0) {
				free_idx = (int32_t)i;
			}
			continue;
		}
		if (unixnu_fp_key_equal(&cur->key, &entry->key)) {
			match_idx = (int32_t)i;
			break;
		}
	}

	uint64_t cur_rec_bytes = __atomic_load_n(&reg->stats.total_record_bytes, __ATOMIC_RELAXED);
	uint64_t cur_pages = __atomic_load_n(&reg->stats.total_pages, __ATOMIC_RELAXED);

	if (match_idx >= 0) {
		UnixnuFpEntry *existing = reg->slots[match_idx];
		if (unixnu_fp_entry_content_identical(existing, entry)) {
			idempotent_hit = true;
			assigned_gen = existing->generation;
			assigned_handle = existing->handle;
			(void)__atomic_fetch_add(&reg->stats.idempotent_hits, 1ULL, __ATOMIC_RELAXED);
		} else if (require_replace_flag && (params->flags & UNIXNU_FP_FLAG_REPLACE) == 0u) {
			rc = UNIXNU_FP_ERR_EXISTS;
		} else {
			uint64_t base_bytes = (cur_rec_bytes >= (uint64_t)existing->records_bytes)
			    ? (cur_rec_bytes - (uint64_t)existing->records_bytes) : 0ULL;
			uint64_t base_pages = (cur_pages >= (uint64_t)existing->page_count)
			    ? (cur_pages - (uint64_t)existing->page_count) : 0ULL;
			if ((uint64_t)rec_bytes > reg->max_total_record_bytes - base_bytes) {
				rc = UNIXNU_FP_ERR_BOUNDS;
			} else if (reg->next_generation >= UNIXNU_FP_GEN_MAX) {
				rc = UNIXNU_FP_ERR_BUSY;
			} else {
				old_entry = existing;
				assigned_gen = ++reg->next_generation;
				assigned_handle = unixnu_fp_handle_make(assigned_gen, (uint32_t)match_idx);
				entry->generation = assigned_gen;
				entry->handle = assigned_handle;
				reg->slots[match_idx] = entry;
				__atomic_store_n(&reg->stats.total_record_bytes,
				    base_bytes + (uint64_t)rec_bytes, __ATOMIC_RELAXED);
				__atomic_store_n(&reg->stats.total_pages,
				    base_pages + (uint64_t)entry->page_count, __ATOMIC_RELAXED);
				(void)__atomic_fetch_add(&reg->stats.reg_total, 1ULL, __ATOMIC_RELAXED);
				(void)__atomic_fetch_add(&reg->stats.reg_replaced, 1ULL, __ATOMIC_RELAXED);
			}
		}
	} else if (free_idx < 0) {
		rc = UNIXNU_FP_ERR_FULL;
	} else if ((uint64_t)rec_bytes > reg->max_total_record_bytes - cur_rec_bytes) {
		rc = UNIXNU_FP_ERR_BOUNDS;
	} else if (reg->next_generation >= UNIXNU_FP_GEN_MAX) {
		rc = UNIXNU_FP_ERR_BUSY;
	} else {
		assigned_gen = ++reg->next_generation;
		assigned_handle = unixnu_fp_handle_make(assigned_gen, (uint32_t)free_idx);
		entry->generation = assigned_gen;
		entry->handle = assigned_handle;
		reg->slots[free_idx] = entry;
		__atomic_store_n(&reg->stats.total_record_bytes,
		    cur_rec_bytes + (uint64_t)rec_bytes, __ATOMIC_RELAXED);
		__atomic_store_n(&reg->stats.total_pages,
		    cur_pages + (uint64_t)entry->page_count, __ATOMIC_RELAXED);
		(void)__atomic_fetch_add(&reg->stats.reg_count, 1ULL, __ATOMIC_RELEASE);
		(void)__atomic_fetch_add(&reg->stats.reg_total, 1ULL, __ATOMIC_RELAXED);
	}
	unixnu_fp_reg_unlock(reg);

	if (rc != UNIXNU_FP_OK || idempotent_hit) {
		unixnu_fp_entry_destroy_unlocked(entry);
	}
	if (old_entry != NULL) {
		unixnu_fp_entry_release(old_entry);
	}
	if (rc == UNIXNU_FP_OK) {
		if (handle_out != NULL) {
			*handle_out = assigned_handle;
		}
		if (generation_out != NULL) {
			*generation_out = assigned_gen;
		}
	}
	return rc;
}

static inline int32_t
unixnu_fp_registry_register(UnixnuFpRegistry *reg, const UnixnuFpRegParams *params,
    uint64_t *generation_out)
{
	return unixnu_fp_registry_register_impl(reg, params, false, NULL, generation_out);
}

static inline int32_t
unixnu_fp_registry_register_req(UnixnuFpRegistry *reg, const struct unixnu_fp_reg_req *req,
    const UnixnuFpPageRecord *copied_records, uint64_t *handle_out)
{
	UnixnuFpRegParams rp;
	int32_t rc = unixnu_fp_reg_params_from_req(req, copied_records, &rp);
	if (rc != UNIXNU_FP_OK) {
		return rc;
	}
	rc = unixnu_fp_registry_register_impl(reg, &rp, true, handle_out, NULL);
	unixnu_fp_secure_zero(rp.work16, sizeof(rp.work16));
	return rc;
}

/*
 * Remove a specific slice by exact (fsid_val0, fsid_val1, fileid, slice_offset).
 */
static inline int32_t
unixnu_fp_registry_unregister(UnixnuFpRegistry *reg, const UnixnuFpSliceKey *key)
{
	if (reg == NULL || key == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	UnixnuFpEntry *removed = NULL;

	unixnu_fp_reg_lock(reg);
	uint32_t limit = reg->max_entries;
	if (limit > UNIXNU_FP_MAX_ENTRIES) {
		limit = UNIXNU_FP_MAX_ENTRIES;
	}
	for (uint32_t i = 0u; i < limit; i++) {
		UnixnuFpEntry *cur = reg->slots[i];
		if (cur != NULL && unixnu_fp_key_equal(&cur->key, key)) {
			removed = cur;
			reg->slots[i] = NULL;
			uint64_t cur_bytes = __atomic_load_n(&reg->stats.total_record_bytes,
			    __ATOMIC_RELAXED);
			uint64_t next_bytes = (cur_bytes >= (uint64_t)cur->records_bytes)
			    ? (cur_bytes - (uint64_t)cur->records_bytes) : 0ULL;
			uint64_t cur_pages = __atomic_load_n(&reg->stats.total_pages, __ATOMIC_RELAXED);
			uint64_t next_pages = (cur_pages >= (uint64_t)cur->page_count)
			    ? (cur_pages - (uint64_t)cur->page_count) : 0ULL;
			__atomic_store_n(&reg->stats.total_record_bytes, next_bytes, __ATOMIC_RELAXED);
			__atomic_store_n(&reg->stats.total_pages, next_pages, __ATOMIC_RELAXED);
			(void)__atomic_fetch_sub(&reg->stats.reg_count, 1ULL, __ATOMIC_RELEASE);
			(void)__atomic_fetch_add(&reg->stats.reg_removed, 1ULL, __ATOMIC_RELAXED);
			break;
		}
	}
	unixnu_fp_reg_unlock(reg);

	if (removed == NULL) {
		return UNIXNU_FP_ERR_NOT_FOUND;
	}
	unixnu_fp_entry_release(removed);
	return UNIXNU_FP_OK;
}

/*
 * Remove all slices belonging to a given inode (fsid_val0, fsid_val1, fileid).
 * Useful on vnode reclaim or app reinstall. Returns number of slices removed.
 */
static inline uint32_t
unixnu_fp_registry_unregister_inode(UnixnuFpRegistry *reg,
    int32_t fsid_val0, int32_t fsid_val1, uint64_t fileid)
{
	if (reg == NULL || fileid == 0ULL) {
		return 0u;
	}
	uint32_t total_removed = 0u;
	for (;;) {
		UnixnuFpEntry *removed = NULL;
		unixnu_fp_reg_lock(reg);
		uint32_t limit = reg->max_entries;
		if (limit > UNIXNU_FP_MAX_ENTRIES) {
			limit = UNIXNU_FP_MAX_ENTRIES;
		}
		for (uint32_t i = 0u; i < limit; i++) {
			UnixnuFpEntry *cur = reg->slots[i];
			if (cur != NULL &&
			    cur->key.fsid_val0 == fsid_val0 &&
			    cur->key.fsid_val1 == fsid_val1 &&
			    cur->key.fileid == fileid) {
				removed = cur;
				reg->slots[i] = NULL;
				uint64_t cur_bytes = __atomic_load_n(&reg->stats.total_record_bytes,
				    __ATOMIC_RELAXED);
				uint64_t next_bytes = (cur_bytes >= (uint64_t)cur->records_bytes)
				    ? (cur_bytes - (uint64_t)cur->records_bytes) : 0ULL;
				uint64_t cur_pages = __atomic_load_n(&reg->stats.total_pages,
				    __ATOMIC_RELAXED);
				uint64_t next_pages = (cur_pages >= (uint64_t)cur->page_count)
				    ? (cur_pages - (uint64_t)cur->page_count) : 0ULL;
				__atomic_store_n(&reg->stats.total_record_bytes,
				    next_bytes, __ATOMIC_RELAXED);
				__atomic_store_n(&reg->stats.total_pages,
				    next_pages, __ATOMIC_RELAXED);
				(void)__atomic_fetch_sub(&reg->stats.reg_count, 1ULL, __ATOMIC_RELEASE);
				(void)__atomic_fetch_add(&reg->stats.reg_removed, 1ULL, __ATOMIC_RELAXED);
				break;
			}
		}
		unixnu_fp_reg_unlock(reg);
		if (removed == NULL) {
			break;
		}
		unixnu_fp_entry_release(removed);
		total_removed++;
	}
	return total_removed;
}

/*
 * Unregister by UAPI struct unixnu_fp_unreg_req:
 *   - cpu_type == 0: remove all slices for (dev, ino)
 *   - cpu_type != 0: remove slice matching (dev, ino, cpu_type, cpu_subtype)
 */
static inline int32_t
unixnu_fp_registry_unregister_req(UnixnuFpRegistry *reg,
    const struct unixnu_fp_unreg_req *req, uint32_t *removed_out)
{
	if (removed_out != NULL) {
		*removed_out = 0u;
	}
	if (reg == NULL) {
		return UNIXNU_FP_ERR_INVAL;
	}
	int32_t vrc = unixnu_fp_validate_unreg_req(req);
	if (vrc != UNIXNU_FP_OK) {
		return vrc;
	}
	if (req->cpu_type == 0u) {
		uint32_t n = unixnu_fp_registry_unregister_inode(reg, (int32_t)req->dev, 0, req->ino);
		if (removed_out != NULL) {
			*removed_out = n;
		}
		return (n > 0u) ? UNIXNU_FP_OK : UNIXNU_FP_ERR_NOT_FOUND;
	}

	UnixnuFpEntry *removed = NULL;
	uint32_t masked_sub = req->cpu_subtype & UNIXNU_FP_SUBTYPE_MASK;

	unixnu_fp_reg_lock(reg);
	uint32_t limit = reg->max_entries;
	if (limit > UNIXNU_FP_MAX_ENTRIES) {
		limit = UNIXNU_FP_MAX_ENTRIES;
	}
	int32_t exact_idx = -1;
	int32_t masked_idx = -1;
	for (uint32_t i = 0u; i < limit; i++) {
		UnixnuFpEntry *cur = reg->slots[i];
		if (cur == NULL ||
		    cur->key.fsid_val0 != (int32_t)req->dev ||
		    cur->key.fsid_val1 != 0 ||
		    cur->key.fileid != req->ino ||
		    cur->cpu_type != req->cpu_type) {
			continue;
		}
		if (cur->cpu_subtype == req->cpu_subtype) {
			exact_idx = (int32_t)i;
			break;
		}
		if (masked_idx < 0 &&
		    (cur->cpu_subtype & UNIXNU_FP_SUBTYPE_MASK) == masked_sub) {
			masked_idx = (int32_t)i;
		}
	}
	int32_t idx = (exact_idx >= 0) ? exact_idx : masked_idx;
	if (idx >= 0) {
		removed = reg->slots[idx];
		reg->slots[idx] = NULL;
		uint64_t cur_bytes = __atomic_load_n(&reg->stats.total_record_bytes, __ATOMIC_RELAXED);
		uint64_t next_bytes = (cur_bytes >= (uint64_t)removed->records_bytes)
		    ? (cur_bytes - (uint64_t)removed->records_bytes) : 0ULL;
		uint64_t cur_pages = __atomic_load_n(&reg->stats.total_pages, __ATOMIC_RELAXED);
		uint64_t next_pages = (cur_pages >= (uint64_t)removed->page_count)
		    ? (cur_pages - (uint64_t)removed->page_count) : 0ULL;
		__atomic_store_n(&reg->stats.total_record_bytes, next_bytes, __ATOMIC_RELAXED);
		__atomic_store_n(&reg->stats.total_pages, next_pages, __ATOMIC_RELAXED);
		(void)__atomic_fetch_sub(&reg->stats.reg_count, 1ULL, __ATOMIC_RELEASE);
		(void)__atomic_fetch_add(&reg->stats.reg_removed, 1ULL, __ATOMIC_RELAXED);
	}
	unixnu_fp_reg_unlock(reg);

	if (removed == NULL) {
		return UNIXNU_FP_ERR_NOT_FOUND;
	}
	unixnu_fp_entry_release(removed);
	if (removed_out != NULL) {
		*removed_out = 1u;
	}
	return UNIXNU_FP_OK;
}

/*
 * Lookup opaque handle for XNU text_crypter_create() under caller's read lock.
 * Matches (fsid_val0, fsid_val1, fileid, cpu_type, cpu_subtype) + optional
 * file_size anti-inode-reuse check, with masked-subtype fallback.
 */
static inline uint64_t
unixnu_fp_lookup_handle_unlocked(UnixnuFpRegistry *reg,
    int32_t fsid_val0, int32_t fsid_val1, uint64_t fileid, uint64_t file_size,
    uint32_t cpu_type, uint32_t cpu_subtype)
{
	if (reg == NULL || fileid == 0ULL) {
		return 0ULL;
	}
	uint32_t limit = reg->max_entries;
	if (limit > UNIXNU_FP_MAX_ENTRIES) {
		limit = UNIXNU_FP_MAX_ENTRIES;
	}
	const UnixnuFpEntry *exact = NULL;
	const UnixnuFpEntry *masked = NULL;
	const UnixnuFpEntry *sole = NULL;
	uint32_t inode_matches = 0u;
	uint32_t masked_sub = cpu_subtype & UNIXNU_FP_SUBTYPE_MASK;

	for (uint32_t i = 0u; i < limit; i++) {
		const UnixnuFpEntry *cur = reg->slots[i];
		if (cur == NULL ||
		    cur->key.fsid_val0 != fsid_val0 ||
		    cur->key.fsid_val1 != fsid_val1 ||
		    cur->key.fileid != fileid) {
			continue;
		}
		if (file_size > 0ULL && cur->file_size > 0ULL && cur->file_size != file_size) {
			continue;
		}
		inode_matches++;
		sole = cur;
		if (cpu_type != 0u && cur->cpu_type == cpu_type) {
			if (cur->cpu_subtype == cpu_subtype) {
				exact = cur;
				break;
			}
			if (masked == NULL &&
			    (cur->cpu_subtype & UNIXNU_FP_SUBTYPE_MASK) == masked_sub) {
				masked = cur;
			}
		}
	}
	const UnixnuFpEntry *chosen = exact;
	if (chosen == NULL && masked != NULL) {
		chosen = masked;
	} else if (chosen == NULL && cpu_type == 0u && inode_matches == 1u) {
		chosen = sole;
	}
	if (chosen != NULL) {
		(void)__atomic_fetch_add(&reg->stats.hit_attach, 1ULL, __ATOMIC_RELAXED);
		return chosen->handle;
	}
	(void)__atomic_fetch_add(&reg->stats.miss_attach, 1ULL, __ATOMIC_RELAXED);
	return 0ULL;
}

static inline uint64_t
unixnu_fp_registry_lookup_handle(UnixnuFpRegistry *reg,
    int32_t fsid_val0, int32_t fsid_val1, uint64_t fileid, uint64_t file_size,
    uint32_t cpu_type, uint32_t cpu_subtype)
{
	if (reg == NULL || fileid == 0ULL) {
		return 0ULL;
	}
	unixnu_fp_reg_lock(reg);
	uint64_t h = unixnu_fp_lookup_handle_unlocked(
	    reg, fsid_val0, fsid_val1, fileid, file_size, cpu_type, cpu_subtype);
	unixnu_fp_reg_unlock(reg);
	return h;
}

/*
 * Lookup and retain an entry by exact (fsid_val0, fsid_val1, fileid, slice_offset).
 * Caller MUST call unixnu_fp_entry_release() on a non-NULL return.
 */
static inline UnixnuFpEntry *
unixnu_fp_registry_attach(UnixnuFpRegistry *reg, const UnixnuFpSliceKey *key)
{
	if (reg == NULL || key == NULL) {
		return NULL;
	}
	UnixnuFpEntry *found = NULL;

	unixnu_fp_reg_lock(reg);
	uint32_t limit = reg->max_entries;
	if (limit > UNIXNU_FP_MAX_ENTRIES) {
		limit = UNIXNU_FP_MAX_ENTRIES;
	}
	for (uint32_t i = 0u; i < limit; i++) {
		UnixnuFpEntry *cur = reg->slots[i];
		if (cur != NULL && unixnu_fp_key_equal(&cur->key, key)) {
			if (unixnu_fp_entry_retain(cur)) {
				found = cur;
			}
			break;
		}
	}
	unixnu_fp_reg_unlock(reg);

	if (found != NULL) {
		(void)__atomic_fetch_add(&reg->stats.hit_attach, 1ULL, __ATOMIC_RELAXED);
	} else {
		(void)__atomic_fetch_add(&reg->stats.miss_attach, 1ULL, __ATOMIC_RELAXED);
	}
	return found;
}

/*
 * Lookup and retain an entry by (fsid_val0, fsid_val1, fileid, cpu_type, cpu_subtype).
 */
static inline UnixnuFpEntry *
unixnu_fp_registry_attach_cpu(UnixnuFpRegistry *reg,
    int32_t fsid_val0, int32_t fsid_val1, uint64_t fileid,
    uint32_t cpu_type, uint32_t cpu_subtype)
{
	if (reg == NULL || fileid == 0ULL) {
		return NULL;
	}
	UnixnuFpEntry *found = NULL;

	unixnu_fp_reg_lock(reg);
	uint32_t limit = reg->max_entries;
	if (limit > UNIXNU_FP_MAX_ENTRIES) {
		limit = UNIXNU_FP_MAX_ENTRIES;
	}
	UnixnuFpEntry *cand_masked = NULL;
	UnixnuFpEntry *cand_sole = NULL;
	uint32_t inode_matches = 0u;
	uint32_t masked_sub = cpu_subtype & UNIXNU_FP_SUBTYPE_MASK;

	for (uint32_t i = 0u; i < limit; i++) {
		UnixnuFpEntry *cur = reg->slots[i];
		if (cur == NULL ||
		    cur->key.fsid_val0 != fsid_val0 ||
		    cur->key.fsid_val1 != fsid_val1 ||
		    cur->key.fileid != fileid) {
			continue;
		}
		inode_matches++;
		cand_sole = cur;
		if (cpu_type != 0u && cur->cpu_type == cpu_type) {
			if (cur->cpu_subtype == cpu_subtype) {
				found = cur;
				break;
			}
			if (cand_masked == NULL &&
			    (cur->cpu_subtype & UNIXNU_FP_SUBTYPE_MASK) == masked_sub) {
				cand_masked = cur;
			}
		}
	}
	if (found == NULL && cand_masked != NULL) {
		found = cand_masked;
	} else if (found == NULL && cpu_type == 0u && inode_matches == 1u) {
		found = cand_sole;
	}
	if (found != NULL && !unixnu_fp_entry_retain(found)) {
		found = NULL;
	}
	unixnu_fp_reg_unlock(reg);

	if (found != NULL) {
		(void)__atomic_fetch_add(&reg->stats.hit_attach, 1ULL, __ATOMIC_RELAXED);
	} else {
		(void)__atomic_fetch_add(&reg->stats.miss_attach, 1ULL, __ATOMIC_RELAXED);
	}
	return found;
}

/*
 * Lookup and retain the slice for (fsid_val0, fsid_val1, fileid) whose encrypted
 * file range [crypt_file_start, crypt_file_end) contains file_offset.
 */
static inline UnixnuFpEntry *
unixnu_fp_registry_attach_by_file_offset(UnixnuFpRegistry *reg,
    int32_t fsid_val0, int32_t fsid_val1, uint64_t fileid, uint64_t file_offset)
{
	if (reg == NULL || fileid == 0ULL) {
		return NULL;
	}
	UnixnuFpEntry *found = NULL;

	unixnu_fp_reg_lock(reg);
	uint32_t limit = reg->max_entries;
	if (limit > UNIXNU_FP_MAX_ENTRIES) {
		limit = UNIXNU_FP_MAX_ENTRIES;
	}
	for (uint32_t i = 0u; i < limit; i++) {
		UnixnuFpEntry *cur = reg->slots[i];
		if (cur != NULL &&
		    cur->key.fsid_val0 == fsid_val0 &&
		    cur->key.fsid_val1 == fsid_val1 &&
		    cur->key.fileid == fileid &&
		    file_offset >= cur->crypt_file_start &&
		    file_offset < cur->crypt_file_end) {
			if (unixnu_fp_entry_retain(cur)) {
				found = cur;
			}
			break;
		}
	}
	unixnu_fp_reg_unlock(reg);

	if (found != NULL) {
		(void)__atomic_fetch_add(&reg->stats.hit_attach, 1ULL, __ATOMIC_RELAXED);
	} else {
		(void)__atomic_fetch_add(&reg->stats.miss_attach, 1ULL, __ATOMIC_RELAXED);
	}
	return found;
}

/*
 * Flush all active entries from the registry (matches UNIXNU_FP_IOC_FLUSH_ALL).
 * Releases every entry outside the lock; any entry still retained by an active
 * caller remains valid until that caller drops its final reference.
 */
static inline uint32_t
unixnu_fp_registry_flush_all(UnixnuFpRegistry *reg)
{
	if (reg == NULL) {
		return 0u;
	}
	uint32_t flushed = 0u;
	for (;;) {
		UnixnuFpEntry *e = NULL;
		unixnu_fp_reg_lock(reg);
		uint32_t limit = reg->max_entries;
		if (limit > UNIXNU_FP_MAX_ENTRIES) {
			limit = UNIXNU_FP_MAX_ENTRIES;
		}
		for (uint32_t i = 0u; i < limit; i++) {
			if (reg->slots[i] != NULL) {
				e = reg->slots[i];
				reg->slots[i] = NULL;
				uint64_t cur_bytes = __atomic_load_n(&reg->stats.total_record_bytes,
				    __ATOMIC_RELAXED);
				uint64_t next_bytes = (cur_bytes >= (uint64_t)e->records_bytes)
				    ? (cur_bytes - (uint64_t)e->records_bytes) : 0ULL;
				uint64_t cur_pages = __atomic_load_n(&reg->stats.total_pages,
				    __ATOMIC_RELAXED);
				uint64_t next_pages = (cur_pages >= (uint64_t)e->page_count)
				    ? (cur_pages - (uint64_t)e->page_count) : 0ULL;
				__atomic_store_n(&reg->stats.total_record_bytes,
				    next_bytes, __ATOMIC_RELAXED);
				__atomic_store_n(&reg->stats.total_pages,
				    next_pages, __ATOMIC_RELAXED);
				(void)__atomic_fetch_sub(&reg->stats.reg_count, 1ULL, __ATOMIC_RELEASE);
				(void)__atomic_fetch_add(&reg->stats.reg_removed, 1ULL, __ATOMIC_RELAXED);
				break;
			}
		}
		unixnu_fp_reg_unlock(reg);
		if (e == NULL) {
			break;
		}
		unixnu_fp_entry_release(e);
		flushed++;
	}
	return flushed;
}

static inline void
unixnu_fp_registry_destroy(UnixnuFpRegistry *reg)
{
	(void)unixnu_fp_registry_flush_all(reg);
}

#ifdef __cplusplus
}
#endif

#endif /* _UNIXNU_FAIRPLAY_PAGER_CORE_H_ */
