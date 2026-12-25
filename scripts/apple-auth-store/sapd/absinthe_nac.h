#ifndef FUXI_ABSINTHE_NAC_H
#define FUXI_ABSINTHE_NAC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Platform-neutral Absinthe/NAC signing engine backed by Unicorn x86-64 and
 * Apple's official OS X 10.9 AOSKit x86-64 Mach-O slice (software whitebox NAC).
 *
 * Design goal:
 *   1. Embedded directly inside on-device iOS arm64 package/fuxi-sapd.mm
 *      (binding fuxi_uc_api_t to statically linked dual-arch libunicorn_all.a)
 *      with zero Objective-C or platform dependencies in this layer.
 *   2. Host-testable with pure C11 (and reusable with dynamic unicorn libraries).
 */

/* Expected SHA-256 of the x86-64 Mach-O slice extracted from Apple's official
 * OSXUpd10.9.pkg -> System/Library/PrivateFrameworks/AOSKit.framework/Versions/A/AOSKit */
#define FUXI_NAC_AOSKIT_SHA256 \
    "86c2474b9fedd54e5624afb5907d5cae3b2b51c2cd012eeed1503eac30788a94"

/* Live Apple iCloud Absinthe/NAC endpoints from setup.icloud.com/configurations/init */
#define FUXI_NAC_DEFAULT_CERT_URL \
    "https://setup.icloud.com/setup/qualify/cert?ver=P3.13.0"
#define FUXI_NAC_DEFAULT_SESSION_URL \
    "https://setup.icloud.com/setup/qualify/session"

/* Unicorn 2.x ABI constants: when building against static Unicorn headers
 * (e.g. fuxi-sapd on iOS arm64), bind directly to the compiled Unicorn enums
 * so there is zero risk of constant drift across Unicorn 2.1.x releases. */
#ifdef FUXI_NAC_USE_UNICORN_HEADERS
#include <unicorn/unicorn.h>
#include <unicorn/x86.h>

#define FUXI_UC_ARCH_X86         ((int)UC_ARCH_X86)
#define FUXI_UC_MODE_64          ((int)UC_MODE_64)
#define FUXI_UC_PROT_READ        ((uint32_t)UC_PROT_READ)
#define FUXI_UC_PROT_WRITE       ((uint32_t)UC_PROT_WRITE)
#define FUXI_UC_PROT_EXEC        ((uint32_t)UC_PROT_EXEC)
#define FUXI_UC_PROT_ALL         ((uint32_t)UC_PROT_ALL)
#define FUXI_UC_HOOK_CODE        ((int)UC_HOOK_CODE)
#define FUXI_UC_HOOK_MEM_UNMAPPED ((int)UC_HOOK_MEM_UNMAPPED)
#define FUXI_UC_ERR_OK           ((int)UC_ERR_OK)

#define FUXI_UC_X86_REG_RAX      ((int)UC_X86_REG_RAX)
#define FUXI_UC_X86_REG_RBP      ((int)UC_X86_REG_RBP)
#define FUXI_UC_X86_REG_RBX      ((int)UC_X86_REG_RBX)
#define FUXI_UC_X86_REG_RCX      ((int)UC_X86_REG_RCX)
#define FUXI_UC_X86_REG_RDI      ((int)UC_X86_REG_RDI)
#define FUXI_UC_X86_REG_RDX      ((int)UC_X86_REG_RDX)
#define FUXI_UC_X86_REG_RIP      ((int)UC_X86_REG_RIP)
#define FUXI_UC_X86_REG_RSI      ((int)UC_X86_REG_RSI)
#define FUXI_UC_X86_REG_RSP      ((int)UC_X86_REG_RSP)
#define FUXI_UC_X86_REG_R8       ((int)UC_X86_REG_R8)
#define FUXI_UC_X86_REG_R9       ((int)UC_X86_REG_R9)
#define FUXI_UC_X86_REG_FS_BASE  ((int)UC_X86_REG_FS_BASE)
#define FUXI_UC_X86_REG_GS_BASE  ((int)UC_X86_REG_GS_BASE)
#else
#define FUXI_UC_ARCH_X86         4
#define FUXI_UC_MODE_64          8
#define FUXI_UC_PROT_READ        1
#define FUXI_UC_PROT_WRITE       2
#define FUXI_UC_PROT_EXEC        4
#define FUXI_UC_PROT_ALL         7
#define FUXI_UC_HOOK_CODE        4
#define FUXI_UC_HOOK_MEM_UNMAPPED 112
#define FUXI_UC_ERR_OK           0

#define FUXI_UC_X86_REG_RAX      35
#define FUXI_UC_X86_REG_RBP      36
#define FUXI_UC_X86_REG_RBX      37
#define FUXI_UC_X86_REG_RCX      38
#define FUXI_UC_X86_REG_RDI      39
#define FUXI_UC_X86_REG_RDX      40
#define FUXI_UC_X86_REG_RIP      41
#define FUXI_UC_X86_REG_RSI      43
#define FUXI_UC_X86_REG_RSP      44
#define FUXI_UC_X86_REG_R8       106
#define FUXI_UC_X86_REG_R9       107
#define FUXI_UC_X86_REG_FS_BASE  250
#define FUXI_UC_X86_REG_GS_BASE  251
#endif

typedef struct uc_struct fuxi_uc_engine;
typedef size_t fuxi_uc_hook;
typedef int fuxi_uc_err;

/* Dynamic/static Unicorn vtable so the same engine works with Windows unicorn.dll
 * and with iOS/macOS/Linux static libunicorn.a. */
typedef struct fuxi_uc_api {
    fuxi_uc_err (*open)(int arch, int mode, fuxi_uc_engine **uc);
    fuxi_uc_err (*close)(fuxi_uc_engine *uc);
    fuxi_uc_err (*mem_map)(fuxi_uc_engine *uc, uint64_t address, uint64_t size, uint32_t perms);
    fuxi_uc_err (*mem_write)(fuxi_uc_engine *uc, uint64_t address, const void *bytes, uint64_t size);
    fuxi_uc_err (*mem_read)(fuxi_uc_engine *uc, uint64_t address, void *bytes, uint64_t size);
    fuxi_uc_err (*reg_write)(fuxi_uc_engine *uc, int regid, const void *value);
    fuxi_uc_err (*reg_read)(fuxi_uc_engine *uc, int regid, void *value);
    fuxi_uc_err (*emu_start)(fuxi_uc_engine *uc, uint64_t begin, uint64_t until,
                             uint64_t timeout, size_t count);
    fuxi_uc_err (*emu_stop)(fuxi_uc_engine *uc);
    fuxi_uc_err (*hook_add)(fuxi_uc_engine *uc, fuxi_uc_hook *hh, int type, void *callback,
                            void *user_data, uint64_t begin, uint64_t end, ...);
    const char *(*strerror)(fuxi_uc_err code);
} fuxi_uc_api_t;

/* Platform callbacks (no OS headers needed inside fuxi-absinthe-nac.c). */
typedef struct fuxi_nac_platform {
    void *user_ctx;
    int (*fill_random)(void *user_ctx, uint8_t *buf, size_t len);
    uint64_t (*now_unix_usec)(void *user_ctx);
    void (*log_msg)(void *user_ctx, const char *msg);
} fuxi_nac_platform_t;

/* Virtual Mac hardware identity supplied to AOSKit IOKit/sysctl/DiskArb queries. */
typedef struct fuxi_nac_identity {
    char serial_number[32];
    char mlb[32];             /* IODeviceTree:/options 4D1EDE05-...:MLB (17-char ASCII) */
    char platform_uuid[64];
    char board_id[64];
    char product_name[64];
    char os_version[32];
    char os_release[32];
    uint32_t os_revision;
    uint8_t mac_address[6];
    uint8_t efi_rom[6];
    uint8_t volume_uuid[16];
    uint8_t iopower_gq[17];   /* IOPower:/ Gq3489ugfi */
    uint8_t iopower_fyp[17];  /* IOPower:/ Fyp98tpgj */
    uint8_t iopower_kbj[17];  /* IOPower:/ kbjfrfpoJU */
    uint8_t iopower_oyc[17];  /* IOPower:/ oycqAZloTNDm */
    uint8_t iopower_abk[17];  /* IOPower:/ abKPld1EcMni */
    uint32_t flags;           /* bit 0: omit fake IOPower SMC keys */
} fuxi_nac_identity_t;

#define FUXI_NAC_FLAG_NO_SMC 1U

typedef struct fuxi_nac_engine fuxi_nac_engine_t;

void fuxi_nac_identity_default(fuxi_nac_identity_t *id);

int fuxi_nac_engine_create(const fuxi_uc_api_t *uc_api,
                           const fuxi_nac_platform_t *plat,
                           const uint8_t *aoskit_buf,
                           size_t aoskit_len,
                           const fuxi_nac_identity_t *id,
                           fuxi_nac_engine_t **out_engine);

void fuxi_nac_engine_destroy(fuxi_nac_engine_t *eng);

/* NACInit(cert, certLen, &ctx, &sessionInfoReq, &sessionInfoReqLen)
 * On success returns 0 and allocates *out_req (caller frees via fuxi_nac_free_buf). */
int fuxi_nac_init(fuxi_nac_engine_t *eng,
                  const uint8_t *cert,
                  size_t cert_len,
                  uint64_t *out_ctx,
                  uint8_t **out_req,
                  size_t *out_req_len);

/* NACKeyEstablishment(ctx, sessionInfo, sessionInfoLen) */
int fuxi_nac_key_establishment(fuxi_nac_engine_t *eng,
                               uint64_t ctx,
                               const uint8_t *session_info,
                               size_t session_info_len);

/* NACSign(ctx, data, dataLen, &sig, &sigLen)
 * On success returns 0 and allocates *out_sig (caller frees via fuxi_nac_free_buf). */
int fuxi_nac_sign(fuxi_nac_engine_t *eng,
                  uint64_t ctx,
                  const uint8_t *data,
                  size_t data_len,
                  uint8_t **out_sig,
                  size_t *out_sig_len);

/* NACDispose(ctx) */
int fuxi_nac_dispose(fuxi_nac_engine_t *eng, uint64_t ctx);

void fuxi_nac_free_buf(uint8_t *buf);

/* Guest heap diagnostics for telemetry/tests */
void fuxi_nac_heap_stats(const fuxi_nac_engine_t *eng,
                         size_t *out_used_bytes,
                         size_t *out_active_allocs);

#ifdef __cplusplus
}
#endif

#endif /* FUXI_ABSINTHE_NAC_H */
