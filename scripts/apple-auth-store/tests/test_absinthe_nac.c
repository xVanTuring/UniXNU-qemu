// SPDX-License-Identifier: MIT
// Host ASan+UBSan unit test for sapd/absinthe_nac.c (on-device NAC engine).
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../sapd/absinthe_nac.h"

struct uc_struct {
    int open_count;
};

static int g_open_calls = 0;
static int g_close_calls = 0;

static fuxi_uc_err mock_open(int arch, int mode, fuxi_uc_engine **uc) {
    assert(arch == FUXI_UC_ARCH_X86);
    assert(mode == FUXI_UC_MODE_64);
    g_open_calls++;
    *uc = (fuxi_uc_engine *)calloc(1, sizeof(struct uc_struct));
    return (*uc != NULL) ? FUXI_UC_ERR_OK : -1;
}
static fuxi_uc_err mock_close(fuxi_uc_engine *uc) {
    g_close_calls++;
    free(uc);
    return FUXI_UC_ERR_OK;
}
static fuxi_uc_err mock_mem_map(fuxi_uc_engine *uc, uint64_t a, uint64_t sz, uint32_t p) {
    (void)uc; (void)a; (void)sz; (void)p;
    return FUXI_UC_ERR_OK;
}
static fuxi_uc_err mock_mem_write(fuxi_uc_engine *uc, uint64_t a, const void *b, uint64_t sz) {
    (void)uc; (void)a; (void)b; (void)sz;
    return FUXI_UC_ERR_OK;
}
static fuxi_uc_err mock_mem_read(fuxi_uc_engine *uc, uint64_t a, void *b, uint64_t sz) {
    (void)uc; (void)a;
    if (b && sz) memset(b, 0, (size_t)sz);
    return FUXI_UC_ERR_OK;
}
static fuxi_uc_err mock_reg_write(fuxi_uc_engine *uc, int r, const void *v) {
    (void)uc; (void)r; (void)v;
    return FUXI_UC_ERR_OK;
}
static fuxi_uc_err mock_reg_read(fuxi_uc_engine *uc, int r, void *v) {
    (void)uc; (void)r;
    if (v) memset(v, 0, sizeof(uint64_t));
    return FUXI_UC_ERR_OK;
}
static fuxi_uc_err mock_emu_start(fuxi_uc_engine *uc, uint64_t b, uint64_t u, uint64_t t, size_t c) {
    (void)uc; (void)b; (void)u; (void)t; (void)c;
    return FUXI_UC_ERR_OK;
}
static fuxi_uc_err mock_emu_stop(fuxi_uc_engine *uc) {
    (void)uc;
    return FUXI_UC_ERR_OK;
}
static fuxi_uc_err mock_hook_add(fuxi_uc_engine *uc, fuxi_uc_hook *hh, int t, void *cb,
                                 void *ud, uint64_t b, uint64_t e, ...) {
    (void)uc; (void)t; (void)cb; (void)ud; (void)b; (void)e;
    if (hh) *hh = 1;
    return FUXI_UC_ERR_OK;
}
static const char *mock_strerror(fuxi_uc_err code) {
    return (code == FUXI_UC_ERR_OK) ? "OK" : "ERR";
}

static int mock_random(void *ctx, uint8_t *buf, size_t len) {
    (void)ctx;
    for (size_t i = 0; i < len; ++i) buf[i] = (uint8_t)(0x5au ^ i);
    return 0;
}
static uint64_t mock_now(void *ctx) {
    (void)ctx;
    return 1700000000000000ULL;
}
static void mock_log(void *ctx, const char *msg) {
    (void)ctx; (void)msg;
}

int main(void) {
    assert(strlen(FUXI_NAC_AOSKIT_SHA256) == 64u);
    fuxi_nac_identity_t id;
    memset(&id, 0, sizeof(id));
    fuxi_nac_identity_default(&id);
    assert(strlen(id.serial_number) >= 8u);
    assert(strlen(id.mlb) >= 12u);
    assert(strlen(id.product_name) > 0u);
    assert(strlen(id.board_id) > 0u);
    assert(strlen(id.os_version) > 0u);
    assert(strlen(id.platform_uuid) == 36u);
    assert((id.flags & FUXI_NAC_FLAG_NO_SMC) == 0u);

    fuxi_uc_api_t uc_api = {
        mock_open, mock_close, mock_mem_map, mock_mem_write, mock_mem_read,
        mock_reg_write, mock_reg_read, mock_emu_start, mock_emu_stop,
        mock_hook_add, mock_strerror,
    };
    fuxi_nac_platform_t plat = { NULL, mock_random, mock_now, mock_log };

    fuxi_nac_engine_t *eng = NULL;
    assert(fuxi_nac_engine_create(NULL, &plat, (const uint8_t *)"x", 1, &id, &eng) != 0);
    assert(eng == NULL);
    assert(fuxi_nac_engine_create(&uc_api, &plat, (const uint8_t *)"not-a-macho", 11, &id, &eng) != 0);
    assert(eng == NULL);

    uint8_t bad_macho[64];
    memset(bad_macho, 0, sizeof(bad_macho));
    bad_macho[0] = 0xcf; bad_macho[1] = 0xfa; bad_macho[2] = 0xed; bad_macho[3] = 0xfe;
    assert(fuxi_nac_engine_create(&uc_api, &plat, bad_macho, sizeof(bad_macho), &id, &eng) != 0);
    assert(eng == NULL);
    assert(g_open_calls == g_close_calls);

    uint64_t ctx = 0;
    uint8_t *buf = NULL;
    size_t blen = 0;
    assert(fuxi_nac_init(NULL, (const uint8_t *)"c", 1, &ctx, &buf, &blen) != 0);
    assert(fuxi_nac_key_establishment(NULL, 1, (const uint8_t *)"s", 1) != 0);
    assert(fuxi_nac_sign(NULL, 1, (const uint8_t *)"d", 1, &buf, &blen) != 0);
    assert(fuxi_nac_dispose(NULL, 0) == 0);
    fuxi_nac_free_buf(NULL);
    size_t used = 99, allocs = 99;
    fuxi_nac_heap_stats(NULL, &used, &allocs);
    assert(used == 0u && allocs == 0u);

    puts("PASS: test_absinthe_nac");
    return 0;
}
