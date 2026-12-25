// SPDX-License-Identifier: MIT
// Host ASan+UBSan unit tests for anisetted/fpdec.c + byte-exact parity with
// kernel-pager/FairPlayPagerCore.h.
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../anisetted/fpdec.h"
#define UNIXNU_FP_USERSPACE 1
#include "../kernel-pager/FairPlayPagerCore.h"

int main(void) {
    // 1. Credential parsing: raw 16-byte binary (model_key == cred ^ 0x30) & 32-hex ASCII
    uint8_t raw16[16];
    for (unsigned i = 0u; i < 16u; i++) raw16[i] = (uint8_t)(0x10u + i);

    rw_fpdec_cred_t cred_bin;
    memset(&cred_bin, 0, sizeof(cred_bin));
    assert(rw_fpdec_parse_cred(raw16, sizeof(raw16), &cred_bin) == RW_FPDEC_OK);
    assert(cred_bin.kind == RW_FPDEC_CRED_RAW16);
    for (unsigned i = 0u; i < 16u; i++) {
        assert(cred_bin.aes_key[i] == (uint8_t)(raw16[i] ^ 0x30u));
    }

    const char *hex32 = "101112131415161718191a1b1c1d1e1f\n";
    rw_fpdec_cred_t cred_hex;
    memset(&cred_hex, 0, sizeof(cred_hex));
    assert(rw_fpdec_parse_cred((const uint8_t *)hex32, strlen(hex32), &cred_hex) == RW_FPDEC_OK);
    assert(cred_hex.kind == RW_FPDEC_CRED_HEX32);
    assert(memcmp(cred_hex.aes_key, cred_bin.aes_key, 16u) == 0);

    // 2. Selector & safe relative path validation
    uint32_t uid = 0u, kid = 0u;
    assert(rw_fpdec_parse_selector_str("1234abcd:90ef5678", &uid, &kid));
    assert(uid == 0x1234abcdu && kid == 0x90ef5678u);
    assert(!rw_fpdec_parse_selector_str("bad-selector", &uid, &kid));
    assert(rw_fpdec_relpath_safe("Frameworks/Demo.framework/Demo"));
    assert(!rw_fpdec_relpath_safe("../escape"));
    assert(!rw_fpdec_relpath_safe("/abs/path"));

    // 3. Crypto primitive parity between fpdec.c and FairPlayPagerCore.h
    const uint8_t key[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    const uint8_t blk[16] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
    };
    uint8_t e1[16], e2[16];
    assert(rw_fpdec_aes128_ecb_encrypt(key, blk, e1) == 0);
    assert(unixnu_fp_aes128_ecb_encrypt(key, blk, e2) == UNIXNU_FP_OK);
    assert(memcmp(e1, e2, 16u) == 0);

    uint8_t h1_md5[16], h2_md5[16];
    rw_fpdec_md5((const uint8_t *)"fairplay-parity", 15u, h1_md5);
    unixnu_fp_md5((const uint8_t *)"fairplay-parity", 15u, h2_md5);
    assert(memcmp(h1_md5, h2_md5, 16u) == 0);

    uint8_t h1_sha1[20], h2_sha1[20];
    rw_fpdec_sha1((const uint8_t *)"fairplay-parity", 15u, h1_sha1);
    unixnu_fp_sha1((const uint8_t *)"fairplay-parity", 15u, h2_sha1);
    assert(memcmp(h1_sha1, h2_sha1, 20u) == 0);

    uint8_t h1_sha256[32], h2_sha256[32];
    rw_fpdec_sha256((const uint8_t *)"fairplay-parity", 15u, h1_sha256);
    unixnu_fp_sha256((const uint8_t *)"fairplay-parity", 15u, h2_sha256);
    assert(memcmp(h1_sha256, h2_sha256, 32u) == 0);

    // 4. Byte-exact per-page FairPlay key derivation parity (fpdec.c vs FairPlayPagerCore.h)
    const uint8_t work16[16] = {
        0xde,0xad,0xbe,0xef,0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98
    };
    const uint8_t wrapped16[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    const uint64_t page_off = 0x4000ULL + 7ULL * 4096ULL;

    uint8_t pk_user[16], pk_kern[16];
    uint8_t work_rk[UNIXNU_FP_AES128_RK_BYTES];
    unixnu_fp_aes128_expand_key(work16, work_rk);
    assert(rw_fpdec_derive_page_key(wrapped16, page_off, work16, pk_user) == 0);
    assert(unixnu_fp_derive_page_key_rk(wrapped16, page_off, work_rk, pk_kern) == UNIXNU_FP_OK);
    assert(memcmp(pk_user, pk_kern, 16u) == 0);

    // 5. TeamID & entitlement XML extraction
    assert(rw_fpdec_teamid_is_valid("AB12CD34EF"));
    assert(!rw_fpdec_teamid_is_valid("bad team!"));
    const char *ent_xml =
        "<?xml version=\"1.0\"?><plist><dict>"
        "<key>com.apple.developer.team-identifier</key><string>9Z8Y7X6W5V</string>"
        "</dict></plist>";
    char team[64];
    assert(rw_fpdec_extract_ent_teamid((const uint8_t *)ent_xml, strlen(ent_xml), team, sizeof(team)) == RW_FPDEC_OK);
    assert(strcmp(team, "9Z8Y7X6W5V") == 0);

    // 6. High-level credential import & count in an isolated temp directory
    char tmpl[] = "/tmp/unixnu_fpdec_test_XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    char saved[512];
    assert(fuxi_fpdec_count_creds(dir) == 0u);
    assert(fuxi_fpdec_import_cred_bytes(raw16, sizeof(raw16), dir, "1234abcd:90ef5678", saved, sizeof(saved)) == RW_FPDEC_OK);
    assert(fuxi_fpdec_count_creds(dir) == 1u);
    assert(unlink(saved) == 0);
    assert(rmdir(dir) == 0);

    // 7. Backend selection & AUTO -> OFFLINE fallback policy
    assert(rw_fpdec_resolve_backend(NULL) == RW_FPDEC_BACKEND_AUTO);
    assert(rw_fpdec_resolve_backend("") == RW_FPDEC_BACKEND_AUTO);
    assert(rw_fpdec_resolve_backend("auto") == RW_FPDEC_BACKEND_AUTO);
    assert(rw_fpdec_resolve_backend("AUTO") == RW_FPDEC_BACKEND_AUTO);
    assert(rw_fpdec_resolve_backend("offline") == RW_FPDEC_BACKEND_OFFLINE);
    assert(rw_fpdec_resolve_backend("OFFLINE") == RW_FPDEC_BACKEND_OFFLINE);
    assert(rw_fpdec_resolve_backend("kernel") == RW_FPDEC_BACKEND_KERNEL);
    assert(rw_fpdec_resolve_backend("KERNEL") == RW_FPDEC_BACKEND_KERNEL);
    assert(rw_fpdec_resolve_backend("unknown") == RW_FPDEC_BACKEND_AUTO);

    assert(rw_fpdec_should_fallback_offline(RW_FPDEC_BACKEND_AUTO, false, ENOENT, 0u));
    assert(rw_fpdec_should_fallback_offline(RW_FPDEC_BACKEND_AUTO, true, ENXIO, 0u));
    assert(rw_fpdec_should_fallback_offline(RW_FPDEC_BACKEND_AUTO, true, ENODEV, 0u));
    assert(rw_fpdec_should_fallback_offline(RW_FPDEC_BACKEND_AUTO, true, ENOTTY, 0u));
    assert(!rw_fpdec_should_fallback_offline(RW_FPDEC_BACKEND_AUTO, true, ENXIO, 1u));
    assert(!rw_fpdec_should_fallback_offline(RW_FPDEC_BACKEND_AUTO, true, ENOMEM, 0u));
    assert(!rw_fpdec_should_fallback_offline(RW_FPDEC_BACKEND_AUTO, true, E2BIG, 0u));
    assert(!rw_fpdec_should_fallback_offline(RW_FPDEC_BACKEND_KERNEL, false, ENOENT, 0u));
    assert(!rw_fpdec_should_fallback_offline(RW_FPDEC_BACKEND_KERNEL, true, ENXIO, 0u));
    assert(!rw_fpdec_should_fallback_offline(RW_FPDEC_BACKEND_OFFLINE, false, ENOENT, 0u));

    puts("PASS: test_fpdec_crypto");
    return 0;
}
