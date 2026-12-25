// SPDX-License-Identifier: MIT
// Host ASan+UBSan unit tests for kernel-pager/FairPlayPagerCore.h
// Covers pure-integer AES-128 ECB/CBC, MD5, SHA-1, SHA-256, per-page FairPlay
// decryption, snapshot/handle registry lifecycle, idempotent re-register,
// replace, unregister, flush, and error bounds.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UNIXNU_FP_USERSPACE 1
#include "../kernel-pager/FairPlayPagerCore.h"

static void aes128_cbc_encrypt_test(const uint8_t key[16], const uint8_t iv[16],
                                    const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t rk[UNIXNU_FP_AES128_RK_BYTES];
    unixnu_fp_aes128_expand_key(key, rk);
    uint8_t chain[16];
    memcpy(chain, iv, 16u);
    for (size_t off = 0u; off < len; off += 16u) {
        uint8_t blk[16];
        for (unsigned i = 0u; i < 16u; i++) {
            blk[i] = (uint8_t)(in[off + i] ^ chain[i]);
        }
        unixnu_fp_aes128_encrypt_block_rk(rk, blk, out + off);
        memcpy(chain, out + off, 16u);
    }
}

int main(void) {
    // 1. NIST FIPS-197 AES-128 ECB known-answer test vector
    const uint8_t aes_key[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    const uint8_t aes_pt[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    const uint8_t aes_ct_exp[16] = {
        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
    };
    uint8_t ct[16];
    assert(unixnu_fp_aes128_ecb_encrypt(aes_key, aes_pt, ct) == UNIXNU_FP_OK);
    assert(memcmp(ct, aes_ct_exp, 16u) == 0);

    // 2. RFC 1321 MD5 ("abc")
    uint8_t md5_out[16];
    const uint8_t md5_exp[16] = {
        0x90,0x01,0x50,0x98,0x3c,0xd2,0x4f,0xb0,0xd6,0x96,0x3f,0x7d,0x28,0xe1,0x7f,0x72
    };
    unixnu_fp_md5((const uint8_t *)"abc", 3u, md5_out);
    assert(memcmp(md5_out, md5_exp, 16u) == 0);

    // 3. RFC 3174 SHA-1 ("abc")
    uint8_t sha1_out[20];
    const uint8_t sha1_exp[20] = {
        0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,
        0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d
    };
    unixnu_fp_sha1((const uint8_t *)"abc", 3u, sha1_out);
    assert(memcmp(sha1_out, sha1_exp, 20u) == 0);

    // 4. FIPS 180-4 SHA-256 ("abc")
    uint8_t sha256_out[32];
    const uint8_t sha256_exp[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    unixnu_fp_sha256((const uint8_t *)"abc", 3u, sha256_out);
    assert(memcmp(sha256_out, sha256_exp, 32u) == 0);

    // 5. Full registry + lock-free snapshot page decrypt round-trip (2 pages, disjoint & in-place)
    UnixnuFpRegistry reg;
    assert(unixnu_fp_registry_init(&reg, NULL, NULL) == UNIXNU_FP_OK);

    const uint8_t work16[16] = {
        0x10,0x21,0x32,0x43,0x54,0x65,0x76,0x87,0x98,0xa9,0xba,0xcb,0xdc,0xed,0xfe,0x0f
    };
    UnixnuFpPageRecord recs[2];
    for (unsigned p = 0u; p < 2u; p++) {
        for (unsigned i = 0u; i < 16u; i++) {
            recs[p].wrapped16[i] = (uint8_t)(0x33u + p * 0x17u + i);
            recs[p].page_iv[i]   = (uint8_t)(0xa0u + p * 0x11u + i);
        }
    }

    struct unixnu_fp_reg_req req;
    memset(&req, 0, sizeof(req));
    req.magic = UNIXNU_FP_ABI_MAGIC;
    req.version = UNIXNU_FP_ABI_VERSION;
    req.flags = UNIXNU_FP_FLAG_NONE;
    req.dev = 0x01020304u;
    req.ino = 0x1122334455667788ULL;
    req.file_size = 65536ULL;
    req.slice_offset = 0ULL;
    req.cpu_type = UNIXNU_FP_CPU_TYPE_ARM64;
    req.cpu_subtype = 2u;
    req.cryptoff = 16384u;
    req.cryptsize = 2u * UNIXNU_FP_PAGE_SIZE;
    req.page_count = 2u;
    memcpy(req.work16, work16, 16u);
    req.records_user_addr = 0x1000ULL;
    req.records_bytes = 2ULL * UNIXNU_FP_RECORD_BYTES;

    assert(unixnu_fp_validate_reg_req(&req) == UNIXNU_FP_OK);
    uint64_t handle1 = 0ULL;
    assert(unixnu_fp_registry_register_req(&reg, &req, recs, &handle1) == UNIXNU_FP_OK);
    assert(handle1 != 0ULL);

    // Idempotent re-registration preserves exact handle and bumps idempotent_hits
    uint64_t handle2 = 0ULL;
    assert(unixnu_fp_registry_register_req(&reg, &req, recs, &handle2) == UNIXNU_FP_OK);
    assert(handle2 == handle1);

    // Lookup handle via vnode identity
    uint64_t looked = unixnu_fp_lookup_handle_unlocked(
        &reg, (int32_t)req.dev, 0, req.ino, req.file_size, req.cpu_type, req.cpu_subtype);
    assert(looked == handle1);

    // Build expected plaintext & ciphertext for page 1 (offset 16384 + 4096 = 20480)
    const uint64_t page_off = 16384ULL + UNIXNU_FP_PAGE_SIZE;
    uint8_t work_rk[UNIXNU_FP_AES128_RK_BYTES];
    unixnu_fp_aes128_expand_key(work16, work_rk);
    uint8_t page_key[16];
    assert(unixnu_fp_derive_page_key_rk(recs[1].wrapped16, page_off, work_rk, page_key) == UNIXNU_FP_OK);

    uint8_t plain[UNIXNU_FP_PAGE_SIZE];
    uint8_t cipher[UNIXNU_FP_PAGE_SIZE];
    uint8_t dec_out[UNIXNU_FP_PAGE_SIZE];
    for (size_t i = 0u; i < UNIXNU_FP_PAGE_SIZE; i++) {
        plain[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
    }
    aes128_cbc_encrypt_test(page_key, recs[1].page_iv, plain, cipher, sizeof(plain));

    // Unencrypted offset before cryptoff returns UNIXNU_FP_ERR_UNENCRYPTED
    UnixnuFpPageSnapshot snap;
    assert(unixnu_fp_snapshot_page_unlocked(&reg, handle1, 4096ULL, &snap) == UNIXNU_FP_ERR_UNENCRYPTED);

    // Snapshot & lock-free decrypt (disjoint buffers)
    assert(unixnu_fp_snapshot_page_unlocked(&reg, handle1, page_off, &snap) == UNIXNU_FP_OK);
    assert(unixnu_fp_decrypt_page_with_snap_and_wipe(&snap, cipher, dec_out, &reg.stats) == UNIXNU_FP_OK);
    assert(memcmp(dec_out, plain, sizeof(plain)) == 0);

    // In-place decrypt (src == dst)
    memcpy(dec_out, cipher, sizeof(cipher));
    assert(unixnu_fp_snapshot_page_unlocked(&reg, handle1, page_off, &snap) == UNIXNU_FP_OK);
    assert(unixnu_fp_decrypt_page_with_snap_and_wipe(&snap, dec_out, dec_out, &reg.stats) == UNIXNU_FP_OK);
    assert(memcmp(dec_out, plain, sizeof(plain)) == 0);

    // Conflict rejection without REPLACE, acceptance with REPLACE
    req.work16[0] ^= 0xffu;
    assert(unixnu_fp_registry_register_req(&reg, &req, recs, NULL) == UNIXNU_FP_ERR_EXISTS);
    req.flags = UNIXNU_FP_FLAG_REPLACE;
    uint64_t handle3 = 0ULL;
    assert(unixnu_fp_registry_register_req(&reg, &req, recs, &handle3) == UNIXNU_FP_OK);
    assert(handle3 != handle1);
    assert(unixnu_fp_snapshot_page_unlocked(&reg, handle1, page_off, &snap) == UNIXNU_FP_ERR_STALE);

    // Export UAPI stats
    struct unixnu_fp_stats st;
    unixnu_fp_export_uapi_stats(&reg, &st);
    assert(st.magic == UNIXNU_FP_ABI_MAGIC);
    assert(st.reg_count == 1u);
    assert(st.pages_decrypted == 2ULL);
    assert(st.idempotent_hits == 1ULL);

    // Unregister & flush
    struct unixnu_fp_unreg_req ureq;
    memset(&ureq, 0, sizeof(ureq));
    ureq.magic = UNIXNU_FP_ABI_MAGIC;
    ureq.version = UNIXNU_FP_ABI_VERSION;
    ureq.dev = req.dev;
    ureq.ino = req.ino;
    assert(unixnu_fp_registry_unregister_req(&reg, &ureq, NULL) == UNIXNU_FP_OK);
    assert(unixnu_fp_snapshot_page_unlocked(&reg, handle3, page_off, &snap) == UNIXNU_FP_ERR_STALE);
    unixnu_fp_registry_destroy(&reg);

    puts("PASS: test_fairplay_pager");
    return 0;
}
