// SPDX-License-Identifier: MIT
// Host ASan+UBSan unit tests for anisetted/anisetted_http.h
// Covers HTTP parsing, Content-Length, DSID, provisioning sessions, backoff,
// chunked decoding, DNS name skip, Anisette URL/JSON/auth-native-mode, and
// kqueue FairPlay watcher debounce/selector/req/bundle-path validation.
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../anisetted/anisetted_http.h"

int main(void) {
    // 1. Header boundary search
    size_t hdr_end = 0;
    const char *req1 = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    assert(fuxi_ani_find_hdr_end(req1, strlen(req1), &hdr_end));
    assert(hdr_end == strlen(req1));
    size_t dummy = 0;
    assert(!fuxi_ani_find_hdr_end("GET / HTTP/1.1\r\n", 16, &dummy));

    // 2. Content-Length parsing and smuggling/overflow rejection
    size_t cl = 999;
    int err = 0;
    assert(fuxi_ani_parse_content_length(req1, hdr_end, &cl, &err));
    assert(cl == 0u && err == 200);

    const char *req2 = "POST /store/start HTTP/1.1\r\nContent-Length: 128\r\n\r\n";
    assert(fuxi_ani_find_hdr_end(req2, strlen(req2), &hdr_end));
    assert(fuxi_ani_parse_content_length(req2, hdr_end, &cl, &err));
    assert(cl == 128u && err == 200);

    const char *req_dup = "POST /store/start HTTP/1.1\r\nContent-Length: 10\r\ncontent-length: 10\r\n\r\n";
    assert(fuxi_ani_find_hdr_end(req_dup, strlen(req_dup), &hdr_end));
    assert(!fuxi_ani_parse_content_length(req_dup, hdr_end, &cl, &err));
    assert(err == 400);

    const char *req_med = "POST /mescal-sign HTTP/1.1\r\nContent-Length: 65536\r\n\r\n";
    assert(fuxi_ani_find_hdr_end(req_med, strlen(req_med), &hdr_end));
    assert(fuxi_ani_parse_content_length(req_med, hdr_end, &cl, &err));
    assert(cl == 65536u && err == 200);

    const char *req_big = "POST /store/start HTTP/1.1\r\nContent-Length: 300000\r\n\r\n";
    assert(fuxi_ani_find_hdr_end(req_big, strlen(req_big), &hdr_end));
    assert(!fuxi_ani_parse_content_length(req_big, hdr_end, &cl, &err));
    assert(err == 413);

    const char *req_te = "POST /store/start HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert(fuxi_ani_find_hdr_end(req_te, strlen(req_te), &hdr_end));
    assert(!fuxi_ani_parse_content_length(req_te, hdr_end, &cl, &err));
    assert(err == 400);

    // 3. Positive DSID / u32 / hw hex validation
    uint64_t dsid = 0;
    assert(fuxi_ani_parse_positive_dsid("1234567890", 10, &dsid) && dsid == 1234567890ULL);
    assert(!fuxi_ani_parse_positive_dsid("0", 1, &dsid));
    assert(!fuxi_ani_parse_positive_dsid("18446744073709551615", 20, &dsid));
    assert(!fuxi_ani_parse_positive_dsid("18446744073709551614", 20, &dsid));
    assert(!fuxi_ani_parse_positive_dsid("12a", 3, &dsid));

    uint32_t sid = 0;
    assert(fuxi_ani_parse_u32_nonzero("42", 2, &sid) && sid == 42u);
    assert(!fuxi_ani_parse_u32_nonzero("0", 1, &sid));
    assert(!fuxi_ani_parse_u32_nonzero("4294967296", 10, &sid));

    assert(fuxi_ani_is_valid_hw_hex("0123456789ab", 12));
    assert(fuxi_ani_is_valid_hw_hex("0123456789abcdef0123456789ABCDEF01234567", 40));
    assert(!fuxi_ani_is_valid_hw_hex("0123456789ag", 12));
    assert(!fuxi_ani_is_valid_hw_hex("012345", 6));

    // 4. Provisioning session table expiry and lookup
    fuxi_prov_slot_meta_t slots[FUXI_ANI_MAX_PROV_SESSIONS];
    memset(slots, 0, sizeof(slots));
    size_t s0 = fuxi_prov_pick_slot(slots, FUXI_ANI_MAX_PROV_SESSIONS, 1000);
    assert(s0 == 0u);
    slots[s0].active = true;
    slots[s0].session_id = 7u;
    slots[s0].dsid = 9999ULL;
    slots[s0].created_at = 1000;
    slots[s0].is_store_amd = false;
    assert(fuxi_prov_find_slot(slots, FUXI_ANI_MAX_PROV_SESSIONS, 7u, 9999ULL, false, 1050) == 0);
    assert(fuxi_prov_find_slot(slots, FUXI_ANI_MAX_PROV_SESSIONS, 7u, 9999ULL, true, 1050) == -1);
    assert(fuxi_prov_find_slot(slots, FUXI_ANI_MAX_PROV_SESSIONS, 7u, 9999ULL, false, 1200) == -1);

    // 5. Backoff progression
    fuxi_ani_backoff_t b = {0u, 0LL};
    assert(!fuxi_ani_backoff_is_open(&b, 1000));
    assert(fuxi_ani_backoff_on_failure(&b, 1000, 2000, 30000) == 2000);
    assert(fuxi_ani_backoff_is_open(&b, 2999));
    assert(!fuxi_ani_backoff_is_open(&b, 3000));
    assert(fuxi_ani_backoff_on_failure(&b, 3000, 2000, 30000) == 4000);
    fuxi_ani_backoff_on_success(&b);
    assert(!fuxi_ani_backoff_is_open(&b, 3001));

    // 6. Endpoint matching, HTTP status line, chunked decoding, DNS name skip
    assert(fuxi_ani_path_is_endpoint("/store", "/store"));
    assert(fuxi_ani_path_is_endpoint("/store?reprovision=1", "/store"));
    assert(!fuxi_ani_path_is_endpoint("/store/start", "/store"));
    assert(fuxi_ani_path_is_endpoint("/v1/fairplay/decrypt", "/v1/fairplay/decrypt"));

    long code = 0;
    assert(fuxi_ani_parse_http_status_line("HTTP/1.1 200 OK\r\n", 17, &code) && code == 200);
    assert(fuxi_ani_parse_http_status_line("HTTP/1.0 503 Service Unavailable", 32, &code) && code == 503);
    assert(!fuxi_ani_parse_http_status_line("HTTP/2 200 OK", 13, &code));
    assert(!fuxi_ani_parse_http_status_line("HTTP/1.1 999 Bad", 16, &code));

    const char *chunked = "5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    uint8_t out_buf[32];
    size_t out_len = 0;
    assert(fuxi_ani_decode_chunked_bounds((const uint8_t *)chunked, strlen(chunked),
                                          out_buf, sizeof(out_buf), &out_len));
    assert(out_len == 11u && memcmp(out_buf, "hello world", 11u) == 0);
    assert(!fuxi_ani_decode_chunked_bounds((const uint8_t *)"5\r\nabc", 6,
                                           out_buf, sizeof(out_buf), &out_len));

    const uint8_t dns_labels[] = {3, 'g', 's', 'a', 5, 'a', 'p', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0xaa};
    size_t next_off = 0;
    assert(fuxi_ani_skip_dns_name(dns_labels, sizeof(dns_labels), 0u, &next_off) && next_off == 15u);
    const uint8_t dns_ptr[] = {0xc0, 0x0c, 0x00};
    assert(fuxi_ani_skip_dns_name(dns_ptr, sizeof(dns_ptr), 0u, &next_off) && next_off == 2u);
    const uint8_t dns_trunc[] = {5, 'a', 'b'};
    assert(!fuxi_ani_skip_dns_name(dns_trunc, sizeof(dns_trunc), 0u, &next_off));

    // 7. Anisette URL sanitize, endpoint parse, JSON body check, auth native mode
    char url_out[128];
    assert(rw_anisette_sanitize_url("  http://127.0.0.1:6969/ \n", url_out, sizeof(url_out)));
    assert(strcmp(url_out, "http://127.0.0.1:6969/") == 0);
    assert(rw_anisette_is_loopback_url(url_out));
    assert(!rw_anisette_sanitize_url("off\n", url_out, sizeof(url_out)));
    assert(!rw_anisette_sanitize_url("ftp://127.0.0.1:6969/", url_out, sizeof(url_out)));

    char host[64], path[64];
    uint16_t port = 0;
    assert(rw_anisette_parse_http_endpoint("http://127.0.0.1:6969/store", host, sizeof(host), &port, path, sizeof(path)));
    assert(strcmp(host, "127.0.0.1") == 0 && port == 6969u && strcmp(path, "/store") == 0);
    assert(!rw_anisette_parse_http_endpoint("https://127.0.0.1:6969/", host, sizeof(host), &port, path, sizeof(path)));

    const char *ani_json = "{\"X-Apple-I-MD-M\":\"AAAA\",\"X-Apple-I-MD\":\"BBBB\",\"X-Apple-I-MD-LU\":\"CCCC\",\"X-Apple-I-MD-RINFO\":\"50660608\"}";
    bool hm = false, ho = false, hl = false;
    uint64_t rinfo = 0;
    assert(rw_anisette_check_json_body(ani_json, strlen(ani_json), &hm, &ho, &hl, &rinfo));
    assert(hm && ho && hl && rinfo == 50660608ULL);

    assert(rw_auth_native_parse_mode("fast\n", 5) == RW_AUTH_NATIVE_FAST);
    assert(rw_auth_native_parse_mode("itunes-ua", 9) == RW_AUTH_NATIVE_ITUNES_UA);
    assert(rw_auth_native_parse_mode("bogus", 5) == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_FAST, "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_FAST);
    assert(rw_auth_native_should_rewrite(false, true, RW_AUTH_NATIVE_FAST, "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_OFF);

    // 8. kqueue FairPlay watcher pure-C debounce, selector, req & bundle path normalization
    rw_fpdec_debounce_t deb;
    rw_fpdec_debounce_init(&deb);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 1000) == -1);
    rw_fpdec_debounce_on_event(&deb, 1000);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 1500) == (int64_t)(RW_FPDEC_DEBOUNCE_MS - 500));
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 1000 + RW_FPDEC_DEBOUNCE_MS) == 0);
    rw_fpdec_debounce_on_scan_done(&deb, 3000);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 3100) == -1);
    rw_fpdec_debounce_on_event(&deb, 3100);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 4700) == (int64_t)(RW_FPDEC_COOLDOWN_MS - 1700));

    assert(rw_fpdec_is_cred_filename("12345678_9abcdef0.cred"));
    assert(!rw_fpdec_is_cred_filename(".hidden.cred"));
    assert(!rw_fpdec_is_cred_filename("12345678_9abcdef0.cred.tmp"));
    char sel[18];
    assert(rw_fpdec_extract_selector_from_filename("1234ABCD_90ef5678.cred", sel));
    assert(strcmp(sel, "1234abcd:90ef5678") == 0);

    assert(rw_fpdec_is_req_filename(".fpdec_req_123_1"));
    assert(!rw_fpdec_is_req_filename(".fpdec_req_../evil"));
    assert(!rw_fpdec_is_req_filename(".fpdec_tmp_123_1"));

    char norm[256];
    assert(rw_fpdec_normalize_bundle_path(
        "/private/var/containers/Bundle/Application",
        "/var/containers/Bundle/Application/UUID-1234/Demo.app/\n",
        norm, sizeof(norm)));
    assert(strcmp(norm, "/private/var/containers/Bundle/Application/UUID-1234/Demo.app") == 0);
    assert(!rw_fpdec_normalize_bundle_path(
        "/private/var/containers/Bundle/Application",
        "/private/var/containers/Bundle/Application/../evil.app",
        norm, sizeof(norm)));
    assert(!rw_fpdec_normalize_bundle_path(
        "/private/var/containers/Bundle/Application",
        "/private/var/containers/Bundle/Application/UUID-1234/not_an_app",
        norm, sizeof(norm)));

    // 9. Fake-IP (198.18.0.0/15) detection and single-A-record system DNS stop policy
    assert(fuxi_ani_is_fake_ip_v4(0xc6120001u));  // 198.18.0.1
    assert(fuxi_ani_is_fake_ip_v4(0xc6120087u));  // 198.18.0.135
    assert(fuxi_ani_is_fake_ip_v4(0xc613fffeu));  // 198.19.255.254
    assert(!fuxi_ani_is_fake_ip_v4(0xc611ffffu)); // 198.17.255.255
    assert(!fuxi_ani_is_fake_ip_v4(0xc6140000u)); // 198.20.0.0
    assert(!fuxi_ani_is_fake_ip_v4(0x11fd900au)); // 17.253.144.10

    assert(!fuxi_ani_dns_should_stop(0u, true, false));
    assert(fuxi_ani_dns_should_stop(1u, true, true));
    assert(fuxi_ani_dns_should_stop(1u, true, false));
    assert(fuxi_ani_dns_should_stop(1u, false, false));

    assert(!fuxi_ani_dns_should_try_public_fallback(1u, true, false));
    assert(!fuxi_ani_dns_should_try_public_fallback(1u, true, true));
    assert(!fuxi_ani_dns_should_try_public_fallback(0u, true, true));
    assert(!fuxi_ani_dns_should_try_public_fallback(1u, false, false));
    assert(fuxi_ani_dns_should_try_public_fallback(0u, false, false));
    assert(fuxi_ani_dns_should_try_public_fallback(1u, false, true));

    puts("PASS: test_anisetted_http");
    return 0;
}
