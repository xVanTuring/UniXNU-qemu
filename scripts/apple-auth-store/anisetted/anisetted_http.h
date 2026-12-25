// SPDX-License-Identifier: MIT
// Pure-C HTTP, provisioning session, backoff, Anisette URL/JSON, and kqueue
// FairPlay watcher helpers for unixnu-anisetted (host ASan+UBSan testable).
#ifndef UNIXNU_ANISETTED_HTTP_H
#define UNIXNU_ANISETTED_HTTP_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define FUXI_ANI_DEFAULT_PORT        6969u
#define FUXI_ANI_MAX_HDR_BYTES       4096u
#define FUXI_ANI_MAX_BODY_BYTES      262144u
#define FUXI_ANI_MAX_PROV_SESSIONS   16u
#define FUXI_ANI_PROV_SESSION_TTL_S  120LL
#define FUXI_ANI_MAX_MD_CACHE        16u

static inline int
fuxi_ani_ascii_tolower(int c)
{
    return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static inline bool
fuxi_ani_find_hdr_end(const char *buf, size_t len, size_t *hdr_end_out)
{
    if (hdr_end_out != NULL) *hdr_end_out = 0u;
    if (buf == NULL || len < 4u) return false;
    for (size_t i = 0u; i + 3u < len; i++) {
        if (buf[i] == '\r' && buf[i + 1u] == '\n' &&
            buf[i + 2u] == '\r' && buf[i + 3u] == '\n') {
            if (hdr_end_out != NULL) *hdr_end_out = i + 4u;
            return true;
        }
    }
    return false;
}

static inline bool
fuxi_ani_prefix_ci(const char *s, size_t slen, const char *prefix, size_t plen)
{
    if (slen < plen) return false;
    for (size_t i = 0u; i < plen; i++) {
        if (fuxi_ani_ascii_tolower((unsigned char)s[i]) !=
            fuxi_ani_ascii_tolower((unsigned char)prefix[i])) {
            return false;
        }
    }
    return true;
}

// Parse HTTP/1.x Content-Length inside [0, hdr_len). Rejects duplicate Content-Length,
// Transfer-Encoding, malformed digits, or lengths exceeding FUXI_ANI_MAX_BODY_BYTES.
static inline bool
fuxi_ani_parse_content_length(const char *hdrs, size_t hdr_len, size_t *cl_out, int *err_status_out)
{
    if (cl_out != NULL) *cl_out = 0u;
    if (err_status_out != NULL) *err_status_out = 400;
    if (hdrs == NULL || hdr_len < 4u) return false;

    bool seen_cl = false;
    size_t cl_val = 0u;

    size_t pos = 0u;
    while (pos + 1u < hdr_len) {
        size_t eol = pos;
        while (eol + 1u < hdr_len && !(hdrs[eol] == '\r' && hdrs[eol + 1u] == '\n')) {
            eol++;
        }
        if (eol + 1u >= hdr_len) return false;
        size_t line_len = eol - pos;
        const char *line = hdrs + pos;
        if (line_len == 0u) break;

        if (pos > 0u) {
            if (fuxi_ani_prefix_ci(line, line_len, "transfer-encoding:", 18u)) {
                if (err_status_out != NULL) *err_status_out = 400;
                return false;
            }
            if (fuxi_ani_prefix_ci(line, line_len, "content-length:", 15u)) {
                if (seen_cl) {
                    if (err_status_out != NULL) *err_status_out = 400;
                    return false;
                }
                size_t p = 15u;
                while (p < line_len && (line[p] == ' ' || line[p] == '\t')) p++;
                if (p >= line_len || line[p] < '0' || line[p] > '9') {
                    if (err_status_out != NULL) *err_status_out = 400;
                    return false;
                }
                size_t val = 0u;
                bool overflow = false;
                while (p < line_len && line[p] >= '0' && line[p] <= '9') {
                    size_t d = (size_t)(line[p] - '0');
                    if (val > (FUXI_ANI_MAX_BODY_BYTES - d) / 10u) {
                        overflow = true;
                    } else {
                        val = val * 10u + d;
                    }
                    p++;
                }
                while (p < line_len && (line[p] == ' ' || line[p] == '\t')) p++;
                if (p != line_len) {
                    if (err_status_out != NULL) *err_status_out = 400;
                    return false;
                }
                if (overflow || val > FUXI_ANI_MAX_BODY_BYTES) {
                    if (err_status_out != NULL) *err_status_out = 413;
                    return false;
                }
                seen_cl = true;
                cl_val = val;
            }
        }
        pos = eol + 2u;
    }

    if (cl_out != NULL) *cl_out = cl_val;
    if (err_status_out != NULL) *err_status_out = 200;
    return true;
}

static inline bool
fuxi_ani_parse_positive_dsid(const char *s, size_t len, uint64_t *out)
{
    if (out != NULL) *out = 0ULL;
    if (s == NULL || len == 0u || len > 20u) return false;
    uint64_t val = 0ULL;
    for (size_t i = 0u; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        uint64_t d = (uint64_t)(s[i] - '0');
        if (val > (UINT64_MAX - d) / 10ULL) return false;
        val = val * 10ULL + d;
    }
    if (val == 0ULL || val == UINT64_MAX || val == (UINT64_MAX - 1ULL)) return false;
    if (out != NULL) *out = val;
    return true;
}

static inline bool
fuxi_ani_parse_u32_nonzero(const char *s, size_t len, uint32_t *out)
{
    if (out != NULL) *out = 0u;
    if (s == NULL || len == 0u || len > 10u) return false;
    uint64_t val = 0ULL;
    for (size_t i = 0u; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        val = val * 10ULL + (uint64_t)(s[i] - '0');
        if (val > UINT32_MAX) return false;
    }
    if (val == 0ULL) return false;
    if (out != NULL) *out = (uint32_t)val;
    return true;
}

static inline bool
fuxi_ani_is_valid_hw_hex(const char *s, size_t len)
{
    if (s == NULL || (len != 12u && len != 40u)) return false;
    for (size_t i = 0u; i < len; i++) {
        char c = s[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

typedef struct {
    uint32_t session_id;
    uint64_t dsid;
    int64_t  created_at;
    bool     is_store_amd;
    bool     active;
} fuxi_prov_slot_meta_t;

static inline bool
fuxi_prov_slot_is_expired(const fuxi_prov_slot_meta_t *m, int64_t now_sec)
{
    if (m == NULL || !m->active) return true;
    if (now_sec < m->created_at) return true;
    return (now_sec - m->created_at) > FUXI_ANI_PROV_SESSION_TTL_S;
}

static inline size_t
fuxi_prov_pick_slot(const fuxi_prov_slot_meta_t *slots, size_t count, int64_t now_sec)
{
    size_t oldest_idx = 0u;
    int64_t oldest_ts = INT64_MAX;
    for (size_t i = 0u; i < count; i++) {
        if (fuxi_prov_slot_is_expired(&slots[i], now_sec)) {
            return i;
        }
        if (slots[i].created_at < oldest_ts) {
            oldest_ts = slots[i].created_at;
            oldest_idx = i;
        }
    }
    return oldest_idx;
}

static inline int
fuxi_prov_find_slot(const fuxi_prov_slot_meta_t *slots, size_t count,
                    uint32_t sid, uint64_t dsid, bool is_store_amd, int64_t now_sec)
{
    if (sid == 0u) return -1;
    for (size_t i = 0u; i < count; i++) {
        if (!fuxi_prov_slot_is_expired(&slots[i], now_sec) &&
            slots[i].session_id == sid &&
            slots[i].dsid == dsid &&
            slots[i].is_store_amd == is_store_amd) {
            return (int)i;
        }
    }
    return -1;
}

static inline uint32_t
fuxi_prov_next_sid(uint32_t *counter)
{
    uint32_t v = (*counter)++;
    if (v == 0u) v = (*counter)++;
    return v;
}

typedef struct {
    uint32_t consec_fail;
    int64_t  next_retry_ms;
} fuxi_ani_backoff_t;

static inline void
fuxi_ani_backoff_on_success(fuxi_ani_backoff_t *b)
{
    if (b == NULL) return;
    b->consec_fail = 0u;
    b->next_retry_ms = 0LL;
}

static inline int64_t
fuxi_ani_backoff_on_failure(fuxi_ani_backoff_t *b, int64_t now_ms, int64_t base_ms, int64_t max_ms)
{
    if (b == NULL || base_ms <= 0LL) return 0LL;
    if (max_ms < base_ms) max_ms = base_ms;
    if (b->consec_fail < 31u) b->consec_fail++;
    uint32_t shift = (b->consec_fail > 0u) ? (b->consec_fail - 1u) : 0u;
    if (shift > 10u) shift = 10u;
    int64_t delay = base_ms;
    for (uint32_t i = 0u; i < shift; i++) {
        if (delay >= max_ms / 2LL) {
            delay = max_ms;
            break;
        }
        delay *= 2LL;
    }
    if (delay > max_ms) delay = max_ms;
    b->next_retry_ms = now_ms + delay;
    return delay;
}

static inline bool
fuxi_ani_backoff_is_open(const fuxi_ani_backoff_t *b, int64_t now_ms)
{
    if (b == NULL || b->consec_fail == 0u) return false;
    return now_ms < b->next_retry_ms;
}

static inline bool
fuxi_ani_path_is_endpoint(const char *path, const char *ep)
{
    if (path == NULL || ep == NULL) return false;
    size_t n = strlen(ep);
    return strncmp(path, ep, n) == 0 && (path[n] == '\0' || path[n] == '?');
}

static inline bool
fuxi_ani_parse_http_status_line(const char *buf, size_t len, long *code_out)
{
    if (code_out != NULL) *code_out = 0L;
    if (buf == NULL || len < 12u) return false;
    if (memcmp(buf, "HTTP/1.", 7u) != 0 || (buf[7] != '0' && buf[7] != '1') || buf[8] != ' ') {
        return false;
    }
    size_t i = 8u;
    while (i < len && buf[i] == ' ') i++;
    if (i + 3u > len) return false;
    long code = 0L;
    for (size_t k = 0u; k < 3u; k++) {
        char c = buf[i + k];
        if (c < '0' || c > '9') return false;
        code = code * 10L + (long)(c - '0');
    }
    if (i + 3u < len && buf[i + 3u] != ' ' && buf[i + 3u] != '\r' && buf[i + 3u] != '\n') {
        return false;
    }
    if (code < 100L || code > 599L) return false;
    if (code_out != NULL) *code_out = code;
    return true;
}

static inline bool
fuxi_ani_decode_chunked_bounds(const uint8_t *src, size_t src_len,
                               uint8_t *dst, size_t dst_cap, size_t *out_len)
{
    if (out_len != NULL) *out_len = 0u;
    if (src == NULL || (dst == NULL && dst_cap > 0u)) return false;
    size_t pos = 0u;
    size_t out_pos = 0u;
    while (pos < src_len) {
        size_t crlf = pos;
        while (crlf + 1u < src_len && !(src[crlf] == '\r' && src[crlf + 1u] == '\n')) {
            crlf++;
        }
        if (crlf + 1u >= src_len) return false;
        size_t hex_end = pos;
        while (hex_end < crlf && src[hex_end] != ';' && src[hex_end] != ' ' && src[hex_end] != '\t') {
            hex_end++;
        }
        if (hex_end == pos || (hex_end - pos) > 8u) return false;
        uint64_t csz = 0ULL;
        for (size_t i = pos; i < hex_end; i++) {
            uint8_t c = src[i];
            uint64_t nib = 0ULL;
            if (c >= '0' && c <= '9') nib = (uint64_t)(c - '0');
            else if (c >= 'a' && c <= 'f') nib = (uint64_t)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') nib = (uint64_t)(c - 'A' + 10);
            else return false;
            if (csz > (UINT64_MAX >> 4)) return false;
            csz = (csz << 4) | nib;
        }
        pos = crlf + 2u;
        if (csz == 0ULL) {
            if (out_len != NULL) *out_len = out_pos;
            return true;
        }
        if (csz > (uint64_t)(src_len - pos) || csz > (uint64_t)(dst_cap - out_pos)) {
            return false;
        }
        if (dst != NULL) {
            memcpy(dst + out_pos, src + pos, (size_t)csz);
        }
        out_pos += (size_t)csz;
        pos += (size_t)csz;
        if (pos + 2u > src_len || src[pos] != '\r' || src[pos + 1u] != '\n') {
            return false;
        }
        pos += 2u;
    }
    return false;
}

static inline bool
fuxi_ani_skip_dns_name(const uint8_t *pkt, size_t pkt_len, size_t off, size_t *next_off_out)
{
    if (next_off_out != NULL) *next_off_out = off;
    if (pkt == NULL || off >= pkt_len) return false;
    for (unsigned steps = 0u; steps < 128u && off < pkt_len; steps++) {
        uint8_t tag = pkt[off];
        if (tag == 0u) {
            if (next_off_out != NULL) *next_off_out = off + 1u;
            return true;
        }
        if ((tag & 0xc0u) == 0xc0u) {
            if (off + 2u > pkt_len) return false;
            if (next_off_out != NULL) *next_off_out = off + 2u;
            return true;
        }
        if ((tag & 0xc0u) != 0u) {
            return false;
        }
        size_t adv = 1u + (size_t)tag;
        if (adv > pkt_len - off) return false;
        off += adv;
    }
    return false;
}


/* ============================================================================
 * Anisette URL / RoutingInfo / JSON / Auth-Native Mode Helpers
 * ============================================================================ */

#define RW_ANISETTE_URL_PATH          "/private/var/db/unixnu-auth/anisette_url.txt"
#define RW_ANISETTE_DEFAULT_RINFO     17106176ULL
#define RW_AUTH_NATIVE_MODE_PATH      "/private/var/db/unixnu-auth/auth_native_mode.txt"
#define RW_AUTH_NATIVE_MODE_MAX_BYTES 64
#define RW_AUTH_NATIVE_ITUNES_UA_STR  "iTunes/12.13 (Macintosh; OS X 14.5)"

typedef enum {
	RW_AUTH_NATIVE_OFF       = 0,
	RW_AUTH_NATIVE_FAST      = 1,
	RW_AUTH_NATIVE_ITUNES_UA = 2,
} rw_auth_native_mode_t;

static inline bool
rw_anisette_sanitize_url(const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) out[0] = '\0';
	if (raw == NULL || out == NULL || cap < 16u) return false;

	const char *s = raw;
	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
	if (*s == '\0' || *s == '#') return false;

	size_t len = 0u;
	while (s[len] != '\0' && s[len] != '\r' && s[len] != '\n') len++;
	while (len > 0u && (s[len - 1u] == ' ' || s[len - 1u] == '\t')) len--;
	if (len == 0u || len >= cap) return false;

	if (len == 3u && (s[0] == 'o' || s[0] == 'O') &&
	    (s[1] == 'f' || s[1] == 'F') && (s[2] == 'f' || s[2] == 'F')) {
		return false;
	}

	bool is_http = (len >= 10u && strncmp(s, "http://", 7u) == 0);
	bool is_https = (len >= 11u && strncmp(s, "https://", 8u) == 0);
	if (!is_http && !is_https) return false;

	size_t host_off = is_https ? 8u : 7u;
	if (host_off >= len || s[host_off] == '/' || s[host_off] == ' ') return false;

	for (size_t i = 0u; i < len; i++) {
		unsigned char ch = (unsigned char)s[i];
		if (ch <= 0x20u || ch >= 0x7fu) return false;
	}

	memcpy(out, s, len);
	out[len] = '\0';
	return true;
}

static inline uint64_t
rw_anisette_parse_rinfo(const char *s)
{
	if (s == NULL || *s == '\0') return RW_ANISETTE_DEFAULT_RINFO;
	while (*s == ' ' || *s == '\t') s++;
	if (*s < '0' || *s > '9') return RW_ANISETTE_DEFAULT_RINFO;
	uint64_t val = 0ULL;
	while (*s >= '0' && *s <= '9') {
		uint64_t d = (uint64_t)(*s - '0');
		if (val > (UINT64_MAX - d) / 10ULL) return RW_ANISETTE_DEFAULT_RINFO;
		val = val * 10ULL + d;
		s++;
	}
	return val > 0ULL ? val : RW_ANISETTE_DEFAULT_RINFO;
}

/* Parse http://<host>[:<port>][/<path>] for direct POSIX TCP probing (https:// returns false). */
static inline bool
rw_anisette_parse_http_endpoint(const char *url, char *host_out, size_t host_cap,
    uint16_t *port_out, char *path_out, size_t path_cap)
{
	if (host_out != NULL && host_cap > 0u) host_out[0] = '\0';
	if (path_out != NULL && path_cap > 0u) path_out[0] = '\0';
	if (port_out != NULL) *port_out = 0u;
	if (url == NULL || host_out == NULL || host_cap < 4u || port_out == NULL ||
	    path_out == NULL || path_cap < 2u) {
		return false;
	}
	if (strncmp(url, "http://", 7u) != 0) return false;
	const char *p = url + 7u;
	if (*p == '\0' || *p == '/' || *p == ':' || *p == '[') return false;

	const char *slash = strchr(p, '/');
	const char *auth_end = slash != NULL ? slash : (p + strlen(p));
	const char *colon = NULL;
	for (const char *c = p; c < auth_end; c++) {
		unsigned char ch = (unsigned char)*c;
		if (ch <= 0x20u || ch >= 0x7fu || ch == '@') return false;
		if (*c == ':') {
			if (colon != NULL) return false;
			colon = c;
		}
	}

	const char *host_end = colon != NULL ? colon : auth_end;
	size_t hlen = (size_t)(host_end - p);
	if (hlen == 0u || hlen >= host_cap) return false;

	uint32_t port = 80u;
	if (colon != NULL) {
		const char *pp = colon + 1u;
		if (pp >= auth_end) return false;
		port = 0u;
		for (; pp < auth_end; pp++) {
			if (*pp < '0' || *pp > '9') return false;
			port = port * 10u + (uint32_t)(*pp - '0');
			if (port > 65535u) return false;
		}
		if (port == 0u) return false;
	}

	const char *path = slash != NULL ? slash : "/";
	size_t plen = strlen(path);
	if (plen == 0u || plen >= path_cap) return false;
	for (size_t i = 0u; i < plen; i++) {
		unsigned char ch = (unsigned char)path[i];
		if (ch <= 0x20u || ch >= 0x7fu) return false;
	}

	memcpy(host_out, p, hlen);
	host_out[hlen] = '\0';
	*port_out = (uint16_t)port;
	memcpy(path_out, path, plen + 1u);
	return true;
}

static inline bool
rw_anisette_find_json_value(const char *body, size_t body_len, const char *key,
    char *val_out, size_t val_cap)
{
	if (val_out != NULL && val_cap > 0u) val_out[0] = '\0';
	if (body == NULL || body_len == 0u || key == NULL || key[0] == '\0') return false;
	size_t klen = strlen(key);
	if (klen + 3u >= body_len) return false;

	for (size_t i = 0u; i + klen + 2u < body_len; i++) {
		if (body[i] != '"') continue;
		if (memcmp(body + i + 1u, key, klen) != 0) continue;
		if (body[i + 1u + klen] != '"') continue;

		size_t pos = i + 2u + klen;
		while (pos < body_len && (body[pos] == ' ' || body[pos] == '\t' || body[pos] == '\r' || body[pos] == '\n')) pos++;
		if (pos >= body_len || body[pos] != ':') continue;
		pos++;
		while (pos < body_len && (body[pos] == ' ' || body[pos] == '\t' || body[pos] == '\r' || body[pos] == '\n')) pos++;
		if (pos >= body_len) return false;

		if (body[pos] == '"') {
			pos++;
			size_t start = pos;
			while (pos < body_len && body[pos] != '"') {
				if (body[pos] == '\\' && pos + 1u < body_len) pos += 2u;
				else pos++;
			}
			if (pos >= body_len || pos == start) return false;
			size_t vlen = pos - start;
			if (val_out != NULL && val_cap > 1u) {
				size_t cp = vlen < val_cap - 1u ? vlen : val_cap - 1u;
				memcpy(val_out, body + start, cp);
				val_out[cp] = '\0';
			}
			return true;
		}
		if (body[pos] >= '0' && body[pos] <= '9') {
			size_t start = pos;
			while (pos < body_len && body[pos] >= '0' && body[pos] <= '9') pos++;
			size_t vlen = pos - start;
			if (val_out != NULL && val_cap > 1u) {
				size_t cp = vlen < val_cap - 1u ? vlen : val_cap - 1u;
				memcpy(val_out, body + start, cp);
				val_out[cp] = '\0';
			}
			return true;
		}
		return false;
	}
	return false;
}

static inline bool
rw_anisette_check_json_body(const char *body, size_t body_len,
    bool *has_mid_out, bool *has_otp_out, bool *has_lu_out, uint64_t *rinfo_out)
{
	char tmp[64];
	bool mid = rw_anisette_find_json_value(body, body_len, "X-Apple-I-MD-M", tmp, sizeof(tmp));
	bool otp = rw_anisette_find_json_value(body, body_len, "X-Apple-I-MD", tmp, sizeof(tmp));
	bool lu = rw_anisette_find_json_value(body, body_len, "X-Apple-I-MD-LU", tmp, sizeof(tmp));
	uint64_t rinfo = RW_ANISETTE_DEFAULT_RINFO;
	if (rw_anisette_find_json_value(body, body_len, "X-Apple-I-MD-RINFO", tmp, sizeof(tmp))) {
		rinfo = rw_anisette_parse_rinfo(tmp);
	}
	if (has_mid_out != NULL) *has_mid_out = mid;
	if (has_otp_out != NULL) *has_otp_out = otp;
	if (has_lu_out != NULL) *has_lu_out = lu;
	if (rinfo_out != NULL) *rinfo_out = rinfo;
	return mid && otp;
}

static inline bool
rw_anisette_is_loopback_url(const char *url)
{
	if (url == NULL) return false;
	return (strncmp(url, "http://127.0.0.1:", 17u) == 0 ||
	        strncmp(url, "http://localhost:", 17u) == 0);
}

static inline bool
rw_anisette_parse_u64_strict(const char *s, uint64_t *out)
{
	if (out != NULL) *out = 0ULL;
	if (s == NULL || *s < '0' || *s > '9') return false;
	uint64_t val = 0ULL;
	while (*s >= '0' && *s <= '9') {
		uint64_t d = (uint64_t)(*s - '0');
		if (val > (UINT64_MAX - d) / 10ULL) return false;
		val = val * 10ULL + d;
		s++;
	}
	if (*s != '\0' || val == 0ULL) return false;
	if (out != NULL) *out = val;
	return true;
}

static inline bool
rw_anisette_check_store_json_body(const char *body, size_t body_len,
    bool *has_amd_m_out, bool *has_amd_out)
{
	char tmp[96];
	bool mid = rw_anisette_find_json_value(body, body_len, "X-Apple-AMD-M", tmp, sizeof(tmp));
	bool otp = rw_anisette_find_json_value(body, body_len, "X-Apple-AMD", tmp, sizeof(tmp));
	if (has_amd_m_out != NULL) *has_amd_m_out = mid;
	if (has_amd_out != NULL) *has_amd_out = otp;
	return mid && otp;
}

static inline bool
rw_anisette_check_kbsync_json_body(const char *body, size_t body_len,
    bool *has_kbsync_out, uint64_t *bytes_out)
{
	char kb[384], bstr[32];
	bool has_kb = rw_anisette_find_json_value(body, body_len, "kbsync", kb, sizeof(kb)) && strlen(kb) >= 64u;
	uint64_t nbytes = 0ULL;
	if (rw_anisette_find_json_value(body, body_len, "bytes", bstr, sizeof(bstr))) {
		(void)rw_anisette_parse_u64_strict(bstr, &nbytes);
	}
	if (has_kbsync_out != NULL) *has_kbsync_out = has_kb;
	if (bytes_out != NULL) *bytes_out = nbytes;
	return has_kb && nbytes >= 64ULL;
}

static inline int
rw_ascii_tolower(int c)
{
	return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static inline bool
rw_ascii_streq_ci(const char *a, const char *b)
{
	if (a == NULL || b == NULL) return false;
	while (*a != '\0' && *b != '\0') {
		if (rw_ascii_tolower((unsigned char)*a) != rw_ascii_tolower((unsigned char)*b)) {
			return false;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

/* Parse auth_native_mode.txt content into explicit mode; unrecognized/malformed text fails closed to OFF. */
static inline rw_auth_native_mode_t
rw_auth_native_parse_mode(const char *raw, size_t len)
{
	char tok[24];
	size_t i = 0u, n = 0u;

	if (raw == NULL || len == 0u) return RW_AUTH_NATIVE_OFF;
	while (i < len && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n')) {
		i++;
	}
	if (i >= len || raw[i] == '#') return RW_AUTH_NATIVE_OFF;
	while (i < len && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\r' && raw[i] != '\n' && raw[i] != '\0') {
		if (n + 1u >= sizeof(tok)) return RW_AUTH_NATIVE_OFF;
		tok[n++] = raw[i++];
	}
	tok[n] = '\0';
	if (rw_ascii_streq_ci(tok, "fast")) return RW_AUTH_NATIVE_FAST;
	if (rw_ascii_streq_ci(tok, "itunes-ua")) return RW_AUTH_NATIVE_ITUNES_UA;
	return RW_AUTH_NATIVE_OFF;
}

static inline rw_auth_native_mode_t
rw_auth_native_should_rewrite(
    bool is_accountsd,
    bool anisette_enabled,
    rw_auth_native_mode_t mode,
    const char *http_method,
    const char *host,
    const char *path)
{
	if (!is_accountsd || !anisette_enabled) return RW_AUTH_NATIVE_OFF;
	if (mode != RW_AUTH_NATIVE_FAST && mode != RW_AUTH_NATIVE_ITUNES_UA) return RW_AUTH_NATIVE_OFF;
	if (!rw_ascii_streq_ci(http_method, "POST")) return RW_AUTH_NATIVE_OFF;
	if (!rw_ascii_streq_ci(host, "auth.itunes.apple.com")) return RW_AUTH_NATIVE_OFF;
	if (path == NULL || strcmp(path, "/auth/v1/native") != 0) return RW_AUTH_NATIVE_OFF;
	return mode;
}

#ifndef _WIN32
static inline bool
rw_auth_native_validate_stat(mode_t mode, uid_t uid, off_t size, uid_t expected_uid)
{
	if (!S_ISREG(mode)) return false;
	if (uid != expected_uid) return false;
	if ((mode & (mode_t)0022) != 0) return false;
	if (size <= 0 || size > (off_t)RW_AUTH_NATIVE_MODE_MAX_BYTES) return false;
	return true;
}

/*
 * Read auth_native_mode.txt with C1 security invariants:
 * - Missing file (ENOENT) -> default RW_AUTH_NATIVE_FAST (caller still gates on anisette_url active).
 * - Symlink (ELOOP), non-root, group/world-writable, FIFO, directory, oversized (>64 B), or I/O error
 *   -> fail-closed RW_AUTH_NATIVE_OFF.
 */
static inline rw_auth_native_mode_t
rw_auth_native_read_mode_uid(const char *path, uid_t expected_uid)
{
	char buf[RW_AUTH_NATIVE_MODE_MAX_BYTES + 1];
	struct stat st;
	int fd;
	size_t total = 0u;

	if (path == NULL || path[0] == '\0') return RW_AUTH_NATIVE_OFF;
	do {
		fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
	} while (fd < 0 && errno == EINTR);
	if (fd < 0) {
		return (errno == ENOENT) ? RW_AUTH_NATIVE_FAST : RW_AUTH_NATIVE_OFF;
	}
	if (fstat(fd, &st) != 0 ||
	    !rw_auth_native_validate_stat(st.st_mode, st.st_uid, st.st_size, expected_uid)) {
		close(fd);
		return RW_AUTH_NATIVE_OFF;
	}
	while (total < (size_t)RW_AUTH_NATIVE_MODE_MAX_BYTES) {
		ssize_t r = read(fd, buf + total, (size_t)RW_AUTH_NATIVE_MODE_MAX_BYTES - total);
		if (r < 0) {
			if (errno == EINTR) continue;
			close(fd);
			return RW_AUTH_NATIVE_OFF;
		}
		if (r == 0) break;
		total += (size_t)r;
	}
	close(fd);
	if (total == 0u) return RW_AUTH_NATIVE_OFF;
	buf[total] = '\0';
	return rw_auth_native_parse_mode(buf, total);
}
#endif /* !_WIN32 */


/* ============================================================================
 * kqueue FairPlay Auto-Decrypt Watcher Pure-C Helpers
 * ============================================================================ */

/* BEGIN RW_V58_FPDEC_WATCH_LOGIC */
#define RW_FPDEC_CRED_DIR_DEFAULT    "/private/var/db/unixnu-auth/fairplay"
#define RW_FPDEC_APPS_ROOT_DEFAULT   "/private/var/containers/Bundle/Application"
#define RW_FPDEC_BIN_DEFAULT         "/usr/libexec/unixnu-fpdec"
#define RW_FPDEC_LDID_DEFAULT        "/usr/lib/libunixnu-ldid.dylib"
#define RW_FPDEC_LOG_PATH_DEFAULT    "/private/var/log/unixnu-fpdec.log"
#define RW_FPDEC_DEBOUNCE_MS         1500u
#define RW_FPDEC_MAX_DEBOUNCE_MS     10000u
#define RW_FPDEC_COOLDOWN_MS         3000u
#define RW_FPDEC_LOG_MAX_BYTES       65536u
#define RW_FPDEC_LOG_TAIL_KEEP_BYTES 32768u
#define RW_FPDEC_MAX_STDOUT_BYTES    32768u
#define RW_FPDEC_MODEL_V2_SIZE       4184u
#define RW_FPDEC_ARMED_MARKER_NAME   ".fpdec_armed"
#define RW_FPDEC_REQ_PREFIX          ".fpdec_req_"
#define RW_FPDEC_SYNC_TIMEOUT_MS     45000LL

typedef struct {
	bool pending;
	int64_t first_event_ms;
	int64_t last_event_ms;
	int64_t last_scan_done_ms;
	bool has_scanned;
} rw_fpdec_debounce_t;

static inline __attribute__((unused)) void
rw_fpdec_debounce_init(rw_fpdec_debounce_t *d)
{
	if (d == NULL) return;
	d->pending = false;
	d->first_event_ms = 0;
	d->last_event_ms = 0;
	d->last_scan_done_ms = 0;
	d->has_scanned = false;
}

static inline __attribute__((unused)) void
rw_fpdec_debounce_on_event(rw_fpdec_debounce_t *d, int64_t now_ms)
{
	if (d == NULL) return;
	if (!d->pending || now_ms < d->first_event_ms) {
		d->pending = true;
		d->first_event_ms = now_ms;
	}
	d->last_event_ms = now_ms;
}

static inline __attribute__((unused)) void
rw_fpdec_debounce_on_scan_done(rw_fpdec_debounce_t *d, int64_t now_ms)
{
	if (d == NULL) return;
	d->pending = false;
	d->first_event_ms = 0;
	d->last_event_ms = 0;
	d->last_scan_done_ms = now_ms;
	d->has_scanned = true;
}

/* Returns -1 for zero-power infinite sleep, 0 to trigger scan now, or >0 ms remaining wait. */
static inline __attribute__((unused)) int64_t
rw_fpdec_debounce_next_timeout_ms(const rw_fpdec_debounce_t *d, int64_t now_ms)
{
	if (d == NULL || !d->pending) return -1;
	if (now_ms < 0 || d->first_event_ms < 0 || d->last_event_ms < 0) {
		return 0;
	}
	if (now_ms < d->last_event_ms || now_ms < d->first_event_ms) {
		return 0;
	}
	int64_t quiet_elapsed = now_ms - d->last_event_ms;
	int64_t quiet_rem = (quiet_elapsed >= (int64_t)RW_FPDEC_DEBOUNCE_MS)
	    ? 0 : ((int64_t)RW_FPDEC_DEBOUNCE_MS - quiet_elapsed);
	int64_t max_elapsed = now_ms - d->first_event_ms;
	int64_t max_rem = (max_elapsed >= (int64_t)RW_FPDEC_MAX_DEBOUNCE_MS)
	    ? 0 : ((int64_t)RW_FPDEC_MAX_DEBOUNCE_MS - max_elapsed);
	int64_t rem = (quiet_rem < max_rem) ? quiet_rem : max_rem;
	if (d->has_scanned && d->last_scan_done_ms >= 0 && now_ms >= d->last_scan_done_ms) {
		int64_t cool_elapsed = now_ms - d->last_scan_done_ms;
		int64_t cool_rem = (cool_elapsed >= (int64_t)RW_FPDEC_COOLDOWN_MS)
		    ? 0 : ((int64_t)RW_FPDEC_COOLDOWN_MS - cool_elapsed);
		if (cool_rem > rem) {
			rem = cool_rem;
		}
	}
	return rem;
}

static inline __attribute__((unused)) size_t
rw_fpdec_log_tail_offset(const uint8_t *buf, size_t len, size_t keep_max)
{
	if (buf == NULL || len == 0u || keep_max == 0u) return len;
	if (len <= keep_max) return 0u;
	size_t start = len - keep_max;
	for (size_t i = start; i < len; i++) {
		if (buf[i] == '\n') {
			return i + 1u;
		}
	}
	return start;
}

static inline bool
rw_fpdec_ends_with_ci(const char *s, const char *suf)
{
	if (s == NULL || suf == NULL) return false;
	size_t sl = strlen(s);
	size_t fl = strlen(suf);
	if (sl < fl) return false;
	for (size_t i = 0u; i < fl; i++) {
		int a = (unsigned char)s[sl - fl + i];
		int b = (unsigned char)suf[i];
		if (a >= 'A' && a <= 'Z') a += ('a' - 'A');
		if (b >= 'A' && b <= 'Z') b += ('a' - 'A');
		if (a != b) return false;
	}
	return true;
}

static inline bool
rw_fpdec_is_cred_filename(const char *name)
{
	if (name == NULL || name[0] == '\0' || name[0] == '.') return false;
	if (rw_fpdec_ends_with_ci(name, ".tmp")) return false;
	return rw_fpdec_ends_with_ci(name, ".cred") ||
	       rw_fpdec_ends_with_ci(name, ".bin") ||
	       rw_fpdec_ends_with_ci(name, ".hex") ||
	       rw_fpdec_ends_with_ci(name, ".fpsenr2") ||
	       rw_fpdec_ends_with_ci(name, ".fpsenr1") ||
	       rw_fpdec_ends_with_ci(name, ".model");
}

static inline bool
rw_fpdec_is_hex_char(int c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static inline bool
rw_fpdec_extract_selector_from_filename(const char *name, char out[18])
{
	if (out != NULL) out[0] = '\0';
	if (name == NULL || out == NULL || strlen(name) < 17u) return false;
	if (name[8] != '_' && name[8] != ':') return false;
	if (name[17] != '\0' && name[17] != '.') return false;
	for (size_t i = 0u; i < 17u; i++) {
		if (i == 8u) {
			out[i] = ':';
			continue;
		}
		int c = (unsigned char)name[i];
		if (!rw_fpdec_is_hex_char(c)) {
			out[0] = '\0';
			return false;
		}
		if (c >= 'A' && c <= 'F') c += ('a' - 'A');
		out[i] = (char)c;
	}
	out[17] = '\0';
	return true;
}

static inline bool
rw_fpdec_extract_fpsenr2_selector(const uint8_t *hdr56, size_t file_size, char out[18])
{
	if (out != NULL) out[0] = '\0';
	if (hdr56 == NULL || out == NULL || file_size != RW_FPDEC_MODEL_V2_SIZE) return false;
	if (memcmp(hdr56, "FPSENR2\0", 8u) != 0) return false;
	uint32_t ver = (uint32_t)hdr56[8] | ((uint32_t)hdr56[9] << 8) |
	               ((uint32_t)hdr56[10] << 16) | ((uint32_t)hdr56[11] << 24);
	uint32_t sz  = (uint32_t)hdr56[12] | ((uint32_t)hdr56[13] << 8) |
	               ((uint32_t)hdr56[14] << 16) | ((uint32_t)hdr56[15] << 24);
	if (ver != 2u || sz != RW_FPDEC_MODEL_V2_SIZE) return false;
	uint32_t uid = (uint32_t)hdr56[48] | ((uint32_t)hdr56[49] << 8) |
	               ((uint32_t)hdr56[50] << 16) | ((uint32_t)hdr56[51] << 24);
	uint32_t kid = (uint32_t)hdr56[52] | ((uint32_t)hdr56[53] << 8) |
	               ((uint32_t)hdr56[54] << 16) | ((uint32_t)hdr56[55] << 24);
	snprintf(out, 18u, "%08x:%08x", uid, kid);
	return true;
}

static inline bool
rw_fpdec_should_spawn_scan(size_t cred_count, bool bin_present)
{
	return cred_count > 0u && bin_present;
}

static inline bool
rw_fpdec_extract_json_u64_field(const char *json, const char *key, uint64_t *out)
{
	if (out != NULL) *out = 0ULL;
	if (json == NULL || key == NULL || out == NULL) return false;
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\":", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return false;
	const char *p = strstr(json, pat);
	if (p == NULL) return false;
	p += (size_t)pn;
	while (*p == ' ' || *p == '\t') p++;
	if (*p < '0' || *p > '9') return false;
	uint64_t val = 0ULL;
	while (*p >= '0' && *p <= '9') {
		uint64_t d = (uint64_t)(*p - '0');
		if (val > (UINT64_MAX - d) / 10ULL) return false;
		val = val * 10ULL + d;
		p++;
	}
	*out = val;
	return true;
}

static inline bool
rw_fpdec_sanitize_scan_summary(const char *raw, size_t raw_len, char *out, size_t cap)
{
	if (out == NULL || cap < 32u) return false;
	if (raw == NULL || raw_len < 2u) {
		snprintf(out, cap, "{\"status\":\"unavailable\"}");
		return false;
	}
	size_t s = 0u;
	size_t e = raw_len;
	while (s < e && (raw[s] == ' ' || raw[s] == '\t' || raw[s] == '\r' || raw[s] == '\n')) s++;
	while (e > s && (raw[e - 1u] == ' ' || raw[e - 1u] == '\t' || raw[e - 1u] == '\r' || raw[e - 1u] == '\n')) e--;
	size_t n = e - s;
	if (n < 2u || n + 1u > cap || raw[s] != '{' || raw[e - 1u] != '}') {
		snprintf(out, cap, "{\"status\":\"unavailable\"}");
		return false;
	}
	for (size_t i = 0u; i < n; i++) {
		unsigned char c = (unsigned char)raw[s + i];
		if (c < 0x20u || c == 0x7fu) {
			snprintf(out, cap, "{\"status\":\"unavailable\"}");
			return false;
		}
		out[i] = (char)c;
	}
	out[n] = '\0';
	return true;
}

static inline __attribute__((unused)) bool
rw_fpdec_is_req_filename(const char *name)
{
	static const size_t k_pfx = sizeof(RW_FPDEC_REQ_PREFIX) - 1u;
	if (name == NULL) return false;
	size_t n = strlen(name);
	if (n <= k_pfx || n > 96u) return false;
	if (strncmp(name, RW_FPDEC_REQ_PREFIX, k_pfx) != 0) return false;
	for (size_t i = k_pfx; i < n; i++) {
		unsigned char c = (unsigned char)name[i];
		bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
		          (c >= 'A' && c <= 'Z') || c == '_' || c == '-' || c == '.';
		if (!ok) return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_fpdec_normalize_bundle_path(const char *apps_root, const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) out[0] = '\0';
	if (apps_root == NULL || apps_root[0] != '/' || raw == NULL || out == NULL || cap < 32u) {
		return false;
	}
	size_t rlen = strlen(raw);
	while (rlen > 0u && (raw[rlen - 1u] == '\n' || raw[rlen - 1u] == '\r' ||
	                     raw[rlen - 1u] == ' ' || raw[rlen - 1u] == '\t')) {
		rlen--;
	}
	while (rlen > 1u && raw[rlen - 1u] == '/') rlen--;
	if (rlen < 6u || rlen >= 1024u) return false;

	for (size_t i = 0u; i < rlen; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c < 0x20u || c == 0x7fu || c == '\\') return false;
	}

	size_t root_len = strlen(apps_root);
	while (root_len > 1u && apps_root[root_len - 1u] == '/') root_len--;

	static const char k_priv_root[] = "/private/var/containers/Bundle/Application";
	static const char k_var_pfx[]   = "/var/containers/Bundle/Application/";
	const char *rel = NULL;
	size_t rel_len = 0u;
	if (rlen > root_len + 1u && memcmp(raw, apps_root, root_len) == 0 && raw[root_len] == '/') {
		rel = raw + root_len + 1u;
		rel_len = rlen - root_len - 1u;
	} else if (root_len == sizeof(k_priv_root) - 1u &&
	           memcmp(apps_root, k_priv_root, sizeof(k_priv_root) - 1u) == 0 &&
	           rlen > sizeof(k_var_pfx) - 1u &&
	           memcmp(raw, k_var_pfx, sizeof(k_var_pfx) - 1u) == 0) {
		rel = raw + (sizeof(k_var_pfx) - 1u);
		rel_len = rlen - (sizeof(k_var_pfx) - 1u);
	} else {
		return false;
	}

	if (rel_len < 5u) return false;
	/* Reject empty segments, "." or ".." anywhere in rel */
	size_t seg_start = 0u;
	for (size_t i = 0u; i <= rel_len; i++) {
		if (i == rel_len || rel[i] == '/') {
			size_t slen = i - seg_start;
			if (slen == 0u) return false;
			if (slen == 1u && rel[seg_start] == '.') return false;
			if (slen == 2u && rel[seg_start] == '.' && rel[seg_start + 1u] == '.') return false;
			seg_start = i + 1u;
		}
	}

	if (root_len + 1u + rel_len + 1u > cap) return false;
	memcpy(out, apps_root, root_len);
	out[root_len] = '/';
	memcpy(out + root_len + 1u, rel, rel_len);
	out[root_len + 1u + rel_len] = '\0';
	if (!rw_fpdec_ends_with_ci(out, ".app")) {
		out[0] = '\0';
		return false;
	}
	return true;
}
/* END RW_V58_FPDEC_WATCH_LOGIC */

/* ============================================================================
 * Fake-IP (198.18.0.0/15) & System-First DNS Selection Helpers
 * ============================================================================ */

static inline __attribute__((unused)) bool
fuxi_ani_is_fake_ip_v4(uint32_t ipv4_host_order)
{
	/* RFC 2544 benchmark range 198.18.0.0/15 used by transparent Fake-IP proxy routers */
	return (ipv4_host_order & 0xfffe0000u) == 0xc6120000u;
}

static inline __attribute__((unused)) bool
fuxi_ani_dns_should_stop(size_t good_count, bool is_system_dns, bool has_fake_ip)
{
	if (good_count == 0u) {
		return false;
	}
	/*
	 * Accept a single usable A-record from the system/router resolver (critical for
	 * Fake-IP proxy routers returning one 198.18.x.x address) or fallback DNS without
	 * forcing additional UDP/53 queries to reach good >= 2.
	 */
	(void)is_system_dns;
	(void)has_fake_ip;
	return true;
}

static inline __attribute__((unused)) bool
fuxi_ani_dns_should_try_public_fallback(size_t sys_good_count, bool has_fake_ip, bool sys_connect_failed)
{
	/* Never bypass a Fake-IP proxy router with direct public UDP/53 DNS queries. */
	if (has_fake_ip) {
		return false;
	}
	return (sys_good_count == 0u) || sys_connect_failed;
}

#ifdef __cplusplus
}
#endif

#endif /* UNIXNU_ANISETTED_HTTP_H */
