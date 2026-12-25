// SPDX-License-Identifier: MIT
// unixnu-anisetted: Native arm64e iOS 27 loopback Anisette / Store AMD / Store MD / KBSYNC daemon.
//
// Powered by clean-room MIT apple-auth (v0.1.3 + store-v1-md patch, C++20) + MbedTLS v3.6.2:
//   - Zero proprietary Apple binaries, zero Unicorn CPU emulation, zero JIT entitlements.
//   - Binds strictly to 127.0.0.1:<port> (default 6969, INADDR_LOOPBACK only).
//   - Zero boot-time network I/O: provisions lazily on first request, persists encrypted ADI
//     profiles atomically (0600 tmp+fsync+rename) under /private/var/db/unixnu-auth/adi,
//     and serves all subsequent OTPs offline (<0.2 ms).
//   - Provisions with Mac OS X 26.6 identity (required by Apple GSA policy) and exposes it under
//     X-Redwood-GSA-Client-Info / X-Redwood-GSA-Device-Id while omitting raw X-MMe-Client-Info /
//     X-Mme-Device-Id from generic responses so non-GSA callers (AppStore/appstored) preserve
//     authentic native iOS headers.
//   - Endpoints:
//       GET  /  |  /v1/headers  |  /anisette  |  /reprovision   -> GSA Anisette (dsid=-2)
//       GET  /store  |  POST /store/start  |  POST /store/finish  |  GET /store/erase -> Store AMD (dsid=-1)
//       GET  /md?dsid=N  |  DELETE /md?dsid=N  |  POST /md/start?dsid=N  |  POST /md/finish?dsid=N&session_id=S  |  GET /md/erase?dsid=N
//       GET  /kbsync?dsid=N[&hw=12or40hex]                       -> 212-byte FairPlay kbsync packet
//       GET  /health                                              -> daemon & profile status

#import <Foundation/Foundation.h>
#include <Security/Security.h>
#include <apple_auth/core.hpp>
#include <apple_auth/store_core.hpp>
#include <os/log.h>

#include "anisetted_http.h"
#ifdef __APPLE__
#include <sys/event.h>
#endif
#include "fpdec.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#define FUXI_ANI_DEFAULT_STATE_DIR "/private/var/db/unixnu-auth/adi"
#define FUXI_ANI_PROFILE_NAME      "adi.pb"
#define FUXI_ANI_STORE_PROF_NAME   "adi.pb"
#define FUXI_ANI_PROV_CLIENT_INFO  "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
#define FUXI_ANI_PROV_USER_AGENT   "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"
#define FUXI_ANI_PROV_APP_NAME     "Setup"
#define FUXI_ANI_STORE_USER_AGENT  "Configurator/2.17 (Macintosh; OS X 15.2; 24C101) AppleWebKit/0620.1.16.11.6"
#define FUXI_ANI_STORE_FINISH_URL  "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish"
#define FUXI_ANI_DEFAULT_RINFO     "17106176"

static volatile sig_atomic_t g_stop = 0;
static os_log_t g_log = NULL;

static void
handle_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void
fuxi_set_socket_flags(int fd)
{
    if (fd < 0) return;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

static int64_t
fuxi_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return (int64_t)time(NULL) * 1000LL;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static NSString *
safe_nsstr(const char *s, NSString *fallback)
{
    if (s == NULL) return fallback;
    NSString *ns = [NSString stringWithUTF8String:s];
    return ns != nil ? ns : fallback;
}

static std::string
json_escape(const std::string &in)
{
    std::string out;
    out.reserve(in.size() + 8u);
    for (unsigned char c : in) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back((char)c);
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\r') {
            out += "\\r";
        } else if (c == '\t') {
            out += "\\t";
        } else if (c < 0x20u) {
            char buf[8];
            snprintf(buf, sizeof(buf), "\\u%04x", (unsigned)c);
            out += buf;
        } else {
            out.push_back((char)c);
        }
    }
    return out;
}

static std::string
bytes_to_hex(const uint8_t *buf, size_t len, bool upper)
{
    static const char lo[] = "0123456789abcdef";
    static const char hi[] = "0123456789ABCDEF";
    const char *lut = upper ? hi : lo;
    std::string out;
    out.reserve(len * 2u);
    for (size_t i = 0; i < len; i++) {
        out.push_back(lut[(buf[i] >> 4) & 0x0f]);
        out.push_back(lut[buf[i] & 0x0f]);
    }
    return out;
}

static bool
hex_to_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    if (!hex || strlen(hex) != out_len * 2u) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < out_len; i++) {
        int a = nib(hex[i * 2u]);
        int b = nib(hex[i * 2u + 1u]);
        if (a < 0 || b < 0) return false;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return true;
}

static std::string
iso_utc_now(void)
{
    time_t now = time(NULL);
    struct tm gmt;
    gmtime_r(&now, &gmt);
    char buf[32];
    snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
             gmt.tm_year + 1900, gmt.tm_mon + 1, gmt.tm_mday,
             gmt.tm_hour, gmt.tm_min, gmt.tm_sec);
    return std::string(buf);
}

static bool
atomic_write_file(const std::string &path, const void *data, size_t len, mode_t mode)
{
    std::string tmp = path + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return false;
    const uint8_t *p = (const uint8_t *)data;
    size_t written = 0u;
    while (written < len) {
        ssize_t n = write(fd, p + written, len - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            unlink(tmp.c_str());
            return false;
        }
        written += (size_t)n;
    }
    (void)fchmod(fd, mode);
    (void)fsync(fd);
    close(fd);
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    return true;
}

static bool
read_whole_file(const std::string &path, std::vector<uint8_t> &out, size_t max_bytes)
{
    out.clear();
    int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (size_t)st.st_size > max_bytes) {
        close(fd);
        return false;
    }
    out.resize((size_t)st.st_size);
    size_t got = 0u;
    while (got < out.size()) {
        ssize_t n = read(fd, out.data() + got, out.size() - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            out.clear();
            return false;
        }
        got += (size_t)n;
    }
    close(fd);
    return true;
}

static void
ensure_dir_tree(const std::string &dir)
{
    size_t slash = dir.rfind('/');
    if (slash != std::string::npos && slash > 0u) {
        std::string parent = dir.substr(0, slash);
        (void)mkdir(parent.c_str(), 0755);
    }
    (void)mkdir(dir.c_str(), 0700);
    (void)chmod(dir.c_str(), 0700);
}

// ============================================================================
// Multi-IPv4 Fast-Failover DNS + SecureTransport HTTPS Client (Apple Root CA)
// with NSURLSession fallback (for Wi-Fi HTTP proxy setups).
// ============================================================================
static void
push_unique_ip(std::vector<struct in_addr> &out, struct in_addr a)
{
    if (a.s_addr == 0u || a.s_addr == htonl(INADDR_LOOPBACK)) return;
    for (const auto &ex : out) {
        if (ex.s_addr == a.s_addr) return;
    }
    out.push_back(a);
}

static void
udp_dns_a_all(const char *server_ip, const char *host, std::vector<struct in_addr> &out)
{
    if (server_ip == NULL || host == NULL || host[0] == '\0' || strlen(host) > 200u) return;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return;
    fuxi_set_socket_flags(fd);
    struct timeval tv = { 2, 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(53);
    if (inet_pton(AF_INET, server_ip, &sa.sin_addr) != 1) {
        close(fd);
        return;
    }

    uint8_t pkt[256];
    memset(pkt, 0, sizeof(pkt));
    uint16_t qid = (uint16_t)(arc4random() & 0xffffu);
    pkt[0] = (uint8_t)(qid >> 8);
    pkt[1] = (uint8_t)(qid & 0xffu);
    pkt[2] = 0x01;
    pkt[5] = 0x01;
    size_t pos = 12u;
    const char *p = host;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0u || l > 63u || pos + 1u + l + 5u > sizeof(pkt)) {
            close(fd);
            return;
        }
        pkt[pos++] = (uint8_t)l;
        memcpy(pkt + pos, p, l);
        pos += l;
        if (!dot) break;
        p = dot + 1;
    }
    pkt[pos++] = 0;
    pkt[pos++] = 0; pkt[pos++] = 1;
    pkt[pos++] = 0; pkt[pos++] = 1;

    if (sendto(fd, pkt, pos, 0, (struct sockaddr *)&sa, sizeof(sa)) != (ssize_t)pos) {
        close(fd);
        return;
    }
    int64_t dns_deadline = fuxi_monotonic_ms() + 1800LL;
    ssize_t n = -1;
    uint8_t resp[512];
    while (!g_stop) {
        int64_t rem = dns_deadline - fuxi_monotonic_ms();
        if (rem <= 0) break;
        int wait_ms = (rem < 250LL) ? (int)rem : 250;
        struct pollfd dpfd;
        dpfd.fd = fd;
        dpfd.events = POLLIN;
        dpfd.revents = 0;
        int pr = poll(&dpfd, 1, wait_ms);
        if (pr > 0 && (dpfd.revents & POLLIN) != 0) {
            n = recvfrom(fd, resp, sizeof(resp), 0, NULL, NULL);
            break;
        }
        if (pr < 0 && errno != EINTR) break;
    }
    close(fd);
    if (n < 12 || resp[0] != pkt[0] || resp[1] != pkt[1] || (resp[2] & 0x80u) == 0u) return;

    size_t rlen_total = (size_t)n;
    uint16_t qdcount = (uint16_t)((resp[4] << 8) | resp[5]);
    uint16_t ancount = (uint16_t)((resp[6] << 8) | resp[7]);
    size_t off = 12u;
    for (uint16_t q = 0u; q < qdcount; q++) {
        if (!fuxi_ani_skip_dns_name(resp, rlen_total, off, &off) || off + 4u > rlen_total) {
            return;
        }
        off += 4u;
    }
    for (uint16_t i = 0u; i < ancount && off < rlen_total; i++) {
        if (!fuxi_ani_skip_dns_name(resp, rlen_total, off, &off)) break;
        if (off + 10u > rlen_total) break;
        uint16_t rtype = (uint16_t)((resp[off] << 8) | resp[off + 1]);
        uint16_t rlen = (uint16_t)((resp[off + 8] << 8) | resp[off + 9]);
        off += 10u;
        if (rlen > rlen_total - off) break;
        if (rtype == 1u && rlen == 4u) {
            struct in_addr a;
            memcpy(&a.s_addr, resp + off, 4);
            push_unique_ip(out, a);
        }
        off += rlen;
    }
}

typedef const void *(*fuxi_sc_create_t)(CFAllocatorRef, CFStringRef, void *, void *);
typedef CFPropertyListRef (*fuxi_sc_copy_t)(const void *, CFStringRef);

static pthread_once_t g_sc_once = PTHREAD_ONCE_INIT;
static fuxi_sc_create_t g_sc_create = NULL;
static fuxi_sc_copy_t g_sc_copy = NULL;

static void
fuxi_resolve_sc_once(void)
{
    void *sc = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration",
                      RTLD_LAZY | RTLD_LOCAL);
    if (sc != NULL) {
        g_sc_create = (fuxi_sc_create_t)dlsym(sc, "SCDynamicStoreCreate");
        g_sc_copy = (fuxi_sc_copy_t)dlsym(sc, "SCDynamicStoreCopyValue");
    }
}

static std::vector<std::string>
discover_system_ipv4_dns_servers(void)
{
    std::vector<std::string> servers;
    auto add_v4 = [&](const char *s) {
        struct in_addr tmp;
        if (!s || inet_pton(AF_INET, s, &tmp) != 1) return;
        std::string ss(s);
        for (const auto &e : servers) if (e == ss) return;
        servers.push_back(ss);
    };

    (void)pthread_once(&g_sc_once, fuxi_resolve_sc_once);
    if (g_sc_create != NULL && g_sc_copy != NULL) {
        const void *store = g_sc_create(NULL, CFSTR("fuxi_anisetted"), NULL, NULL);
        if (store) {
            CFPropertyListRef gd = g_sc_copy(store, CFSTR("State:/Network/Global/DNS"));
            if (gd && CFGetTypeID(gd) == CFDictionaryGetTypeID()) {
                NSDictionary *d = (__bridge NSDictionary *)gd;
                NSArray *addrs = d[@"ServerAddresses"];
                if ([addrs isKindOfClass:[NSArray class]]) {
                    for (id item in addrs) {
                        if ([item isKindOfClass:[NSString class]]) add_v4([(NSString *)item UTF8String]);
                    }
                }
            }
            if (gd) CFRelease(gd);

            CFPropertyListRef g4 = g_sc_copy(store, CFSTR("State:/Network/Global/IPv4"));
            if (g4 && CFGetTypeID(g4) == CFDictionaryGetTypeID()) {
                NSDictionary *d = (__bridge NSDictionary *)g4;
                NSString *router = d[@"Router"];
                if ([router isKindOfClass:[NSString class]]) add_v4(router.UTF8String);
            }
            if (g4) CFRelease(g4);
            CFRelease(store);
        }
    }
    return servers;
}

struct BadIpEntry {
    uint32_t addr;
    int64_t  until_ms;
};
static BadIpEntry g_bad_ips[16];
static pthread_mutex_t g_bad_ip_mu = PTHREAD_MUTEX_INITIALIZER;

static bool
is_bad_ip(struct in_addr a)
{
    int64_t now_ms = fuxi_monotonic_ms();
    bool bad = false;
    pthread_mutex_lock(&g_bad_ip_mu);
    for (size_t i = 0; i < sizeof(g_bad_ips) / sizeof(g_bad_ips[0]); i++) {
        if (g_bad_ips[i].addr == a.s_addr && g_bad_ips[i].until_ms > now_ms) {
            bad = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_bad_ip_mu);
    return bad;
}

static void
mark_bad_ip(struct in_addr a)
{
    int64_t now_ms = fuxi_monotonic_ms();
    pthread_mutex_lock(&g_bad_ip_mu);
    size_t slot = 0;
    int64_t oldest_until = INT64_MAX;
    for (size_t i = 0; i < sizeof(g_bad_ips) / sizeof(g_bad_ips[0]); i++) {
        if (g_bad_ips[i].addr == a.s_addr || g_bad_ips[i].until_ms <= now_ms) {
            slot = i;
            break;
        }
        if (g_bad_ips[i].until_ms < oldest_until) {
            oldest_until = g_bad_ips[i].until_ms;
            slot = i;
        }
    }
    g_bad_ips[slot].addr = a.s_addr;
    g_bad_ips[slot].until_ms = now_ms + 600000LL;
    pthread_mutex_unlock(&g_bad_ip_mu);
}

static int
connect_nonblock_ms(struct in_addr addr, uint16_t port, int timeout_ms)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    fuxi_set_socket_flags(fd);
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr = addr;

    int rc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
    if (rc != 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (rc != 0) {
        int64_t deadline = fuxi_monotonic_ms() + (int64_t)timeout_ms;
        for (;;) {
            if (g_stop) {
                close(fd);
                return -1;
            }
            int64_t rem = deadline - fuxi_monotonic_ms();
            if (rem <= 0) {
                close(fd);
                return -1;
            }
            int slice = (rem < 250LL) ? (int)rem : 250;
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, slice);
            if (pr < 0 && errno == EINTR) continue;
            if (pr == 0) continue;
            if (pr < 0) {
                close(fd);
                return -1;
            }
            break;
        }
        int so_err = 0;
        socklen_t elen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 || so_err != 0) {
            close(fd);
            return -1;
        }
    }
    (void)fcntl(fd, F_SETFL, fl);
    struct timeval tv = { 10, 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static OSStatus
st_read(SSLConnectionRef conn, void *data, size_t *len)
{
    int fd = *(const int *)conn;
    size_t want = *len, got = 0;
    while (got < want) {
        ssize_t n = recv(fd, (uint8_t *)data + got, want - got, 0);
        if (n > 0) got += (size_t)n;
        else if (n == 0) { *len = got; return errSSLClosedGraceful; }
        else if (errno == EINTR) continue;
        else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            *len = got;
            return got > 0 ? (OSStatus)noErr : (OSStatus)errSSLClosedAbort;
        } else {
            *len = got;
            return errSSLClosedAbort;
        }
    }
    *len = got;
    return noErr;
}

static OSStatus
st_write(SSLConnectionRef conn, const void *data, size_t *len)
{
    int fd = *(const int *)conn;
    size_t want = *len, sent = 0;
    while (sent < want) {
        ssize_t n = send(fd, (const uint8_t *)data + sent, want - sent, 0);
        if (n > 0) sent += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else { *len = sent; return errSSLClosedAbort; }
    }
    *len = sent;
    return noErr;
}

static NSData *
https_apple_ipv4(NSString *method, NSURL *u, NSDictionary<NSString *, NSString *> *hdrs,
                 NSData *body, long *statusOut)
{
    NSString *host = u.host;
    NSString *path = u.path.length ? u.path : @"/";
    if (u.query.length) path = [path stringByAppendingFormat:@"?%@", u.query];

    std::vector<struct in_addr> ips;
    auto count_good = [&](size_t from_idx, bool *has_fake_out) -> size_t {
        size_t good = 0u;
        bool fake = false;
        for (size_t i = from_idx; i < ips.size(); i++) {
            if (fuxi_ani_is_fake_ip_v4(ntohl(ips[i].s_addr))) {
                fake = true;
            }
            if (!is_bad_ip(ips[i])) {
                good++;
            }
        }
        if (has_fake_out != NULL) *has_fake_out = fake;
        return good;
    };

    bool has_fake_ip = false;
    size_t sys_good = 0u;
    auto sys_servers = discover_system_ipv4_dns_servers();
    for (const auto &srv : sys_servers) {
        if (g_stop) return nil;
        udp_dns_a_all(srv.c_str(), host.UTF8String, ips);
        sys_good = count_good(0u, &has_fake_ip);
        if (fuxi_ani_dns_should_stop(sys_good, true, has_fake_ip)) {
            break;
        }
    }
    if (g_stop) return nil;
    if (sys_good == 0u) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host.UTF8String, "443", &hints, &res) == 0 && res) {
            for (struct addrinfo *p = res; p; p = p->ai_next) {
                push_unique_ip(ips, ((struct sockaddr_in *)p->ai_addr)->sin_addr);
            }
            freeaddrinfo(res);
            sys_good = count_good(0u, &has_fake_ip);
        }
    }

    int fd = -1;
    SSLContextRef ssl = NULL;
    char ipbuf[64] = "";
    int tls_attempts = 0;
    auto try_connect_range = [&](size_t start_idx, size_t end_idx) {
        for (int pass = 0; pass < 2 && ssl == NULL && !g_stop; pass++) {
            for (size_t idx = start_idx; idx < end_idx; idx++) {
                const auto &ip = ips[idx];
                if (g_stop || tls_attempts >= 4) break;
                bool bad = is_bad_ip(ip);
                if ((pass == 0 && bad) || (pass == 1 && !bad)) continue;
                inet_ntop(AF_INET, &ip, ipbuf, sizeof(ipbuf));
                int cand_fd = connect_nonblock_ms(ip, 443, 1800);
                if (cand_fd < 0) {
                    if (pass == 0) mark_bad_ip(ip);
                    continue;
                }
                tls_attempts++;
                SSLContextRef cand_ssl = SSLCreateContext(NULL, kSSLClientSide, kSSLStreamType);
                if (!cand_ssl) {
                    close(cand_fd);
                    continue;
                }
                fd = cand_fd;
                SSLSetIOFuncs(cand_ssl, st_read, st_write);
                SSLSetConnection(cand_ssl, &fd);
                SSLSetPeerDomainName(cand_ssl, host.UTF8String, strlen(host.UTF8String));
                OSStatus hs = SSLHandshake(cand_ssl);
                if (hs != noErr) {
                    os_log_error(g_log, "unixnu-anisetted: TLS handshake %{public}@ (%{public}s) err=%d",
                                 host, ipbuf, (int)hs);
                    CFRelease(cand_ssl);
                    close(fd);
                    fd = -1;
                    if (pass == 0) mark_bad_ip(ip);
                    continue;
                }
                ssl = cand_ssl;
                break;
            }
        }
    };

    size_t sys_end = ips.size();
    if (sys_end > 0u) {
        try_connect_range(0u, sys_end);
    }

    // Only query public DNS fallbacks if system DNS yielded no usable IP or direct ISP connect
    // failed on a non-Fake-IP network (never bypass Fake-IP 198.18.0.0/15 proxy routers).
    if (ssl == NULL && !g_stop &&
        fuxi_ani_dns_should_try_public_fallback(sys_good, has_fake_ip, sys_end > 0u)) {
        static const char *const kFallbackDns[] = { "223.5.5.5", "119.29.29.29", "1.1.1.1" };
        size_t fb_start = ips.size();
        for (size_t i = 0u; i < sizeof(kFallbackDns) / sizeof(kFallbackDns[0]); i++) {
            if (g_stop) return nil;
            udp_dns_a_all(kFallbackDns[i], host.UTF8String, ips);
            size_t fb_good = count_good(fb_start, NULL);
            if (fuxi_ani_dns_should_stop(fb_good, false, false)) {
                break;
            }
        }
        if (ips.size() > fb_start && !g_stop) {
            try_connect_range(fb_start, ips.size());
        }
    }
    if (fd < 0 || ssl == NULL) {
        os_log_error(g_log, "unixnu-anisetted: direct IPv4 connect/TLS failed for %{public}@ (%zu candidates)",
                     host, ips.size());
        return nil;
    }

    NSMutableString *req = [NSMutableString stringWithFormat:@"%@ %@ HTTP/1.1\r\nHost: %@\r\nConnection: close\r\n",
                            method ?: @"GET", path, host];
    for (NSString *k in hdrs) {
        [req appendFormat:@"%@: %@\r\n", k, hdrs[k]];
    }
    if (body) {
        [req appendFormat:@"Content-Length: %lu\r\n", (unsigned long)body.length];
    }
    [req appendString:@"\r\n"];

    NSData *reqHdr = [req dataUsingEncoding:NSUTF8StringEncoding];
    size_t processed = 0;
    if (!reqHdr.length || SSLWrite(ssl, reqHdr.bytes, reqHdr.length, &processed) != noErr) {
        SSLClose(ssl); CFRelease(ssl); close(fd); return nil;
    }
    if (body.length > 0 && SSLWrite(ssl, body.bytes, body.length, &processed) != noErr) {
        SSLClose(ssl); CFRelease(ssl); close(fd); return nil;
    }

    NSMutableData *raw = [NSMutableData data];
    uint8_t buf[4096];
    int64_t read_deadline = fuxi_monotonic_ms() + 18000LL;
    for (;;) {
        if (g_stop || fuxi_monotonic_ms() >= read_deadline) break;
        size_t n = 0;
        OSStatus r = SSLRead(ssl, buf, sizeof(buf), &n);
        if (n > 0) {
            if (raw.length + n > 1048576u) break;
            [raw appendBytes:buf length:n];
        }
        if (r != noErr) break;
    }
    SSLClose(ssl);
    CFRelease(ssl);
    close(fd);

    const char *bytes = (const char *)raw.bytes;
    size_t len = raw.length;
    size_t hdr_end = 0u;
    if (!fuxi_ani_find_hdr_end(bytes, len, &hdr_end) || hdr_end < 4u) return nil;
    const char *sep = bytes + (hdr_end - 4u);
    long code = 0;
    if (!fuxi_ani_parse_http_status_line(bytes, (size_t)(sep - bytes), &code)) return nil;
    if (statusOut) *statusOut = code;
    NSString *hdrStr = [[NSString alloc] initWithBytes:bytes length:(size_t)(sep - bytes)
                                              encoding:NSISOLatin1StringEncoding];
    const uint8_t *bptr = (const uint8_t *)(sep + 4);
    size_t blen = len - hdr_end;
    NSData *outBody = nil;
    if ([hdrStr.lowercaseString containsString:@"transfer-encoding: chunked"]) {
        std::vector<uint8_t> unchunked(blen > 0u ? blen : 1u);
        size_t out_len = 0u;
        if (!fuxi_ani_decode_chunked_bounds(bptr, blen, unchunked.data(), unchunked.size(), &out_len)) {
            return nil;
        }
        outBody = [NSData dataWithBytes:unchunked.data() length:out_len];
    } else {
        outBody = [NSData dataWithBytes:bptr length:blen];
    }
    os_log_error(g_log, "unixnu-anisetted: HTTPS %{public}@ %{public}@ via %{public}s -> HTTP %ld (%lu B)",
                 method ?: @"GET", host, ipbuf, code, (unsigned long)outBody.length);
    return outBody;
}
#pragma clang diagnostic pop

// Fallback for Wi-Fi HTTP proxy setups where direct port-443 sockets cannot reach Apple directly.
static NSData *
https_apple_nsurlsession(NSString *method, NSURL *u, NSDictionary<NSString *, NSString *> *hdrs,
                         NSData *body, long *statusOut)
{
    static NSURLSession *s_session = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.timeoutIntervalForRequest = 10.0;
        cfg.timeoutIntervalForResource = 15.0;
        cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
        cfg.HTTPCookieAcceptPolicy = NSHTTPCookieAcceptPolicyNever;
        s_session = [NSURLSession sessionWithConfiguration:cfg];
    });

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:u];
    req.HTTPMethod = method ?: @"GET";
    for (NSString *k in hdrs) {
        [req setValue:hdrs[k] forHTTPHeaderField:k];
    }
    if (body.length > 0) {
        req.HTTPBody = body;
    }

    __block NSData *respData = nil;
    __block long respCode = 0;
    __block NSError *respErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask *task = [s_session dataTaskWithRequest:req
                                              completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
            respCode = (long)[(NSHTTPURLResponse *)resp statusCode];
        }
        respData = data;
        respErr = err;
        dispatch_semaphore_signal(sem);
    }];
    [task resume];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 16LL * NSEC_PER_SEC)) != 0) {
        [task cancel];
        os_log_error(g_log, "unixnu-anisetted: NSURLSession timeout %{public}@ %{public}@", method, u.host ?: @"");
        return nil;
    }
    if (respErr) {
        os_log_error(g_log, "unixnu-anisetted: NSURLSession error %{public}@ %{public}@ err=%{public}@",
                     method, u.host ?: @"", respErr.localizedDescription ?: @"");
    }
    if (statusOut) *statusOut = respCode;
    return respData;
}

static NSData *
https_apple_request(NSString *method, NSString *urlStr, NSDictionary<NSString *, NSString *> *hdrs,
                    NSData *body, long *statusOut)
{
    if (statusOut) *statusOut = 0;
    NSURL *u = [NSURL URLWithString:urlStr];
    NSString *host = u.host;
    if (!u || !host.length) return nil;
    NSString *lh = host.lowercaseString;
    if (![lh hasSuffix:@".apple.com"] && ![lh isEqualToString:@"apple.com"]) {
        os_log_error(g_log, "unixnu-anisetted: REFUSE non-apple host %{public}@", host);
        return nil;
    }
    NSData *res = https_apple_ipv4(method, u, hdrs, body, statusOut);
    if (res != nil) return res;
    if (g_stop) return nil;
    return https_apple_nsurlsession(method, u, hdrs, body, statusOut);
}

// ============================================================================
// Persistent Clean-Room ADI / Store AMD / Store MD / KBSYNC State Manager
// ============================================================================
struct AnisetteState {
    // Lock hierarchy (strictly outer -> inner): gsa_prov_mu or store_prov_mu BEFORE mu.
    // mu protects ONLY fast in-memory state and local file commits; it is NEVER held across
    // external DNS or HTTPS provisioning calls so /health, /kbsync, /md, and independent
    // endpoints never stall behind slow WAN provisioning.
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t gsa_prov_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t store_prov_mu = PTHREAD_MUTEX_INITIALIZER;
    std::string state_dir = FUXI_ANI_DEFAULT_STATE_DIR;
    apple_auth::HardwareId hw{};
    std::string device_id;
    std::string local_user_hash;
    std::string store_guid;
    std::string routing_info = FUXI_ANI_DEFAULT_RINFO;
    std::unique_ptr<apple_auth::Profile> profile;
    std::unique_ptr<apple_auth::Profile> store_profile;
    std::unordered_map<uint64_t, std::unique_ptr<apple_auth::Profile>> md_profiles;
    fuxi_prov_slot_meta_t prov_meta[FUXI_ANI_MAX_PROV_SESSIONS] = {};
    std::unique_ptr<apple_auth::ProvisioningSession> prov_sessions[FUXI_ANI_MAX_PROV_SESSIONS];
    uint32_t next_prov_sid = 1u;
    fuxi_ani_backoff_t gsa_backoff = {0u, 0LL};
    fuxi_ani_backoff_t store_backoff = {0u, 0LL};
    uint64_t gsa_epoch = 0ULL;
    uint64_t store_epoch = 0ULL;
    uint64_t gsa_hits = 0ULL;
    uint64_t store_hits = 0ULL;
    uint64_t kbsync_hits = 0ULL;

    std::string meta_path(void) const { return state_dir + "/state.json"; }
    std::string prof_path(void) const { return state_dir + "/profile.bin"; }
    std::string store_prof_path(void) const { return state_dir + "/store_profile.bin"; }
    std::string md_prof_path(uint64_t dsid) const {
        char buf[64];
        snprintf(buf, sizeof(buf), "/md_%llu.bin", (unsigned long long)dsid);
        return state_dir + std::string(buf);
    }

    void sweep_prov_locked(int64_t now) {
        for (size_t i = 0u; i < FUXI_ANI_MAX_PROV_SESSIONS; i++) {
            if (fuxi_prov_slot_is_expired(&prov_meta[i], now)) {
                prov_meta[i].active = false;
                prov_meta[i].session_id = 0u;
                prov_meta[i].dsid = 0ULL;
                prov_sessions[i].reset();
            }
        }
    }

    void ensure_identity_locked(void) {
        if (device_id.empty() || local_user_hash.empty()) {
            arc4random_buf(hw.data(), hw.size());
            uint8_t lu_raw[32];
            arc4random_buf(lu_raw, sizeof(lu_raw));
            local_user_hash = bytes_to_hex(lu_raw, sizeof(lu_raw), true);
            device_id = [[[NSUUID UUID] UUIDString] UTF8String];
            routing_info = FUXI_ANI_DEFAULT_RINFO;
        }
        if (store_guid.empty()) {
            uint8_t g_raw[6];
            arc4random_buf(g_raw, sizeof(g_raw));
            store_guid = bytes_to_hex(g_raw, sizeof(g_raw), true);
        }
    }

    bool save_meta_locked(void) const {
        NSDictionary *d = @{
            @"hw_hex": safe_nsstr(bytes_to_hex(hw.data(), hw.size(), false).c_str(), @""),
            @"device_id": safe_nsstr(device_id.c_str(), @""),
            @"local_user_hash": safe_nsstr(local_user_hash.c_str(), @""),
            @"store_guid": safe_nsstr(store_guid.c_str(), @""),
            @"rinfo": safe_nsstr(routing_info.c_str(), @FUXI_ANI_DEFAULT_RINFO),
        };
        NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
        if (!json.length) return false;
        return atomic_write_file(meta_path(), json.bytes, json.length, 0600);
    }

    void load_from_disk_locked(void) {
        std::vector<uint8_t> mb;
        if (!read_whole_file(meta_path(), mb, 16384u)) return;
        id obj = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:mb.data() length:mb.size()]
                                                 options:0
                                                   error:nil];
        if (![obj isKindOfClass:[NSDictionary class]]) return;
        NSDictionary *d = (NSDictionary *)obj;
        NSString *hwHex = d[@"hw_hex"];
        NSString *devId = d[@"device_id"];
        NSString *lu = d[@"local_user_hash"];
        NSString *sg = d[@"store_guid"];
        NSString *ri = d[@"rinfo"];
        if (![hwHex isKindOfClass:[NSString class]] ||
            ![devId isKindOfClass:[NSString class]] ||
            ![lu isKindOfClass:[NSString class]]) {
            return;
        }
        apple_auth::HardwareId parsed_hw{};
        if (!hex_to_bytes(hwHex.UTF8String, parsed_hw.data(), parsed_hw.size())) return;
        hw = parsed_hw;
        device_id = devId.UTF8String;
        local_user_hash = lu.UTF8String;
        if ([sg isKindOfClass:[NSString class]] && sg.length > 0) {
            store_guid = sg.UTF8String;
        }
        if ([ri isKindOfClass:[NSString class]] && ri.length > 0) {
            routing_info = ri.UTF8String;
        }

        std::vector<uint8_t> pb;
        if (read_whole_file(prof_path(), pb, 65536u)) {
            try {
                auto p = apple_auth::Profile::import_file(
                    apple_auth::ByteView(pb.data(), pb.size()), hw, FUXI_ANI_PROFILE_NAME);
                profile = std::make_unique<apple_auth::Profile>(std::move(p));
                os_log_error(g_log, "unixnu-anisetted: loaded persisted GSA profile (%zu B, rinfo=%{public}s, dev=%{public}s)",
                             pb.size(), routing_info.c_str(), device_id.c_str());
            } catch (const std::exception &e) {
                os_log_error(g_log, "unixnu-anisetted: persisted GSA profile invalid (%{public}s), will re-provision", e.what());
                profile.reset();
            }
        }

        std::vector<uint8_t> spb;
        if (read_whole_file(store_prof_path(), spb, 65536u)) {
            try {
                auto sp = apple_auth::Profile::import_file(
                    apple_auth::ByteView(spb.data(), spb.size()), hw, FUXI_ANI_STORE_PROF_NAME);
                store_profile = std::make_unique<apple_auth::Profile>(std::move(sp));
                os_log_error(g_log, "unixnu-anisetted: loaded persisted Store AMD profile (%zu B)", spb.size());
            } catch (const std::exception &e) {
                os_log_error(g_log, "unixnu-anisetted: persisted Store profile invalid (%{public}s), will re-provision", e.what());
                store_profile.reset();
            }
        }
    }

    std::string build_gsa_json_locked(void) {
        std::string out;
        if (!profile) return out;
        try {
            std::string mid = profile->machine_id_header();
            std::string otp = profile->otp_header(apple_auth::time_counter(time(NULL)));
            std::string now = iso_utc_now();
            gsa_hits++;
            if (gsa_hits <= 5 || (gsa_hits % 25) == 0) {
                os_log_error(g_log, "unixnu-anisetted: served GSA OTP #%llu (mdLen=%zu mdmLen=%zu rinfo=%{public}s)",
                             (unsigned long long)gsa_hits, otp.size(), mid.size(), routing_info.c_str());
            }
            NSDictionary *d = @{
                @"ok": @YES,
                @"X-Apple-I-MD": safe_nsstr(otp.c_str(), @""),
                @"X-Apple-I-MD-M": safe_nsstr(mid.c_str(), @""),
                @"X-Apple-I-MD-RINFO": safe_nsstr(routing_info.c_str(), @FUXI_ANI_DEFAULT_RINFO),
                @"X-Apple-I-MD-LU": safe_nsstr(local_user_hash.c_str(), @""),
                @"X-Apple-I-SRL-NO": @"0",
                @"X-Apple-I-Client-Time": safe_nsstr(now.c_str(), @""),
                @"X-Apple-I-TimeZone": @"UTC",
                @"X-Apple-Locale": @"en_US",
                @"X-Redwood-GSA-Client-Info": @FUXI_ANI_PROV_CLIENT_INFO,
                @"X-Redwood-GSA-Device-Id": safe_nsstr(device_id.c_str(), @""),
            };
            NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
            if (json.length) {
                out.assign((const char *)json.bytes, json.length);
            }
        } catch (const std::exception &e) {
            os_log_error(g_log, "unixnu-anisetted: GSA otp exception: %{public}s", e.what());
        }
        return out;
    }

    bool ensure_gsa_provisioned(bool force_reset) {
        pthread_mutex_lock(&gsa_prov_mu);

        apple_auth::HardwareId snap_hw{};
        std::string snap_dev;
        std::string snap_lu;
        uint64_t snap_epoch = 0ULL;

        pthread_mutex_lock(&mu);
        if (force_reset) {
            profile.reset();
            gsa_epoch++;
            unlink(prof_path().c_str());
            fuxi_ani_backoff_on_success(&gsa_backoff);
        }
        if (profile) {
            pthread_mutex_unlock(&mu);
            pthread_mutex_unlock(&gsa_prov_mu);
            return true;
        }
        int64_t now_ms = fuxi_monotonic_ms();
        if (!force_reset && fuxi_ani_backoff_is_open(&gsa_backoff, now_ms)) {
            pthread_mutex_unlock(&mu);
            pthread_mutex_unlock(&gsa_prov_mu);
            return false;
        }
        ensure_dir_tree(state_dir);
        ensure_identity_locked();
        snap_hw = hw;
        snap_dev = device_id;
        snap_lu = local_user_hash;
        snap_epoch = gsa_epoch;
        pthread_mutex_unlock(&mu);

        auto record_gsa_fail = [&]() {
            pthread_mutex_lock(&mu);
            int64_t dms = fuxi_ani_backoff_on_failure(&gsa_backoff, fuxi_monotonic_ms(), 2000LL, 30000LL);
            pthread_mutex_unlock(&mu);
            return dms;
        };

        NSMutableDictionary<NSString *, NSString *> *hdrs = [@{
            @"User-Agent": @FUXI_ANI_PROV_USER_AGENT,
            @"Content-Type": @"application/x-www-form-urlencoded",
            @"X-Mme-Device-Id": safe_nsstr(snap_dev.c_str(), @""),
            @"X-Apple-I-MD-LU": safe_nsstr(snap_lu.c_str(), @""),
            @"X-MMe-Client-Info": @FUXI_ANI_PROV_CLIENT_INFO,
            @"X-Apple-Client-App-Name": @FUXI_ANI_PROV_APP_NAME,
            @"X-Apple-I-Client-Time": safe_nsstr(iso_utc_now().c_str(), @""),
            @"X-Apple-I-TimeZone": @"UTC",
            @"X-Apple-Locale": @"en_US",
        } mutableCopy];

        long st = 0;
        NSData *bagData = https_apple_request(@"GET", @"https://gsa.apple.com/grandslam/GsService2/lookup", hdrs, nil, &st);
        if (st != 200 || !bagData.length) {
            int64_t dms = record_gsa_fail();
            os_log_error(g_log, "unixnu-anisetted: GSA lookup failed http=%ld backoff=%lldms", st, (long long)dms);
            pthread_mutex_unlock(&gsa_prov_mu);
            return false;
        }
        NSDictionary *bagPl = [NSPropertyListSerialization propertyListWithData:bagData options:0 format:NULL error:nil];
        NSDictionary *urls = [bagPl isKindOfClass:[NSDictionary class]] ? bagPl[@"urls"] : nil;
        NSString *startUrl = [urls isKindOfClass:[NSDictionary class]] ? urls[@"midStartProvisioning"] : nil;
        NSString *endUrl = [urls isKindOfClass:[NSDictionary class]] ? urls[@"midFinishProvisioning"] : nil;
        if (![startUrl isKindOfClass:[NSString class]] || !startUrl.length ||
            ![endUrl isKindOfClass:[NSString class]] || !endUrl.length) {
            (void)record_gsa_fail();
            os_log_error(g_log, "unixnu-anisetted: GSA lookup missing provisioning URLs");
            pthread_mutex_unlock(&gsa_prov_mu);
            return false;
        }

        hdrs[@"X-Apple-I-Client-Time"] = safe_nsstr(iso_utc_now().c_str(), @"");
        NSString *startXml = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict/></dict></plist>";
        NSData *spimResp = https_apple_request(@"POST", startUrl, hdrs,
                                               [startXml dataUsingEncoding:NSUTF8StringEncoding], &st);
        if (st != 200 || !spimResp.length) {
            (void)record_gsa_fail();
            os_log_error(g_log, "unixnu-anisetted: midStartProvisioning failed http=%ld", st);
            pthread_mutex_unlock(&gsa_prov_mu);
            return false;
        }
        NSDictionary *spimPl = [NSPropertyListSerialization propertyListWithData:spimResp options:0 format:NULL error:nil];
        NSDictionary *spimRespDict = [spimPl isKindOfClass:[NSDictionary class]] ? spimPl[@"Response"] : nil;
        NSString *spimB64 = [spimRespDict isKindOfClass:[NSDictionary class]] ? spimRespDict[@"spim"] : nil;
        NSData *spim = [spimB64 isKindOfClass:[NSString class]]
            ? [[NSData alloc] initWithBase64EncodedString:spimB64 options:0] : nil;
        if (!spim.length) {
            (void)record_gsa_fail();
            os_log_error(g_log, "unixnu-anisetted: midStartProvisioning missing spim");
            pthread_mutex_unlock(&gsa_prov_mu);
            return false;
        }

        try {
            apple_auth::ProvisioningSession ps(
                apple_auth::ByteView((const uint8_t *)spim.bytes, spim.length),
                snap_hw, (uint32_t)time(NULL), apple_auth::ProfilePlatform::mac);
            std::string cpimB64 = apple_auth::base64(ps.request());

            hdrs[@"X-Apple-I-Client-Time"] = safe_nsstr(iso_utc_now().c_str(), @"");
            NSString *endXml = [NSString stringWithFormat:
                @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict>"
                "<key>cpim</key><string>%s</string></dict></dict></plist>", cpimB64.c_str()];
            NSData *endResp = https_apple_request(@"POST", endUrl, hdrs,
                                                  [endXml dataUsingEncoding:NSUTF8StringEncoding], &st);
            if (st != 200 || !endResp.length) {
                (void)record_gsa_fail();
                os_log_error(g_log, "unixnu-anisetted: midFinishProvisioning failed http=%ld", st);
                pthread_mutex_unlock(&gsa_prov_mu);
                return false;
            }
            NSDictionary *endPl = [NSPropertyListSerialization propertyListWithData:endResp options:0 format:NULL error:nil];
            NSDictionary *er = [endPl isKindOfClass:[NSDictionary class]] ? endPl[@"Response"] : nil;
            NSString *ptmB64 = [er isKindOfClass:[NSDictionary class]] ? er[@"ptm"] : nil;
            NSString *tkB64 = [er isKindOfClass:[NSDictionary class]] ? er[@"tk"] : nil;
            NSString *ri = [er isKindOfClass:[NSDictionary class]] ? er[@"X-Apple-I-MD-RINFO"] : nil;
            NSData *ptm = [ptmB64 isKindOfClass:[NSString class]]
                ? [[NSData alloc] initWithBase64EncodedString:ptmB64 options:0] : nil;
            NSData *tk = [tkB64 isKindOfClass:[NSString class]]
                ? [[NSData alloc] initWithBase64EncodedString:tkB64 options:0] : nil;
            if (!ptm.length || tk.length != 16) {
                (void)record_gsa_fail();
                os_log_error(g_log, "unixnu-anisetted: midFinishProvisioning invalid ptm=%lu tk=%lu",
                             (unsigned long)ptm.length, (unsigned long)tk.length);
                pthread_mutex_unlock(&gsa_prov_mu);
                return false;
            }

            apple_auth::Block tkBlk{};
            memcpy(tkBlk.data(), tk.bytes, 16);
            auto p = ps.finish(apple_auth::ByteView((const uint8_t *)ptm.bytes, ptm.length), tkBlk);
            auto blob = p.export_file(snap_hw, FUXI_ANI_PROFILE_NAME);
            std::string new_rinfo = ([ri isKindOfClass:[NSString class]] && ri.length > 0)
                ? std::string(ri.UTF8String) : std::string(FUXI_ANI_DEFAULT_RINFO);

            pthread_mutex_lock(&mu);
            bool committed = false;
            if (gsa_epoch == snap_epoch) {
                routing_info = new_rinfo;
                (void)save_meta_locked();
                (void)atomic_write_file(prof_path(), blob.data(), blob.size(), 0600);
                profile = std::make_unique<apple_auth::Profile>(std::move(p));
                fuxi_ani_backoff_on_success(&gsa_backoff);
                committed = true;
            }
            pthread_mutex_unlock(&mu);
            if (committed) {
                os_log_error(g_log, "unixnu-anisetted: provisioned GSA OK (blob=%zu B, rinfo=%{public}s, dev=%{public}s)",
                             blob.size(), new_rinfo.c_str(), snap_dev.c_str());
            }
            pthread_mutex_unlock(&gsa_prov_mu);
            return committed;
        } catch (const std::exception &e) {
            (void)record_gsa_fail();
            os_log_error(g_log, "unixnu-anisetted: GSA provision exception: %{public}s", e.what());
            pthread_mutex_unlock(&gsa_prov_mu);
            return false;
        }
    }

    std::string build_headers_json(bool force_reprovision) {
        if (!force_reprovision) {
            pthread_mutex_lock(&mu);
            if (profile) {
                std::string out = build_gsa_json_locked();
                pthread_mutex_unlock(&mu);
                return out;
            }
            pthread_mutex_unlock(&mu);
        }
        if (!ensure_gsa_provisioned(force_reprovision)) {
            return "";
        }
        pthread_mutex_lock(&mu);
        std::string out = profile ? build_gsa_json_locked() : "";
        pthread_mutex_unlock(&mu);
        return out;
    }

    std::string build_store_json_locked(void) {
        std::string out;
        if (!store_profile) return out;
        try {
            std::string mid = store_profile->machine_id_header();
            std::string otp = store_profile->otp_header(apple_auth::time_counter(time(NULL)));
            store_hits++;
            if (store_hits <= 5 || (store_hits % 25) == 0) {
                os_log_error(g_log, "unixnu-anisetted: served Store AMD #%llu (amdLen=%zu amdMLen=%zu)",
                             (unsigned long long)store_hits, otp.size(), mid.size());
            }
            NSDictionary *d = @{
                @"ok": @YES,
                @"X-Apple-AMD": safe_nsstr(otp.c_str(), @""),
                @"X-Apple-AMD-M": safe_nsstr(mid.c_str(), @""),
                @"X-Apple-AMD-RINFO": safe_nsstr(routing_info.c_str(), @FUXI_ANI_DEFAULT_RINFO),
            };
            NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
            if (json.length) {
                out.assign((const char *)json.bytes, json.length);
            }
        } catch (const std::exception &e) {
            os_log_error(g_log, "unixnu-anisetted: store otp exception: %{public}s", e.what());
        }
        return out;
    }

    bool ensure_store_provisioned(bool force_reset) {
        pthread_mutex_lock(&store_prov_mu);

        apple_auth::HardwareId snap_hw{};
        std::string snap_dev;
        std::string snap_lu;
        std::string snap_guid;
        uint64_t snap_epoch = 0ULL;

        pthread_mutex_lock(&mu);
        if (force_reset) {
            store_profile.reset();
            store_epoch++;
            unlink(store_prof_path().c_str());
            fuxi_ani_backoff_on_success(&store_backoff);
        }
        if (store_profile) {
            pthread_mutex_unlock(&mu);
            pthread_mutex_unlock(&store_prov_mu);
            return true;
        }
        int64_t now_ms = fuxi_monotonic_ms();
        if (!force_reset && fuxi_ani_backoff_is_open(&store_backoff, now_ms)) {
            pthread_mutex_unlock(&mu);
            pthread_mutex_unlock(&store_prov_mu);
            return false;
        }
        ensure_dir_tree(state_dir);
        ensure_identity_locked();
        snap_hw = hw;
        snap_dev = device_id;
        snap_lu = local_user_hash;
        snap_guid = store_guid;
        snap_epoch = store_epoch;
        pthread_mutex_unlock(&mu);

        auto record_store_fail = [&]() {
            pthread_mutex_lock(&mu);
            int64_t dms = fuxi_ani_backoff_on_failure(&store_backoff, fuxi_monotonic_ms(), 2000LL, 30000LL);
            pthread_mutex_unlock(&mu);
            return dms;
        };

        NSMutableDictionary<NSString *, NSString *> *hdrs = [@{
            @"User-Agent": @FUXI_ANI_PROV_USER_AGENT,
            @"Content-Type": @"application/x-www-form-urlencoded",
            @"X-Mme-Device-Id": safe_nsstr(snap_dev.c_str(), @""),
            @"X-Apple-I-MD-LU": safe_nsstr(snap_lu.c_str(), @""),
            @"X-MMe-Client-Info": @FUXI_ANI_PROV_CLIENT_INFO,
            @"X-Apple-Client-App-Name": @FUXI_ANI_PROV_APP_NAME,
            @"X-Apple-I-Client-Time": safe_nsstr(iso_utc_now().c_str(), @""),
            @"X-Apple-I-TimeZone": @"UTC",
            @"X-Apple-Locale": @"en_US",
        } mutableCopy];

        long st = 0;
        NSData *bagData = https_apple_request(@"GET", @"https://gsa.apple.com/grandslam/GsService2/lookup", hdrs, nil, &st);
        if (st != 200 || !bagData.length) {
            int64_t dms = record_store_fail();
            os_log_error(g_log, "unixnu-anisetted: store lookup failed http=%ld backoff=%lldms", st, (long long)dms);
            pthread_mutex_unlock(&store_prov_mu);
            return false;
        }
        NSDictionary *bagPl = [NSPropertyListSerialization propertyListWithData:bagData options:0 format:NULL error:nil];
        NSDictionary *urls = [bagPl isKindOfClass:[NSDictionary class]] ? bagPl[@"urls"] : nil;
        NSString *startUrl = [urls isKindOfClass:[NSDictionary class]] ? urls[@"midStartProvisioning"] : nil;
        if (![startUrl isKindOfClass:[NSString class]] || !startUrl.length) {
            (void)record_store_fail();
            pthread_mutex_unlock(&store_prov_mu);
            return false;
        }

        hdrs[@"X-Apple-I-Client-Time"] = safe_nsstr(iso_utc_now().c_str(), @"");
        NSString *startXml = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict/></dict></plist>";
        NSData *spimResp = https_apple_request(@"POST", startUrl, hdrs,
                                               [startXml dataUsingEncoding:NSUTF8StringEncoding], &st);
        if (st != 200 || !spimResp.length) {
            (void)record_store_fail();
            os_log_error(g_log, "unixnu-anisetted: store midStartProvisioning failed http=%ld", st);
            pthread_mutex_unlock(&store_prov_mu);
            return false;
        }
        NSDictionary *spimPl = [NSPropertyListSerialization propertyListWithData:spimResp options:0 format:NULL error:nil];
        NSDictionary *spimRespDict = [spimPl isKindOfClass:[NSDictionary class]] ? spimPl[@"Response"] : nil;
        NSString *spimB64 = [spimRespDict isKindOfClass:[NSDictionary class]] ? spimRespDict[@"spim"] : nil;
        NSData *spim = [spimB64 isKindOfClass:[NSString class]]
            ? [[NSData alloc] initWithBase64EncodedString:spimB64 options:0] : nil;
        if (!spim.length) {
            (void)record_store_fail();
            pthread_mutex_unlock(&store_prov_mu);
            return false;
        }

        try {
            apple_auth::ProvisioningSession ps(
                apple_auth::ByteView((const uint8_t *)spim.bytes, spim.length),
                snap_hw, (uint32_t)time(NULL), apple_auth::ProfileKind::store);
            std::string cpimB64 = apple_auth::base64(ps.request());

            NSDictionary<NSString *, NSString *> *storeHdrs = @{
                @"User-Agent": @FUXI_ANI_STORE_USER_AGENT,
                @"Content-Type": @"application/x-apple-plist",
                @"Accept-Language": @"en-US",
            };
            NSString *endXml = [NSString stringWithFormat:
                @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                "<plist version=\"1.0\"><dict>"
                "<key>clientData</key><string>%s</string>"
                "<key>guid</key><string>%s</string>"
                "</dict></plist>", cpimB64.c_str(), snap_guid.c_str()];
            NSData *endResp = https_apple_request(@"POST", @FUXI_ANI_STORE_FINISH_URL, storeHdrs,
                                                  [endXml dataUsingEncoding:NSUTF8StringEncoding], &st);
            if (st != 200 || !endResp.length) {
                (void)record_store_fail();
                os_log_error(g_log, "unixnu-anisetted: store finish failed http=%ld", st);
                pthread_mutex_unlock(&store_prov_mu);
                return false;
            }
            NSDictionary *endPl = [NSPropertyListSerialization propertyListWithData:endResp options:0 format:NULL error:nil];
            NSString *siB64 = [endPl isKindOfClass:[NSDictionary class]] ? endPl[@"settingInfo"] : nil;
            NSString *tkB64 = [endPl isKindOfClass:[NSDictionary class]] ? endPl[@"transportKey"] : nil;
            NSData *si = [siB64 isKindOfClass:[NSString class]]
                ? [[NSData alloc] initWithBase64EncodedString:siB64 options:0] : nil;
            NSData *tk = [tkB64 isKindOfClass:[NSString class]]
                ? [[NSData alloc] initWithBase64EncodedString:tkB64 options:0] : nil;
            if (!si.length || tk.length != 16) {
                (void)record_store_fail();
                os_log_error(g_log, "unixnu-anisetted: store invalid settingInfo/transportKey");
                pthread_mutex_unlock(&store_prov_mu);
                return false;
            }

            apple_auth::Block tkBlk{};
            memcpy(tkBlk.data(), tk.bytes, 16);
            auto p = ps.finish(apple_auth::ByteView((const uint8_t *)si.bytes, si.length), tkBlk);
            auto blob = p.export_file(snap_hw, FUXI_ANI_STORE_PROF_NAME);

            pthread_mutex_lock(&mu);
            bool committed = false;
            if (store_epoch == snap_epoch) {
                (void)save_meta_locked();
                (void)atomic_write_file(store_prof_path(), blob.data(), blob.size(), 0600);
                store_profile = std::make_unique<apple_auth::Profile>(std::move(p));
                fuxi_ani_backoff_on_success(&store_backoff);
                committed = true;
            }
            pthread_mutex_unlock(&mu);
            if (committed) {
                os_log_error(g_log, "unixnu-anisetted: provisioned Store AMD OK (blob=%zu B)", blob.size());
            }
            pthread_mutex_unlock(&store_prov_mu);
            return committed;
        } catch (const std::exception &e) {
            (void)record_store_fail();
            os_log_error(g_log, "unixnu-anisetted: store provision exception: %{public}s", e.what());
            pthread_mutex_unlock(&store_prov_mu);
            return false;
        }
    }

    std::string build_store_headers_json(bool force_reprovision) {
        if (!force_reprovision) {
            pthread_mutex_lock(&mu);
            if (store_profile) {
                std::string out = build_store_json_locked();
                pthread_mutex_unlock(&mu);
                return out;
            }
            pthread_mutex_unlock(&mu);
        }
        if (!ensure_store_provisioned(force_reprovision)) {
            return "";
        }
        pthread_mutex_lock(&mu);
        std::string out = store_profile ? build_store_json_locked() : "";
        pthread_mutex_unlock(&mu);
        return out;
    }

    std::string build_kbsync_json(uint64_t dsid, const std::string &hw_hex_opt) {
        if (dsid == 0ULL) return "";
        std::string guid_hex;
        pthread_mutex_lock(&mu);
        bool had_guid = !store_guid.empty();
        ensure_identity_locked();
        if (!had_guid) {
            ensure_dir_tree(state_dir);
            (void)save_meta_locked();
        }
        guid_hex = store_guid;
        kbsync_hits++;
        uint64_t hit = kbsync_hits;
        pthread_mutex_unlock(&mu);

        std::vector<uint8_t> hw_bytes;
        std::string used_hex;
        if (fuxi_ani_is_valid_hw_hex(hw_hex_opt.c_str(), hw_hex_opt.size())) {
            hw_bytes.resize(hw_hex_opt.size() / 2u);
            if (hex_to_bytes(hw_hex_opt.c_str(), hw_bytes.data(), hw_bytes.size())) {
                used_hex = hw_hex_opt;
            } else {
                hw_bytes.clear();
            }
        }
        if (hw_bytes.empty()) {
            hw_bytes.resize(6u);
            if (!hex_to_bytes(guid_hex.c_str(), hw_bytes.data(), 6u)) {
                return "";
            }
            used_hex = guid_hex;
        }
        try {
            auto pkt = apple_auth::generate_kbsync(dsid, apple_auth::ByteView(hw_bytes.data(), hw_bytes.size()));
            std::string b64 = apple_auth::base64(pkt);
            if (hit <= 5 || (hit % 25) == 0) {
                os_log_error(g_log, "unixnu-anisetted: served kbsync #%llu (dsid=%llu bytes=%zu)",
                             (unsigned long long)hit, (unsigned long long)dsid, pkt.size());
            }
            NSDictionary *d = @{
                @"ok": @YES,
                @"kbsync": safe_nsstr(b64.c_str(), @""),
                @"bytes": @(pkt.size()),
                @"dsid": [NSString stringWithFormat:@"%llu", (unsigned long long)dsid],
                @"guid": safe_nsstr(used_hex.c_str(), @""),
            };
            NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
            if (json.length) {
                return std::string((const char *)json.bytes, json.length);
            }
        } catch (const std::exception &e) {
            os_log_error(g_log, "unixnu-anisetted: kbsync exception: %{public}s", e.what());
        }
        return "";
    }

    apple_auth::Profile *load_md_profile_locked(uint64_t dsid) {
        if (dsid == 0ULL || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1ULL)) return nullptr;
        auto it = md_profiles.find(dsid);
        if (it != md_profiles.end() && it->second) {
            return it->second.get();
        }
        std::vector<uint8_t> mb;
        if (!read_whole_file(md_prof_path(dsid), mb, 65536u)) {
            return nullptr;
        }
        try {
            auto p = apple_auth::Profile::import_file(
                apple_auth::ByteView(mb.data(), mb.size()), hw, FUXI_ANI_STORE_PROF_NAME);
            if (md_profiles.size() >= FUXI_ANI_MAX_MD_CACHE) {
                md_profiles.erase(md_profiles.begin());
            }
            auto up = std::make_unique<apple_auth::Profile>(std::move(p));
            apple_auth::Profile *raw = up.get();
            md_profiles[dsid] = std::move(up);
            return raw;
        } catch (const std::exception &e) {
            os_log_error(g_log, "unixnu-anisetted: persisted MD profile invalid dsid=%llu (%{public}s)",
                         (unsigned long long)dsid, e.what());
            unlink(md_prof_path(dsid).c_str());
            return nullptr;
        }
    }

    int build_md_headers_json(uint64_t dsid, std::string &out_json) {
        out_json.clear();
        pthread_mutex_lock(&mu);
        apple_auth::Profile *p = load_md_profile_locked(dsid);
        if (!p) {
            pthread_mutex_unlock(&mu);
            out_json = "{\"provisioned\":false}";
            return 404;
        }
        int status = 500;
        try {
            std::string mid = p->machine_id_header();
            std::string otp = p->otp_header(apple_auth::time_counter(time(NULL)));
            NSDictionary *d = @{
                @"ok": @YES,
                @"X-Apple-MD": safe_nsstr(otp.c_str(), @""),
                @"X-Apple-MD-M": safe_nsstr(mid.c_str(), @""),
            };
            NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
            if (json.length) {
                out_json.assign((const char *)json.bytes, json.length);
                status = 200;
            }
        } catch (const std::exception &e) {
            os_log_error(g_log, "unixnu-anisetted: md otp exception dsid=%llu (%{public}s)",
                         (unsigned long long)dsid, e.what());
            out_json = "{\"error\":\"md_otp_failed\"}";
        }
        pthread_mutex_unlock(&mu);
        return status;
    }

    int start_provisioning_json(uint64_t dsid, bool is_store_amd,
                                const std::vector<uint8_t> &req_body, std::string &out_json) {
        out_json.clear();
        std::vector<uint8_t> spim_bytes;
        if (req_body.empty()) {
            out_json = "{\"error\":\"empty_spim\"}";
            return 400;
        }
        if (req_body[0] == '{') {
            NSData *raw = [NSData dataWithBytes:req_body.data() length:req_body.size()];
            id obj = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
            NSString *b64 = [obj isKindOfClass:[NSDictionary class]] ? ((NSDictionary *)obj)[@"spim"] : nil;
            NSData *dec = [b64 isKindOfClass:[NSString class]]
                ? [[NSData alloc] initWithBase64EncodedString:b64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
            if (dec.length == 0) {
                out_json = "{\"error\":\"invalid_spim_json\"}";
                return 400;
            }
            spim_bytes.assign((const uint8_t *)dec.bytes, (const uint8_t *)dec.bytes + dec.length);
        } else {
            spim_bytes = req_body;
        }
        if (spim_bytes.size() < 64u || spim_bytes.size() > 4096u) {
            out_json = "{\"error\":\"invalid_spim_size\"}";
            return 400;
        }

        pthread_mutex_lock(&mu);
        ensure_dir_tree(state_dir);
        bool had_id = !device_id.empty();
        ensure_identity_locked();
        if (!had_id) (void)save_meta_locked();
        int64_t now = (int64_t)time(NULL);
        sweep_prov_locked(now);
        uint64_t eff_dsid = is_store_amd ? UINT64_MAX : dsid;
        int status = 500;
        try {
            auto ps = std::make_unique<apple_auth::ProvisioningSession>(
                apple_auth::ByteView(spim_bytes.data(), spim_bytes.size()),
                hw, (uint32_t)now, eff_dsid);
            std::string cpim_b64 = apple_auth::base64(ps->request());
            size_t slot = fuxi_prov_pick_slot(prov_meta, FUXI_ANI_MAX_PROV_SESSIONS, now);
            uint32_t sid = fuxi_prov_next_sid(&next_prov_sid);
            prov_sessions[slot].reset();
            prov_sessions[slot] = std::move(ps);
            prov_meta[slot].session_id = sid;
            prov_meta[slot].dsid = eff_dsid;
            prov_meta[slot].created_at = now;
            prov_meta[slot].is_store_amd = is_store_amd;
            prov_meta[slot].active = true;

            NSDictionary *d = @{
                @"session_id": @(sid),
                @"cpim": safe_nsstr(cpim_b64.c_str(), @""),
            };
            NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
            if (json.length) {
                out_json.assign((const char *)json.bytes, json.length);
                status = 200;
                os_log_error(g_log, "unixnu-anisetted: %{public}s start OK (dsid=%llu sid=%u spim=%zu B)",
                             is_store_amd ? "store" : "md", (unsigned long long)eff_dsid, sid, spim_bytes.size());
            }
        } catch (const std::exception &e) {
            os_log_error(g_log, "unixnu-anisetted: %{public}s start exception dsid=%llu: %{public}s",
                         is_store_amd ? "store" : "md", (unsigned long long)eff_dsid, e.what());
            NSDictionary *ed = @{
                @"error": @"start_failed",
                @"detail": safe_nsstr(e.what(), @"exception"),
            };
            NSData *ej = [NSJSONSerialization dataWithJSONObject:ed options:0 error:nil];
            out_json = ej.length ? std::string((const char *)ej.bytes, ej.length) : "{\"error\":\"start_failed\"}";
            status = 400;
        }
        pthread_mutex_unlock(&mu);
        return status;
    }

    int finish_provisioning_json(uint64_t dsid, bool is_store_amd, uint32_t sid,
                                 const std::vector<uint8_t> &req_body, std::string &out_json) {
        out_json.clear();
        if (req_body.empty()) {
            out_json = "{\"error\":\"empty_body\"}";
            return 400;
        }
        NSData *raw = [NSData dataWithBytes:req_body.data() length:req_body.size()];
        id obj = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
        if (![obj isKindOfClass:[NSDictionary class]]) {
            out_json = "{\"error\":\"invalid_json\"}";
            return 400;
        }
        NSDictionary *dict = (NSDictionary *)obj;
        NSString *siB64 = [dict[@"settingInfo"] isKindOfClass:[NSString class]] ? dict[@"settingInfo"] : nil;
        NSString *tkB64 = [dict[@"transportKey"] isKindOfClass:[NSString class]] ? dict[@"transportKey"] : nil;
        NSData *si = siB64.length
            ? [[NSData alloc] initWithBase64EncodedString:siB64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
        NSData *tk = tkB64.length
            ? [[NSData alloc] initWithBase64EncodedString:tkB64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
        if (!si.length || tk.length != 16) {
            out_json = "{\"error\":\"invalid_settingInfo_or_transportKey\"}";
            return 400;
        }
        apple_auth::Block tkBlk{};
        memcpy(tkBlk.data(), tk.bytes, 16);

        pthread_mutex_lock(&mu);
        int64_t now = (int64_t)time(NULL);
        sweep_prov_locked(now);
        uint64_t eff_dsid = is_store_amd ? UINT64_MAX : dsid;
        int idx = fuxi_prov_find_slot(prov_meta, FUXI_ANI_MAX_PROV_SESSIONS, sid, eff_dsid, is_store_amd, now);
        if (idx < 0 || !prov_sessions[idx]) {
            pthread_mutex_unlock(&mu);
            out_json = "{\"error\":\"session_not_found\"}";
            return 404;
        }
        int status = 500;
        try {
            auto p = prov_sessions[idx]->finish(
                apple_auth::ByteView((const uint8_t *)si.bytes, si.length), tkBlk);
            auto blob = p.export_file(hw, FUXI_ANI_STORE_PROF_NAME);
            (void)save_meta_locked();
            if (is_store_amd) {
                (void)atomic_write_file(store_prof_path(), blob.data(), blob.size(), 0600);
                store_profile = std::make_unique<apple_auth::Profile>(std::move(p));
            } else {
                (void)atomic_write_file(md_prof_path(dsid), blob.data(), blob.size(), 0600);
                if (md_profiles.size() >= FUXI_ANI_MAX_MD_CACHE && md_profiles.find(dsid) == md_profiles.end()) {
                    md_profiles.erase(md_profiles.begin());
                }
                md_profiles[dsid] = std::make_unique<apple_auth::Profile>(std::move(p));
            }
            prov_sessions[idx].reset();
            prov_meta[idx].active = false;
            prov_meta[idx].session_id = 0u;
            prov_meta[idx].dsid = 0ULL;
            os_log_error(g_log, "unixnu-anisetted: %{public}s finish OK (dsid=%llu sid=%u blob=%zu B)",
                         is_store_amd ? "store" : "md", (unsigned long long)eff_dsid, sid, blob.size());
            out_json = "{\"status\":\"ok\"}";
            status = 200;
        } catch (const std::exception &e) {
            os_log_error(g_log, "unixnu-anisetted: %{public}s finish exception dsid=%llu sid=%u: %{public}s",
                         is_store_amd ? "store" : "md", (unsigned long long)eff_dsid, sid, e.what());
            prov_sessions[idx].reset();
            prov_meta[idx].active = false;
            prov_meta[idx].session_id = 0u;
            prov_meta[idx].dsid = 0ULL;
            NSDictionary *ed = @{
                @"error": @"finish_failed",
                @"detail": safe_nsstr(e.what(), @"exception"),
            };
            NSData *ej = [NSJSONSerialization dataWithJSONObject:ed options:0 error:nil];
            out_json = ej.length ? std::string((const char *)ej.bytes, ej.length) : "{\"error\":\"finish_failed\"}";
            status = 500;
        }
        pthread_mutex_unlock(&mu);
        return status;
    }

    void erase_md_profile(uint64_t dsid) {
        pthread_mutex_lock(&mu);
        md_profiles.erase(dsid);
        unlink(md_prof_path(dsid).c_str());
        for (size_t i = 0u; i < FUXI_ANI_MAX_PROV_SESSIONS; i++) {
            if (prov_meta[i].active && !prov_meta[i].is_store_amd && prov_meta[i].dsid == dsid) {
                prov_meta[i].active = false;
                prov_meta[i].session_id = 0u;
                prov_meta[i].dsid = 0ULL;
                prov_sessions[i].reset();
            }
        }
        pthread_mutex_unlock(&mu);
        os_log_error(g_log, "unixnu-anisetted: erased MD profile dsid=%llu", (unsigned long long)dsid);
    }

    void erase_store_profile(void) {
        pthread_mutex_lock(&mu);
        store_profile.reset();
        store_epoch++;
        unlink(store_prof_path().c_str());
        fuxi_ani_backoff_on_success(&store_backoff);
        for (size_t i = 0u; i < FUXI_ANI_MAX_PROV_SESSIONS; i++) {
            if (prov_meta[i].active && prov_meta[i].is_store_amd) {
                prov_meta[i].active = false;
                prov_meta[i].session_id = 0u;
                prov_meta[i].dsid = 0ULL;
                prov_sessions[i].reset();
            }
        }
        pthread_mutex_unlock(&mu);
        os_log_error(g_log, "unixnu-anisetted: erased Store AMD profile");
    }

    std::string build_health_json(void) {
        pthread_mutex_lock(&mu);
        bool prov = (profile != nullptr);
        bool sprov = (store_profile != nullptr);
        size_t md_cnt = md_profiles.size();
        std::string ri = json_escape(routing_info);
        uint64_t gh = gsa_hits, sh = store_hits, kh = kbsync_hits;
        pthread_mutex_unlock(&mu);
        std::string ver = json_escape(apple_auth::version() ? apple_auth::version() : "unknown");
        char buf[512];
        snprintf(buf, sizeof(buf),
                 "{\"status\":\"ok\",\"engine\":\"redwood-apple-auth\","
                 "\"provisioned\":%s,\"store_provisioned\":%s,"
                 "\"md_v1\":true,\"md_count\":%zu,\"kbsync\":true,"
                 "\"gsa_hits\":%llu,\"store_hits\":%llu,\"kbsync_hits\":%llu,"
                 "\"rinfo\":\"%s\",\"version\":\"%s\"}",
                 prov ? "true" : "false", sprov ? "true" : "false", md_cnt,
                 (unsigned long long)gh, (unsigned long long)sh, (unsigned long long)kh,
                 ri.c_str(), ver.c_str());
        return std::string(buf);
    }
};

static AnisetteState g_state;

// ============================================================================
// Minimal Hardened Loopback HTTP/1.1 Server
// ============================================================================
static void
send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0u;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        sent += (size_t)n;
    }
}

static void
send_http_json(int cfd, int status, const char *reason, const std::string &body)
{
    char hdr[256];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "Cache-Control: no-store\r\n"
                     "Connection: close\r\n\r\n",
                     status, reason, body.size());
    if (n > 0) send_all(cfd, hdr, (size_t)n);
    if (!body.empty()) send_all(cfd, body.data(), body.size());
}

static void
send_http_html(int cfd, int status, const char *reason, const char *html)
{
    size_t len = html ? strlen(html) : 0u;
    char hdr[256];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: text/html; charset=utf-8\r\n"
                     "Content-Length: %zu\r\n"
                     "Cache-Control: no-store\r\n"
                     "Connection: close\r\n\r\n",
                     status, reason, len);
    if (n > 0) send_all(cfd, hdr, (size_t)n);
    if (len > 0u) send_all(cfd, html, len);
}

static void
send_http_binary(int cfd, int status, const char *reason, const uint8_t *data, size_t len)
{
    char hdr[256];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: application/octet-stream\r\n"
                     "Content-Length: %zu\r\n"
                     "Cache-Control: no-store\r\n"
                     "Connection: close\r\n\r\n",
                     status, reason, len);
    if (n > 0) send_all(cfd, hdr, (size_t)n);
    if (data && len > 0u) send_all(cfd, data, len);
}

static bool
absinthe_relay_load(char *host_out, size_t host_cap, uint16_t *port_out)
{
    if (host_out && host_cap > 0u) host_out[0] = '\0';
    if (port_out) *port_out = 16969u;
    static const char *const kPaths[] = {
        "/private/var/db/unixnu-auth/absinthe-relay.txt",
        "/private/var/db/fuxi-absinthe-relay.txt",
        "/private/var/ngpu/etc/absinthe-relay.txt",
    };
    for (size_t i = 0; i < sizeof(kPaths) / sizeof(kPaths[0]); ++i) {
        FILE *f = fopen(kPaths[i], "r");
        if (!f) continue;
        char line[128] = {0};
        const char *got = fgets(line, sizeof(line), f);
        fclose(f);
        if (!got) continue;
        line[strcspn(line, "\r\n \t#")] = 0;
        if (!line[0]) continue;
        uint16_t port = 16969u;
        char *colon = strchr(line, ':');
        if (colon) {
            *colon = 0;
            unsigned long p = strtoul(colon + 1, NULL, 10);
            if (p > 0ul && p <= 65535ul) port = (uint16_t)p;
        }
        if (!line[0]) continue;
        strlcpy(host_out, line, host_cap);
        *port_out = port;
        return true;
    }
    return false;
}

static int
absinthe_connect_timeout(const char *host, uint16_t port, int timeout_ms, int *err_out)
{
    if (err_out) *err_out = 0;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        if (err_out) *err_out = errno;
        return -1;
    }
    fuxi_set_socket_flags(fd);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        if (err_out) *err_out = EINVAL;
        close(fd);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        if (err_out) *err_out = errno;
        close(fd);
        return -1;
    }
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc != 0) {
        if (errno != EINPROGRESS) {
            if (err_out) *err_out = errno;
            close(fd);
            return -1;
        }
        struct pollfd pfd = { fd, POLLOUT, 0 };
        int pr;
        do {
            pr = poll(&pfd, 1, timeout_ms);
        } while (pr < 0 && errno == EINTR);
        int so_err = 0;
        socklen_t so_len = sizeof(so_err);
        if (pr <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
            if (err_out) *err_out = (pr == 0) ? ETIMEDOUT : (so_err ? so_err : errno);
            close(fd);
            return -1;
        }
    }
    (void)fcntl(fd, F_SETFL, flags);
    return fd;
}

static bool
http_forward_to_host(const char *host, uint16_t port,
                     const char *method, const char *req_path,
                     const uint8_t *req_body, size_t req_len,
                     int conn_timeout_ms, int io_timeout_sec,
                     bool retry_timeout,
                     std::vector<uint8_t> &resp_body_out, int *err_out)
{
    resp_body_out.clear();
    if (err_out) *err_out = 0;
    int err = 0;
    int fd = absinthe_connect_timeout(host, port, conn_timeout_ms, &err);
    if (fd < 0 && retry_timeout && err == ETIMEDOUT) {
        fd = absinthe_connect_timeout(host, port, conn_timeout_ms, &err);
    }
    if (fd < 0) {
        if (err_out) *err_out = err;
        return false;
    }
    struct timeval tv = { io_timeout_sec, 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    char hdr[256];
    int hl = snprintf(hdr, sizeof(hdr),
                      "%s %s HTTP/1.1\r\nHost: %s:%u\r\nContent-Type: application/octet-stream\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                      method, req_path, host, (unsigned)port, req_len);
    if (hl > 0) send_all(fd, hdr, (size_t)hl);
    if (req_body && req_len > 0u) send_all(fd, req_body, req_len);

    std::vector<uint8_t> raw;
    raw.reserve(2048u);
    uint8_t chunk[2048];
    for (;;) {
        ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (n < 0 && raw.empty()) err = errno;
            break;
        }
        if (raw.size() + (size_t)n > 262144u) break;
        raw.insert(raw.end(), chunk, chunk + n);
    }
    close(fd);

    size_t hdr_end = 0u;
    if (!fuxi_ani_find_hdr_end((const char *)raw.data(), raw.size(), &hdr_end)) {
        if (err_out) *err_out = err ? err : EPROTO;
        return false;
    }
    if (hdr_end < 12u ||
        (memcmp(raw.data(), "HTTP/1.1 200", 12u) != 0 && memcmp(raw.data(), "HTTP/1.0 200", 12u) != 0)) {
        if (err_out) *err_out = EIO;
        return false;
    }
    resp_body_out.assign(raw.begin() + (ptrdiff_t)hdr_end, raw.end());
    return !resp_body_out.empty();
}

static bool
absinthe_forward_http(const char *method, const char *req_path,
                      const uint8_t *req_body, size_t req_len,
                      int conn_timeout_ms, int io_timeout_sec,
                      bool retry_timeout,
                      std::vector<uint8_t> &resp_body_out, int *err_out)
{
    char host[64] = {0};
    uint16_t port = 16969u;
    if (!absinthe_relay_load(host, sizeof(host), &port)) {
        resp_body_out.clear();
        if (err_out) *err_out = ENOENT;
        return false;
    }
    return http_forward_to_host(host, port, method, req_path, req_body, req_len,
                                conn_timeout_ms, io_timeout_sec, retry_timeout,
                                resp_body_out, err_out);
}

static int64_t g_local_sapd_dead_until_ms = 0LL;
static int64_t g_local_nac_dead_until_ms = 0LL;

static const char *
http_reason(int status)
{
    switch (status) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 413: return "Payload Too Large";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    default:  return "Error";
    }
}

static bool
recv_http_request(int cfd, std::string &method_out, std::string &path_out,
                  std::vector<uint8_t> &body_out, int &err_status_out)
{
    method_out.clear();
    path_out.clear();
    body_out.clear();
    err_status_out = 400;

    std::vector<uint8_t> raw;
    raw.reserve(1024u);
    size_t hdr_end = 0u;
    char chunk[2048];

    while (!fuxi_ani_find_hdr_end((const char *)raw.data(), raw.size(), &hdr_end)) {
        if (raw.size() >= FUXI_ANI_MAX_HDR_BYTES) {
            err_status_out = 400;
            return false;
        }
        size_t want = sizeof(chunk);
        if (raw.size() + want > FUXI_ANI_MAX_HDR_BYTES) {
            want = FUXI_ANI_MAX_HDR_BYTES - raw.size();
        }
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
    while (rl_end + 1u < hdr_end && !(raw[rl_end] == '\r' && raw[rl_end + 1u] == '\n')) {
        unsigned char c = raw[rl_end];
        if (c < 0x20u || c == 0x7fu) { err_status_out = 400; return false; }
        rl_end++;
    }
    const char *rl = (const char *)raw.data();
    size_t sp1 = 0u;
    while (sp1 < rl_end && rl[sp1] != ' ') sp1++;
    if (sp1 == 0u || sp1 > 15u || sp1 + 1u >= rl_end) { err_status_out = 400; return false; }
    size_t pstart = sp1 + 1u;
    size_t sp2 = pstart;
    while (sp2 < rl_end && rl[sp2] != ' ') sp2++;
    size_t plen = sp2 - pstart;
    if (plen == 0u || plen > 255u || rl[pstart] != '/') { err_status_out = 400; return false; }
    if (sp2 < rl_end) {
        size_t vstart = sp2 + 1u;
        if (rl_end - vstart < 7u || memcmp(rl + vstart, "HTTP/1.", 7u) != 0) {
            err_status_out = 400;
            return false;
        }
    }
    method_out.assign(rl, sp1);
    path_out.assign(rl + pstart, plen);

    size_t content_len = 0u;
    if (!fuxi_ani_parse_content_length((const char *)raw.data(), hdr_end, &content_len, &err_status_out)) {
        return false;
    }

    size_t total_need = hdr_end + content_len;
    while (raw.size() < total_need) {
        size_t remain = total_need - raw.size();
        size_t want = remain < sizeof(chunk) ? remain : sizeof(chunk);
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

static void
parse_query_params(const char *path, uint64_t *dsid_out, uint32_t *sid_out, std::string *hw_out)
{
    if (dsid_out) *dsid_out = 0ULL;
    if (sid_out) *sid_out = 0u;
    if (hw_out) hw_out->clear();
    const char *q = strchr(path, '?');
    if (!q) return;
    q++;
    while (*q != '\0') {
        const char *amp = strchr(q, '&');
        size_t plen = amp ? (size_t)(amp - q) : strlen(q);
        if (plen > 5u && strncmp(q, "dsid=", 5u) == 0 && dsid_out) {
            uint64_t v = 0ULL;
            if (fuxi_ani_parse_positive_dsid(q + 5u, plen - 5u, &v)) *dsid_out = v;
        } else if (plen > 11u && strncmp(q, "session_id=", 11u) == 0 && sid_out) {
            uint32_t s = 0u;
            if (fuxi_ani_parse_u32_nonzero(q + 11u, plen - 11u, &s)) *sid_out = s;
        } else if (plen > 3u && strncmp(q, "hw=", 3u) == 0 && hw_out) {
            size_t vlen = plen - 3u;
            if (fuxi_ani_is_valid_hw_hex(q + 3u, vlen)) hw_out->assign(q + 3u, vlen);
        }
        if (!amp) break;
        q = amp + 1;
    }
}


// ============================================================================
// Zero-Power Event-Driven FairPlay Auto-Decryptor (kqueue EVFILT_VNODE)
// Monitors /private/var/containers/Bundle/Application for:
//   - .fpdec_req_* (0 ms debounce sync requests from sandboxed installd)
//   - newly installed .app bundles (debounced hot-scan)
// Monitors /private/var/db/unixnu-auth/fairplay for credential changes and
// auto-maintains Seatbelt-safe /private/var/containers/Bundle/Application/.fpdec_armed.
// Calls in-process fuxi_fpdec_* (with libunixnu-ldid.dylib resign + TeamID CD stamp).
// ============================================================================
struct UnixnuFpdecWatcher {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t scan_mu = PTHREAD_MUTEX_INITIALIZER;
    std::string cred_dir = RW_FPDEC_DEFAULT_CRED_DIR;
    std::string apps_root = RW_FPDEC_DEFAULT_APPS_ROOT;
    std::string ldid_path = RW_FPDEC_DEFAULT_LDID_PATH;
    bool watcher_active = false;
    bool thread_started = false;
    pthread_t watch_tid{};
    int kq_fd = -1;
    uint64_t scans_total = 0ULL;

    void ensure_cred_dir(void) {
        size_t sl = cred_dir.rfind('/');
        if (sl != std::string::npos && sl > 0u) {
            (void)mkdir(cred_dir.substr(0, sl).c_str(), 0755);
        }
        (void)mkdir(cred_dir.c_str(), 0700);
        struct stat st;
        if (lstat(cred_dir.c_str(), &st) == 0 && !S_ISLNK(st.st_mode) && S_ISDIR(st.st_mode)) {
            (void)chmod(cred_dir.c_str(), 0700);
        }
    }

    size_t sync_armed_marker(void) {
        size_t creds = fuxi_fpdec_count_creds(cred_dir.c_str());
        std::string marker = apps_root + "/" + RW_FPDEC_ARMED_MARKER_NAME;
        if (creds > 0u) {
            int fd = open(marker.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
            if (fd >= 0) {
                struct stat st;
                if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
                    (void)fchmod(fd, 0644);
                    const char body[] = "1\n";
                    ssize_t ign = write(fd, body, sizeof(body) - 1u);
                    (void)ign;
                }
                close(fd);
            }
        } else {
            (void)unlink(marker.c_str());
        }
        return creds;
    }

    rw_fpdec_err_t decrypt_bundle_sync(const char *raw_bundle_path, rw_fpdec_stats_t *st_out) {
        char norm[1024];
        if (!rw_fpdec_normalize_bundle_path(apps_root.c_str(), raw_bundle_path, norm, sizeof(norm))) {
            return RW_FPDEC_ERR_INVALID_ARG;
        }
        pthread_mutex_lock(&scan_mu);
        (void)sync_armed_marker();
        rw_fpdec_err_t rc = fuxi_fpdec_decrypt_bundle(norm, cred_dir.c_str(), ldid_path.c_str(), st_out);
        pthread_mutex_unlock(&scan_mu);
        return rc;
    }

    rw_fpdec_err_t scan_installed_sync(rw_fpdec_stats_t *st_out) {
        pthread_mutex_lock(&scan_mu);
        size_t creds = sync_armed_marker();
        rw_fpdec_err_t rc = RW_FPDEC_OK;
        if (creds > 0u) {
            rc = fuxi_fpdec_scan_installed(apps_root.c_str(), cred_dir.c_str(), ldid_path.c_str(), st_out);
            pthread_mutex_lock(&mu);
            scans_total++;
            pthread_mutex_unlock(&mu);
        }
        pthread_mutex_unlock(&scan_mu);
        return rc;
    }

    bool process_pending_requests(void) {
        DIR *d = opendir(apps_root.c_str());
        if (d == NULL) return false;
        std::vector<std::string> reqs;
        struct dirent *de;
        while ((de = readdir(d)) != NULL && reqs.size() < 16u) {
            if (rw_fpdec_is_req_filename(de->d_name)) {
                reqs.emplace_back(de->d_name);
            }
        }
        closedir(d);
        if (reqs.empty()) return false;

        for (const auto &fn : reqs) {
            std::string full = apps_root + "/" + fn;
            char buf[1024];
            size_t got = 0u;
            int fd = open(full.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (fd >= 0) {
                struct stat st;
                if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size < (off_t)sizeof(buf)) {
                    ssize_t nr = read(fd, buf, sizeof(buf) - 1u);
                    if (nr > 0) got = (size_t)nr;
                }
                close(fd);
            }
            if (got > 0u) {
                buf[got] = '\0';
                rw_fpdec_stats_t fst;
                memset(&fst, 0, sizeof(fst));
                rw_fpdec_err_t rc = decrypt_bundle_sync(buf, &fst);
                if (g_log) {
                    os_log_error(g_log, "unixnu-anisetted: kqueue req=%{public}s err=%{public}s dec=%u pages=%llu",
                                 fn.c_str(), rw_fpdec_err_str(rc), fst.binaries_decrypted,
                                 (unsigned long long)fst.pages_decrypted);
                }
            }
            (void)unlink(full.c_str());
        }
        return true;
    }

#ifdef __APPLE__
    static int open_evtonly_dir(const std::string &path) {
        struct stat st;
        if (lstat(path.c_str(), &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) return -1;
        int fd = open(path.c_str(), O_EVTONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return -1;
        struct stat fst;
        if (fstat(fd, &fst) != 0 || !S_ISDIR(fst.st_mode)) {
            close(fd);
            return -1;
        }
        return fd;
    }

    static void register_vnode_watch(int kq, int fd, void *udata) {
        if (kq < 0 || fd < 0) return;
        struct kevent kev;
        EV_SET(&kev, (uintptr_t)fd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
               NOTE_WRITE | NOTE_RENAME | NOTE_EXTEND | NOTE_LINK | NOTE_DELETE | NOTE_REVOKE,
               0, udata);
        (void)kevent(kq, &kev, 1, NULL, 0, NULL);
    }

    static void *watcher_entry(void *arg) {
        ((UnixnuFpdecWatcher *)arg)->watcher_loop();
        return NULL;
    }

    void watcher_loop(void) {
        pthread_mutex_lock(&mu);
        int kq = kq_fd;
        pthread_mutex_unlock(&mu);
        if (kq < 0) return;

        int cred_fd = open_evtonly_dir(cred_dir);
        int apps_fd = open_evtonly_dir(apps_root);
        register_vnode_watch(kq, cred_fd, (void *)1);
        register_vnode_watch(kq, apps_fd, (void *)2);

        pthread_mutex_lock(&mu);
        watcher_active = true;
        pthread_mutex_unlock(&mu);

        rw_fpdec_debounce_t deb;
        rw_fpdec_debounce_init(&deb);

        {
            size_t ccnt = sync_armed_marker();
            (void)process_pending_requests();
            if (ccnt > 0u) {
                rw_fpdec_stats_t bst;
                memset(&bst, 0, sizeof(bst));
                (void)scan_installed_sync(&bst);
                rw_fpdec_debounce_on_scan_done(&deb, fuxi_monotonic_ms());
            }
        }

        while (!g_stop) {
            int64_t wait_ms = rw_fpdec_debounce_next_timeout_ms(&deb, fuxi_monotonic_ms());
            if (wait_ms == 0) {
                if (cred_fd < 0) {
                    ensure_cred_dir();
                    cred_fd = open_evtonly_dir(cred_dir);
                    register_vnode_watch(kq, cred_fd, (void *)1);
                }
                if (apps_fd < 0) {
                    apps_fd = open_evtonly_dir(apps_root);
                    register_vnode_watch(kq, apps_fd, (void *)2);
                }
                rw_fpdec_stats_t kst;
                memset(&kst, 0, sizeof(kst));
                (void)scan_installed_sync(&kst);
                rw_fpdec_debounce_on_scan_done(&deb, fuxi_monotonic_ms());
                continue;
            }
            struct timespec wait_ts;
            const struct timespec *ts_ptr = NULL;
            if (wait_ms > 0) {
                wait_ts.tv_sec = (time_t)(wait_ms / 1000LL);
                wait_ts.tv_nsec = (long)((wait_ms % 1000LL) * 1000000LL);
                ts_ptr = &wait_ts;
            }
            struct kevent evs[4];
            int n = kevent(kq, NULL, 0, evs, 4, ts_ptr);
            if (g_stop) break;
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) continue;
            int64_t ev_now_ms = fuxi_monotonic_ms();
            for (int i = 0; i < n; i++) {
                if ((evs[i].flags & EV_ERROR) != 0u) continue;
                if (evs[i].filter == EVFILT_USER) continue;
                if (evs[i].filter == EVFILT_VNODE) {
                    if ((evs[i].fflags & (NOTE_DELETE | NOTE_REVOKE)) != 0u) {
                        if (evs[i].udata == (void *)1) {
                            if (cred_fd >= 0) close(cred_fd);
                            ensure_cred_dir();
                            cred_fd = open_evtonly_dir(cred_dir);
                            register_vnode_watch(kq, cred_fd, (void *)1);
                        } else if (evs[i].udata == (void *)2) {
                            if (apps_fd >= 0) close(apps_fd);
                            apps_fd = open_evtonly_dir(apps_root);
                            register_vnode_watch(kq, apps_fd, (void *)2);
                        }
                    }
                    if (evs[i].udata == (void *)1) {
                        (void)sync_armed_marker();
                    }
                    if (evs[i].udata == (void *)2) {
                        if (process_pending_requests()) {
                            rw_fpdec_debounce_on_scan_done(&deb, fuxi_monotonic_ms());
                            continue;
                        }
                        if (fuxi_fpdec_count_creds(cred_dir.c_str()) == 0u) {
                            continue;
                        }
                    }
                    rw_fpdec_debounce_on_event(&deb, ev_now_ms);
                }
            }
        }

        pthread_mutex_lock(&mu);
        watcher_active = false;
        pthread_mutex_unlock(&mu);
        if (cred_fd >= 0) close(cred_fd);
        if (apps_fd >= 0) close(apps_fd);
    }

    void start(void) {
        ensure_cred_dir();
        int kq = kqueue();
        if (kq < 0) return;
        (void)fcntl(kq, F_SETFD, FD_CLOEXEC);
        struct kevent uev;
        EV_SET(&uev, 1u, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
        (void)kevent(kq, &uev, 1, NULL, 0, NULL);
        pthread_mutex_lock(&mu);
        kq_fd = kq;
        pthread_mutex_unlock(&mu);
        if (pthread_create(&watch_tid, NULL, watcher_entry, this) == 0) {
            thread_started = true;
        } else {
            pthread_mutex_lock(&mu);
            kq_fd = -1;
            pthread_mutex_unlock(&mu);
            close(kq);
        }
    }

    void stop(void) {
        pthread_mutex_lock(&mu);
        int kq = kq_fd;
        pthread_mutex_unlock(&mu);
        if (kq >= 0) {
            struct kevent trig;
            EV_SET(&trig, 1u, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
            (void)kevent(kq, &trig, 1, NULL, 0, NULL);
        }
        if (thread_started) {
            (void)pthread_join(watch_tid, NULL);
            thread_started = false;
        }
        pthread_mutex_lock(&mu);
        if (kq_fd >= 0) {
            close(kq_fd);
            kq_fd = -1;
        }
        pthread_mutex_unlock(&mu);
    }
#else
    void start(void) { ensure_cred_dir(); (void)sync_armed_marker(); }
    void stop(void) {}
#endif
};

static UnixnuFpdecWatcher g_fpdec_watcher;

static void
handle_client(int cfd)
{
    @autoreleasepool {
        struct timeval tv = {5, 0};
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        std::string method_str, path_str;
        std::vector<uint8_t> req_body;
        int err_st = 400;
        if (!recv_http_request(cfd, method_str, path_str, req_body, err_st)) {
            if (err_st != 0) {
                send_http_json(cfd, err_st, http_reason(err_st),
                               err_st == 413 ? "{\"error\":\"payload_too_large\"}" : "{\"error\":\"bad_request\"}");
            }
            close(cfd);
            return;
        }
        const char *method = method_str.c_str();
        const char *path = path_str.c_str();

        if (strcmp(path, "/health") == 0) {
            send_http_json(cfd, 200, "OK", g_state.build_health_json());
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/mescal-sign") ||
            fuxi_ani_path_is_endpoint(path, "/mescal")) {
            if (strcmp(method, "POST") != 0) {
                send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
                close(cfd);
                return;
            }
            struct timeval ltv = {30, 0};
            (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &ltv, sizeof(ltv));
            std::vector<uint8_t> sig;
            int err = 0;
            const char *src = "none";
            int64_t now_ms = fuxi_monotonic_ms();
            if (now_ms >= __atomic_load_n(&g_local_sapd_dead_until_ms, __ATOMIC_RELAXED)) {
                if (http_forward_to_host("127.0.0.1", 8099u, "POST", "/sign",
                                         req_body.data(), req_body.size(),
                                         500, 25, false, sig, &err)) {
                    src = "sapd";
                } else {
                    __atomic_store_n(&g_local_sapd_dead_until_ms, now_ms + 5000LL, __ATOMIC_RELAXED);
                }
            }
            if (sig.empty()) {
                if (absinthe_forward_http("POST", "/mescal-sign", req_body.data(), req_body.size(),
                                          3000, 15, true, sig, &err)) {
                    src = "relay";
                }
            }
            if (!sig.empty()) {
                os_log_error(g_log, "unixnu-anisetted: proxied /mescal-sign %zu B -> sig=%zu B (src=%{public}s)",
                             req_body.size(), sig.size(), src);
                send_http_binary(cfd, 200, "OK", sig.data(), sig.size());
            } else {
                os_log_error(g_log, "unixnu-anisetted: /mescal-sign failed (%zu B, errno=%d)",
                             req_body.size(), err);
                send_http_json(cfd, 503, "Service Unavailable", "{\"error\":\"mescal_sign_failed\"}");
            }
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/absinthe-healthz") ||
            fuxi_ani_path_is_endpoint(path, "/healthz")) {
            std::vector<uint8_t> resp_body;
            int err = 0;
            bool ok = false;
            int64_t now_ms = fuxi_monotonic_ms();
            if (now_ms >= __atomic_load_n(&g_local_nac_dead_until_ms, __ATOMIC_RELAXED)) {
                if (http_forward_to_host("127.0.0.1", 8099u, "GET", "/absinthe-healthz",
                                         NULL, 0u, 500, 3, false, resp_body, &err)) {
                    ok = true;
                } else {
                    __atomic_store_n(&g_local_nac_dead_until_ms, now_ms + 5000LL, __ATOMIC_RELAXED);
                }
            }
            if (!ok) {
                ok = absinthe_forward_http("GET", "/healthz", NULL, 0u, 2500, 3, false, resp_body, &err);
            }
            if (ok) {
                send_http_json(cfd, 200, "OK", std::string((const char *)resp_body.data(), resp_body.size()));
            } else {
                char ebuf[96];
                snprintf(ebuf, sizeof(ebuf), "{\"error\":\"nac_unavailable\",\"errno\":%d}", err);
                send_http_json(cfd, 503, "Service Unavailable", ebuf);
            }
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/absinthe-sign") ||
            fuxi_ani_path_is_endpoint(path, "/absinthe")) {
            if (strcmp(method, "POST") != 0) {
                send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
                close(cfd);
                return;
            }
            struct timeval ltv = {35, 0};
            (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &ltv, sizeof(ltv));
            std::vector<uint8_t> sig;
            int err = 0;
            const char *src = "none";
            int64_t now_ms = fuxi_monotonic_ms();
            if (now_ms >= __atomic_load_n(&g_local_nac_dead_until_ms, __ATOMIC_RELAXED)) {
                if (http_forward_to_host("127.0.0.1", 8099u, "POST", "/absinthe-sign",
                                         req_body.data(), req_body.size(),
                                         500, 30, false, sig, &err)) {
                    src = "sapd";
                } else {
                    __atomic_store_n(&g_local_nac_dead_until_ms, now_ms + 5000LL, __ATOMIC_RELAXED);
                }
            }
            if (sig.empty()) {
                if (absinthe_forward_http("POST", "/absinthe-sign", req_body.data(), req_body.size(),
                                          3000, 20, true, sig, &err)) {
                    src = "relay";
                }
            }
            if (!sig.empty()) {
                os_log_error(g_log, "unixnu-anisetted: proxied /absinthe-sign %zu B -> sig=%zu B (src=%{public}s)",
                             req_body.size(), sig.size(), src);
                send_http_binary(cfd, 200, "OK", sig.data(), sig.size());
            } else {
                os_log_error(g_log, "unixnu-anisetted: /absinthe-sign failed (%zu B, errno=%d)",
                             req_body.size(), err);
                send_http_json(cfd, 503, "Service Unavailable", "{\"error\":\"absinthe_sign_failed\"}");
            }
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/kbsync")) {
            uint64_t dsid = 0ULL;
            std::string hw_opt;
            parse_query_params(path, &dsid, NULL, &hw_opt);
            if (dsid == 0ULL) {
                send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
                close(cfd);
                return;
            }
            std::string body = g_state.build_kbsync_json(dsid, hw_opt);
            if (!body.empty()) {
                send_http_json(cfd, 200, "OK", body);
            } else {
                send_http_json(cfd, 500, "Internal Server Error", "{\"error\":\"kbsync_failed\"}");
            }
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/md")) {
            uint64_t dsid = 0ULL;
            parse_query_params(path, &dsid, NULL, NULL);
            if (dsid == 0ULL) {
                send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
                close(cfd);
                return;
            }
            if (strcmp(method, "DELETE") == 0) {
                g_state.erase_md_profile(dsid);
                send_http_json(cfd, 200, "OK", "{\"status\":\"erased\"}");
                close(cfd);
                return;
            }
            std::string body;
            int st = g_state.build_md_headers_json(dsid, body);
            send_http_json(cfd, st, http_reason(st), body);
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/md/start")) {
            if (strcmp(method, "POST") != 0) {
                send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
                close(cfd);
                return;
            }
            uint64_t dsid = 0ULL;
            parse_query_params(path, &dsid, NULL, NULL);
            if (dsid == 0ULL) {
                send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
                close(cfd);
                return;
            }
            std::string body;
            int st = g_state.start_provisioning_json(dsid, false, req_body, body);
            send_http_json(cfd, st, http_reason(st), body);
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/md/finish")) {
            if (strcmp(method, "POST") != 0) {
                send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
                close(cfd);
                return;
            }
            uint64_t dsid = 0ULL;
            uint32_t sid = 0u;
            parse_query_params(path, &dsid, &sid, NULL);
            if (dsid == 0ULL || sid == 0u) {
                send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid_or_session\"}");
                close(cfd);
                return;
            }
            std::string body;
            int st = g_state.finish_provisioning_json(dsid, false, sid, req_body, body);
            send_http_json(cfd, st, http_reason(st), body);
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/md/erase")) {
            uint64_t dsid = 0ULL;
            parse_query_params(path, &dsid, NULL, NULL);
            if (dsid == 0ULL) {
                send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
                close(cfd);
                return;
            }
            g_state.erase_md_profile(dsid);
            send_http_json(cfd, 200, "OK", "{\"status\":\"erased\"}");
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/store/start")) {
            if (strcmp(method, "POST") != 0) {
                send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
                close(cfd);
                return;
            }
            std::string body;
            int st = g_state.start_provisioning_json(UINT64_MAX, true, req_body, body);
            send_http_json(cfd, st, http_reason(st), body);
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/store/finish")) {
            if (strcmp(method, "POST") != 0) {
                send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
                close(cfd);
                return;
            }
            uint32_t sid = 0u;
            parse_query_params(path, NULL, &sid, NULL);
            if (sid == 0u) {
                send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_session\"}");
                close(cfd);
                return;
            }
            std::string body;
            int st = g_state.finish_provisioning_json(UINT64_MAX, true, sid, req_body, body);
            send_http_json(cfd, st, http_reason(st), body);
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/store/erase")) {
            g_state.erase_store_profile();
            send_http_json(cfd, 200, "OK", "{\"status\":\"erased\"}");
            close(cfd);
            return;
        }

        bool reprov = (fuxi_ani_path_is_endpoint(path, "/reprovision") || strstr(path, "reprovision=1") != NULL);
        if (fuxi_ani_path_is_endpoint(path, "/store")) {
            std::string body = g_state.build_store_headers_json(reprov);
            if (!body.empty()) {
                send_http_json(cfd, 200, "OK", body);
            } else {
                send_http_json(cfd, 503, "Service Unavailable", "{\"error\":\"store_provision_failed\"}");
            }
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/") ||
            fuxi_ani_path_is_endpoint(path, "/v1/headers") ||
            fuxi_ani_path_is_endpoint(path, "/anisette") ||
            reprov) {
            std::string body = g_state.build_headers_json(reprov);
            if (!body.empty()) {
                send_http_json(cfd, 200, "OK", body);
            } else {
                send_http_json(cfd, 503, "Service Unavailable", "{\"error\":\"provision_failed\"}");
            }
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path, "/v1/fairplay/setup")) {
            static const char kSetupHtml[] =
                "<!doctype html><html><head><meta charset=utf-8>"
                "<meta name=viewport content='width=device-width,initial-scale=1'>"
                "<title>Fuxi FairPlay Setup</title>"
                "<style>body{font:16px -apple-system,sans-serif;max-width:520px;margin:24px auto;padding:0 16px}"
                "input,button{font-size:16px;padding:10px;width:100%;box-sizing:border-box;margin:8px 0}"
                "button{background:#007aff;color:#fff;border:0;border-radius:10px;font-weight:600}"
                "button.sec{background:#34c759}pre{background:#f2f2f7;padding:12px;border-radius:8px;overflow:auto}</style>"
                "</head><body><h2>FairPlay Credential Setup</h2>"
                "<pre id=st>Loading...</pre>"
                "<label>32-char Hex (or binary credential.bin):</label>"
                "<input id=hx placeholder='32 hex chars' autocapitalize=off autocorrect=off spellcheck=false>"
                "<input id=sel placeholder='Optional selector (uid_kid, leave blank for default)' autocapitalize=off>"
                "<button onclick=impHex()>Import Hex Credential</button>"
                "<input id=fl type=file>"
                "<button onclick=impFile()>Import credential.bin File</button>"
                "<button class=sec onclick=scanApps()>Scan &amp; Decrypt Installed Apps</button>"
                "<pre id=out></pre><script>"
                "async function refresh(){const r=await fetch('/v1/fairplay/status');st.textContent=await r.text();}"
                "function url(){const s=sel.value.trim();return s?'/v1/fairplay/import?selector='+encodeURIComponent(s):'/v1/fairplay/import';}"
                "async function impHex(){const v=hx.value.trim();out.textContent='Importing...';"
                "const r=await fetch(url(),{method:'POST',body:v});out.textContent=r.status+' '+await r.text();refresh();}"
                "async function impFile(){if(!fl.files[0])return;out.textContent='Importing...';"
                "const b=await fl.files[0].arrayBuffer();const r=await fetch(url(),{method:'POST',body:b});"
                "out.textContent=r.status+' '+await r.text();refresh();}"
                "async function scanApps(){out.textContent='Scanning & decrypting...';"
                "const r=await fetch('/v1/fairplay/scan',{method:'POST'});out.textContent=r.status+' '+await r.text();refresh();}"
                "refresh();</script></body></html>";
            send_http_html(cfd, 200, "OK", kSetupHtml);
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/v1/fairplay/status")) {
            size_t creds = fuxi_fpdec_count_creds(RW_FPDEC_DEFAULT_CRED_DIR);
            bool armed = (creds > 0u);
            if (armed) {
                int afd = open("/private/var/containers/Bundle/Application/.fpdec_armed", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (afd >= 0) close(afd);
            }
            char jbuf[256];
            snprintf(jbuf, sizeof(jbuf),
                     "{\"ok\":true,\"armed\":%s,\"creds\":%zu,\"cred_dir\":\"%s\"}",
                     armed ? "true" : "false", creds, RW_FPDEC_DEFAULT_CRED_DIR);
            send_http_json(cfd, 200, "OK", std::string(jbuf));
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/v1/fairplay/decrypt")) {
            static pthread_mutex_t s_fpdec_mu = PTHREAD_MUTEX_INITIALIZER;
            if (strcmp(method, "POST") != 0) {
                send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
                close(cfd);
                return;
            }
            std::string bundle_path;
            if (!req_body.empty()) {
                NSData *bd = [NSData dataWithBytes:req_body.data() length:req_body.size()];
                id parsed = [NSJSONSerialization JSONObjectWithData:bd options:0 error:nil];
                if ([parsed isKindOfClass:NSDictionary.class]) {
                    id b = ((NSDictionary *)parsed)[@"bundle"];
                    if ([b isKindOfClass:NSString.class]) {
                        bundle_path = [(NSString *)b UTF8String] ?: "";
                    }
                } else if (req_body[0] == '/') {
                    bundle_path.assign((const char *)req_body.data(), req_body.size());
                    while (!bundle_path.empty() && (bundle_path.back() == '\n' || bundle_path.back() == '\r' || bundle_path.back() == ' ')) {
                        bundle_path.pop_back();
                    }
                }
            }
            char norm_bundle[1024];
            if (bundle_path.empty() ||
                !rw_fpdec_normalize_bundle_path(g_fpdec_watcher.apps_root.c_str(),
                                                bundle_path.c_str(), norm_bundle, sizeof(norm_bundle))) {
                send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_bundle_path\"}");
                close(cfd);
                return;
            }
            bundle_path = norm_bundle;
            struct timeval ltv = {60, 0};
            (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &ltv, sizeof(ltv));
            rw_fpdec_stats_t st;
            memset(&st, 0, sizeof(st));
            (void)s_fpdec_mu;
            rw_fpdec_err_t derr = g_fpdec_watcher.decrypt_bundle_sync(bundle_path.c_str(), &st);
            os_log_error(g_log, "unixnu-anisetted: fpdec bundle=%{public}s err=%{public}s dec=%u clear=%u unm=%u pages=%llu",
                         bundle_path.c_str(), rw_fpdec_err_str(derr),
                         st.binaries_decrypted, st.binaries_already_clear, st.binaries_unmatched,
                         (unsigned long long)st.pages_decrypted);
            char jbuf[384];
            snprintf(jbuf, sizeof(jbuf),
                     "{\"ok\":%s,\"status\":\"%s\",\"decrypted\":%u,\"clear\":%u,\"unmatched\":%u,\"pages\":%llu,\"errors\":%u}",
                     (derr == RW_FPDEC_OK) ? "true" : "false", rw_fpdec_err_str(derr),
                     st.binaries_decrypted, st.binaries_already_clear, st.binaries_unmatched,
                     (unsigned long long)st.pages_decrypted, st.errors);
            send_http_json(cfd, (derr == RW_FPDEC_OK) ? 200 : 500,
                           (derr == RW_FPDEC_OK) ? "OK" : "Internal Server Error", std::string(jbuf));
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/v1/fairplay/scan")) {
            static pthread_mutex_t s_scan_mu = PTHREAD_MUTEX_INITIALIZER;
            struct timeval ltv = {120, 0};
            (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &ltv, sizeof(ltv));
            rw_fpdec_stats_t st;
            memset(&st, 0, sizeof(st));
            (void)s_scan_mu;
            rw_fpdec_err_t derr = g_fpdec_watcher.scan_installed_sync(&st);
            char jbuf[384];
            snprintf(jbuf, sizeof(jbuf),
                     "{\"ok\":%s,\"bundles\":%u,\"decrypted_bundles\":%u,\"binaries_decrypted\":%u,\"pages\":%llu,\"errors\":%u}",
                     (derr == RW_FPDEC_OK) ? "true" : "false",
                     st.bundles_scanned, st.bundles_decrypted, st.binaries_decrypted,
                     (unsigned long long)st.pages_decrypted, st.errors);
            send_http_json(cfd, 200, "OK", std::string(jbuf));
            close(cfd);
            return;
        }
        if (fuxi_ani_path_is_endpoint(path, "/v1/fairplay/import")) {
            if (strcmp(method, "POST") != 0 || req_body.empty()) {
                send_http_json(cfd, 400, "Bad Request", "{\"error\":\"missing_credential_body\"}");
                close(cfd);
                return;
            }
            const char *sel_q = strstr(path, "selector=");
            char sel_buf[32] = "";
            if (sel_q) {
                sel_q += 9;
                size_t si = 0;
                while (sel_q[si] && sel_q[si] != '&' && si + 1 < sizeof(sel_buf)) {
                    sel_buf[si] = sel_q[si];
                    si++;
                }
                sel_buf[si] = '\0';
            }
            char saved[PATH_MAX] = "";
            rw_fpdec_err_t ierr = fuxi_fpdec_import_cred_bytes(
                req_body.data(), req_body.size(), RW_FPDEC_DEFAULT_CRED_DIR,
                sel_buf[0] ? sel_buf : NULL, saved, sizeof(saved));
            if (ierr == RW_FPDEC_OK) {
                int afd = open("/private/var/containers/Bundle/Application/.fpdec_armed", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (afd >= 0) close(afd);
                os_log_error(g_log, "unixnu-anisetted: imported FairPlay credential -> %{public}s", saved);
                send_http_json(cfd, 200, "OK", "{\"ok\":true,\"armed\":true}");
            } else {
                char ebuf[128];
                snprintf(ebuf, sizeof(ebuf), "{\"ok\":false,\"error\":\"%s\"}", rw_fpdec_err_str(ierr));
                send_http_json(cfd, 400, "Bad Request", std::string(ebuf));
            }
            close(cfd);
            return;
        }
        send_http_json(cfd, 404, "Not Found", "{\"error\":\"not_found\"}");
        close(cfd);
    }
}

// ============================================================================
// usb_debug-only LAN FairPlay Enrollment Listener (0.0.0.0:16970)
// Active ONLY when kern.bootargs contains unixnu-enroll-debug=1.
// ============================================================================
#define FUXI_ENROLL_PORT 16970u
#define FUXI_ENROLL_DIR  "/private/var/tmp/fp.app"
#define FUXI_ENROLL_MAX_UPLOAD (48u * 1024u * 1024u)

static pthread_mutex_t g_enroll_mu = PTHREAD_MUTEX_INITIALIZER;
static pid_t g_enroll_pid = -1;

static bool
fuxi_is_usb_debug_boot(void)
{
    char bootargs[1024];
    memset(bootargs, 0, sizeof(bootargs));
    size_t len = sizeof(bootargs) - 1u;
    if (sysctlbyname("kern.bootargs", bootargs, &len, NULL, 0) != 0) return false;
    return strstr(bootargs, "unixnu-enroll-debug=1") != NULL;
}

static int
fuxi_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool
fuxi_enroll_query_param(const char *path, const char *key, char *out, size_t cap)
{
    if (!path || !key || !out || cap == 0u) return false;
    out[0] = '\0';
    const char *q = strchr(path, '?');
    if (!q) return false;
    q++;
    size_t klen = strlen(key);
    while (*q) {
        const char *amp = strchr(q, '&');
        size_t seg = amp ? (size_t)(amp - q) : strlen(q);
        if (seg > klen && strncmp(q, key, klen) == 0 && q[klen] == '=') {
            const char *v = q + klen + 1u;
            size_t vlen = seg - klen - 1u;
            size_t oi = 0u;
            for (size_t i = 0u; i < vlen && oi + 1u < cap; ++i) {
                if (v[i] == '%' && i + 2u < vlen) {
                    int hi = fuxi_hex_nibble(v[i + 1u]);
                    int lo = fuxi_hex_nibble(v[i + 2u]);
                    if (hi >= 0 && lo >= 0) {
                        out[oi++] = (char)((hi << 4) | lo);
                        i += 2u;
                        continue;
                    }
                } else if (v[i] == '+') {
                    out[oi++] = ' ';
                    continue;
                }
                out[oi++] = v[i];
            }
            out[oi] = '\0';
            return oi > 0u;
        }
        if (!amp) break;
        q = amp + 1;
    }
    return false;
}

static bool
fuxi_enroll_safe_relpath(const char *rel)
{
    if (!rel || !rel[0] || rel[0] == '/' || strlen(rel) > 220u) return false;
    if (strstr(rel, "..") != NULL) return false;
    for (const unsigned char *p = (const unsigned char *)rel; *p; ++p) {
        unsigned char c = *p;
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-' || c == '/' || c == ' ';
        if (!ok) return false;
    }
    return true;
}

static void
fuxi_mkdir_p(const char *dir, mode_t mode)
{
    char tmp[PATH_MAX];
    if (!dir || strlen(dir) >= sizeof(tmp)) return;
    strlcpy(tmp, dir, sizeof(tmp));
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, mode);
            *p = '/';
        }
    }
    (void)mkdir(tmp, mode);
}

static bool
fuxi_find_installed_sinf(char *out, size_t cap)
{
    if (!out || cap == 0u) return false;
    out[0] = '\0';
    DIR *root = opendir("/private/var/containers/Bundle/Application");
    if (root) {
        struct dirent *ent;
        while ((ent = readdir(root)) != NULL) {
            if (ent->d_name[0] == '.' || strcmp(ent->d_name, "fp.app") == 0) continue;
            char appdir[PATH_MAX];
            snprintf(appdir, sizeof(appdir), "/private/var/containers/Bundle/Application/%s", ent->d_name);
            DIR *sub = opendir(appdir);
            if (!sub) continue;
            struct dirent *se;
            while ((se = readdir(sub)) != NULL) {
                size_t nl = strlen(se->d_name);
                if (nl < 5u || strcmp(se->d_name + nl - 4u, ".app") != 0) continue;
                char scdir[PATH_MAX];
                snprintf(scdir, sizeof(scdir), "%s/%s/SC_Info", appdir, se->d_name);
                DIR *sd = opendir(scdir);
                if (!sd) continue;
                struct dirent *fe;
                while ((fe = readdir(sd)) != NULL) {
                    size_t fl = strlen(fe->d_name);
                    if (fl > 5u && strcmp(fe->d_name + fl - 5u, ".sinf") == 0) {
                        snprintf(out, cap, "%s/%s", scdir, fe->d_name);
                        closedir(sd);
                        closedir(sub);
                        closedir(root);
                        return true;
                    }
                }
                closedir(sd);
            }
            closedir(sub);
        }
        closedir(root);
    }
    DIR *td = opendir("/private/var/tmp");
    if (td) {
        struct dirent *fe;
        while ((fe = readdir(td)) != NULL) {
            if (strncmp(fe->d_name, "fuxi_sinf_", 10u) == 0) {
                snprintf(out, cap, "/private/var/tmp/%s", fe->d_name);
                closedir(td);
                return true;
            }
        }
        closedir(td);
    }
    return false;
}

static std::string
fuxi_json_escape(const std::string &s)
{
    std::string out;
    out.reserve(s.size() + 16u);
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c >= 0x20u && c < 0x7fu) out.push_back((char)c);
    }
    return out;
}

static std::string
fuxi_read_file_tail(const char *path, size_t max_bytes)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        return "";
    }
    off_t sz = st.st_size;
    off_t start = (sz > (off_t)max_bytes) ? (sz - (off_t)max_bytes) : 0;
    if (start > 0) (void)lseek(fd, start, SEEK_SET);
    size_t want = (size_t)(sz - start);
    std::string buf(want, '\0');
    ssize_t n = read(fd, &buf[0], want);
    close(fd);
    if (n <= 0) return "";
    buf.resize((size_t)n);
    return buf;
}

static off_t
fuxi_file_size_or_zero(const char *path)
{
    struct stat st;
    return (stat(path, &st) == 0 && S_ISREG(st.st_mode)) ? st.st_size : 0;
}

static void
fuxi_enroll_reap_locked(void)
{
    if (g_enroll_pid > 0) {
        int status = 0;
        pid_t r = waitpid(g_enroll_pid, &status, WNOHANG);
        if (r == g_enroll_pid || (r < 0 && errno == ECHILD)) {
            g_enroll_pid = -1;
        }
    }
}

static void
fuxi_send_file_stream(int cfd, const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        send_http_json(cfd, 404, "Not Found", "{\"error\":\"file_not_found\"}");
        return;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        send_http_json(cfd, 404, "Not Found", "{\"error\":\"not_regular_file\"}");
        return;
    }
    char hdr[256];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 200 OK\r\n"
                     "Content-Type: application/octet-stream\r\n"
                     "Content-Length: %lld\r\n"
                     "Cache-Control: no-store\r\n"
                     "Connection: close\r\n\r\n",
                     (long long)st.st_size);
    if (n > 0) send_all(cfd, hdr, (size_t)n);
    uint8_t buf[65536];
    for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        send_all(cfd, buf, (size_t)r);
    }
    close(fd);
}

static void
fuxi_enroll_handle_client(int cfd)
{
    @autoreleasepool {
        struct timeval tv = {30, 0};
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        std::string hdr_buf;
        hdr_buf.reserve(4096);
        char chunk[4096];
        size_t hdr_end = std::string::npos;
        while (hdr_buf.size() < 8192u) {
            ssize_t n = recv(cfd, chunk, sizeof(chunk), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { close(cfd); return; }
            hdr_buf.append(chunk, (size_t)n);
            hdr_end = hdr_buf.find("\r\n\r\n");
            if (hdr_end != std::string::npos) break;
        }
        if (hdr_end == std::string::npos) {
            send_http_json(cfd, 400, "Bad Request", "{\"error\":\"bad_headers\"}");
            close(cfd);
            return;
        }
        size_t body_start = hdr_end + 4u;
        size_t line_end = hdr_buf.find("\r\n");
        std::string req_line = hdr_buf.substr(0, line_end);
        size_t sp1 = req_line.find(' ');
        size_t sp2 = (sp1 != std::string::npos) ? req_line.find(' ', sp1 + 1u) : std::string::npos;
        if (sp1 == std::string::npos || sp2 == std::string::npos) {
            send_http_json(cfd, 400, "Bad Request", "{\"error\":\"bad_request_line\"}");
            close(cfd);
            return;
        }
        std::string method = req_line.substr(0, sp1);
        std::string path_str = req_line.substr(sp1 + 1u, sp2 - sp1 - 1u);
        const char *path = path_str.c_str();

        size_t content_len = 0u;
        std::string hdr_only = hdr_buf.substr(0, hdr_end);
        for (size_t pos = line_end + 2u; pos < hdr_only.size(); ) {
            size_t eol = hdr_only.find("\r\n", pos);
            if (eol == std::string::npos) eol = hdr_only.size();
            if (eol - pos > 15u && strncasecmp(hdr_only.c_str() + pos, "Content-Length:", 15u) == 0) {
                content_len = (size_t)strtoull(hdr_only.c_str() + pos + 15u, NULL, 10);
                break;
            }
            pos = eol + 2u;
        }

        // Streaming large file upload directly to disk (up to 48 MiB, 64 KiB buffer)
        if (fuxi_ani_path_is_endpoint(path, "/enroll/upload")) {
            if (method != "POST") {
                send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
                close(cfd);
                return;
            }
            char rel[256] = "";
            if (!fuxi_enroll_query_param(path, "path", rel, sizeof(rel)) || !fuxi_enroll_safe_relpath(rel)) {
                send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_path\"}");
                close(cfd);
                return;
            }
            if (content_len > FUXI_ENROLL_MAX_UPLOAD) {
                send_http_json(cfd, 413, "Payload Too Large", "{\"error\":\"too_large\"}");
                close(cfd);
                return;
            }
            char dst[PATH_MAX], tmp[PATH_MAX], parent[PATH_MAX];
            snprintf(dst, sizeof(dst), "%s/%s", FUXI_ENROLL_DIR, rel);
            snprintf(tmp, sizeof(tmp), "%s.tmp", dst);
            strlcpy(parent, dst, sizeof(parent));
            char *sl = strrchr(parent, '/');
            if (sl) { *sl = '\0'; fuxi_mkdir_p(parent, 0755); }
            (void)unlink(tmp);
            int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
            if (fd < 0) {
                int oe = errno;
                os_log_error(g_log, "unixnu-anisetted: enroll upload open(%{public}s) failed errno=%d", tmp, oe);
                char ebuf[160];
                snprintf(ebuf, sizeof(ebuf), "{\"error\":\"open_failed\",\"errno\":%d}", oe);
                send_http_json(cfd, 500, "Internal Server Error", std::string(ebuf));
                close(cfd);
                return;
            }
            size_t written = 0u;
            size_t avail = hdr_buf.size() - body_start;
            if (avail > 0u) {
                size_t take = (avail < content_len) ? avail : content_len;
                ssize_t w = write(fd, hdr_buf.data() + body_start, take);
                if (w > 0) written += (size_t)w;
            }
            uint8_t sbuf[65536];
            while (written < content_len) {
                size_t rem = content_len - written;
                size_t want = rem < sizeof(sbuf) ? rem : sizeof(sbuf);
                ssize_t r = recv(cfd, sbuf, want, 0);
                if (r < 0 && errno == EINTR) continue;
                if (r <= 0) break;
                size_t off = 0u;
                while (off < (size_t)r) {
                    ssize_t w = write(fd, sbuf + off, (size_t)r - off);
                    if (w < 0 && errno == EINTR) continue;
                    if (w <= 0) break;
                    off += (size_t)w;
                }
                written += off;
                if (off < (size_t)r) break;
            }
            (void)fchmod(fd, 0755);
            (void)fsync(fd);
            close(fd);
            if (written != content_len || rename(tmp, dst) != 0) {
                (void)unlink(tmp);
                send_http_json(cfd, 500, "Internal Server Error", "{\"error\":\"write_incomplete\"}");
                close(cfd);
                return;
            }
            char jbuf[384];
            snprintf(jbuf, sizeof(jbuf), "{\"ok\":true,\"path\":\"%s\",\"bytes\":%zu}",
                     fuxi_json_escape(rel).c_str(), written);
            send_http_json(cfd, 200, "OK", std::string(jbuf));
            close(cfd);
            return;
        }

        // For all other endpoints, read small request body (up to 1 MiB)
        if (content_len > 1024u * 1024u) {
            send_http_json(cfd, 413, "Payload Too Large", "{\"error\":\"payload_too_large\"}");
            close(cfd);
            return;
        }
        std::vector<uint8_t> req_body;
        req_body.reserve(content_len);
        if (hdr_buf.size() > body_start) {
            size_t avail = hdr_buf.size() - body_start;
            size_t take = avail < content_len ? avail : content_len;
            req_body.insert(req_body.end(),
                            (const uint8_t *)hdr_buf.data() + body_start,
                            (const uint8_t *)hdr_buf.data() + body_start + take);
        }
        while (req_body.size() < content_len) {
            uint8_t bbuf[4096];
            size_t rem = content_len - req_body.size();
            ssize_t r = recv(cfd, bbuf, rem < sizeof(bbuf) ? rem : sizeof(bbuf), 0);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) break;
            req_body.insert(req_body.end(), bbuf, bbuf + r);
        }

        if (fuxi_ani_path_is_endpoint(path, "/enroll/status")) {
            pthread_mutex_lock(&g_enroll_mu);
            fuxi_enroll_reap_locked();
            pid_t wpid = g_enroll_pid;
            pthread_mutex_unlock(&g_enroll_mu);
            off_t kb_sz = fuxi_file_size_or_zero(FUXI_ENROLL_DIR "/arm64e_enroll/kb_tx2.bin");
            off_t sidb_sz = fuxi_file_size_or_zero(FUXI_ENROLL_DIR "/arm64e_enroll/SC Info/SC Info.sidb");
            char sinf_path[PATH_MAX] = "";
            bool has_sinf = fuxi_find_installed_sinf(sinf_path, sizeof(sinf_path));
            off_t sinf_sz = has_sinf ? fuxi_file_size_or_zero(sinf_path) : 0;
            size_t creds = fuxi_fpdec_count_creds(RW_FPDEC_DEFAULT_CRED_DIR);
            std::string log_tail = fuxi_json_escape(fuxi_read_file_tail(FUXI_ENROLL_DIR "/wait.log", 2048u));
            std::string body = "{";
            char head[512];
            snprintf(head, sizeof(head),
                     "\"ok\":true,\"creds\":%zu,\"armed\":%s,\"wait_pid\":%d,"
                     "\"kb_tx2_bytes\":%lld,\"sidb_bytes\":%lld,\"sinf_bytes\":%lld,\"sinf_path\":\"%s\",\"log_tail\":\"",
                     creds, creds > 0u ? "true" : "false", (int)wpid,
                     (long long)kb_sz, (long long)sidb_sz, (long long)sinf_sz,
                     fuxi_json_escape(sinf_path).c_str());
            body += head;
            body += log_tail;
            body += "\"}";
            send_http_json(cfd, 200, "OK", body);
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path, "/enroll/start")) {
            char mac[32] = "", dsid[32] = "", uuid[64] = "00000000-0000-0000-0000-000000000000", serial[32] = "C02000000000";
            if (!fuxi_enroll_query_param(path, "mac", mac, sizeof(mac)) || strlen(mac) != 12u ||
                !fuxi_enroll_query_param(path, "dsid", dsid, sizeof(dsid))) {
                send_http_json(cfd, 400, "Bad Request", "{\"error\":\"mac_12hex_and_dsid_required\"}");
                close(cfd);
                return;
            }
            (void)fuxi_enroll_query_param(path, "uuid", uuid, sizeof(uuid));
            (void)fuxi_enroll_query_param(path, "serial", serial, sizeof(serial));

            pthread_mutex_lock(&g_enroll_mu);
            fuxi_enroll_reap_locked();
            if (g_enroll_pid > 0) {
                (void)kill(g_enroll_pid, SIGKILL);
                (void)waitpid(g_enroll_pid, NULL, 0);
                g_enroll_pid = -1;
            }
            pthread_mutex_unlock(&g_enroll_mu);

            fuxi_mkdir_p(FUXI_ENROLL_DIR "/arm64e_enroll/SC Info", 0755);
            (void)unlink(FUXI_ENROLL_DIR "/arm64e_enroll/kb_tx2.bin");
            (void)unlink(FUXI_ENROLL_DIR "/arm64e_enroll/go.flag");
            (void)unlink(FUXI_ENROLL_DIR "/arm64e_enroll/server_div.bin");
            (void)unlink(FUXI_ENROLL_DIR "/arm64e_enroll/server_kb.bin");
            (void)unlink(FUXI_ENROLL_DIR "/arm64e_enroll/SC Info/SC Info.sidb");
            (void)unlink(FUXI_ENROLL_DIR "/arm64e_enroll/SC Info/SC Info.sidd");
            (void)unlink(FUXI_ENROLL_DIR "/wait.log");

            std::string e_dyld = "DYLD_INSERT_LIBRARIES=" FUXI_ENROLL_DIR "/libinproc_fpd.dylib";
            std::string e_root = "FP_FPSD_ROOT=" FUXI_ENROLL_DIR "/arm64e_enroll";
            std::string e_sc   = "FP_SC_DIR=" FUXI_ENROLL_DIR "/arm64e_enroll/SC Info";
            std::string e_mac  = std::string("FP_MAC_HEX=") + mac;
            std::string e_dsid = std::string("FP_DSID=") + dsid;
            std::string e_uuid = std::string("FP_UUID=") + uuid;
            std::string e_ser  = std::string("FP_SERIAL=") + serial;
            char *envp[] = {
                (char *)e_dyld.c_str(),
                (char *)e_root.c_str(),
                (char *)e_sc.c_str(),
                (char *)e_mac.c_str(),
                (char *)e_dsid.c_str(),
                (char *)e_uuid.c_str(),
                (char *)e_ser.c_str(),
                (char *)"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
                NULL
            };
            char *argv_c[] = { (char *)(FUXI_ENROLL_DIR "/e2e_arm64e_wait"), NULL };
            posix_spawn_file_actions_t fa;
            posix_spawn_file_actions_init(&fa);
            posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, FUXI_ENROLL_DIR "/wait.log", O_WRONLY | O_CREAT | O_TRUNC, 0644);
            posix_spawn_file_actions_adddup2(&fa, STDOUT_FILENO, STDERR_FILENO);
            pid_t child = -1;
            int sp_rc = posix_spawn(&child, FUXI_ENROLL_DIR "/e2e_arm64e_wait", &fa, NULL, argv_c, envp);
            posix_spawn_file_actions_destroy(&fa);
            if (sp_rc != 0 || child <= 0) {
                char ebuf[160];
                snprintf(ebuf, sizeof(ebuf), "{\"ok\":false,\"error\":\"spawn_failed\",\"errno\":%d}", sp_rc);
                send_http_json(cfd, 500, "Internal Server Error", std::string(ebuf));
                close(cfd);
                return;
            }
            pthread_mutex_lock(&g_enroll_mu);
            g_enroll_pid = child;
            pthread_mutex_unlock(&g_enroll_mu);

            off_t kb_sz = 0;
            for (int i = 0; i < 150; ++i) {
                kb_sz = fuxi_file_size_or_zero(FUXI_ENROLL_DIR "/arm64e_enroll/kb_tx2.bin");
                if (kb_sz > 0) break;
                pthread_mutex_lock(&g_enroll_mu);
                fuxi_enroll_reap_locked();
                bool dead = (g_enroll_pid <= 0);
                pthread_mutex_unlock(&g_enroll_mu);
                if (dead) break;
                usleep(100000);
            }
            std::string log_tail = fuxi_json_escape(fuxi_read_file_tail(FUXI_ENROLL_DIR "/wait.log", 2048u));
            char head[256];
            snprintf(head, sizeof(head), "{\"ok\":%s,\"pid\":%d,\"kb_tx2_bytes\":%lld,\"log_tail\":\"",
                     kb_sz > 0 ? "true" : "false", (int)child, (long long)kb_sz);
            std::string body = std::string(head) + log_tail + "\"}";
            send_http_json(cfd, kb_sz > 0 ? 200 : 500, kb_sz > 0 ? "OK" : "Internal Server Error", body);
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path, "/enroll/go")) {
            int ffd = open(FUXI_ENROLL_DIR "/arm64e_enroll/go.flag", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (ffd >= 0) close(ffd);
            off_t sidb_sz = 0;
            for (int i = 0; i < 200; ++i) {
                sidb_sz = fuxi_file_size_or_zero(FUXI_ENROLL_DIR "/arm64e_enroll/SC Info/SC Info.sidb");
                if (sidb_sz > 0) break;
                pthread_mutex_lock(&g_enroll_mu);
                fuxi_enroll_reap_locked();
                bool dead = (g_enroll_pid <= 0);
                pthread_mutex_unlock(&g_enroll_mu);
                if (dead) break;
                usleep(100000);
            }
            sidb_sz = fuxi_file_size_or_zero(FUXI_ENROLL_DIR "/arm64e_enroll/SC Info/SC Info.sidb");
            std::string log_tail = fuxi_json_escape(fuxi_read_file_tail(FUXI_ENROLL_DIR "/wait.log", 2048u));
            char head[256];
            snprintf(head, sizeof(head), "{\"ok\":%s,\"sidb_bytes\":%lld,\"log_tail\":\"",
                     sidb_sz > 0 ? "true" : "false", (long long)sidb_sz);
            std::string body = std::string(head) + log_tail + "\"}";
            send_http_json(cfd, sidb_sz > 0 ? 200 : 500, sidb_sz > 0 ? "OK" : "Internal Server Error", body);
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path, "/enroll/download")) {
            char which[32] = "";
            (void)fuxi_enroll_query_param(path, "file", which, sizeof(which));
            if (strcmp(which, "kb_tx2") == 0) {
                fuxi_send_file_stream(cfd, FUXI_ENROLL_DIR "/arm64e_enroll/kb_tx2.bin");
            } else if (strcmp(which, "sidb") == 0) {
                fuxi_send_file_stream(cfd, FUXI_ENROLL_DIR "/arm64e_enroll/SC Info/SC Info.sidb");
            } else if (strcmp(which, "log") == 0) {
                fuxi_send_file_stream(cfd, FUXI_ENROLL_DIR "/wait.log");
            } else if (strcmp(which, "sinf") == 0) {
                char sp[PATH_MAX] = "";
                if (fuxi_find_installed_sinf(sp, sizeof(sp))) {
                    fuxi_send_file_stream(cfd, sp);
                } else {
                    send_http_json(cfd, 404, "Not Found", "{\"error\":\"no_sinf_found\"}");
                }
            } else {
                send_http_json(cfd, 400, "Bad Request", "{\"error\":\"unknown_file\"}");
            }
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path, "/enroll/cleanup")) {
            pthread_mutex_lock(&g_enroll_mu);
            if (g_enroll_pid > 0) {
                (void)kill(g_enroll_pid, SIGKILL);
                (void)waitpid(g_enroll_pid, NULL, 0);
                g_enroll_pid = -1;
            }
            pthread_mutex_unlock(&g_enroll_mu);
            [[NSFileManager defaultManager] removeItemAtPath:@(FUXI_ENROLL_DIR) error:nil];
            send_http_json(cfd, 200, "OK", "{\"ok\":true,\"cleaned\":true}");
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path, "/v1/fairplay/status")) {
            size_t creds = fuxi_fpdec_count_creds(RW_FPDEC_DEFAULT_CRED_DIR);
            char jbuf[256];
            snprintf(jbuf, sizeof(jbuf), "{\"ok\":true,\"armed\":%s,\"creds\":%zu}",
                     creds > 0u ? "true" : "false", creds);
            send_http_json(cfd, 200, "OK", std::string(jbuf));
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path, "/v1/fairplay/import")) {
            if (method != "POST" || req_body.empty()) {
                send_http_json(cfd, 400, "Bad Request", "{\"error\":\"missing_credential_body\"}");
                close(cfd);
                return;
            }
            char sel_buf[32] = "";
            (void)fuxi_enroll_query_param(path, "selector", sel_buf, sizeof(sel_buf));
            char saved[PATH_MAX] = "";
            rw_fpdec_err_t ierr = fuxi_fpdec_import_cred_bytes(
                req_body.data(), req_body.size(), RW_FPDEC_DEFAULT_CRED_DIR,
                sel_buf[0] ? sel_buf : NULL, saved, sizeof(saved));
            if (ierr == RW_FPDEC_OK) {
                int afd = open("/private/var/containers/Bundle/Application/.fpdec_armed", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (afd >= 0) close(afd);
                os_log_error(g_log, "unixnu-anisetted: imported FairPlay credential (LAN debug) -> %{public}s", saved);
                send_http_json(cfd, 200, "OK", "{\"ok\":true,\"armed\":true}");
            } else {
                char ebuf[128];
                snprintf(ebuf, sizeof(ebuf), "{\"ok\":false,\"error\":\"%s\"}", rw_fpdec_err_str(ierr));
                send_http_json(cfd, 400, "Bad Request", std::string(ebuf));
            }
            close(cfd);
            return;
        }

        if (fuxi_ani_path_is_endpoint(path, "/v1/fairplay/scan")) {
            struct timeval ltv = {180, 0};
            (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &ltv, sizeof(ltv));
            rw_fpdec_stats_t st;
            memset(&st, 0, sizeof(st));
            rw_fpdec_err_t derr = fuxi_fpdec_scan_installed(
                RW_FPDEC_DEFAULT_APPS_ROOT, RW_FPDEC_DEFAULT_CRED_DIR, RW_FPDEC_DEFAULT_LDID_PATH, &st);
            os_log_error(g_log, "unixnu-anisetted: fpdec scan err=%{public}s bundles=%u dec_b=%u dec_bin=%u pages=%llu errs=%u",
                         rw_fpdec_err_str(derr), st.bundles_scanned, st.bundles_decrypted,
                         st.binaries_decrypted, (unsigned long long)st.pages_decrypted, st.errors);
            char jbuf[384];
            snprintf(jbuf, sizeof(jbuf),
                     "{\"ok\":%s,\"bundles\":%u,\"decrypted_bundles\":%u,\"binaries_decrypted\":%u,\"pages\":%llu,\"errors\":%u}",
                     (derr == RW_FPDEC_OK) ? "true" : "false",
                     st.bundles_scanned, st.bundles_decrypted, st.binaries_decrypted,
                     (unsigned long long)st.pages_decrypted, st.errors);
            send_http_json(cfd, 200, "OK", std::string(jbuf));
            close(cfd);
            return;
        }

        send_http_json(cfd, 404, "Not Found", "{\"error\":\"not_found\"}");
        close(cfd);
    }
}

static void *
fuxi_enroll_server_thread(void *arg)
{
    (void)arg;
    int efd = socket(AF_INET, SOCK_STREAM, 0);
    if (efd < 0) return NULL;
    int one = 1;
    (void)setsockopt(efd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(FUXI_ENROLL_PORT);
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(efd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(efd, 8) != 0) {
        os_log_error(g_log, "unixnu-anisetted: usb_debug enroll bind(0.0.0.0:%u) failed errno=%d",
                     (unsigned)FUXI_ENROLL_PORT, errno);
        close(efd);
        return NULL;
    }
    os_log_error(g_log, "unixnu-anisetted: usb_debug FairPlay enrollment listener active on 0.0.0.0:%u",
                 (unsigned)FUXI_ENROLL_PORT);
    while (!g_stop) {
        struct pollfd pfd = { efd, POLLIN, 0 };
        int pr = poll(&pfd, 1, 1000);
        if (pr <= 0) continue;
        int cfd = accept(efd, NULL, NULL);
        if (cfd < 0) continue;
        fuxi_enroll_handle_client(cfd);
    }
    close(efd);
    return NULL;
}

int
main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa_term;
    memset(&sa_term, 0, sizeof(sa_term));
    sa_term.sa_handler = handle_signal;
    (void)sigaction(SIGTERM, &sa_term, NULL);
    (void)sigaction(SIGINT, &sa_term, NULL);

    g_log = os_log_create("org.unixnu.anisetted", "daemon");

    uint16_t port = FUXI_ANI_DEFAULT_PORT;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            unsigned long p = strtoul(argv[++i], NULL, 10);
            if (p > 0 && p <= 65535) port = (uint16_t)p;
        } else if ((strcmp(argv[i], "--state-dir") == 0 || strcmp(argv[i], "--adi-dir") == 0) &&
                   i + 1 < argc) {
            g_state.state_dir = argv[++i];
        }
    }

    @autoreleasepool {
        pthread_mutex_lock(&g_state.mu);
        g_state.load_from_disk_locked();
        pthread_mutex_unlock(&g_state.mu);
        g_fpdec_watcher.start();
        if (g_fpdec_watcher.sync_armed_marker() > 0u) {
            os_log_error(g_log, "unixnu-anisetted: FairPlay decryptor armed (%{public}s, kqueue watcher active)", RW_FPDEC_DEFAULT_CRED_DIR);
        }
    }

    if (fuxi_is_usb_debug_boot()) {
        pthread_t etid;
        pthread_attr_t eattr;
        pthread_attr_init(&eattr);
        pthread_attr_setdetachstate(&eattr, PTHREAD_CREATE_DETACHED);
        (void)pthread_create(&etid, &eattr, fuxi_enroll_server_thread, NULL);
        pthread_attr_destroy(&eattr);
    }

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        os_log_error(g_log, "unixnu-anisetted: socket() failed errno=%d", errno);
        return 1;
    }
    fuxi_set_socket_flags(lfd);
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        os_log_error(g_log, "unixnu-anisetted: bind 127.0.0.1:%u failed errno=%d", (unsigned)port, errno);
        close(lfd);
        return 2;
    }
    if (listen(lfd, 16) != 0) {
        os_log_error(g_log, "unixnu-anisetted: listen() failed errno=%d", errno);
        close(lfd);
        return 3;
    }
    os_log_error(g_log, "unixnu-anisetted: listening on 127.0.0.1:%u state_dir=%{public}s (apple-auth %{public}s)",
                 (unsigned)port, g_state.state_dir.c_str(), apple_auth::version() ?: "unknown");

    while (!g_stop) {
        struct pollfd pfd;
        pfd.fd = lfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, -1);
        if (pr <= 0) continue;
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) {
            break;
        }
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EMFILE || errno == ENFILE) {
                struct timespec nap = {0, 50000000L};
                (void)nanosleep(&nap, NULL);
            }
            continue;
        }
        fuxi_set_socket_flags(cfd);
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            handle_client(cfd);
        });
    }

    g_fpdec_watcher.stop();
    close(lfd);
    os_log_error(g_log, "unixnu-anisetted: clean shutdown");
    return 0;
}
