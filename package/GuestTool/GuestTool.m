// SPDX-License-Identifier: BSD-2-Clause-Patent
// A small development probe for the guest (scripts/guest-agent.py exec): an HTTP GET over TCP, kill by name, list processes.
#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>
#include <errno.h>

static int http(const char *host, int port, const char *path) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    struct timeval tv = {10, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct sockaddr_in sa = {};
    sa.sin_family = AF_INET; sa.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) { fprintf(stderr, "bad address %s\n", host); return 1; }
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa)) { perror("connect"); return 1; }
    char request[1024];
    int n = snprintf(request, sizeof request, "GET %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", path, host, port);
    if (write(fd, request, n) != n) { perror("write"); return 1; }
    char buf[4096]; ssize_t got;
    while ((got = read(fd, buf, sizeof buf)) > 0) fwrite(buf, 1, got, stdout);
    fflush(stdout);
    close(fd);
    return got < 0 ? 1 : 0;
}

static const struct kinfo_proc *procs(size_t *count) {
    int query[] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t size = 0;
    if (sysctl(query, 4, NULL, &size, NULL, 0)) return NULL;
    void *all = malloc(size += 4096);
    if (!all || sysctl(query, 4, all, &size, NULL, 0)) { free(all); return NULL; }
    *count = size / sizeof(struct kinfo_proc);
    return all;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc >= 5 && !strcmp(argv[1], "http")) return http(argv[2], atoi(argv[3]), argv[4]);
        if (argc >= 5 && !strcmp(argv[1], "post")) {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) { perror("socket"); return 1; }
            struct timeval tv = {20, 0};
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            struct sockaddr_in sa = {};
            sa.sin_family = AF_INET; sa.sin_port = htons(atoi(argv[3]));
            if (inet_pton(AF_INET, argv[2], &sa.sin_addr) != 1) return 1;
            if (connect(fd, (struct sockaddr *)&sa, sizeof sa)) { perror("connect"); return 1; }
            NSData *body = [NSData dataWithContentsOfFile:[NSString stringWithUTF8String:argv[5]]] ?: [NSData data];
            char head[512];
            int n = snprintf(head, sizeof head, "POST %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/octet-stream\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
                             argv[4], argv[2], atoi(argv[3]), (unsigned long)body.length);
            if (write(fd, head, n) != n) return 1;
            const char *bytes = body.bytes;
            for (size_t off = 0; off < body.length;) {
                ssize_t w = write(fd, bytes + off, body.length - off);
                if (w <= 0) { perror("write"); return 1; }
                off += (size_t)w;
            }
            char buf[4096]; ssize_t got;
            while ((got = read(fd, buf, sizeof buf)) > 0) fwrite(buf, 1, got, stdout);
            fflush(stdout);
            close(fd);
            return 0;
        }
        if (argc >= 3 && !strcmp(argv[1], "url")) {
            NSURLSession *session = [NSURLSession sessionWithConfiguration:[NSURLSessionConfiguration ephemeralSessionConfiguration]];
            __block int done = 0, status = 0; __block NSString *err = nil;
            [[session dataTaskWithURL:[NSURL URLWithString:[NSString stringWithUTF8String:argv[2]]]
                completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
                    if (error) err = error.description;
                    if ([response isKindOfClass:[NSHTTPURLResponse class]]) status = (int)((NSHTTPURLResponse *)response).statusCode;
                    printf("status=%d bytes=%lu err=%s\n", status, (unsigned long)data.length, err ? err.UTF8String : "none");
                    done = 1;
                }] resume];
            for (int i = 0; i < 150 && !done; i++) usleep(100000);
            return done ? 0 : 1;
        }
        if (argc >= 3 && !strcmp(argv[1], "resolve")) {
            struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *res = NULL;
            int rc = getaddrinfo(argv[2], "443", &hints, &res);
            printf("getaddrinfo(%s) = %d %s\n", argv[2], rc, rc ? gai_strerror(rc) : "");
            for (struct addrinfo *p = res; p; p = p->ai_next) {
                char host[64]; getnameinfo(p->ai_addr, p->ai_addrlen, host, sizeof host, NULL, 0, NI_NUMERICHOST);
                printf("  %s\n", host);
            }
            return rc ? 1 : 0;
        }
        if (argc >= 3 && !strcmp(argv[1], "spawn")) {
            const pid_t child = fork();
            if (child == 0) {
                setsid();
                for (int fd = 3; fd < 256; fd++) close(fd);
                const int log = open("/private/var/tmp/guesttool-spawn.log", O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (log >= 0) { dup2(log, 1); dup2(log, 2); }
                execv(argv[2], argv + 2);
                _exit(127);
            }
            printf("%d\n", child);
            return child < 0 ? 1 : 0;
        }
        if (argc >= 3 && !strcmp(argv[1], "kill")) {
            const int sig = argc >= 4 ? atoi(argv[3]) : SIGKILL;
            size_t count = 0; const struct kinfo_proc *all = procs(&count);
            if (!all) { perror("sysctl"); return 1; }
            int ended = 0;
            for (size_t i = 0; i < count; i++)
                if (!strncmp(all[i].kp_proc.p_comm, argv[2], MAXCOMLEN) && all[i].kp_proc.p_pid != getpid()) {
                    if (!kill(all[i].kp_proc.p_pid, sig)) { printf("signalled %d (%s)\n", all[i].kp_proc.p_pid, all[i].kp_proc.p_comm); ended++; }
                }
            if (!ended) printf("no process named %s\n", argv[2]);
            return ended ? 0 : 1;
        }
        if (!strcmp(argv[1], "procs")) {
            size_t count = 0; const struct kinfo_proc *all = procs(&count);
            if (!all) { perror("sysctl"); return 1; }
            for (size_t i = 0; i < count; i++)
                printf("%d\t%u\t%s\n", all[i].kp_proc.p_pid, all[i].kp_eproc.e_ucred.cr_uid, all[i].kp_proc.p_comm);
            return 0;
        }
        fprintf(stderr, "usage: guesttool http HOST PORT PATH | kill NAME [SIG] | procs\n");
        return 2;
    }
}
