/*
 * fakehttp.c - FakeHTTP (OpenWrt Single-File Edition):
 * https://github.com/MikeWang000000/FakeHTTP
 *
 * Copyright (C) 2025  MikeWang000000
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the License, or
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/if_packet.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <libnetfilter_queue/libnetfilter_queue.h>
#include <libnetfilter_queue/libnetfilter_queue_ipv4.h>
#include <libnetfilter_queue/libnetfilter_queue_ipv6.h>
#include <libnetfilter_queue/libnetfilter_queue_tcp.h>

#ifndef PROGNAME
#define PROGNAME "fakehttp"
#endif /* PROGNAME */

#ifndef VERSION
#define VERSION "dev"
#endif /* VERSION */

enum payload_type {
    FH_PAYLOAD_END = 0,
    FH_PAYLOAD_HTTP,
    FH_PAYLOAD_HTTPS,
    FH_PAYLOAD_CUSTOM
};

struct payload_info {
    enum payload_type type;
    char *info;
};

struct fh_context {
    int exit;
    FILE *logfp;
    /* -b, -e, -h */ struct payload_info *plinfo;
    /* -0 */ int inbound;
    /* -1 */ int outbound;
    /* -4 */ int use_ipv4;
    /* -6 */ int use_ipv6;
    /* -a */ int alliface;
    /* -d */ int daemon;
    /* -f */ int skipfw;
    /* -g */ int nohopest;
    /* -i */ const char **iface;
    /* -k */ int killproc;
    /* -m */ uint32_t fwmark;
    /* -n */ uint32_t nfqnum;
    /* -r */ int repeat;
    /* -s */ int silent;
    /* -t */ uint8_t ttl;
    /* -w */ const char *logpath;
    /* -x */ uint32_t fwmask;
    /* -y */ int dynamic_pct;
    /* -z */ int use_iptables;
};

struct fh_context g_ctx = {
    .exit = 0,
    .logfp = NULL,

    /* -b, -e, -h */ .plinfo = NULL,
    /* -0 */ .inbound = 0,
    /* -1 */ .outbound = 0,
    /* -4 */ .use_ipv4 = 0,
    /* -6 */ .use_ipv6 = 0,
    /* -a */ .alliface = 0,
    /* -d */ .daemon = 0,
    /* -f */ .skipfw = 0,
    /* -g */ .nohopest = 0,
    /* -i */ .iface = NULL,
    /* -k */ .killproc = 0,
    /* -m */ .fwmark = 0x8000,
    /* -n */ .nfqnum = 512,
    /* -r */ .repeat = 2,
    /* -s */ .silent = 0,
    /* -t */ .ttl = 3,
    /* -w */ .logpath = NULL,
    /* -x */ .fwmask = 0,
    /* -y */ .dynamic_pct = 0,
    /* -z */ .use_iptables = 0
};

#define T(FUNC)    ("    at " #FUNC "()")
#define E(...)     fh_logger(__func__, __FILE__, __LINE__, 0, __VA_ARGS__)
#define EE(...)    fh_logger(__func__, __FILE__, __LINE__, 1, __VA_ARGS__)
#define E_RAW(...) fh_logger_raw(__VA_ARGS__)
#define E_INFO(...)      \
    if (!g_ctx.silent) { \
        E(__VA_ARGS__);  \
    }

static int fh_logger_setup(void);
static void fh_logger_cleanup(void);
static void fh_logger(const char *funcname, const char *filename,
                      unsigned long line, int end, const char *fmt, ...);
static void fh_logger_raw(const char *fmt, ...);

static int fh_logger_setup(void)
{
    if (g_ctx.logpath) {
        g_ctx.logfp = fopen(g_ctx.logpath, "a");
        if (!g_ctx.logfp) {
            g_ctx.logfp = stderr;
            E("ERROR: fopen(): %s: %s", g_ctx.logpath, strerror(errno));
            return -1;
        }
    } else {
        g_ctx.logfp = stderr;
    }

    return 0;
}

static void fh_logger_cleanup(void)
{
    if (g_ctx.logfp && g_ctx.logfp != stderr) {
        fclose(g_ctx.logfp);
        g_ctx.logfp = NULL;
    }
}

static void fh_logger(const char *funcname, const char *filename,
                      unsigned long line, int end, const char *fmt, ...)
{
    va_list args;
    time_t t;
    char time_buff[32];
    struct tm *tmi;

    t = time(NULL);
    tmi = localtime(&t);
    strftime(time_buff, sizeof(time_buff), "%Y-%m-%d %H:%M:%S", tmi);

    fprintf(g_ctx.logfp, "%19s [%13s:%03lu] ", time_buff, filename, line);
    va_start(args, fmt);
    vfprintf(g_ctx.logfp, fmt, args);
    va_end(args);
    fputc('\n', g_ctx.logfp);

    if (end) {
        fprintf(g_ctx.logfp, "%19s [%13s:%03lu]     at %s()\n", time_buff,
                filename, line, funcname);
    }
    fflush(g_ctx.logfp);
}

static void fh_logger_raw(const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    vfprintf(g_ctx.logfp, fmt, args);
    va_end(args);
    fflush(g_ctx.logfp);
}

static int fh_execute_command(char **argv, int silent, char *input);
static void signal_handler(int sig);
static int fh_signal_setup(void);
static int fh_kill_running(int signal);

static int fh_execute_command(char **argv, int silent, char *input)
{
    int res, pipefd[2], status, fd, i;
    size_t input_len, written;
    ssize_t n;
    pid_t pid;

    if (input) {
        res = pipe(pipefd);
        if (res < 0) {
            E("ERROR: pipe(): %s", strerror(errno));
            return -1;
        }
    }

    pid = fork();
    if (pid < 0) {
        E("ERROR: fork(): %s", strerror(errno));
        if (input) {
            close(pipefd[0]);
            close(pipefd[1]);
        }
        return -1;
    }

    if (!pid) {
        fd = -1;

        if (silent) {
            fd = open("/dev/null", O_WRONLY);
            if (fd < 0) {
                E("ERROR: open(): %s", strerror(errno));
                _exit(EXIT_FAILURE);
            }
        } else if (g_ctx.logfp && g_ctx.logfp != stderr) {
            fd = fileno(g_ctx.logfp);
            if (fd < 0) {
                E("ERROR: fileno(): %s", strerror(errno));
                _exit(EXIT_FAILURE);
            }
        }

        if (fd >= 0) {
            res = dup2(fd, STDOUT_FILENO);
            if (res < 0) {
                E("ERROR: dup2(): %s", strerror(errno));
                _exit(EXIT_FAILURE);
            }
            res = dup2(fd, STDERR_FILENO);
            if (res < 0) {
                E("ERROR: dup2(): %s", strerror(errno));
                _exit(EXIT_FAILURE);
            }
            close(fd);
        }

        if (input) {
            close(pipefd[1]);
            res = dup2(pipefd[0], STDIN_FILENO);
            if (res < 0) {
                E("ERROR: dup2(): %s", strerror(errno));
                _exit(EXIT_FAILURE);
            }
            close(pipefd[0]);
        }

        execvp(argv[0], argv);

        E("ERROR: execvp(): %s: %s", argv[0], strerror(errno));
        _exit(EXIT_FAILURE);
    }

    if (input) {
        close(pipefd[0]);
        input_len = strlen(input);
        for (written = 0; written < input_len; written += (size_t) n) {
            n = write(pipefd[1], input + written, input_len - written);
            if (n < 0) {
                E("ERROR: write(): %s", strerror(errno));
                break;
            }
        }
        close(pipefd[1]);
    }

    if (waitpid(pid, &status, 0) < 0) {
        E("ERROR: waitpid(): %s", strerror(errno));
        goto child_failed;
    }

    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        return 0;
    }

child_failed:
    if (!silent) {
        E_RAW("[*] failed command is: %s", argv[0]);
        for (i = 1; argv[i]; i++) {
            E_RAW(" %s", argv[i]);
        }
        E_RAW("\n");
    }

    return -1;
}

static void signal_handler(int sig)
{
    switch (sig) {
        case SIGINT:
        case SIGTERM:
            g_ctx.exit = 1;
            break;
        default:
            break;
    }
}

static int fh_signal_setup(void)
{
    struct sigaction sa;
    int res;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;

    res = sigaction(SIGPIPE, &sa, NULL);
    if (res < 0) {
        E("ERROR: sigaction(): %s", strerror(errno));
        return -1;
    }

    res = sigaction(SIGHUP, &sa, NULL);
    if (res < 0) {
        E("ERROR: sigaction(): %s", strerror(errno));
        return -1;
    }

    sa.sa_handler = signal_handler;

    res = sigaction(SIGINT, &sa, NULL);
    if (res < 0) {
        E("ERROR: sigaction(): %s", strerror(errno));
        return -1;
    }

    res = sigaction(SIGTERM, &sa, NULL);
    if (res < 0) {
        E("ERROR: sigaction(): %s", strerror(errno));
        return -1;
    }

    return 0;
}

static int fh_kill_running(int signal)
{
    int res, matched, err;
    ssize_t len;
    DIR *procfs;
    struct dirent *entry;
    pid_t pid, self_pid;
    unsigned long long parsed_pid;
    char *endptr;
    char self_path[PATH_MAX], proc_path[PATH_MAX], exe_path[PATH_MAX];

    self_pid = getpid();

    len = readlink("/proc/self/exe", self_path, sizeof(self_path) - 1);
    if (len < 0) {
        E("ERROR: readlink(): /proc/self/exe: %s", strerror(errno));
        return -1;
    }
    self_path[len] = '\0';

    procfs = opendir("/proc");
    if (!procfs) {
        E("ERROR: opendir(): /proc: %s", strerror(errno));
        return -1;
    }

    matched = err = 0;
    while ((entry = readdir(procfs))) {
        if (!entry->d_name[0]) {
            continue;
        }
        errno = 0;
        endptr = NULL;
        parsed_pid = strtoull(entry->d_name, &endptr, 10);
        if (errno != 0 || endptr == entry->d_name || *endptr != '\0') {
            continue;
        }
        pid = (pid_t) parsed_pid;
        if (pid <= 1 || pid == self_pid) {
            continue;
        }

        res = snprintf(exe_path, sizeof(exe_path), "/proc/%s/exe",
                       entry->d_name);
        if (res < 0 || (size_t) res >= sizeof(exe_path)) {
            continue;
        }

        len = readlink(exe_path, proc_path, sizeof(proc_path) - 1);
        if (len < 0) {
            continue;
        }
        proc_path[len] = '\0';

        if (strcmp(self_path, proc_path) == 0) {
            matched = 1;

            if (signal) {
                res = kill(pid, signal);
                if (res < 0) {
                    E("ERROR: kill(): %llu: %s", (unsigned long long) pid,
                      strerror(errno));
                    err = 1;
                }
            }
        }
    }

    res = closedir(procfs);
    if (res < 0) {
        E("ERROR: closedir(): %s", strerror(errno));
        err = 1;
    }

    if (matched && !err) {
        return 0;
    }

    return -1;
}

#define PAYLOAD_BUFFLEN 1200
#define SET_BE16(a, u16)          \
    do {                          \
        (a)[0] = (u16) >> 8;      \
        (a)[1] = (u16) & 0xff;    \
    } while (0)

struct payload_node {
    uint8_t payload[PAYLOAD_BUFFLEN];
    size_t payload_len;
    struct payload_node *next;
};

struct tls_ext_server_name_head {
    uint8_t type[2];
    uint8_t length[2];
    uint8_t server_name_list_length[2];
    uint8_t server_name_type;
    uint8_t server_name_length[2];
};

struct tls_ext_padding_head {
    uint8_t type[2];
    uint8_t length[2];
};

struct tls_client_hello {
    uint8_t data_01[11];
    uint8_t random[32];
    uint8_t session_id_length;
    uint8_t session_id[32];
    uint8_t data_02[39];
    uint8_t data_sni[275];
};

static const char *http_fmt =
    "GET / HTTP/1.1\r\n"
    "Host: %s\r\n"
    "Accept: */*\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36\r\n"
    "\r\n";

static const struct tls_client_hello cli_hello_tmpl = {
    .data_01 =
        {
            0x16,             /* handshake */
            0x03, 0x03,       /* tlsv1.2 */
            0x01, 0x81,       /* length */
            0x01,             /* client hello */
            0x00, 0x01, 0x7d, /* client hello length */
            0x03, 0x03        /* tlsv1.2 */
        },
    .session_id_length = 32,
    .data_02 =
        {
            0x00, 0x02, /* cipher suites length */
            0xc0, 0x2b, /* TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 */
            0x01,       /* compression methods length */
            0x00,       /* null */
            0x01, 0x32, /* extensions length */
            0x00, 0x0a, /* ext. supported_groups */
            0x00, 0x04, /* ext. length */
            0x00, 0x02, /* list length */
            0x00, 0x17, /* secp256r1 */
            0x00, 0x0d, /* ext. signature_algorithms */
            0x00, 0x04, /* ext. length */
            0x00, 0x02, /* list length */
            0x04, 0x03, /* ecdsa_secp256r1_sha256 */
            0x00, 0x10, /* ext. alpn */
            0x00, 0x0b, /* ext. length */
            0x00, 0x09, /* alpn length */
            0x08,       /* alpn string length */
            'h',  't',  't', 'p', '/', '1', '.', '1' /* alpn string */
        },
};

static struct payload_node *current_node = NULL;

static int make_http_get(uint8_t *buffer, size_t *len, const char *hostname)
{
    int written;
    size_t buffsize = *len;

    written = snprintf((char *) buffer, buffsize, http_fmt, hostname);
    if (written < 0) {
        E("ERROR: snprintf(): %s", "failure");
        return -1;
    } else if ((size_t) written >= buffsize) {
        E("ERROR: hostname is too long");
        return -1;
    }

    *len = (size_t) written;
    return 0;
}

static int make_tls_client_hello(uint8_t *buffer, size_t *len,
                                 const char *hostname)
{
    ssize_t padding_len;
    size_t i, buffsize = *len, hostname_len;
    struct tls_client_hello *tls_data;
    struct tls_ext_server_name_head *server_name_head;
    struct tls_ext_padding_head *padding_head;

    if (buffsize < sizeof(*tls_data)) {
        E("ERROR: buffer is too small");
        return -1;
    }

    hostname_len = strlen(hostname);
    if (hostname_len == 0 || hostname_len > 253) {
        E("ERROR: invalid hostname length: %zu", hostname_len);
        return -1;
    }

    tls_data = (struct tls_client_hello *) buffer;
    memcpy(tls_data, &cli_hello_tmpl, sizeof(cli_hello_tmpl));

    for (i = 0; i < sizeof(tls_data->random); i++) {
        tls_data->random[i] = (uint8_t) rand();
    }

    for (i = 0; i < sizeof(tls_data->session_id); i++) {
        tls_data->session_id[i] = (uint8_t) rand();
    }

    padding_len = (ssize_t) sizeof(tls_data->data_sni) -
                  (ssize_t) sizeof(struct tls_ext_server_name_head) -
                  (ssize_t) hostname_len -
                  (ssize_t) sizeof(struct tls_ext_padding_head);

    if (padding_len < 0) {
        E("ERROR: hostname is too long");
        return -1;
    }

    server_name_head = (struct tls_ext_server_name_head *) tls_data->data_sni;
    SET_BE16(server_name_head->type, 0);
    SET_BE16(server_name_head->length, hostname_len + 5);
    SET_BE16(server_name_head->server_name_list_length, hostname_len + 3);
    server_name_head->server_name_type = 0;
    SET_BE16(server_name_head->server_name_length, hostname_len);
    memcpy((uint8_t *) server_name_head + sizeof(*server_name_head), hostname,
           hostname_len);

    padding_head = (struct tls_ext_padding_head *) (tls_data->data_sni +
                                                    sizeof(*server_name_head) +
                                                    hostname_len);
    SET_BE16(padding_head->type, 21);
    SET_BE16(padding_head->length, (size_t) padding_len);
    memset((uint8_t *) padding_head + sizeof(*padding_head), 0,
           (size_t) padding_len);

    *len = sizeof(*tls_data);
    return 0;
}

static int make_custom(uint8_t *buffer, size_t *len, const char *filepath)
{
    int res;
    size_t total = 0, buffsize = *len, nread;
    FILE *fp;

    fp = fopen(filepath, "rb");
    if (!fp) {
        E("ERROR: fopen(): %s: %s", filepath, strerror(errno));
        return -1;
    }

    while (!feof(fp) && !ferror(fp) && total < buffsize) {
        nread = fread(buffer + total, 1, buffsize - total, fp);
        total += nread;
    }

    if (ferror(fp)) {
        E("ERROR: fread(): %s: %s", filepath, "failure");
        fclose(fp);
        return -1;
    }

    if (!feof(fp)) {
        E("ERROR: %s: Data too long. Maximum length is %zu", filepath,
          buffsize);
        fclose(fp);
        return -1;
    }

    res = fclose(fp);
    if (res < 0) {
        E("ERROR: fclose(): %s", strerror(errno));
        return -1;
    }

    if (total == 0) {
        E("ERROR: %s: Custom payload file is empty", filepath);
        return -1;
    }

    *len = total;
    return 0;
}

static void fh_payload_cleanup(void)
{
    struct payload_node *node, *next_node;

    node = current_node;
    while (node) {
        next_node = node->next;
        free(node);
        if (next_node == current_node) {
            break;
        }
        node = next_node;
    }
    current_node = NULL;
}

static int fh_payload_setup(void)
{
    int res;
    size_t len;
    struct payload_info *pinfo;
    struct payload_node *node, *next;

    for (pinfo = g_ctx.plinfo; pinfo->type; pinfo++) {
        node = malloc(sizeof(*node));
        if (!node) {
            E("ERROR: malloc(): %s", strerror(errno));
            goto cleanup;
        }

        if (current_node) {
            next = current_node->next;
            current_node->next = node;
            node->next = next;
        } else {
            current_node = node;
            node->next = node;
        }

        switch (pinfo->type) {
            case FH_PAYLOAD_CUSTOM:
                len = sizeof(node->payload);
                res = make_custom(node->payload, &len, pinfo->info);
                if (res < 0) {
                    E(T(make_custom));
                    goto cleanup;
                }
                node->payload_len = len;
                break;

            case FH_PAYLOAD_HTTP:
                len = sizeof(node->payload);
                res = make_http_get(node->payload, &len, pinfo->info);
                if (res < 0) {
                    E(T(make_http_get));
                    goto cleanup;
                }
                node->payload_len = len;
                break;

            case FH_PAYLOAD_HTTPS:
                len = sizeof(node->payload);
                res = make_tls_client_hello(node->payload, &len, pinfo->info);
                if (res < 0) {
                    E(T(make_tls_client_hello));
                    goto cleanup;
                }
                node->payload_len = len;
                break;

            default:
                E("ERROR: Unknown payload type");
                goto cleanup;
        }
    }

    if (!current_node) {
        E("ERROR: No payload is available");
        goto cleanup;
    }

    current_node = current_node->next;
    return 0;

cleanup:
    fh_payload_cleanup();
    return -1;
}

static void th_payload_get(uint8_t **payload_ptr, size_t *payload_len)
{
    *payload_ptr = current_node->payload;
    *payload_len = current_node->payload_len;
    current_node = current_node->next;
}

#define SRCINFO_CAPACITY 500

struct srcinfo {
    int initialized;
    uint8_t ttl;
    uint8_t hwaddr[8];
    struct sockaddr_storage addr;
};

static struct srcinfo *srci = NULL;
static size_t srci_end = 0;

static int sameip(struct sockaddr *addr1, struct sockaddr *addr2)
{
    struct sockaddr_in *addr_in_1, *addr_in_2;
    struct sockaddr_in6 *addr_in6_1, *addr_in6_2;

    if (addr1->sa_family != addr2->sa_family) {
        return 0;
    }

    if (addr1->sa_family == AF_INET) {
        addr_in_1 = (struct sockaddr_in *) addr1;
        addr_in_2 = (struct sockaddr_in *) addr2;
        return addr_in_1->sin_addr.s_addr == addr_in_2->sin_addr.s_addr;
    } else if (addr1->sa_family == AF_INET6) {
        addr_in6_1 = (struct sockaddr_in6 *) addr1;
        addr_in6_2 = (struct sockaddr_in6 *) addr2;
        return memcmp(&addr_in6_1->sin6_addr, &addr_in6_2->sin6_addr,
                      sizeof(addr_in6_1->sin6_addr)) == 0;
    }

    return 0;
}

static int fh_srcinfo_setup(void)
{
    srci = calloc(SRCINFO_CAPACITY, sizeof(*srci));
    if (!srci) {
        E("ERROR: calloc(): %s", strerror(errno));
        return -1;
    }
    srci_end = 0;
    return 0;
}

static void fh_srcinfo_cleanup(void)
{
    free(srci);
    srci = NULL;
    srci_end = 0;
}

static int fh_srcinfo_put(struct sockaddr *addr, uint8_t ttl, uint8_t hwaddr[8])
{
    struct srcinfo *info = &srci[srci_end];

    if (addr->sa_family == AF_INET) {
        memcpy(&info->addr, addr, sizeof(struct sockaddr_in));
    } else if (addr->sa_family == AF_INET6) {
        memcpy(&info->addr, addr, sizeof(struct sockaddr_in6));
    } else {
        E("ERROR: Unknown sa_family: %d", (int) addr->sa_family);
        return -1;
    }

    info->ttl = ttl;
    memcpy(info->hwaddr, hwaddr, sizeof(info->hwaddr));
    info->initialized = 1;

    srci_end = (srci_end + 1) % SRCINFO_CAPACITY;
    return 0;
}

static int fh_srcinfo_get(struct sockaddr *addr, uint8_t *ttl, uint8_t hwaddr[8])
{
    size_t i, idx;
    struct srcinfo *info;

    for (i = 0; i < SRCINFO_CAPACITY; i++) {
        idx = (srci_end + SRCINFO_CAPACITY - i - 1) % SRCINFO_CAPACITY;
        info = &srci[idx];
        if (!info->initialized) {
            return 1;
        }
        if (sameip(addr, (struct sockaddr *) &info->addr)) {
            *ttl = info->ttl;
            memcpy(hwaddr, info->hwaddr, sizeof(info->hwaddr));
            return 0;
        }
    }

    return 1;
}

static int fh_pkt4_parse(void *pkt_data, int pkt_len, struct sockaddr *saddr,
                         struct sockaddr *daddr, uint8_t *ttl,
                         struct tcphdr **tcph_ptr, int *tcp_payload_len)
{
    struct iphdr *iph;
    struct tcphdr *tcph;
    int iph_len, tcph_len;
    struct sockaddr_in *saddr_in = (struct sockaddr_in *) saddr;
    struct sockaddr_in *daddr_in = (struct sockaddr_in *) daddr;

    if (pkt_len < 0 || (size_t) pkt_len < sizeof(*iph)) {
        E("ERROR: invalid packet length: %d", pkt_len);
        return -1;
    }

    iph = (struct iphdr *) pkt_data;
    iph_len = iph->ihl * 4;

    if ((size_t) iph_len < sizeof(*iph)) {
        E("ERROR: invalid IP header length: %d", iph_len);
        return -1;
    }

    if (iph->protocol != IPPROTO_TCP) {
        E("ERROR: not a TCP packet (protocol %d)", (int) iph->protocol);
        return -1;
    }

    if ((size_t) pkt_len < (size_t) iph_len + sizeof(*tcph)) {
        E("ERROR: invalid packet length: %d", pkt_len);
        return -1;
    }

    tcph = (struct tcphdr *) ((uint8_t *) pkt_data + iph_len);
    tcph_len = tcph->doff * 4;
    if ((size_t) tcph_len < sizeof(*tcph) || pkt_len < iph_len + tcph_len) {
        E("ERROR: invalid packet length: %d", pkt_len);
        return -1;
    }

    memset(saddr_in, 0, sizeof(*saddr_in));
    saddr_in->sin_family = AF_INET;
    saddr_in->sin_addr.s_addr = iph->saddr;

    memset(daddr_in, 0, sizeof(*daddr_in));
    daddr_in->sin_family = AF_INET;
    daddr_in->sin_addr.s_addr = iph->daddr;

    *ttl = iph->ttl;
    *tcph_ptr = tcph;
    *tcp_payload_len = pkt_len - iph_len - tcph_len;

    return 0;
}

static int fh_pkt4_make(uint8_t *buffer, size_t buffer_size,
                        struct sockaddr *saddr, struct sockaddr *daddr,
                        uint8_t ttl, uint16_t sport_be, uint16_t dport_be,
                        uint32_t seq_be, uint32_t ackseq_be, int psh,
                        uint8_t *tcp_payload, size_t tcp_payload_size)
{
    size_t pkt_len;
    struct iphdr *iph;
    struct tcphdr *tcph;
    uint8_t *tcppl;
    struct sockaddr_in *saddr_in, *daddr_in;

    if (saddr->sa_family != AF_INET || daddr->sa_family != AF_INET) {
        E("ERROR: Invalid address family");
        return -1;
    }

    saddr_in = (struct sockaddr_in *) saddr;
    daddr_in = (struct sockaddr_in *) daddr;

    pkt_len = sizeof(*iph) + sizeof(*tcph) + tcp_payload_size;
    if (buffer_size < pkt_len + 1) {
        E("ERROR: %s", strerror(ENOBUFS));
        return -1;
    }

    iph = (struct iphdr *) buffer;
    tcph = (struct tcphdr *) (buffer + sizeof(*iph));
    tcppl = buffer + sizeof(*iph) + sizeof(*tcph);

    memset(iph, 0, sizeof(*iph));
    iph->version = 4;
    iph->ihl = sizeof(*iph) / 4;
    iph->tos = 0;
    iph->tot_len = htons((uint16_t) pkt_len);
    iph->id = (uint16_t) (((rand() & 0xff) << 8) | (rand() & 0xff));
    iph->frag_off = htons(1 << 14 /* DF */);
    iph->ttl = ttl;
    iph->protocol = IPPROTO_TCP;
    iph->check = 0;
    iph->saddr = saddr_in->sin_addr.s_addr;
    iph->daddr = daddr_in->sin_addr.s_addr;

    memset(tcph, 0, sizeof(*tcph));
    tcph->source = sport_be;
    tcph->dest = dport_be;
    tcph->seq = seq_be;
    tcph->ack_seq = ackseq_be;
    tcph->doff = sizeof(*tcph) / 4;
    tcph->psh = psh ? 1 : 0;
    tcph->ack = 1;
    tcph->window = htons(0x0080);
    tcph->check = 0;
    tcph->urg_ptr = 0;

    if (tcp_payload_size) {
        memcpy(tcppl, tcp_payload, tcp_payload_size);
    }

    nfq_ip_set_checksum(iph);
    nfq_tcp_compute_checksum_ipv4(tcph, iph);

    return (int) pkt_len;
}

static int fh_pkt6_parse(void *pkt_data, int pkt_len, struct sockaddr *saddr,
                         struct sockaddr *daddr, uint8_t *ttl,
                         struct tcphdr **tcph_ptr, int *tcp_payload_len)
{
    struct ip6_hdr *ip6h;
    struct tcphdr *tcph;
    int ip6h_len, tcph_len;
    struct sockaddr_in6 *saddr_in6 = (struct sockaddr_in6 *) saddr;
    struct sockaddr_in6 *daddr_in6 = (struct sockaddr_in6 *) daddr;

    ip6h_len = (int) sizeof(*ip6h);
    if (pkt_len < ip6h_len) {
        E("ERROR: invalid packet length: %d", pkt_len);
        return -1;
    }

    ip6h = (struct ip6_hdr *) pkt_data;

    if (ip6h->ip6_nxt != IPPROTO_TCP) {
        E("ERROR: not a TCP packet (next header %d)", (int) ip6h->ip6_nxt);
        return -1;
    }

    if ((size_t) pkt_len < (size_t) ip6h_len + sizeof(*tcph)) {
        E("ERROR: invalid packet length: %d", pkt_len);
        return -1;
    }

    tcph = (struct tcphdr *) ((uint8_t *) pkt_data + ip6h_len);
    tcph_len = tcph->doff * 4;
    if ((size_t) tcph_len < sizeof(*tcph) || pkt_len < ip6h_len + tcph_len) {
        E("ERROR: invalid packet length: %d", pkt_len);
        return -1;
    }

    memset(saddr_in6, 0, sizeof(*saddr_in6));
    saddr_in6->sin6_family = AF_INET6;
    memcpy(&saddr_in6->sin6_addr, &ip6h->ip6_src, sizeof(struct in6_addr));

    memset(daddr_in6, 0, sizeof(*daddr_in6));
    daddr_in6->sin6_family = AF_INET6;
    memcpy(&daddr_in6->sin6_addr, &ip6h->ip6_dst, sizeof(struct in6_addr));

    *ttl = ip6h->ip6_hlim;
    *tcph_ptr = tcph;
    *tcp_payload_len = pkt_len - ip6h_len - tcph_len;

    return 0;
}

static int fh_pkt6_make(uint8_t *buffer, size_t buffer_size,
                        struct sockaddr *saddr, struct sockaddr *daddr,
                        uint8_t ttl, uint16_t sport_be, uint16_t dport_be,
                        uint32_t seq_be, uint32_t ackseq_be, int psh,
                        uint8_t *tcp_payload, size_t tcp_payload_size)
{
    size_t pkt_len;
    struct ip6_hdr *ip6h;
    struct tcphdr *tcph;
    uint8_t *tcppl;
    struct sockaddr_in6 *saddr_in6, *daddr_in6;

    if (saddr->sa_family != AF_INET6 || daddr->sa_family != AF_INET6) {
        E("ERROR: Invalid address family");
        return -1;
    }

    saddr_in6 = (struct sockaddr_in6 *) saddr;
    daddr_in6 = (struct sockaddr_in6 *) daddr;

    pkt_len = sizeof(*ip6h) + sizeof(*tcph) + tcp_payload_size;
    if (buffer_size < pkt_len + 1) {
        E("ERROR: %s", strerror(ENOBUFS));
        return -1;
    }

    ip6h = (struct ip6_hdr *) buffer;
    tcph = (struct tcphdr *) (buffer + sizeof(*ip6h));
    tcppl = buffer + sizeof(*ip6h) + sizeof(*tcph);

    memset(ip6h, 0, sizeof(*ip6h));
    ip6h->ip6_flow = htonl((6 << 28) /* version */ | (0 << 20) /* traffic */ |
                           0 /* flow */);
    ip6h->ip6_plen = htons((uint16_t) (sizeof(*tcph) + tcp_payload_size));
    ip6h->ip6_nxt = IPPROTO_TCP;
    ip6h->ip6_hops = ttl;
    memcpy(&ip6h->ip6_src, &saddr_in6->sin6_addr, sizeof(struct in6_addr));
    memcpy(&ip6h->ip6_dst, &daddr_in6->sin6_addr, sizeof(struct in6_addr));

    memset(tcph, 0, sizeof(*tcph));
    tcph->source = sport_be;
    tcph->dest = dport_be;
    tcph->seq = seq_be;
    tcph->ack_seq = ackseq_be;
    tcph->doff = sizeof(*tcph) / 4;
    tcph->psh = psh ? 1 : 0;
    tcph->ack = 1;
    tcph->window = htons(0x0080);
    tcph->check = 0;
    tcph->urg_ptr = 0;

    if (tcp_payload_size) {
        memcpy(tcppl, tcp_payload, tcp_payload_size);
    }

    nfq_tcp_compute_checksum_ipv6(tcph, ip6h);

    return (int) pkt_len;
}

static void fh_ipt4_cleanup(void);
static void fh_ipt6_cleanup(void);
static void fh_nft4_cleanup(void);
static void fh_nft6_cleanup(void);

static int ipt4_iface_setup(void)
{
    char iface_str[IFNAMSIZ];
    size_t i;
    int res;
    char *ipt_alliface_src_cmd[] = {"iptables", "-w", "-t", "mangle",
                                    "-A", "FAKEHTTP_S", "-j", "FAKEHTTP_R",
                                    NULL};
    char *ipt_alliface_dst_cmd[] = {"iptables", "-w", "-t", "mangle",
                                    "-A", "FAKEHTTP_D", "-j", "FAKEHTTP_R",
                                    NULL};
    char *ipt_iface_src_cmd[] = {"iptables", "-w", "-t", "mangle",
                                 "-A", "FAKEHTTP_S", "-i", iface_str,
                                 "-j", "FAKEHTTP_R", NULL};
    char *ipt_iface_dst_cmd[] = {"iptables", "-w", "-t", "mangle",
                                 "-A", "FAKEHTTP_D", "-o", iface_str,
                                 "-j", "FAKEHTTP_R", NULL};

    if (g_ctx.alliface) {
        if (fh_execute_command(ipt_alliface_src_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
        if (fh_execute_command(ipt_alliface_dst_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
        return 0;
    }

    for (i = 0; g_ctx.iface[i]; i++) {
        res = snprintf(iface_str, sizeof(iface_str), "%s", g_ctx.iface[i]);
        if (res < 0 || (size_t) res >= sizeof(iface_str)) {
            E("ERROR: snprintf(): %s", "failure");
            return -1;
        }
        if (fh_execute_command(ipt_iface_src_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
        if (fh_execute_command(ipt_iface_dst_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
    }

    return 0;
}

static int fh_ipt4_setup(void)
{
    char xmark_str[64], nfqnum_str[32];
    size_t i, ipt_cmds_cnt, ipt_opt_cmds_cnt;
    int res;
    char *ipt_cmds[][32] = {
        {"iptables", "-w", "-t", "mangle", "-N", "FAKEHTTP_S", NULL},
        {"iptables", "-w", "-t", "mangle", "-N", "FAKEHTTP_D", NULL},
        {"iptables", "-w", "-t", "mangle", "-I", "PREROUTING", "-j",
         "FAKEHTTP_S", NULL},
        {"iptables", "-w", "-t", "mangle", "-I", "POSTROUTING", "-j",
         "FAKEHTTP_D", NULL},
        {"iptables", "-w", "-t", "mangle", "-N", "FAKEHTTP_R", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "0.0.0.0/8", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "10.0.0.0/8", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "100.64.0.0/10", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "127.0.0.0/8", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "169.254.0.0/16", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "172.16.0.0/12", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "192.168.0.0/16", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "224.0.0.0/3", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "0.0.0.0/8", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "10.0.0.0/8", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "100.64.0.0/10", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "127.0.0.0/8", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "169.254.0.0/16", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "172.16.0.0/12", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "192.168.0.0/16", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "224.0.0.0/3", "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_R", "-m", "mark",
         "--mark", xmark_str, "-j", "RETURN", NULL},
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_R", "-p", "tcp",
         "--tcp-flags", "SYN,FIN,RST", "SYN", "-j", "NFQUEUE",
         "--queue-bypass", "--queue-num", nfqnum_str, NULL}};

    char *ipt_opt_cmds[][32] = {
        {"iptables", "-w", "-t", "mangle", "-A", "FAKEHTTP_R", "-p", "tcp",
         "--tcp-flags", "SYN,ACK,FIN,RST", "ACK", "-m", "connbytes",
         "--connbytes", "2:4", "--connbytes-dir", "both", "--connbytes-mode",
         "packets", "-j", "NFQUEUE", "--queue-bypass", "--queue-num",
         nfqnum_str, NULL}};

    ipt_cmds_cnt = sizeof(ipt_cmds) / sizeof(*ipt_cmds);
    ipt_opt_cmds_cnt = sizeof(ipt_opt_cmds) / sizeof(*ipt_opt_cmds);

    res = snprintf(xmark_str, sizeof(xmark_str), "%" PRIu32 "/%" PRIu32,
                   g_ctx.fwmark, g_ctx.fwmask);
    if (res < 0 || (size_t) res >= sizeof(xmark_str)) {
        E("ERROR: snprintf(): %s", "failure");
        return -1;
    }

    res = snprintf(nfqnum_str, sizeof(nfqnum_str), "%" PRIu32, g_ctx.nfqnum);
    if (res < 0 || (size_t) res >= sizeof(nfqnum_str)) {
        E("ERROR: snprintf(): %s", "failure");
        return -1;
    }

    fh_ipt4_cleanup();

    for (i = 0; i < ipt_cmds_cnt; i++) {
        if (fh_execute_command(ipt_cmds[i], 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
    }

    for (i = 0; i < ipt_opt_cmds_cnt; i++) {
        fh_execute_command(ipt_opt_cmds[i], 1, NULL);
    }

    if (ipt4_iface_setup() < 0) {
        E(T(ipt4_iface_setup));
        return -1;
    }

    return 0;
}

static void fh_ipt4_cleanup(void)
{
    size_t i, cnt;
    char *ipt_cmds[][32] = {
        {"iptables", "-w", "-t", "mangle", "-F", "FAKEHTTP_R", NULL},
        {"iptables", "-w", "-t", "mangle", "-F", "FAKEHTTP_S", NULL},
        {"iptables", "-w", "-t", "mangle", "-F", "FAKEHTTP_D", NULL},
        {"iptables", "-w", "-t", "mangle", "-D", "PREROUTING", "-j",
         "FAKEHTTP_S", NULL},
        {"iptables", "-w", "-t", "mangle", "-D", "POSTROUTING", "-j",
         "FAKEHTTP_D", NULL},
        {"iptables", "-w", "-t", "mangle", "-X", "FAKEHTTP_R", NULL},
        {"iptables", "-w", "-t", "mangle", "-X", "FAKEHTTP_S", NULL},
        {"iptables", "-w", "-t", "mangle", "-X", "FAKEHTTP_D", NULL}};

    cnt = sizeof(ipt_cmds) / sizeof(*ipt_cmds);
    for (i = 0; i < cnt; i++) {
        fh_execute_command(ipt_cmds[i], 1, NULL);
    }
}

static int ipt6_iface_setup(void)
{
    char iface_str[IFNAMSIZ];
    size_t i;
    int res;
    char *ipt_alliface_src_cmd[] = {"ip6tables", "-w", "-t", "mangle",
                                    "-A", "FAKEHTTP_S", "-j", "FAKEHTTP_R",
                                    NULL};
    char *ipt_alliface_dst_cmd[] = {"ip6tables", "-w", "-t", "mangle",
                                    "-A", "FAKEHTTP_D", "-j", "FAKEHTTP_R",
                                    NULL};
    char *ipt_iface_src_cmd[] = {"ip6tables", "-w", "-t", "mangle",
                                 "-A", "FAKEHTTP_S", "-i", iface_str,
                                 "-j", "FAKEHTTP_R", NULL};
    char *ipt_iface_dst_cmd[] = {"ip6tables", "-w", "-t", "mangle",
                                 "-A", "FAKEHTTP_D", "-o", iface_str,
                                 "-j", "FAKEHTTP_R", NULL};

    if (g_ctx.alliface) {
        if (fh_execute_command(ipt_alliface_src_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
        if (fh_execute_command(ipt_alliface_dst_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
        return 0;
    }

    for (i = 0; g_ctx.iface[i]; i++) {
        res = snprintf(iface_str, sizeof(iface_str), "%s", g_ctx.iface[i]);
        if (res < 0 || (size_t) res >= sizeof(iface_str)) {
            E("ERROR: snprintf(): %s", "failure");
            return -1;
        }
        if (fh_execute_command(ipt_iface_src_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
        if (fh_execute_command(ipt_iface_dst_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
    }

    return 0;
}

static int fh_ipt6_setup(void)
{
    char xmark_str[64], nfqnum_str[32];
    size_t i, ipt_cmds_cnt, ipt_opt_cmds_cnt;
    int res;
    char *ipt_cmds[][32] = {
        {"ip6tables", "-w", "-t", "mangle", "-N", "FAKEHTTP_S", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-N", "FAKEHTTP_D", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-I", "PREROUTING", "-j",
         "FAKEHTTP_S", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-I", "POSTROUTING", "-j",
         "FAKEHTTP_D", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-N", "FAKEHTTP_R", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s", "::/127",
         "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "::ffff:0:0/96", "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "64:ff9b::/96", "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "64:ff9b:1::/48", "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "2002::/16", "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "fc00::/7", "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_S", "-s",
         "fe80::/10", "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d", "::/127",
         "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "::ffff:0:0/96", "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "64:ff9b::/96", "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "64:ff9b:1::/48", "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "2002::/16", "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "fc00::/7", "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_D", "-d",
         "fe80::/10", "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_R", "-m", "mark",
         "--mark", xmark_str, "-j", "RETURN", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_R", "-p", "tcp",
         "--tcp-flags", "SYN,FIN,RST", "SYN", "-j", "NFQUEUE",
         "--queue-bypass", "--queue-num", nfqnum_str, NULL}};

    char *ipt_opt_cmds[][32] = {
        {"ip6tables", "-w", "-t", "mangle", "-A", "FAKEHTTP_R", "-p", "tcp",
         "--tcp-flags", "SYN,ACK,FIN,RST", "ACK", "-m", "connbytes",
         "--connbytes", "2:4", "--connbytes-dir", "both", "--connbytes-mode",
         "packets", "-j", "NFQUEUE", "--queue-bypass", "--queue-num",
         nfqnum_str, NULL}};

    ipt_cmds_cnt = sizeof(ipt_cmds) / sizeof(*ipt_cmds);
    ipt_opt_cmds_cnt = sizeof(ipt_opt_cmds) / sizeof(*ipt_opt_cmds);

    res = snprintf(xmark_str, sizeof(xmark_str), "%" PRIu32 "/%" PRIu32,
                   g_ctx.fwmark, g_ctx.fwmask);
    if (res < 0 || (size_t) res >= sizeof(xmark_str)) {
        E("ERROR: snprintf(): %s", "failure");
        return -1;
    }

    res = snprintf(nfqnum_str, sizeof(nfqnum_str), "%" PRIu32, g_ctx.nfqnum);
    if (res < 0 || (size_t) res >= sizeof(nfqnum_str)) {
        E("ERROR: snprintf(): %s", "failure");
        return -1;
    }

    fh_ipt6_cleanup();

    for (i = 0; i < ipt_cmds_cnt; i++) {
        if (fh_execute_command(ipt_cmds[i], 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
    }

    for (i = 0; i < ipt_opt_cmds_cnt; i++) {
        fh_execute_command(ipt_opt_cmds[i], 1, NULL);
    }

    if (ipt6_iface_setup() < 0) {
        E(T(ipt6_iface_setup));
        return -1;
    }

    return 0;
}

static void fh_ipt6_cleanup(void)
{
    size_t i, cnt;
    char *ipt_cmds[][32] = {
        {"ip6tables", "-w", "-t", "mangle", "-F", "FAKEHTTP_R", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-F", "FAKEHTTP_S", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-F", "FAKEHTTP_D", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-D", "PREROUTING", "-j",
         "FAKEHTTP_S", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-D", "POSTROUTING", "-j",
         "FAKEHTTP_D", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-X", "FAKEHTTP_R", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-X", "FAKEHTTP_S", NULL},
        {"ip6tables", "-w", "-t", "mangle", "-X", "FAKEHTTP_D", NULL}};

    cnt = sizeof(ipt_cmds) / sizeof(*ipt_cmds);
    for (i = 0; i < cnt; i++) {
        fh_execute_command(ipt_cmds[i], 1, NULL);
    }
}

static int nft4_iface_setup(void)
{
    char nftstr[120];
    size_t i;
    int res;
    char *nft_iface_cmd[] = {"nft", nftstr, NULL};

    if (g_ctx.alliface) {
        res = snprintf(nftstr, sizeof(nftstr),
                       "add rule ip fakehttp fh_prerouting jump fh_rules");
        if (res < 0 || (size_t) res >= sizeof(nftstr)) {
            E("ERROR: snprintf(): %s", "failure");
            return -1;
        }
        if (fh_execute_command(nft_iface_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }

        res = snprintf(nftstr, sizeof(nftstr),
                       "add rule ip fakehttp fh_postrouting jump fh_rules");
        if (res < 0 || (size_t) res >= sizeof(nftstr)) {
            E("ERROR: snprintf(): %s", "failure");
            return -1;
        }
        if (fh_execute_command(nft_iface_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
        return 0;
    }

    for (i = 0; g_ctx.iface[i]; i++) {
        res = snprintf(
            nftstr, sizeof(nftstr),
            "add rule ip fakehttp fh_prerouting iifname \"%s\" jump fh_rules",
            g_ctx.iface[i]);
        if (res < 0 || (size_t) res >= sizeof(nftstr)) {
            E("ERROR: snprintf(): %s", "failure");
            return -1;
        }
        if (fh_execute_command(nft_iface_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }

        res = snprintf(
            nftstr, sizeof(nftstr),
            "add rule ip fakehttp fh_postrouting oifname \"%s\" jump fh_rules",
            g_ctx.iface[i]);
        if (res < 0 || (size_t) res >= sizeof(nftstr)) {
            E("ERROR: snprintf(): %s", "failure");
            return -1;
        }
        if (fh_execute_command(nft_iface_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
    }

    return 0;
}

static int fh_nft4_setup(void)
{
    int res;
    char *nft_cmd[] = {"nft", "-f", "-", NULL};
    char nft_conf_buff[2048];
    const char *nft_conf_fmt =
        "table ip fakehttp {\n"
        "    chain fh_prerouting {\n"
        "        type filter hook prerouting priority mangle - 5;\n"
        "        policy accept;\n"
        "        ip saddr 0.0.0.0/8      return;\n"
        "        ip saddr 10.0.0.0/8     return;\n"
        "        ip saddr 100.64.0.0/10  return;\n"
        "        ip saddr 127.0.0.0/8    return;\n"
        "        ip saddr 169.254.0.0/16 return;\n"
        "        ip saddr 172.16.0.0/12  return;\n"
        "        ip saddr 192.168.0.0/16 return;\n"
        "        ip saddr 224.0.0.0/3    return;\n"
        "    }\n"
        "\n"
        "    chain fh_postrouting {\n"
        "        type filter hook postrouting priority srcnat + 5;\n"
        "        policy accept;\n"
        "        ip daddr 0.0.0.0/8      return;\n"
        "        ip daddr 10.0.0.0/8     return;\n"
        "        ip daddr 100.64.0.0/10  return;\n"
        "        ip daddr 127.0.0.0/8    return;\n"
        "        ip daddr 169.254.0.0/16 return;\n"
        "        ip daddr 172.16.0.0/12  return;\n"
        "        ip daddr 192.168.0.0/16 return;\n"
        "        ip daddr 224.0.0.0/3    return;\n"
        "    }\n"
        "\n"
        "    chain fh_rules {\n"
        "        meta mark and %" PRIu32 " == %" PRIu32 " return;\n"
        "        tcp flags & (syn | fin | rst) == syn queue num %" PRIu32
        " bypass;\n"
        "    }\n"
        "}\n";

    const char *nft_conf_opt_fmt =
        "add rule ip fakehttp fh_rules tcp flags & (syn | ack | fin | rst) "
        "== ack ct packets 2-4 queue num %" PRIu32 " bypass;\n";

    fh_nft4_cleanup();

    res = snprintf(nft_conf_buff, sizeof(nft_conf_buff), nft_conf_fmt,
                   g_ctx.fwmask, g_ctx.fwmark, g_ctx.nfqnum);
    if (res < 0 || (size_t) res >= sizeof(nft_conf_buff)) {
        E("ERROR: snprintf(): %s", "failure");
        return -1;
    }

    if (fh_execute_command(nft_cmd, 0, nft_conf_buff) < 0) {
        E(T(fh_execute_command));
        return -1;
    }

    res = snprintf(nft_conf_buff, sizeof(nft_conf_buff), nft_conf_opt_fmt,
                   g_ctx.nfqnum);
    if (res < 0 || (size_t) res >= sizeof(nft_conf_buff)) {
        E("ERROR: snprintf(): %s", "failure");
        return -1;
    }

    fh_execute_command(nft_cmd, 0, nft_conf_buff);

    if (nft4_iface_setup() < 0) {
        E(T(nft4_iface_setup));
        return -1;
    }

    return 0;
}

static void fh_nft4_cleanup(void)
{
    char *nft_delete_cmd[] = {"nft", "delete table ip fakehttp", NULL};
    fh_execute_command(nft_delete_cmd, 1, NULL);
}

static int nft6_iface_setup(void)
{
    char nftstr[120];
    size_t i;
    int res;
    char *nft_iface_cmd[] = {"nft", nftstr, NULL};

    if (g_ctx.alliface) {
        res = snprintf(nftstr, sizeof(nftstr),
                       "add rule ip6 fakehttp fh_prerouting jump fh_rules");
        if (res < 0 || (size_t) res >= sizeof(nftstr)) {
            E("ERROR: snprintf(): %s", "failure");
            return -1;
        }
        if (fh_execute_command(nft_iface_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }

        res = snprintf(nftstr, sizeof(nftstr),
                       "add rule ip6 fakehttp fh_postrouting jump fh_rules");
        if (res < 0 || (size_t) res >= sizeof(nftstr)) {
            E("ERROR: snprintf(): %s", "failure");
            return -1;
        }
        if (fh_execute_command(nft_iface_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
        return 0;
    }

    for (i = 0; g_ctx.iface[i]; i++) {
        res = snprintf(
            nftstr, sizeof(nftstr),
            "add rule ip6 fakehttp fh_prerouting iifname \"%s\" jump fh_rules",
            g_ctx.iface[i]);
        if (res < 0 || (size_t) res >= sizeof(nftstr)) {
            E("ERROR: snprintf(): %s", "failure");
            return -1;
        }
        if (fh_execute_command(nft_iface_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }

        res = snprintf(nftstr, sizeof(nftstr),
                       "add rule ip6 fakehttp fh_postrouting oifname \"%s\" "
                       "jump fh_rules",
                       g_ctx.iface[i]);
        if (res < 0 || (size_t) res >= sizeof(nftstr)) {
            E("ERROR: snprintf(): %s", "failure");
            return -1;
        }
        if (fh_execute_command(nft_iface_cmd, 0, NULL) < 0) {
            E(T(fh_execute_command));
            return -1;
        }
    }

    return 0;
}

static int fh_nft6_setup(void)
{
    int res;
    char *nft_cmd[] = {"nft", "-f", "-", NULL};
    char nft_conf_buff[2048];
    const char *nft_conf_fmt =
        "table ip6 fakehttp {\n"
        "    chain fh_prerouting {\n"
        "        type filter hook prerouting priority mangle - 5;\n"
        "        policy accept;\n"
        "        ip6 saddr ::/127         return;\n"
        "        ip6 saddr ::ffff:0:0/96  return;\n"
        "        ip6 saddr 64:ff9b::/96   return;\n"
        "        ip6 saddr 64:ff9b:1::/48 return;\n"
        "        ip6 saddr 2002::/16      return;\n"
        "        ip6 saddr fc00::/7       return;\n"
        "        ip6 saddr fe80::/10      return;\n"
        "    }\n"
        "\n"
        "    chain fh_postrouting {\n"
        "        type filter hook postrouting priority srcnat + 5;\n"
        "        policy accept;\n"
        "        ip6 daddr ::/127         return;\n"
        "        ip6 daddr ::ffff:0:0/96  return;\n"
        "        ip6 daddr 64:ff9b::/96   return;\n"
        "        ip6 daddr 64:ff9b:1::/48 return;\n"
        "        ip6 daddr 2002::/16      return;\n"
        "        ip6 daddr fc00::/7       return;\n"
        "        ip6 daddr fe80::/10      return;\n"
        "    }\n"
        "\n"
        "    chain fh_rules {\n"
        "        meta mark and %" PRIu32 " == %" PRIu32 " return;\n"
        "        tcp flags & (syn | fin | rst) == syn queue num %" PRIu32
        " bypass;\n"
        "    }\n"
        "}\n";

    const char *nft_conf_opt_fmt =
        "add rule ip6 fakehttp fh_rules tcp flags & (syn | ack | fin | rst) "
        "== ack ct packets 2-4 queue num %" PRIu32 " bypass;\n";

    fh_nft6_cleanup();

    res = snprintf(nft_conf_buff, sizeof(nft_conf_buff), nft_conf_fmt,
                   g_ctx.fwmask, g_ctx.fwmark, g_ctx.nfqnum);
    if (res < 0 || (size_t) res >= sizeof(nft_conf_buff)) {
        E("ERROR: snprintf(): %s", "failure");
        return -1;
    }

    if (fh_execute_command(nft_cmd, 0, nft_conf_buff) < 0) {
        E(T(fh_execute_command));
        return -1;
    }

    res = snprintf(nft_conf_buff, sizeof(nft_conf_buff), nft_conf_opt_fmt,
                   g_ctx.nfqnum);
    if (res < 0 || (size_t) res >= sizeof(nft_conf_buff)) {
        E("ERROR: snprintf(): %s", "failure");
        return -1;
    }

    fh_execute_command(nft_cmd, 0, nft_conf_buff);

    if (nft6_iface_setup() < 0) {
        E(T(nft6_iface_setup));
        return -1;
    }

    return 0;
}

static void fh_nft6_cleanup(void)
{
    char *nft_delete_cmd[] = {"nft", "delete table ip6 fakehttp", NULL};
    fh_execute_command(nft_delete_cmd, 1, NULL);
}

static int nft_is_working(void)
{
    char *nft_ver_cmd[] = {"nft", "--version", NULL};
    return !fh_execute_command(nft_ver_cmd, 1, NULL);
}

static int fh_nfrules_setup(void)
{
    int res;

    if (g_ctx.skipfw) {
        E("Skip firewall rules as requested.");
        return 0;
    }

    if (!g_ctx.use_iptables && !nft_is_working()) {
        E("WARNING: Falling back to iptables command, as nft command is not "
          "working.");
        g_ctx.use_iptables = 1;
    }

    if (g_ctx.use_iptables) {
        if (g_ctx.use_ipv4) {
            res = fh_ipt4_setup();
            if (res < 0) {
                E(T(fh_ipt4_setup));
                return -1;
            }
        }
        if (g_ctx.use_ipv6) {
            res = fh_ipt6_setup();
            if (res < 0) {
                E(T(fh_ipt6_setup));
                return -1;
            }
        }
    } else {
        if (g_ctx.use_ipv4) {
            res = fh_nft4_setup();
            if (res < 0) {
                E(T(fh_nft4_setup));
                return -1;
            }
        }
        if (g_ctx.use_ipv6) {
            res = fh_nft6_setup();
            if (res < 0) {
                E(T(fh_nft6_setup));
                return -1;
            }
        }
    }

    return 0;
}

static void fh_nfrules_cleanup(void)
{
    if (g_ctx.skipfw) {
        return;
    }

    if (g_ctx.use_iptables) {
        if (g_ctx.use_ipv4) {
            fh_ipt4_cleanup();
        }
        if (g_ctx.use_ipv6) {
            fh_ipt6_cleanup();
        }
    } else {
        if (g_ctx.use_ipv4) {
            fh_nft4_cleanup();
        }
        if (g_ctx.use_ipv6) {
            fh_nft6_cleanup();
        }
    }
}

static uint8_t *payload = NULL;
static size_t payload_len = 0;
static int sockfd = -1;

static int hop_estimate(uint8_t ttl)
{
    if (ttl <= 64) {
        return 64 - ttl;
    } else if (ttl <= 128) {
        return 128 - ttl;
    } else {
        return 255 - ttl;
    }
}

static uint8_t calc_snd_ttl(int hops)
{
    int snd_ttl;

    if (!g_ctx.dynamic_pct) {
        return g_ctx.ttl;
    }

    snd_ttl = hops * g_ctx.dynamic_pct / 100;
    if (snd_ttl > g_ctx.ttl) {
        return (uint8_t) snd_ttl;
    }

    return g_ctx.ttl;
}

static void ipaddr_to_str(struct sockaddr *addr, char ipstr[INET6_ADDRSTRLEN])
{
    static const char invalid[] = "INVALID";
    const char *res;

    if (addr->sa_family == AF_INET) {
        res = inet_ntop(AF_INET, &((struct sockaddr_in *) addr)->sin_addr,
                        ipstr, INET_ADDRSTRLEN);
        if (!res) {
            goto invalid;
        }
        return;
    } else if (addr->sa_family == AF_INET6) {
        res = inet_ntop(AF_INET6, &((struct sockaddr_in6 *) addr)->sin6_addr,
                        ipstr, INET6_ADDRSTRLEN);
        if (!res) {
            goto invalid;
        }
        return;
    }

invalid:
    memcpy(ipstr, invalid, sizeof(invalid));
}

static int remove_tfo_cookie(uint16_t ethertype, uint8_t *pkt,
                             struct tcphdr *tcph)
{
    int not_found = 1;
    size_t i = 0, tcpopt_len;
    uint8_t *tcpopt_data, kind, len;

    tcpopt_len = (size_t) tcph->doff * 4 - sizeof(*tcph);
    tcpopt_data = (uint8_t *) tcph + sizeof(*tcph);

    while (i < tcpopt_len) {
        kind = tcpopt_data[i];
        if (kind == 0 || kind == 1) {
            i++;
            continue;
        }

        if (i + 1 >= tcpopt_len) {
            break;
        }

        len = tcpopt_data[i + 1];
        if (len < 2 || i + len > tcpopt_len) {
            break;
        }

        if (kind == 34 /* TCP Fast Open Cookie */) {
            not_found = 0;
            memset(&tcpopt_data[i], 0x01 /* NOP */, len);
        }
        i += len;
    }

    if (!not_found) {
        if (ethertype == ETHERTYPE_IP) {
            nfq_tcp_compute_checksum_ipv4(tcph, (struct iphdr *) pkt);
        } else if (ethertype == ETHERTYPE_IPV6) {
            nfq_tcp_compute_checksum_ipv6(tcph, (struct ip6_hdr *) pkt);
        }
    }

    return not_found;
}

static int sendto_snat(struct sockaddr_ll *sll, struct sockaddr *daddr,
                       uint8_t *pkt_buff, int pkt_len)
{
    int res, ret, sock_fd;
    ssize_t nbytes;
    char *iface, iface_buf[IF_NAMESIZE];

    ret = -1;

    iface = if_indextoname((unsigned int) sll->sll_ifindex, iface_buf);
    if (!iface) {
        E("ERROR: if_indextoname(): %s", strerror(errno));
        return -1;
    }

    sock_fd = socket(daddr->sa_family, SOCK_RAW, IPPROTO_RAW);
    if (sock_fd < 0) {
        E("ERROR: socket(): %s", strerror(errno));
        return -1;
    }

    res = setsockopt(sock_fd, SOL_SOCKET, SO_BINDTODEVICE, iface,
                     (socklen_t) strlen(iface));
    if (res < 0) {
        E("ERROR: setsockopt(): SO_BINDTODEVICE: %s", strerror(errno));
        goto close_socket;
    }

    res = setsockopt(sock_fd, SOL_SOCKET, SO_MARK, &g_ctx.fwmark,
                     sizeof(g_ctx.fwmark));
    if (res < 0) {
        E("ERROR: setsockopt(): SO_MARK: %s", strerror(errno));
        goto close_socket;
    }

    nbytes = sendto(sock_fd, pkt_buff, (size_t) pkt_len, 0, daddr,
                    daddr->sa_family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                                 : sizeof(struct sockaddr_in));
    if (nbytes < 0) {
        E("ERROR: sendto(): %s", strerror(errno));
        goto close_socket;
    }

    ret = (int) nbytes;

close_socket:
    close(sock_fd);
    return ret;
}

static int send_payload(struct sockaddr_ll *sll, struct sockaddr *saddr,
                        struct sockaddr *daddr, uint8_t ttl, uint16_t sport_be,
                        uint16_t dport_be, uint32_t seq_be, uint32_t ackseq_be,
                        int need_snat)
{
    int pkt_len;
    ssize_t nbytes;
    uint8_t pkt_buff[1600] __attribute__((aligned));

    if (daddr->sa_family == AF_INET) {
        pkt_len = fh_pkt4_make(pkt_buff, sizeof(pkt_buff), saddr, daddr, ttl,
                               sport_be, dport_be, seq_be, ackseq_be, 1,
                               payload, payload_len);
        if (pkt_len < 0) {
            E(T(fh_pkt4_make));
            return -1;
        }
    } else if (daddr->sa_family == AF_INET6) {
        pkt_len = fh_pkt6_make(pkt_buff, sizeof(pkt_buff), saddr, daddr, ttl,
                               sport_be, dport_be, seq_be, ackseq_be, 1,
                               payload, payload_len);
        if (pkt_len < 0) {
            E(T(fh_pkt6_make));
            return -1;
        }
    } else {
        E("ERROR: Unknown address family: %d", (int) saddr->sa_family);
        return -1;
    }

    if (need_snat) {
        nbytes = sendto_snat(sll, daddr, pkt_buff, pkt_len);
        if (nbytes < 0) {
            E(T(sendto_snat));
            return -1;
        }
    } else {
        nbytes = sendto(sockfd, pkt_buff, (size_t) pkt_len, 0,
                        (struct sockaddr *) sll, sizeof(*sll));
        if (nbytes < 0) {
            E("ERROR: sendto(): %s", strerror(errno));
            return -1;
        }
    }

    return 0;
}

static int fh_rawsend_setup(void)
{
    int res, opt;
    const char *err_hint;

    sockfd = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ALL));
    if (sockfd < 0) {
        switch (errno) {
            case EPERM:
                err_hint = " (Are you root?)";
                break;
            default:
                err_hint = "";
        }
        E("ERROR: socket(): %s%s", strerror(errno), err_hint);
        return -1;
    }

    res = setsockopt(sockfd, SOL_SOCKET, SO_MARK, &g_ctx.fwmark,
                     sizeof(g_ctx.fwmark));
    if (res < 0) {
        E("ERROR: setsockopt(): SO_MARK: %s", strerror(errno));
        goto close_socket;
    }

    opt = 7;
    res = setsockopt(sockfd, SOL_SOCKET, SO_PRIORITY, &opt, sizeof(opt));
    if (res < 0) {
        E("ERROR: setsockopt(): SO_PRIORITY: %s", strerror(errno));
        goto close_socket;
    }

    opt = 128;
    res = setsockopt(sockfd, SOL_SOCKET, SO_RCVBUF, &opt, sizeof(opt));
    if (res < 0) {
        E("ERROR: setsockopt(): SO_RCVBUF: %s", strerror(errno));
        goto close_socket;
    }

    return 0;

close_socket:
    close(sockfd);
    sockfd = -1;
    return -1;
}

static void fh_rawsend_cleanup(void)
{
    if (sockfd >= 0) {
        close(sockfd);
        sockfd = -1;
    }
}

static int fh_rawsend_handle(struct sockaddr_ll *sll, uint8_t *pkt_data,
                             int pkt_len, int *modified)
{
    uint32_t seq_new, ack_new;
    uint16_t ethertype;
    int res, i, src_payload_len, hop, srcinfo_unavail;
    uint8_t src_ttl, snd_ttl;
    struct tcphdr *tcph;
    char src_ip_str[INET6_ADDRSTRLEN], dst_ip_str[INET6_ADDRSTRLEN];
    struct sockaddr_storage saddr_store, daddr_store;
    struct sockaddr *saddr, *daddr;
    ssize_t nbytes;

    *modified = 0;
    saddr = (struct sockaddr *) &saddr_store;
    daddr = (struct sockaddr *) &daddr_store;

    ethertype = ntohs(sll->sll_protocol);
    if (g_ctx.use_ipv4 && ethertype == ETHERTYPE_IP) {
        res = fh_pkt4_parse(pkt_data, pkt_len, saddr, daddr, &src_ttl, &tcph,
                            &src_payload_len);
        if (res < 0) {
            E(T(fh_pkt4_parse));
            return -1;
        }
    } else if (g_ctx.use_ipv6 && ethertype == ETHERTYPE_IPV6) {
        res = fh_pkt6_parse(pkt_data, pkt_len, saddr, daddr, &src_ttl, &tcph,
                            &src_payload_len);
        if (res < 0) {
            E(T(fh_pkt6_parse));
            return -1;
        }
    } else {
        E("ERROR: unknown ethertype 0x%04x", ethertype);
        return -1;
    }

    if (!g_ctx.silent) {
        ipaddr_to_str(saddr, src_ip_str);
        ipaddr_to_str(daddr, dst_ip_str);
    }

    if (sll->sll_pkttype == PACKET_HOST && tcph->syn && tcph->ack) {
        sll->sll_pkttype = 0;

        if (!g_ctx.outbound) {
            E_INFO("%s:%u ===SYN-ACK(~)===> %s:%u", src_ip_str,
                   ntohs(tcph->source), dst_ip_str, ntohs(tcph->dest));
            return NF_ACCEPT;
        }

        E_INFO("%s:%u ===SYN-ACK===> %s:%u", src_ip_str, ntohs(tcph->source),
               dst_ip_str, ntohs(tcph->dest));

        ack_new = htonl(ntohl(tcph->seq) + 1);
        snd_ttl = g_ctx.ttl;

        if (!g_ctx.nohopest) {
            hop = hop_estimate(src_ttl);
            if (hop <= g_ctx.ttl) {
                E_INFO("%s:%u ===LOCAL(~)===> %s:%u", src_ip_str,
                       ntohs(tcph->source), dst_ip_str, ntohs(tcph->dest));
                return NF_ACCEPT;
            }
            snd_ttl = calc_snd_ttl(hop);
        }

        th_payload_get(&payload, &payload_len);

        for (i = 0; i < g_ctx.repeat; i++) {
            res = send_payload(sll, daddr, saddr, snd_ttl, tcph->dest,
                               tcph->source, tcph->ack_seq, ack_new, 0);
            if (res < 0) {
                E(T(send_payload));
                return -1;
            }
        }

        E_INFO("%s:%u <===FAKE(*)=== %s:%u", src_ip_str, ntohs(tcph->source),
               dst_ip_str, ntohs(tcph->dest));
        return NF_ACCEPT;
    } else if (sll->sll_pkttype == PACKET_OUTGOING && tcph->syn && tcph->ack) {
        sll->sll_pkttype = 0;
        srcinfo_unavail = fh_srcinfo_get(daddr, &src_ttl, sll->sll_addr);

        if (!g_ctx.inbound || srcinfo_unavail) {
            E_INFO("%s:%u <===SYN-ACK(~)=== %s:%u", dst_ip_str,
                   ntohs(tcph->dest), src_ip_str, ntohs(tcph->source));
            return NF_ACCEPT;
        }

        seq_new = htonl(ntohl(tcph->seq) + 1);
        snd_ttl = g_ctx.ttl;

        if (!g_ctx.nohopest) {
            hop = hop_estimate(src_ttl);
            if (hop <= g_ctx.ttl) {
                E_INFO("%s:%u <===LOCAL(~)=== %s:%u", src_ip_str,
                       ntohs(tcph->source), dst_ip_str, ntohs(tcph->dest));
                return NF_ACCEPT;
            }
            snd_ttl = calc_snd_ttl(hop);
        }

        th_payload_get(&payload, &payload_len);

        for (i = 0; i < g_ctx.repeat; i++) {
            res = send_payload(sll, saddr, daddr, snd_ttl, tcph->source,
                               tcph->dest, seq_new, tcph->ack_seq,
                               g_ctx.use_iptables);
            if (res < 0) {
                E(T(send_payload));
                return -1;
            }
        }

        E_INFO("%s:%u <===FAKE(*)=== %s:%u", dst_ip_str, ntohs(tcph->dest),
               src_ip_str, ntohs(tcph->source));

        if (g_ctx.use_iptables) {
            nbytes = sendto_snat(sll, daddr, pkt_data, pkt_len);
            if (nbytes < 0) {
                E(T(sendto_snat));
                return -1;
            }
        } else {
            nbytes = sendto(sockfd, pkt_data, (size_t) pkt_len, 0,
                            (struct sockaddr *) sll, sizeof(*sll));
            if (nbytes < 0) {
                E("ERROR: sendto(): %s", strerror(errno));
                return -1;
            }
        }

        E_INFO("%s:%u <===SYN-ACK=== %s:%u", dst_ip_str, ntohs(tcph->dest),
               src_ip_str, ntohs(tcph->source));
        return NF_DROP;
    } else if (sll->sll_pkttype == PACKET_HOST && tcph->syn) {
        sll->sll_pkttype = 0;

        if (!g_ctx.inbound) {
            E_INFO("%s:%u ===SYN(~)===> %s:%u", src_ip_str,
                   ntohs(tcph->source), dst_ip_str, ntohs(tcph->dest));
            return NF_ACCEPT;
        }

        *modified = !remove_tfo_cookie(ethertype, pkt_data, tcph);
        if (*modified) {
            E_INFO("%s:%u ===SYN(#)===> %s:%u", src_ip_str,
                   ntohs(tcph->source), dst_ip_str, ntohs(tcph->dest));
        } else {
            E_INFO("%s:%u ===SYN===> %s:%u", src_ip_str, ntohs(tcph->source),
                   dst_ip_str, ntohs(tcph->dest));
        }

        if (fh_srcinfo_put(saddr, src_ttl, sll->sll_addr) < 0) {
            E(T(fh_srcinfo_put));
            return -1;
        }
        return NF_ACCEPT;
    } else if (sll->sll_pkttype == PACKET_OUTGOING && tcph->syn) {
        sll->sll_pkttype = 0;

        if (!g_ctx.outbound) {
            E_INFO("%s:%u <===SYN(~)=== %s:%u", dst_ip_str, ntohs(tcph->dest),
                   src_ip_str, ntohs(tcph->source));
            return NF_ACCEPT;
        }

        *modified = !remove_tfo_cookie(ethertype, pkt_data, tcph);
        if (*modified) {
            E_INFO("%s:%u <===SYN(#)=== %s:%u", dst_ip_str, ntohs(tcph->dest),
                   src_ip_str, ntohs(tcph->source));
        } else {
            E_INFO("%s:%u <===SYN=== %s:%u", dst_ip_str, ntohs(tcph->dest),
                   src_ip_str, ntohs(tcph->source));
        }
        return NF_ACCEPT;
    } else if (sll->sll_pkttype == PACKET_HOST) {
        E_INFO("%s:%u ===(~)===> %s:%u", src_ip_str, ntohs(tcph->source),
               dst_ip_str, ntohs(tcph->dest));
        return NF_ACCEPT;
    } else if (sll->sll_pkttype == PACKET_OUTGOING) {
        E_INFO("%s:%u <===(~)=== %s:%u", dst_ip_str, ntohs(tcph->dest),
               src_ip_str, ntohs(tcph->source));
        return NF_ACCEPT;
    } else {
        E_INFO("%s:%u ===(~)=== %s:%u", src_ip_str, ntohs(tcph->source),
               dst_ip_str, ntohs(tcph->dest));
        return NF_ACCEPT;
    }
}

static int nfq_fd_sock = -1;
static struct nfq_handle *nfq_h = NULL;
static struct nfq_q_handle *nfq_qh = NULL;

static int fh_nfq_callback(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
                        struct nfq_data *nfa, void *data)
{
    uint32_t pkt_id, iifindex, oifindex;
    int verdict, pkt_len, modified;
    struct nfqnl_msg_packet_hdr *ph;
    unsigned char *pkt_data;
    struct nfqnl_msg_packet_hw *hwph;
    struct sockaddr_ll sll;

    (void) nfmsg;
    (void) data;

    ph = nfq_get_msg_packet_hdr(nfa);
    if (!ph) {
        EE("ERROR: nfq_get_msg_packet_hdr(): %s", "failure");
        return -1;
    }

    pkt_id = ntohl(ph->packet_id);
    iifindex = nfq_get_indev(nfa);
    oifindex = nfq_get_outdev(nfa);

    pkt_data = NULL;
    pkt_len = nfq_get_payload(nfa, &pkt_data);
    if (pkt_len < 0 || !pkt_data) {
        EE("ERROR: nfq_get_payload(): %s", "failure");
        goto ret_accept;
    }

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = ph->hw_protocol;
    if (oifindex) {
        sll.sll_pkttype = PACKET_OUTGOING;
        sll.sll_ifindex = (int) oifindex;
    } else if (iifindex) {
        sll.sll_pkttype = PACKET_HOST;
        sll.sll_ifindex = (int) iifindex;
    } else {
        EE("ERROR: Failed to get interface index");
        goto ret_accept;
    }

    hwph = nfq_get_packet_hw(nfa);
    if (hwph) {
        sll.sll_halen = sizeof(hwph->hw_addr);
        memcpy(sll.sll_addr, hwph->hw_addr, sizeof(hwph->hw_addr));
    } else {
        sll.sll_halen = 0;
        memset(sll.sll_addr, 0, sizeof(sll.sll_addr));
    }

    verdict = fh_rawsend_handle(&sll, pkt_data, pkt_len, &modified);
    if (verdict < 0) {
        EE(T(fh_rawsend_handle));
        goto ret_accept;
    }

    if (modified && verdict != NF_DROP) {
        return nfq_set_verdict(qh, pkt_id, (unsigned int) verdict,
                               (unsigned int) pkt_len, pkt_data);
    }

    return nfq_set_verdict(qh, pkt_id, (unsigned int) verdict, 0, NULL);

ret_accept:
    return nfq_set_verdict(qh, pkt_id, NF_ACCEPT, 0, NULL);
}

static int fh_nfq_setup(void)
{
    int res, opt;
    const char *err_hint;
    socklen_t opt_len;

    nfq_h = nfq_open();
    if (!nfq_h) {
        switch (errno) {
            case EPERM:
                err_hint = " (Are you root?)";
                break;
            case EINVAL:
                err_hint = " (Missing kernel module?)";
                break;
            default:
                err_hint = "";
        }
        E("ERROR: nfq_open(): %s%s", strerror(errno), err_hint);
        return -1;
    }

    nfq_qh = nfq_create_queue(nfq_h, (uint16_t) g_ctx.nfqnum, &fh_nfq_callback,
                              NULL);
    if (!nfq_qh) {
        switch (errno) {
            case EPERM:
                res = fh_kill_running(0);
                errno = EPERM;
                err_hint = (res < 0)
                               ? " (Another process is running / Are you root?)"
                               : " (Another process is running)";
                break;
            case EINVAL:
                err_hint = " (Missing kernel module?)";
                break;
            default:
                err_hint = "";
        }
        E("ERROR: nfq_create_queue(): %s%s", strerror(errno), err_hint);
        goto close_nfq;
    }

    res = nfq_set_mode(nfq_qh, NFQNL_COPY_PACKET, 0xffff);
    if (res < 0) {
        E("ERROR: nfq_set_mode(): NFQNL_COPY_PACKET: %s", strerror(errno));
        goto destroy_queue;
    }

    res = nfq_set_queue_flags(nfq_qh, NFQA_CFG_F_FAIL_OPEN, NFQA_CFG_F_FAIL_OPEN);
    if (res < 0) {
        E("ERROR: nfq_set_queue_flags(): NFQA_CFG_F_FAIL_OPEN: %s",
          strerror(errno));
        goto destroy_queue;
    }

    nfq_fd_sock = nfq_fd(nfq_h);

    opt_len = sizeof(opt);
    res = getsockopt(nfq_fd_sock, SOL_SOCKET, SO_RCVBUF, &opt, &opt_len);
    if (res < 0) {
        E("ERROR: getsockopt(): SO_RCVBUF: %s", strerror(errno));
        goto destroy_queue;
    }

    if (opt < 1048576 /* 1 MB */) {
        opt = 1048576;
        res = setsockopt(nfq_fd_sock, SOL_SOCKET, SO_RCVBUFFORCE, &opt,
                         sizeof(opt));
        if (res < 0) {
            E("ERROR: setsockopt(): SO_RCVBUFFORCE: %s", strerror(errno));
            goto destroy_queue;
        }
    }

    return 0;

destroy_queue:
    nfq_destroy_queue(nfq_qh);
    nfq_qh = NULL;

close_nfq:
    nfq_close(nfq_h);
    nfq_h = NULL;
    nfq_fd_sock = -1;
    return -1;
}

static void fh_nfq_cleanup(void)
{
    if (nfq_qh) {
        nfq_destroy_queue(nfq_qh);
        nfq_qh = NULL;
    }

    if (nfq_h) {
        nfq_close(nfq_h);
        nfq_h = NULL;
        nfq_fd_sock = -1;
    }
}

static int fh_nfq_loop(void)
{
    static const size_t buffsize = UINT16_MAX;
    int res, ret, err_cnt;
    ssize_t recv_len;
    char *buff;

    buff = malloc(buffsize);
    if (!buff) {
        E("ERROR: malloc(): %s", strerror(errno));
        return -1;
    }

    err_cnt = 0;
    while (!g_ctx.exit) {
        if (err_cnt >= 20) {
            E("too many errors, exiting...");
            ret = -1;
            goto free_buff;
        }

        recv_len = recv(nfq_fd_sock, buff, buffsize, 0);
        if (recv_len < 0) {
            err_cnt++;
            switch (errno) {
                case EINTR:
                    continue;
                case EAGAIN:
                case ETIMEDOUT:
                case ENOBUFS:
                    E("ERROR: recv(): %s", strerror(errno));
                    continue;
                default:
                    E("ERROR: recv(): %s", strerror(errno));
                    ret = -1;
                    goto free_buff;
            }
        }

        res = nfq_handle_packet(nfq_h, buff, (int) recv_len);
        if (res < 0) {
            err_cnt++;
            E("ERROR: nfq_handle_packet(): %s", "failure");
            continue;
        }

        err_cnt = 0;
    }

    ret = 0;

free_buff:
    free(buff);
    return ret;
}

static void print_usage(const char *name)
{
    static const char *usage_fmt =
        "Usage: %s [options]\n"
        "\n"
        "Interface Options:\n"
        "  -a                 work on all network interfaces (ignores -i)\n"
        "  -i <interface>     work on specified network interface\n"
        "\n"
        "Payload Options:\n"
        "  -b <file>          use TCP payload from binary file\n"
        "  -e <hostname>      hostname for HTTPS obfuscation\n"
        "  -h <hostname>      hostname for HTTP obfuscation\n"
        "\n"
        "General Options:\n"
        "  -0                 process inbound connections\n"
        "  -1                 process outbound connections\n"
        "  -4                 process IPv4 connections\n"
        "  -6                 process IPv6 connections\n"
        "  -d                 run as a daemon\n"
        "  -k                 kill the running process\n"
        "  -s                 enable silent mode\n"
        "  -w <file>          write log to <file> instead of stderr\n"
        "\n"
        "Advanced Options:\n"
        "  -f                 skip firewall rules\n"
        "  -g                 disable hop count estimation\n"
        "  -m <mark>          fwmark for bypassing the queue\n"
        "  -n <number>        netfilter queue number\n"
        "  -r <repeat>        duplicate generated packets for <repeat> times\n"
        "  -t <ttl>           TTL for generated packets\n"
        "  -x <mask>          set the mask for fwmark\n"
        "  -y <pct>           raise TTL dynamically to <pct>%% of estimated "
        "hops\n"
        "  -z                 use iptables commands instead of nft\n"
        "\n"
        "FakeHTTP version " VERSION "\n";

    fprintf(stderr, usage_fmt, name);
}

int main(int argc, char *argv[])
{
    unsigned long long tmp;
    int res, opt, exitcode;
    size_t plinfo_cap, iface_cap, plinfo_cnt, iface_cnt;
    const char *iface_info, *direction_info, *ipproto_info;

    exitcode = EXIT_FAILURE;

    if (!argc || !argv[0]) {
        print_usage(PROGNAME);
        return EXIT_FAILURE;
    } else if (argc == 1) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    plinfo_cap = 32;
    g_ctx.plinfo = calloc(plinfo_cap, sizeof(*g_ctx.plinfo));
    if (!g_ctx.plinfo) {
        fprintf(stderr, "%s: calloc(): %s.\n", argv[0], strerror(errno));
        goto free_mem;
    }

    iface_cap = 32;
    g_ctx.iface = calloc(iface_cap, sizeof(*g_ctx.iface));
    if (!g_ctx.iface) {
        fprintf(stderr, "%s: calloc(): %s.\n", argv[0], strerror(errno));
        goto free_mem;
    }

    plinfo_cnt = iface_cnt = 0;

    while ((opt = getopt(argc, argv, "0146ab:de:fgh:i:km:n:r:st:w:x:y:z")) !=
           -1) {
        switch (opt) {
            case '0':
                g_ctx.inbound = 1;
                break;

            case '1':
                g_ctx.outbound = 1;
                break;

            case '4':
                g_ctx.use_ipv4 = 1;
                break;

            case '6':
                g_ctx.use_ipv6 = 1;
                break;

            case 'a':
                g_ctx.alliface = 1;
                break;

            case 'b':
            case 'e':
            case 'h':
                if (!optarg[0]) {
                    fprintf(stderr, "%s: value of -%c cannot be empty.\n",
                            argv[0], opt);
                    print_usage(argv[0]);
                    goto free_mem;
                }

                plinfo_cnt++;
                if (plinfo_cnt >= plinfo_cap - 1) {
                    struct payload_info *new_pl = realloc(
                        g_ctx.plinfo, 2 * plinfo_cap * sizeof(*g_ctx.plinfo));
                    if (!new_pl) {
                        fprintf(stderr, "%s: realloc(): %s.\n", argv[0],
                                strerror(errno));
                        goto free_mem;
                    }
                    g_ctx.plinfo = new_pl;
                    memset(&g_ctx.plinfo[plinfo_cap], 0,
                           plinfo_cap * sizeof(*g_ctx.plinfo));
                    plinfo_cap *= 2;
                }

                g_ctx.plinfo[plinfo_cnt - 1].type = (opt == 'b')
                                                        ? FH_PAYLOAD_CUSTOM
                                                    : (opt == 'e')
                                                        ? FH_PAYLOAD_HTTPS
                                                        : FH_PAYLOAD_HTTP;
                g_ctx.plinfo[plinfo_cnt - 1].info = optarg;
                break;

            case 'd':
                g_ctx.daemon = 1;
                break;

            case 'f':
                g_ctx.skipfw = 1;
                break;

            case 'g':
                g_ctx.nohopest = 1;
                break;

            case 'i':
                iface_cnt++;
                if (iface_cnt >= iface_cap - 1) {
                    const char **new_if = realloc(
                        g_ctx.iface, 2 * iface_cap * sizeof(*g_ctx.iface));
                    if (!new_if) {
                        fprintf(stderr, "%s: realloc(): %s.\n", argv[0],
                                strerror(errno));
                        goto free_mem;
                    }
                    g_ctx.iface = new_if;
                    memset(&g_ctx.iface[iface_cap], 0,
                           iface_cap * sizeof(*g_ctx.iface));
                    iface_cap *= 2;
                }

                if (!optarg[0]) {
                    fprintf(stderr, "%s: interface name cannot be empty.\n",
                            argv[0]);
                    print_usage(argv[0]);
                    goto free_mem;
                }

                if (strlen(optarg) > IFNAMSIZ - 1) {
                    fprintf(stderr, "%s: interface name is too long.\n",
                            argv[0]);
                    print_usage(argv[0]);
                    goto free_mem;
                }

                g_ctx.iface[iface_cnt - 1] = optarg;
                break;

            case 'k':
                g_ctx.killproc = 1;
                break;

            case 'm':
                tmp = strtoull(optarg, NULL, 0);
                if (!tmp || tmp > UINT32_MAX) {
                    fprintf(stderr, "%s: invalid value for -m.\n", argv[0]);
                    print_usage(argv[0]);
                    goto free_mem;
                }
                g_ctx.fwmark = (uint32_t) tmp;
                break;

            case 'n':
                tmp = strtoull(optarg, NULL, 0);
                if (!tmp || tmp > UINT32_MAX) {
                    fprintf(stderr, "%s: invalid value for -n.\n", argv[0]);
                    print_usage(argv[0]);
                    goto free_mem;
                }
                g_ctx.nfqnum = (uint32_t) tmp;
                break;

            case 'r':
                tmp = strtoull(optarg, NULL, 0);
                if (!tmp || tmp > 10) {
                    fprintf(stderr, "%s: invalid value for -r.\n", argv[0]);
                    print_usage(argv[0]);
                    goto free_mem;
                }
                g_ctx.repeat = (int) tmp;
                break;

            case 's':
                g_ctx.silent = 1;
                break;

            case 't':
                tmp = strtoull(optarg, NULL, 0);
                if (!tmp || tmp > UINT8_MAX) {
                    fprintf(stderr, "%s: invalid value for -t.\n", argv[0]);
                    print_usage(argv[0]);
                    goto free_mem;
                }
                g_ctx.ttl = (uint8_t) tmp;
                break;

            case 'w':
                g_ctx.logpath = optarg;
                if (strlen(g_ctx.logpath) > PATH_MAX - 1) {
                    fprintf(stderr, "%s: path of log file is too long.\n",
                            argv[0]);
                    print_usage(argv[0]);
                    goto free_mem;
                }
                break;

            case 'x':
                tmp = strtoull(optarg, NULL, 0);
                if (!tmp || tmp > UINT32_MAX) {
                    fprintf(stderr, "%s: invalid value for -x.\n", argv[0]);
                    print_usage(argv[0]);
                    goto free_mem;
                }
                g_ctx.fwmask = (uint32_t) tmp;
                break;

            case 'y':
                tmp = strtoull(optarg, NULL, 0);
                if (!tmp || tmp >= 100) {
                    fprintf(stderr, "%s: invalid value for -y.\n", argv[0]);
                    print_usage(argv[0]);
                    goto free_mem;
                }
                g_ctx.dynamic_pct = (int) tmp;
                break;

            case 'z':
                g_ctx.use_iptables = 1;
                break;

            default:
                print_usage(argv[0]);
                goto free_mem;
        }
    }

    if (g_ctx.killproc) {
        res = fh_logger_setup();
        if (res < 0) {
            EE(T(fh_logger_setup));
            goto free_mem;
        }
        res = fh_kill_running(SIGTERM);
        fh_logger_cleanup();
        return res < 0 ? EXIT_FAILURE : EXIT_SUCCESS;
    }

    if (!g_ctx.inbound && !g_ctx.outbound) {
        g_ctx.inbound = g_ctx.outbound = 1;
    }

    if (!g_ctx.use_ipv4 && !g_ctx.use_ipv6) {
        g_ctx.use_ipv4 = g_ctx.use_ipv6 = 1;
    }

    if (!g_ctx.fwmask) {
        g_ctx.fwmask = g_ctx.fwmark;
    } else if ((g_ctx.fwmark & g_ctx.fwmask) != g_ctx.fwmark) {
        fprintf(stderr, "%s: invalid value for -m/-x.\n", argv[0]);
        print_usage(argv[0]);
        goto free_mem;
    }

    if (!plinfo_cnt) {
        fprintf(stderr, "%s: option -h or -b is required.\n", argv[0]);
        print_usage(argv[0]);
        goto free_mem;
    }

    if (!g_ctx.alliface && !iface_cnt) {
        fprintf(stderr, "%s: option -i is required.\n", argv[0]);
        print_usage(argv[0]);
        goto free_mem;
    }

    if (g_ctx.dynamic_pct && g_ctx.nohopest) {
        fprintf(stderr, "%s: option -y cannot be used with -g.\n", argv[0]);
        print_usage(argv[0]);
        goto free_mem;
    }

    if (g_ctx.daemon) {
        res = daemon(0, 0);
        if (res < 0) {
            fprintf(stderr, "%s: failed to daemonize: %s\n", argv[0],
                    strerror(errno));
            goto free_mem;
        }

        if (g_ctx.logfp == stderr) {
            g_ctx.silent = 1;
        }
    }

    srand((unsigned int) time(NULL));

    res = fh_logger_setup();
    if (res < 0) {
        EE(T(fh_logger_setup));
        goto free_mem;
    }

    E("FakeHTTP version " VERSION);
    E("");
    E("FakeHTTP is free software licensed under the GPLv3.");
    E("Distribution without the accompanying source code is not permitted.");
    E("");
    E("Home page: https://github.com/MikeWang000000/FakeHTTP");
    E("");

    res = fh_payload_setup();
    if (res < 0) {
        EE(T(fh_payload_setup));
        goto cleanup_logger;
    }

    res = fh_srcinfo_setup();
    if (res < 0) {
        EE(T(fh_srcinfo_setup));
        goto cleanup_payload;
    }

    res = fh_rawsend_setup();
    if (res < 0) {
        EE(T(fh_rawsend_setup));
        goto cleanup_srcinfo;
    }

    res = fh_nfq_setup();
    if (res < 0) {
        EE(T(fh_nfq_setup));
        goto cleanup_rawsend;
    }

    res = fh_nfrules_setup();
    if (res < 0) {
        EE(T(fh_nfrules_setup));
        goto cleanup_nfq;
    }

    res = fh_signal_setup();
    if (res < 0) {
        EE(T(fh_signal_setup));
        goto cleanup_nfrules;
    }

    res = setpriority(PRIO_PROCESS, (id_t) getpid(), -20);
    if (res < 0) {
        EE("WARNING: setpriority(): %s", strerror(errno));
    }

    if (g_ctx.alliface) {
        iface_info = "all interfaces";
    } else if (iface_cnt > 1) {
        iface_info = "multiple interfaces";
    } else {
        iface_info = g_ctx.iface[0];
    }

    if (g_ctx.use_ipv4 && !g_ctx.use_ipv6) {
        ipproto_info = " (IPv4 only)";
    } else if (!g_ctx.use_ipv4 && g_ctx.use_ipv6) {
        ipproto_info = " (IPv6 only)";
    } else {
        ipproto_info = "";
    }

    if (g_ctx.inbound && !g_ctx.outbound) {
        direction_info = " (inbound only)";
    } else if (!g_ctx.inbound && g_ctx.outbound) {
        direction_info = " (outbound only)";
    } else {
        direction_info = "";
    }

    E("listening on %s%s%s, netfilter queue number %" PRIu32 "...", iface_info,
      ipproto_info, direction_info, g_ctx.nfqnum);

    res = fh_nfq_loop();
    if (res < 0) {
        EE(T(fh_nfq_loop));
        goto cleanup_nfrules;
    }

    E("exiting normally...");
    exitcode = EXIT_SUCCESS;

cleanup_nfrules:
    fh_nfrules_cleanup();

cleanup_nfq:
    fh_nfq_cleanup();

cleanup_rawsend:
    fh_rawsend_cleanup();

cleanup_srcinfo:
    fh_srcinfo_cleanup();

cleanup_payload:
    fh_payload_cleanup();

cleanup_logger:
    fh_logger_cleanup();

free_mem:
    if (g_ctx.plinfo) {
        free(g_ctx.plinfo);
        g_ctx.plinfo = NULL;
    }

    if (g_ctx.iface) {
        free(g_ctx.iface);
        g_ctx.iface = NULL;
    }

    return exitcode;
}