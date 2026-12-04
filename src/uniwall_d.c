#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/inet_diag.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define LOCK_PATH  "/dev/uniwall.lock"
#define DATA_DIR   "/data/adb/uniwall"
#define LOG_PATH   "/data/adb/uniwall/events.jsonl"
#define MAX_LOG_SZ (512 * 1024)

#ifndef SOL_NETLINK
#define SOL_NETLINK 270
#endif

static int      g_lock_fd   = -1;
static int      g_diag_fd   = -1;
static uint32_t g_diag_seq  = 0;
static FILE    *g_log_fp    = NULL;
static size_t   g_log_bytes = 0;

struct conn_tuple {
    uint8_t  family;       /* AF_INET or AF_INET6 */
    uint8_t  proto;        /* IPPROTO_TCP / IPPROTO_UDP */
    uint8_t  src_ip[16];
    uint8_t  dst_ip[16];
    uint16_t src_port;     /* network byte order */
    uint16_t dst_port;     /* network byte order */
    int      has_ip;       /* bit 0: src, bit 1: dst */
    int      has_proto;    /* bit 0: num, bit 1: sport, bit 2: dport */
};

static int acquire_lock(void) {
    g_lock_fd = open(LOCK_PATH, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (g_lock_fd < 0)
        return -1;
    struct flock fl = {
        .l_type = F_WRLCK,
        .l_whence = SEEK_SET,
        .l_start = 0,
        .l_len = 0,
    };
    if (fcntl(g_lock_fd, F_SETLK, &fl) < 0) {
        close(g_lock_fd);
        g_lock_fd = -1;
        return -1;
    }
    return 0;
}

static void open_log_file(void) {
    if (g_log_fp) {
        fclose(g_log_fp);
        g_log_fp = NULL;
    }
    struct stat st;
    if (stat(LOG_PATH, &st) == 0) {
        if ((size_t)st.st_size >= MAX_LOG_SZ) {
            rename(LOG_PATH, LOG_PATH ".old");
            g_log_bytes = 0;
        } else {
            g_log_bytes = (size_t)st.st_size;
        }
    } else {
        g_log_bytes = 0;
    }
    g_log_fp = fopen(LOG_PATH, "a");
}

static int open_conntrack_nl(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd < 0)
        return -1;

    int rcvbuf = 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_nl addr = {
        .nl_family = AF_NETLINK,
        .nl_pid = 0,
        .nl_groups = 0,
    };
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }

    int grp = NFNLGRP_CONNTRACK_NEW;
    if (setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &grp, sizeof(grp)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int open_diag_nl(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0)
        return -1;

    struct timeval tv = { .tv_sec = 0, .tv_usec = 30000 }; /* 30ms timeout */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

/* 单次精确 SOCK_DIAG 查询，带序列号校验防止旧回包串台 */
static int query_diag_uid(uint8_t family, uint8_t proto,
                          const void *src_ip, const void *dst_ip,
                          uint16_t src_port, uint16_t dst_port) {
    if (g_diag_fd < 0)
        return -1;

    uint32_t seq = ++g_diag_seq;
    if (seq == 0)
        seq = ++g_diag_seq;

    struct {
        struct nlmsghdr nlh;
        struct inet_diag_req_v2 req;
    } msg;
    memset(&msg, 0, sizeof(msg));

    msg.nlh.nlmsg_len = sizeof(msg);
    msg.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    msg.nlh.nlmsg_flags = NLM_F_REQUEST;
    msg.nlh.nlmsg_seq = seq;

    msg.req.sdiag_family = family;
    msg.req.sdiag_protocol = proto;
    msg.req.idiag_states = ~0U;
    msg.req.id.idiag_sport = src_port;
    msg.req.id.idiag_dport = dst_port;
    if (family == AF_INET) {
        memcpy(msg.req.id.idiag_src, src_ip, 4);
        memcpy(msg.req.id.idiag_dst, dst_ip, 4);
    } else {
        memcpy(msg.req.id.idiag_src, src_ip, 16);
        memcpy(msg.req.id.idiag_dst, dst_ip, 16);
    }
    msg.req.id.idiag_cookie[0] = INET_DIAG_NOCOOKIE;
    msg.req.id.idiag_cookie[1] = INET_DIAG_NOCOOKIE;

    struct sockaddr_nl dst = { .nl_family = AF_NETLINK };
    if (sendto(g_diag_fd, &msg, sizeof(msg), 0, (struct sockaddr *)&dst, sizeof(dst)) < 0)
        return -1;

    uint8_t buf[2048];
    for (int tries = 0; tries < 4; tries++) {
        ssize_t len = recv(g_diag_fd, buf, sizeof(buf), 0);
        if (len < (ssize_t)sizeof(struct nlmsghdr))
            return -1;

        struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
        if (!NLMSG_OK(nlh, (unsigned int)len))
            return -1;
        if (nlh->nlmsg_seq != seq)
            continue; /* 丢弃历史残留回包 */
        if (nlh->nlmsg_type == NLMSG_ERROR || nlh->nlmsg_type == NLMSG_DONE)
            return -1;
        if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct inet_diag_msg)))
            return -1;

        struct inet_diag_msg *diag = (struct inet_diag_msg *)NLMSG_DATA(nlh);
        return (int)diag->idiag_uid;
    }
    return -1;
}

static int lookup_uid(const struct conn_tuple *t) {
    if (t->proto != IPPROTO_TCP && t->proto != IPPROTO_UDP)
        return -1;

    int uid = query_diag_uid(t->family, t->proto, t->src_ip, t->dst_ip, t->src_port, t->dst_port);
    if (uid >= 0 || t->family != AF_INET)
        return uid;

    /* Android 应用大量使用 AF_INET6 双栈套接字访问 IPv4，回退查 ::ffff:a.b.c.d */
    uint8_t s6[16] = {0}, d6[16] = {0};
    s6[10] = 0xff; s6[11] = 0xff; memcpy(s6 + 12, t->src_ip, 4);
    d6[10] = 0xff; d6[11] = 0xff; memcpy(d6 + 12, t->dst_ip, 4);
    return query_diag_uid(AF_INET6, t->proto, s6, d6, t->src_port, t->dst_port);
}

static void parse_tuple_ip(const struct nlattr *nested, struct conn_tuple *t) {
    const uint8_t *p = (const uint8_t *)nested + NLA_HDRLEN;
    int rem = (int)nested->nla_len - NLA_HDRLEN;
    while (rem >= (int)sizeof(struct nlattr)) {
        const struct nlattr *a = (const struct nlattr *)p;
        if (a->nla_len < sizeof(struct nlattr) || a->nla_len > rem)
            break;
        uint16_t type = a->nla_type & NLA_TYPE_MASK;
        const void *val = p + NLA_HDRLEN;
        int vlen = (int)a->nla_len - NLA_HDRLEN;
        if (t->family == AF_INET) {
            if (type == CTA_IP_V4_SRC && vlen >= 4) {
                memcpy(t->src_ip, val, 4);
                t->has_ip |= 1;
            } else if (type == CTA_IP_V4_DST && vlen >= 4) {
                memcpy(t->dst_ip, val, 4);
                t->has_ip |= 2;
            }
        } else if (t->family == AF_INET6) {
            if (type == CTA_IP_V6_SRC && vlen >= 16) {
                memcpy(t->src_ip, val, 16);
                t->has_ip |= 1;
            } else if (type == CTA_IP_V6_DST && vlen >= 16) {
                memcpy(t->dst_ip, val, 16);
                t->has_ip |= 2;
            }
        }
        int step = (a->nla_len + 3) & ~3;
        p += step;
        rem -= step;
    }
}

static void parse_tuple_proto(const struct nlattr *nested, struct conn_tuple *t) {
    const uint8_t *p = (const uint8_t *)nested + NLA_HDRLEN;
    int rem = (int)nested->nla_len - NLA_HDRLEN;
    while (rem >= (int)sizeof(struct nlattr)) {
        const struct nlattr *a = (const struct nlattr *)p;
        if (a->nla_len < sizeof(struct nlattr) || a->nla_len > rem)
            break;
        uint16_t type = a->nla_type & NLA_TYPE_MASK;
        const void *val = p + NLA_HDRLEN;
        int vlen = (int)a->nla_len - NLA_HDRLEN;
        if (type == CTA_PROTO_NUM && vlen >= 1) {
            t->proto = *(const uint8_t *)val;
            t->has_proto |= 1;
        } else if (type == CTA_PROTO_SRC_PORT && vlen >= 2) {
            memcpy(&t->src_port, val, 2);
            t->has_proto |= 2;
        } else if (type == CTA_PROTO_DST_PORT && vlen >= 2) {
            memcpy(&t->dst_port, val, 2);
            t->has_proto |= 4;
        }
        int step = (a->nla_len + 3) & ~3;
        p += step;
        rem -= step;
    }
}

static void parse_tuple_orig(const struct nlattr *nested, struct conn_tuple *t) {
    const uint8_t *p = (const uint8_t *)nested + NLA_HDRLEN;
    int rem = (int)nested->nla_len - NLA_HDRLEN;
    while (rem >= (int)sizeof(struct nlattr)) {
        const struct nlattr *a = (const struct nlattr *)p;
        if (a->nla_len < sizeof(struct nlattr) || a->nla_len > rem)
            break;
        uint16_t type = a->nla_type & NLA_TYPE_MASK;
        if (type == CTA_TUPLE_IP) {
            parse_tuple_ip(a, t);
        } else if (type == CTA_TUPLE_PROTO) {
            parse_tuple_proto(a, t);
        }
        int step = (a->nla_len + 3) & ~3;
        p += step;
        rem -= step;
    }
}

static int is_ignored_dst(const struct conn_tuple *t) {
    if (t->family == AF_INET) {
        return t->dst_ip[0] == 127; /* 127.0.0.0/8 */
    }
    if (t->family == AF_INET6) {
        static const uint8_t lo6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        if (memcmp(t->dst_ip, lo6, 16) == 0)
            return 1; /* ::1 */
        if (t->dst_ip[0] == 0xfe && (t->dst_ip[1] & 0xc0) == 0x80)
            return 1; /* fe80::/10 link-local */
    }
    return 0;
}

static void log_conn(const struct conn_tuple *t, int uid) {
    if (!g_log_fp || g_log_bytes >= MAX_LOG_SZ) {
        open_log_file();
        if (!g_log_fp)
            return;
    }

    char sip[INET6_ADDRSTRLEN], dip[INET6_ADDRSTRLEN];
    inet_ntop(t->family, t->src_ip, sip, sizeof(sip));
    inet_ntop(t->family, t->dst_ip, dip, sizeof(dip));

    const char *pstr = (t->proto == IPPROTO_TCP) ? "TCP" :
                       (t->proto == IPPROTO_UDP) ? "UDP" : "OTHER";

    int n = fprintf(g_log_fp,
                    "{\"ts\":%lld,\"af\":%d,\"proto\":\"%s\",\"uid\":%d,\"src\":\"%s:%u\",\"dst\":\"%s:%u\"}\n",
                    (long long)time(NULL),
                    (t->family == AF_INET) ? 4 : 6,
                    pstr,
                    uid,
                    sip, ntohs(t->src_port),
                    dip, ntohs(t->dst_port));
    if (n > 0)
        g_log_bytes += (size_t)n;
}

static void handle_nl_packet(const uint8_t *buf, ssize_t len) {
    const struct nlmsghdr *nlh = (const struct nlmsghdr *)buf;
    for (; NLMSG_OK(nlh, (unsigned int)len); nlh = NLMSG_NEXT(nlh, len)) {
        if (nlh->nlmsg_type == NLMSG_DONE || nlh->nlmsg_type == NLMSG_ERROR)
            continue;
        if ((nlh->nlmsg_type & 0xff) != IPCTNL_MSG_CT_NEW)
            continue;
        if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct nfgenmsg)))
            continue;

        const struct nfgenmsg *nfg = (const struct nfgenmsg *)NLMSG_DATA(nlh);
        if (nfg->nfgen_family != AF_INET && nfg->nfgen_family != AF_INET6)
            continue;

        struct conn_tuple t;
        memset(&t, 0, sizeof(t));
        t.family = nfg->nfgen_family;

        const uint8_t *p = (const uint8_t *)nfg + NLMSG_ALIGN(sizeof(struct nfgenmsg));
        int rem = (int)nlh->nlmsg_len - NLMSG_LENGTH(sizeof(struct nfgenmsg));
        while (rem >= (int)sizeof(struct nlattr)) {
            const struct nlattr *a = (const struct nlattr *)p;
            if (a->nla_len < sizeof(struct nlattr) || a->nla_len > rem)
                break;
            if ((a->nla_type & NLA_TYPE_MASK) == CTA_TUPLE_ORIG) {
                parse_tuple_orig(a, &t);
                break;
            }
            int step = (a->nla_len + 3) & ~3;
            p += step;
            rem -= step;
        }

        if (t.has_ip == 3 && t.has_proto == 7 && !is_ignored_dst(&t)) {
            int uid = lookup_uid(&t);
            log_conn(&t, uid);
        }
    }
}

int main(void) {
    int rc = 0;
    int sfd = -1, ctfd = -1, epfd = -1;

    mkdir(DATA_DIR, 0755);

    if (acquire_lock() < 0) {
        fprintf(stderr, "uniwall_d: already running or lock failed\n");
        return 1;
    }

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGHUP);
    if (sigprocmask(SIG_BLOCK, &mask, NULL) < 0) {
        rc = 2;
        goto cleanup;
    }

    sfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (sfd < 0) {
        rc = 2;
        goto cleanup;
    }

    ctfd = open_conntrack_nl();
    if (ctfd < 0) {
        fprintf(stderr, "uniwall_d: failed to open NETLINK_NETFILTER (errno=%d)\n", errno);
        rc = 3;
        goto cleanup;
    }

    g_diag_fd = open_diag_nl();
    open_log_file();

    epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        rc = 4;
        goto cleanup;
    }

    struct epoll_event ev = { .events = EPOLLIN };
    ev.data.fd = sfd;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, sfd, &ev) < 0) {
        rc = 4;
        goto cleanup;
    }
    ev.data.fd = ctfd;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, ctfd, &ev) < 0) {
        rc = 4;
        goto cleanup;
    }

    uint8_t buf[16384];
    struct epoll_event events[4];
    int running = 1;

    while (running) {
        int n = epoll_wait(epfd, events, 4, -1);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        for (int i = 0; i < n; i++) {
            if (events[i].data.fd == sfd) {
                struct signalfd_siginfo fdsi;
                while (read(sfd, &fdsi, sizeof(fdsi)) == sizeof(fdsi)) {
                    if (fdsi.ssi_signo == SIGHUP) {
                        if (g_log_fp)
                            fflush(g_log_fp);
                    } else {
                        running = 0;
                    }
                }
            } else if (events[i].data.fd == ctfd) {
                int got = 0;
                for (;;) {
                    ssize_t len = recv(ctfd, buf, sizeof(buf), 0);
                    if (len < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK)
                            break;
                        if (errno == ENOBUFS)
                            continue;
                        break;
                    }
                    if (len == 0)
                        break;
                    handle_nl_packet(buf, len);
                    got = 1;
                }
                if (got && g_log_fp)
                    fflush(g_log_fp);
            }
        }
    }

cleanup:
    if (g_log_fp) {
        fflush(g_log_fp);
        fclose(g_log_fp);
        g_log_fp = NULL;
    }
    if (epfd >= 0) close(epfd);
    if (g_diag_fd >= 0) close(g_diag_fd);
    if (ctfd >= 0) close(ctfd);
    if (sfd >= 0) close(sfd);
    if (g_lock_fd >= 0) close(g_lock_fd);
    return rc;
}
