#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/genetlink.h>
#if __has_include(<linux/ethtool_netlink.h>)
#include <linux/ethtool_netlink.h>
#endif

#ifndef SOL_NETLINK
#define SOL_NETLINK 270
#endif

#ifndef NETLINK_ADD_MEMBERSHIP
#define NETLINK_ADD_MEMBERSHIP 1
#endif

static volatile sig_atomic_t g_running = 1;

static void sig_handler(int sig) {
    (void)sig;
    g_running = 0;
}

static void install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sig_handler;
    sigemptyset(&sa.sa_mask);
    /* Sem SA_RESTART para que recv()/recvfrom() acorde imediatamente no SIGINT/SIGTERM */
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}

static long elapsed_monotonic_sec(const struct timespec *start) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    long sec = (long)(now.tv_sec - start->tv_sec);
    if (now.tv_nsec < start->tv_nsec) {
        sec -= 1;
    }
    return sec;
}

#if defined(_LINUX_ETHTOOL_NETLINK_H_) && defined(ETHTOOL_GENL_NAME) && defined(ETHTOOL_MCGRP_MONITOR_NAME)

static int nl_append_attr(struct nlmsghdr *nlh, size_t maxlen, uint16_t type, const void *data, size_t len) {
    size_t total_len = NLMSG_ALIGN(nlh->nlmsg_len) + NLA_HDRLEN + NLA_ALIGN(len);
    if (total_len > maxlen) {
        return -1;
    }
    struct nlattr *nla = (struct nlattr *)((unsigned char *)nlh + NLMSG_ALIGN(nlh->nlmsg_len));
    nla->nla_type = type;
    nla->nla_len = (uint16_t)(NLA_HDRLEN + len);
    if (len > 0 && data != NULL) {
        memcpy((unsigned char *)nla + NLA_HDRLEN, data, len);
    }
    nlh->nlmsg_len = (uint32_t)(NLMSG_ALIGN(nlh->nlmsg_len) + NLA_HDRLEN + NLA_ALIGN(len));
    return 0;
}

static size_t nl_begin_nest(struct nlmsghdr *nlh, size_t maxlen, uint16_t type) {
    size_t offset = NLMSG_ALIGN(nlh->nlmsg_len);
    if (offset + NLA_HDRLEN > maxlen) {
        return 0;
    }
    struct nlattr *nla = (struct nlattr *)((unsigned char *)nlh + offset);
    nla->nla_type = (uint16_t)(type | NLA_F_NESTED);
    nla->nla_len = NLA_HDRLEN;
    nlh->nlmsg_len = (uint32_t)(offset + NLA_HDRLEN);
    return offset;
}

static void nl_end_nest(struct nlmsghdr *nlh, size_t nest_offset) {
    if (nest_offset == 0) {
        return;
    }
    struct nlattr *nla = (struct nlattr *)((unsigned char *)nlh + nest_offset);
    nla->nla_len = (uint16_t)(nlh->nlmsg_len - nest_offset);
}

static int parse_genl_family_reply(
    const struct nlmsghdr *nlh,
    uint16_t *out_family_id,
    uint32_t *out_mcgrp_id
) {
    size_t hdr_size = NLMSG_HDRLEN + GENL_HDRLEN;
    if (nlh->nlmsg_len < hdr_size) {
        return -1;
    }
    const unsigned char *attr_ptr = (const unsigned char *)nlh + hdr_size;
    size_t attr_len = (size_t)nlh->nlmsg_len - hdr_size;

    while (attr_len >= NLA_HDRLEN) {
        const struct nlattr *nla = (const struct nlattr *)attr_ptr;
        if (nla->nla_len < NLA_HDRLEN || nla->nla_len > attr_len) {
            break;
        }
        uint16_t rtype = (uint16_t)(nla->nla_type & NLA_TYPE_MASK);
        const unsigned char *payload = attr_ptr + NLA_HDRLEN;
        size_t plen = (size_t)nla->nla_len - NLA_HDRLEN;

        if (rtype == CTRL_ATTR_FAMILY_ID && plen >= sizeof(uint16_t)) {
            uint16_t fid = 0;
            memcpy(&fid, payload, sizeof(fid));
            *out_family_id = fid;
        } else if (rtype == CTRL_ATTR_MCAST_GROUPS) {
            const unsigned char *gptr = payload;
            size_t glen = plen;
            while (glen >= NLA_HDRLEN) {
                const struct nlattr *grp = (const struct nlattr *)gptr;
                if (grp->nla_len < NLA_HDRLEN || grp->nla_len > glen) {
                    break;
                }
                const unsigned char *mptr = gptr + NLA_HDRLEN;
                size_t mlen = (size_t)grp->nla_len - NLA_HDRLEN;
                char grp_name[64];
                grp_name[0] = '\0';
                uint32_t grp_id = 0;
                int has_id = 0;

                while (mlen >= NLA_HDRLEN) {
                    const struct nlattr *ma = (const struct nlattr *)mptr;
                    if (ma->nla_len < NLA_HDRLEN || ma->nla_len > mlen) {
                        break;
                    }
                    uint16_t mtype = (uint16_t)(ma->nla_type & NLA_TYPE_MASK);
                    const unsigned char *mpayload = mptr + NLA_HDRLEN;
                    size_t mplen = (size_t)ma->nla_len - NLA_HDRLEN;
                    if (mtype == CTRL_ATTR_MCAST_GRP_NAME && mplen > 0) {
                        size_t cpy = mplen < sizeof(grp_name) - 1 ? mplen : sizeof(grp_name) - 1;
                        memcpy(grp_name, mpayload, cpy);
                        grp_name[cpy] = '\0';
                    } else if (mtype == CTRL_ATTR_MCAST_GRP_ID && mplen >= sizeof(uint32_t)) {
                        memcpy(&grp_id, mpayload, sizeof(grp_id));
                        has_id = 1;
                    }
                    size_t mstep = NLA_ALIGN(ma->nla_len);
                    if (mstep > mlen) break;
                    mptr += mstep;
                    mlen -= mstep;
                }

                if (has_id && strcmp(grp_name, ETHTOOL_MCGRP_MONITOR_NAME) == 0) {
                    *out_mcgrp_id = grp_id;
                }

                size_t gstep = NLA_ALIGN(grp->nla_len);
                if (gstep > glen) break;
                gptr += gstep;
                glen -= gstep;
            }
        }

        size_t step = NLA_ALIGN(nla->nla_len);
        if (step > attr_len) break;
        attr_ptr += step;
        attr_len -= step;
    }

    return (*out_family_id != 0) ? 0 : -1;
}

static uint32_t parse_cable_header_ifindex(const unsigned char *payload, size_t plen) {
    uint32_t dev_idx = 0;
    const unsigned char *p = payload;
    size_t rem = plen;
    while (rem >= NLA_HDRLEN) {
        const struct nlattr *nla = (const struct nlattr *)p;
        if (nla->nla_len < NLA_HDRLEN || nla->nla_len > rem) {
            break;
        }
        uint16_t rtype = (uint16_t)(nla->nla_type & NLA_TYPE_MASK);
        if (rtype == ETHTOOL_A_HEADER_DEV_INDEX && (size_t)nla->nla_len - NLA_HDRLEN >= sizeof(uint32_t)) {
            memcpy(&dev_idx, p + NLA_HDRLEN, sizeof(dev_idx));
            break;
        }
        size_t step = NLA_ALIGN(nla->nla_len);
        if (step > rem) break;
        p += step;
        rem -= step;
    }
    return dev_idx;
}

static void parse_cable_result_entry(const unsigned char *payload, size_t plen) {
    uint8_t pair = 0;
    uint8_t code = 0;
    int has_pair = 0;
    int has_code = 0;
    const unsigned char *p = payload;
    size_t rem = plen;
    while (rem >= NLA_HDRLEN) {
        const struct nlattr *nla = (const struct nlattr *)p;
        if (nla->nla_len < NLA_HDRLEN || nla->nla_len > rem) {
            break;
        }
        uint16_t rtype = (uint16_t)(nla->nla_type & NLA_TYPE_MASK);
        size_t dlen = (size_t)nla->nla_len - NLA_HDRLEN;
        const unsigned char *d = p + NLA_HDRLEN;
        if (rtype == ETHTOOL_A_CABLE_RESULT_PAIR && dlen >= 1) {
            pair = d[0];
            has_pair = 1;
        } else if (rtype == ETHTOOL_A_CABLE_RESULT_CODE && dlen >= 1) {
            code = d[0];
            has_code = 1;
        }
        size_t step = NLA_ALIGN(nla->nla_len);
        if (step > rem) break;
        p += step;
        rem -= step;
    }
    if (has_pair && has_code) {
        printf("TDR_PAIR:%u:%u\n", (unsigned)pair, (unsigned)code);
    }
}

static void parse_cable_fault_length_entry(const unsigned char *payload, size_t plen) {
    uint8_t pair = 0;
    uint32_t cm = 0;
    int has_pair = 0;
    int has_cm = 0;
    const unsigned char *p = payload;
    size_t rem = plen;
    while (rem >= NLA_HDRLEN) {
        const struct nlattr *nla = (const struct nlattr *)p;
        if (nla->nla_len < NLA_HDRLEN || nla->nla_len > rem) {
            break;
        }
        uint16_t rtype = (uint16_t)(nla->nla_type & NLA_TYPE_MASK);
        size_t dlen = (size_t)nla->nla_len - NLA_HDRLEN;
        const unsigned char *d = p + NLA_HDRLEN;
        if (rtype == ETHTOOL_A_CABLE_FAULT_LENGTH_PAIR && dlen >= 1) {
            pair = d[0];
            has_pair = 1;
        } else if (rtype == ETHTOOL_A_CABLE_FAULT_LENGTH_CM && dlen >= sizeof(uint32_t)) {
            memcpy(&cm, d, sizeof(cm));
            has_cm = 1;
        }
        size_t step = NLA_ALIGN(nla->nla_len);
        if (step > rem) break;
        p += step;
        rem -= step;
    }
    if (has_pair && has_cm) {
        printf("TDR_LENGTH_CM:%u:%u\n", (unsigned)pair, (unsigned)cm);
    }
}

static void parse_cable_nest(const unsigned char *payload, size_t plen) {
    const unsigned char *p = payload;
    size_t rem = plen;
    while (rem >= NLA_HDRLEN) {
        const struct nlattr *nla = (const struct nlattr *)p;
        if (nla->nla_len < NLA_HDRLEN || nla->nla_len > rem) {
            break;
        }
        uint16_t rtype = (uint16_t)(nla->nla_type & NLA_TYPE_MASK);
        const unsigned char *d = p + NLA_HDRLEN;
        size_t dlen = (size_t)nla->nla_len - NLA_HDRLEN;
        if (rtype == ETHTOOL_A_CABLE_NEST_RESULT) {
            parse_cable_result_entry(d, dlen);
        } else if (rtype == ETHTOOL_A_CABLE_NEST_FAULT_LENGTH) {
            parse_cable_fault_length_entry(d, dlen);
        }
        size_t step = NLA_ALIGN(nla->nla_len);
        if (step > rem) break;
        p += step;
        rem -= step;
    }
}

static int run_ethtool_cable_test(const char *interface) {
    if (!interface || strlen(interface) == 0) {
        fprintf(stderr, "ERROR_INTERFACE: Interface not specified\n");
        return 3;
    }

    unsigned int ifidx = if_nametoindex(interface);
    if (ifidx == 0) {
        fprintf(stderr, "ERROR_INTERFACE: %s\n", strerror(errno));
        return 3;
    }

    int nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    if (nl < 0) {
        fprintf(stderr, "ERROR_NETLINK: %s\n", strerror(errno));
        return 5;
    }

    struct sockaddr_nl local_sa;
    memset(&local_sa, 0, sizeof(local_sa));
    local_sa.nl_family = AF_NETLINK;
    if (bind(nl, (struct sockaddr *)&local_sa, sizeof(local_sa)) < 0) {
        fprintf(stderr, "ERROR_NETLINK: %s\n", strerror(errno));
        close(nl);
        return 5;
    }

    struct timeval tv;
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    setsockopt(nl, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    unsigned char req_buf[1024];
    unsigned char rx_buf[8192];
    uint32_t seq = 1;

    /* 1. Resolve 'ethtool' family ID e multicast group 'monitor' */
    memset(req_buf, 0, sizeof(req_buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)req_buf;
    nlh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    nlh->nlmsg_type = GENL_ID_CTRL;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = seq;

    struct genlmsghdr *gh = (struct genlmsghdr *)NLMSG_DATA(nlh);
    gh->cmd = CTRL_CMD_GETFAMILY;
    gh->version = 1;

    if (nl_append_attr(nlh, sizeof(req_buf), CTRL_ATTR_FAMILY_NAME, ETHTOOL_GENL_NAME, strlen(ETHTOOL_GENL_NAME) + 1) < 0) {
        close(nl);
        return 5;
    }

    if (send(nl, nlh, nlh->nlmsg_len, 0) < 0) {
        fprintf(stderr, "ERROR_NETLINK: %s\n", strerror(errno));
        close(nl);
        return 5;
    }

    uint16_t fam_id = 0;
    uint32_t mcgrp_id = 0;
    int has_mcgrp = 0;

    ssize_t rlen = recv(nl, rx_buf, sizeof(rx_buf), 0);
    if (rlen < 0) {
        fprintf(stderr, "ERROR_UNSUPPORTED: %s\n", strerror(errno));
        close(nl);
        return 6;
    }

    for (struct nlmsghdr *h = (struct nlmsghdr *)rx_buf; NLMSG_OK(h, (unsigned int)rlen); h = NLMSG_NEXT(h, rlen)) {
        if (h->nlmsg_type == NLMSG_ERROR) {
            struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(h);
            int e = (err->error < 0) ? -err->error : 0;
            fprintf(stderr, "ERROR_UNSUPPORTED: %s\n", e ? strerror(e) : "ethtool netlink unavailable");
            close(nl);
            return 6;
        }
        if (h->nlmsg_type == GENL_ID_CTRL) {
            uint32_t mg = 0;
            if (parse_genl_family_reply(h, &fam_id, &mg) == 0 && mg != 0) {
                mcgrp_id = mg;
                has_mcgrp = 1;
            }
            break;
        }
    }

    if (fam_id == 0 || !has_mcgrp) {
        fprintf(stderr, "ERROR_UNSUPPORTED: ethtool netlink monitor group not available\n");
        close(nl);
        return 6;
    }

    if (setsockopt(nl, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &mcgrp_id, sizeof(mcgrp_id)) < 0) {
        fprintf(stderr, "ERROR_NETLINK: %s\n", strerror(errno));
        close(nl);
        return 5;
    }

    /* 2. Dispara ETHTOOL_MSG_CABLE_TEST_ACT com ACK */
    memset(req_buf, 0, sizeof(req_buf));
    nlh = (struct nlmsghdr *)req_buf;
    nlh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    nlh->nlmsg_type = fam_id;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = ++seq;

    gh = (struct genlmsghdr *)NLMSG_DATA(nlh);
    gh->cmd = ETHTOOL_MSG_CABLE_TEST_ACT;
    gh->version = ETHTOOL_GENL_VERSION;

    size_t hdr_nest = nl_begin_nest(nlh, sizeof(req_buf), ETHTOOL_A_CABLE_TEST_HEADER);
    uint32_t u32_ifidx = (uint32_t)ifidx;
    if (nl_append_attr(nlh, sizeof(req_buf), ETHTOOL_A_HEADER_DEV_INDEX, &u32_ifidx, sizeof(u32_ifidx)) < 0 ||
        nl_append_attr(nlh, sizeof(req_buf), ETHTOOL_A_HEADER_DEV_NAME, interface, strlen(interface) + 1) < 0) {
        close(nl);
        return 5;
    }
    nl_end_nest(nlh, hdr_nest);

    if (send(nl, nlh, nlh->nlmsg_len, 0) < 0) {
        fprintf(stderr, "ERROR_NETLINK: %s\n", strerror(errno));
        close(nl);
        return 5;
    }

    struct timespec start_time;
    clock_gettime(CLOCK_MONOTONIC, &start_time);

    while (g_running) {
        if (elapsed_monotonic_sec(&start_time) >= 12) {
            fprintf(stderr, "TIMEOUT: Hardware TDR did not complete within 12 seconds\n");
            close(nl);
            return 2;
        }

        ssize_t nbytes = recv(nl, rx_buf, sizeof(rx_buf), 0);
        if (nbytes < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                continue;
            }
            fprintf(stderr, "ERROR_NETLINK: %s\n", strerror(errno));
            close(nl);
            return 5;
        }

        int rem_bytes = (int)nbytes;
        for (struct nlmsghdr *h = (struct nlmsghdr *)rx_buf; NLMSG_OK(h, (unsigned int)rem_bytes); h = NLMSG_NEXT(h, rem_bytes)) {
            if (h->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(h);
                if (err->error == 0) {
                    continue; /* ACK de sucesso */
                }
                int e = -err->error;
                if (e == EPERM || e == EACCES) {
                    fprintf(stderr, "ERROR_PERMISSION: %s\n", strerror(e));
                    close(nl);
                    return 1;
                } else if (e == EOPNOTSUPP || e == ENOTSUP || e == EINVAL) {
                    fprintf(stderr, "ERROR_UNSUPPORTED: %s\n", strerror(e));
                    close(nl);
                    return 6;
                } else {
                    fprintf(stderr, "ERROR_NETLINK: %s\n", strerror(e));
                    close(nl);
                    return 5;
                }
            }

            if (h->nlmsg_type == fam_id) {
                size_t min_len = NLMSG_HDRLEN + GENL_HDRLEN;
                if (h->nlmsg_len < min_len) {
                    continue;
                }
                const struct genlmsghdr *ngh = (const struct genlmsghdr *)NLMSG_DATA(h);
                if (ngh->cmd != ETHTOOL_MSG_CABLE_TEST_NTF) {
                    continue;
                }

                const unsigned char *aptr = (const unsigned char *)h + min_len;
                size_t alen = (size_t)h->nlmsg_len - min_len;
                uint32_t ntf_ifidx = 0;
                uint8_t status = 0;
                int has_status = 0;

                const unsigned char *nest_payload = NULL;
                size_t nest_len = 0;

                while (alen >= NLA_HDRLEN) {
                    const struct nlattr *nla = (const struct nlattr *)aptr;
                    if (nla->nla_len < NLA_HDRLEN || nla->nla_len > alen) {
                        break;
                    }
                    uint16_t rtype = (uint16_t)(nla->nla_type & NLA_TYPE_MASK);
                    const unsigned char *p = aptr + NLA_HDRLEN;
                    size_t plen = (size_t)nla->nla_len - NLA_HDRLEN;

                    if (rtype == ETHTOOL_A_CABLE_TEST_NTF_HEADER) {
                        ntf_ifidx = parse_cable_header_ifindex(p, plen);
                    } else if (rtype == ETHTOOL_A_CABLE_TEST_NTF_STATUS && plen >= 1) {
                        status = p[0];
                        has_status = 1;
                    } else if (rtype == ETHTOOL_A_CABLE_TEST_NTF_NEST) {
                        nest_payload = p;
                        nest_len = plen;
                    }

                    size_t step = NLA_ALIGN(nla->nla_len);
                    if (step > alen) break;
                    aptr += step;
                    alen -= step;
                }

                if (ntf_ifidx != 0 && ntf_ifidx != (uint32_t)ifidx) {
                    continue;
                }

                if (nest_payload != NULL && nest_len > 0) {
                    parse_cable_nest(nest_payload, nest_len);
                }

                if (has_status && status == ETHTOOL_A_CABLE_TEST_NTF_STATUS_COMPLETED) {
                    printf("TDR_DONE\n");
                    fflush(stdout);
                    close(nl);
                    return 0;
                }
            }
        }
    }

    close(nl);
    return 2;
}

#else

static int run_ethtool_cable_test(const char *interface) {
    (void)interface;
    fprintf(stderr, "ERROR_UNSUPPORTED: Linux headers lack ETHTOOL_MSG_CABLE_TEST_ACT\n");
    return 6;
}

#endif

#include <stdint.h>
#include <poll.h>
#include <sys/time.h>

static uint16_t ipv4_header_checksum(const unsigned char *buf, int len) {
    uint32_t sum = 0;
    int i;
    for (i = 0; i + 1 < len; i += 2) {
        sum += (uint32_t)((buf[i] << 8) | buf[i + 1]);
    }
    if (len & 1) {
        sum += (uint32_t)(buf[len - 1] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xffffU);
}

static uint16_t udp_ipv4_checksum(uint32_t src_ip_be, uint32_t dst_ip_be,
                                  const unsigned char *udp_pkt, size_t udp_len) {
    uint32_t sum = 0;
    uint32_t src_h = ntohl(src_ip_be);
    uint32_t dst_h = ntohl(dst_ip_be);
    size_t i;

    sum += (src_h >> 16) & 0xffffU;
    sum += src_h & 0xffffU;
    sum += (dst_h >> 16) & 0xffffU;
    sum += dst_h & 0xffffU;
    sum += 17U; /* IPPROTO_UDP */
    sum += (uint32_t)(udp_len & 0xffffU);

    for (i = 0; i + 1 < udp_len; i += 2) {
        sum += (uint32_t)((udp_pkt[i] << 8) | udp_pkt[i + 1]);
    }
    if (udp_len & 1U) {
        sum += (uint32_t)(udp_pkt[udp_len - 1] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    {
        uint16_t res = (uint16_t)(~sum & 0xffffU);
        return res == 0 ? 0xffffU : res;
    }
}

static int send_raw_udp_mcast(int sock, int ifindex, const unsigned char src_mac[6],
                              uint32_t src_ip_be, uint32_t dst_ip_be,
                              uint16_t src_port, uint16_t dst_port,
                              const unsigned char *payload, size_t payload_len) {
    unsigned char frame[1518];
    size_t ip_len = 20U + 8U + payload_len;
    size_t total_len = 14U + ip_len;
    uint32_t dst_h = ntohl(dst_ip_be);
    struct sockaddr_ll sll;
    uint16_t ip_csum;
    uint16_t udp_csum;

    if (total_len > sizeof(frame)) {
        return -1;
    }

    memset(frame, 0, total_len);

    /* Destination MAC: broadcast or RFC 1112 IPv4 multicast */
    if (dst_h == 0xffffffffU) {
        memset(frame, 0xff, 6);
    } else {
        frame[0] = 0x01;
        frame[1] = 0x00;
        frame[2] = 0x5e;
        frame[3] = (unsigned char)((dst_h >> 16) & 0x7fU);
        frame[4] = (unsigned char)((dst_h >> 8) & 0xffU);
        frame[5] = (unsigned char)(dst_h & 0xffU);
    }
    memcpy(frame + 6, src_mac, 6);
    frame[12] = 0x08;
    frame[13] = 0x00;

    /* IPv4 Header (20 bytes at offset 14) */
    frame[14] = 0x45;
    frame[15] = 0x00;
    frame[16] = (unsigned char)((ip_len >> 8) & 0xffU);
    frame[17] = (unsigned char)(ip_len & 0xffU);
    frame[18] = 0x12;
    frame[19] = 0x34;
    frame[20] = 0x00;
    frame[21] = 0x00;
    frame[22] = 0x04; /* TTL */
    frame[23] = 17;   /* UDP */
    memcpy(frame + 26, &src_ip_be, 4);
    memcpy(frame + 30, &dst_ip_be, 4);
    ip_csum = ipv4_header_checksum(frame + 14, 20);
    frame[24] = (unsigned char)((ip_csum >> 8) & 0xffU);
    frame[25] = (unsigned char)(ip_csum & 0xffU);

    /* UDP Header (8 bytes at offset 34) */
    {
        size_t udp_len = 8U + payload_len;
        frame[34] = (unsigned char)((src_port >> 8) & 0xffU);
        frame[35] = (unsigned char)(src_port & 0xffU);
        frame[36] = (unsigned char)((dst_port >> 8) & 0xffU);
        frame[37] = (unsigned char)(dst_port & 0xffU);
        frame[38] = (unsigned char)((udp_len >> 8) & 0xffU);
        frame[39] = (unsigned char)(udp_len & 0xffU);
        if (payload_len > 0) {
            memcpy(frame + 42, payload, payload_len);
        }
        udp_csum = udp_ipv4_checksum(src_ip_be, dst_ip_be, frame + 34, udp_len);
        frame[40] = (unsigned char)((udp_csum >> 8) & 0xffU);
        frame[41] = (unsigned char)(udp_csum & 0xffU);
    }

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    memcpy(sll.sll_addr, frame, 6);

    return sendto(sock, frame, total_len, 0, (struct sockaddr *)&sll, sizeof(sll)) >= 0 ? 0 : -1;
}

static void send_cctv_probe_burst(int sock, int ifindex, const unsigned char src_mac[6], uint32_t src_ip_be) {
    static const char sadp_probe[] =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        "<Probe><Uuid>IPSCAN-IGT-L2-SADP-0001</Uuid><Types>inquiry</Types></Probe>";

    static const char onvif_probe[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" "
        "xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
        "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" "
        "xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\">"
        "<e:Header>"
        "<w:MessageID>uuid:11111111-2222-3333-4444-555555555555</w:MessageID>"
        "<w:To e:mustUnderstand=\"true\">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>"
        "<w:Action a:mustUnderstand=\"true\" xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\">"
        "http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>"
        "</e:Header>"
        "<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body>"
        "</e:Envelope>";

    static const char dahua_json[] = "{\"method\":\"DHDiscover.search\",\"params\":{\"mac\":\"\",\"uni\":1}}\n";
    unsigned char dahua_pkt[32 + sizeof(dahua_json) - 1];
    size_t d_json_len = sizeof(dahua_json) - 1;

    uint32_t mcast_250 = inet_addr("239.255.255.250");
    uint32_t mcast_251 = inet_addr("239.255.255.251");
    uint32_t bcast_all = inet_addr("255.255.255.255");

    /* Hikvision SADP */
    send_raw_udp_mcast(sock, ifindex, src_mac, src_ip_be, mcast_250, 47020, 37020,
                       (const unsigned char *)sadp_probe, strlen(sadp_probe));

    /* ONVIF WS-Discovery */
    send_raw_udp_mcast(sock, ifindex, src_mac, src_ip_be, mcast_250, 43702, 3702,
                       (const unsigned char *)onvif_probe, strlen(onvif_probe));

    /* Dahua / Intelbras DHDiscover DHIP header (32 bytes) + JSON */
    memset(dahua_pkt, 0, sizeof(dahua_pkt));
    dahua_pkt[0] = 0x20;
    dahua_pkt[4] = 'D';
    dahua_pkt[5] = 'H';
    dahua_pkt[6] = 'I';
    dahua_pkt[7] = 'P';
    dahua_pkt[16] = (unsigned char)(d_json_len & 0xffU);
    dahua_pkt[17] = (unsigned char)((d_json_len >> 8) & 0xffU);
    dahua_pkt[24] = (unsigned char)(d_json_len & 0xffU);
    dahua_pkt[25] = (unsigned char)((d_json_len >> 8) & 0xffU);
    memcpy(dahua_pkt + 32, dahua_json, d_json_len);

    send_raw_udp_mcast(sock, ifindex, src_mac, src_ip_be, mcast_251, 47810, 37810,
                       dahua_pkt, sizeof(dahua_pkt));
    send_raw_udp_mcast(sock, ifindex, src_mac, src_ip_be, bcast_all, 47810, 37810,
                       dahua_pkt, sizeof(dahua_pkt));
}

static int run_cctv_l2_discovery(const char *interface, int timeout_sec) {
    int sock;
    struct ifreq ifr;
    int ifindex;
    unsigned char our_mac[6];
    uint32_t our_ip_be = 0;
    struct sockaddr_ll sll;
    struct packet_mreq mreq;
    struct timespec start;
    int sent_second_burst = 0;
    unsigned char buf[4096];

    if (!interface || !interface[0]) {
        fprintf(stderr, "ERROR_ARG: Interface obrigatoria para --discover-cctv\n");
        return 2;
    }
    if (timeout_sec < 1) timeout_sec = 1;
    if (timeout_sec > 30) timeout_sec = 30;

    setvbuf(stdout, NULL, _IOLBF, 0);

    sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        fprintf(stderr, "ERROR_PERMISSION: %s\n", strerror(errno));
        return 1;
    }

    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", interface);
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
        fprintf(stderr, "ERROR_IFACE: %s (%s)\n", interface, strerror(errno));
        close(sock);
        return 1;
    }
    ifindex = ifr.ifr_ifindex;

    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", interface);
    if (ioctl(sock, SIOCGIFHWADDR, &ifr) < 0) {
        memset(our_mac, 0x02, 6);
    } else {
        memcpy(our_mac, ifr.ifr_hwaddr.sa_data, 6);
    }

    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", interface);
    if (ioctl(sock, SIOCGIFADDR, &ifr) == 0 && ifr.ifr_addr.sa_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
        our_ip_be = sin->sin_addr.s_addr;
    }

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = ifindex;
    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        fprintf(stderr, "ERROR_BIND: %s (%s)\n", interface, strerror(errno));
        close(sock);
        return 1;
    }

    memset(&mreq, 0, sizeof(mreq));
    mreq.mr_ifindex = ifindex;
    mreq.mr_type = PACKET_MR_PROMISC;
    (void)setsockopt(sock, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));

    clock_gettime(CLOCK_MONOTONIC, &start);
    send_cctv_probe_burst(sock, ifindex, our_mac, our_ip_be);

    while (g_running) {
        double elapsed = elapsed_monotonic_sec(&start);
        struct pollfd pfd;
        int rc;

        if (elapsed >= (double)timeout_sec) {
            break;
        }
        if (!sent_second_burst && timeout_sec >= 2 && elapsed >= (double)timeout_sec * 0.45) {
            send_cctv_probe_burst(sock, ifindex, our_mac, our_ip_be);
            sent_second_burst = 1;
        }

        pfd.fd = sock;
        pfd.events = POLLIN;
        pfd.revents = 0;
        rc = poll(&pfd, 1, 200);
        if (rc <= 0) {
            continue;
        }

        {
            ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, NULL, NULL);
            size_t l3_off = 14U;
            uint16_t ethertype;
            size_t ihl;
            uint16_t src_port, dst_port, udp_len;
            size_t payload_off, payload_len, k;

            if (n < 42) {
                continue;
            }
            /* Skip frames transmitted by our own interface MAC */
            if (memcmp(buf + 6, our_mac, 6) == 0) {
                continue;
            }

            ethertype = (uint16_t)((buf[12] << 8) | buf[13]);
            if (ethertype == 0x8100 && n >= 46) {
                ethertype = (uint16_t)((buf[16] << 8) | buf[17]);
                l3_off = 18U;
            }
            if (ethertype != 0x0800) {
                continue;
            }
            if ((size_t)n < l3_off + 20U) {
                continue;
            }
            if ((buf[l3_off] >> 4) != 4) {
                continue;
            }
            if (buf[l3_off + 9] != 17) {
                continue;
            }

            ihl = (size_t)(buf[l3_off] & 0x0fU) * 4U;
            if (ihl < 20U || (size_t)n < l3_off + ihl + 8U) {
                continue;
            }

            src_port = (uint16_t)((buf[l3_off + ihl] << 8) | buf[l3_off + ihl + 1]);
            dst_port = (uint16_t)((buf[l3_off + ihl + 2] << 8) | buf[l3_off + ihl + 3]);
            udp_len = (uint16_t)((buf[l3_off + ihl + 4] << 8) | buf[l3_off + ihl + 5]);

            if (!(src_port == 37020 || dst_port == 37020 ||
                  src_port == 37810 || dst_port == 37810 ||
                  src_port == 3702  || dst_port == 43702 ||
                  src_port == 5050)) {
                continue;
            }

            if (udp_len < 8U) {
                continue;
            }
            payload_off = l3_off + ihl + 8U;
            payload_len = (size_t)udp_len - 8U;
            if (payload_off + payload_len > (size_t)n) {
                payload_len = (size_t)n - payload_off;
            }
            if (payload_len == 0U) {
                continue;
            }

            printf("CCTV_PKT:%02x:%02x:%02x:%02x:%02x:%02x:%u.%u.%u.%u:%u:%u:",
                   buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
                   buf[l3_off + 12], buf[l3_off + 13], buf[l3_off + 14], buf[l3_off + 15],
                   (unsigned int)src_port, (unsigned int)dst_port);
            for (k = 0; k < payload_len; k++) {
                printf("%02x", buf[payload_off + k]);
            }
            printf("\n");
        }
    }

    close(sock);
    return 0;
}

typedef struct {
    uint32_t ip_host;
    uint32_t ip_be;
    struct timespec sent_ts;
    int sent;
    int replied;
} arp_target_t;

static int cmp_arp_target(const void *a, const void *b) {
    uint32_t ia = ((const arp_target_t *)a)->ip_host;
    uint32_t ib = ((const arp_target_t *)b)->ip_host;
    if (ia < ib) return -1;
    if (ia > ib) return 1;
    return 0;
}

static double diff_ms_monotonic(const struct timespec *start, const struct timespec *end) {
    double sec = (double)(end->tv_sec - start->tv_sec);
    double nsec = (double)(end->tv_nsec - start->tv_nsec);
    double ms = sec * 1000.0 + nsec / 1000000.0;
    return ms < 0.05 ? 0.05 : ms;
}

static void drain_arp_replies(
    int sock,
    arp_target_t *targets,
    size_t count,
    size_t *replied_count,
    int poll_timeout_ms
) {
    unsigned char buf[128];
    struct pollfd pfd;
    pfd.fd = sock;
    pfd.events = POLLIN;
    pfd.revents = 0;

    int first = 1;
    while (g_running) {
        int rc = poll(&pfd, 1, first ? poll_timeout_ms : 0);
        first = 0;
        if (rc <= 0) {
            break;
        }
        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, NULL, NULL);
        if (n < 42) {
            continue;
        }
        size_t arp_off = 14U;
        uint16_t etype = (uint16_t)((buf[12] << 8) | buf[13]);
        if (etype == 0x8100U && n >= 46) {
            etype = (uint16_t)((buf[16] << 8) | buf[17]);
            arp_off = 18U;
        }
        if (etype != 0x0806U || (size_t)n < arp_off + 28U) {
            continue;
        }
        const unsigned char *arp = buf + arp_off;
        uint16_t htype = (uint16_t)((arp[0] << 8) | arp[1]);
        uint16_t ptype = (uint16_t)((arp[2] << 8) | arp[3]);
        uint16_t opcode = (uint16_t)((arp[6] << 8) | arp[7]);
        if (htype != 1U || ptype != 0x0800U || arp[4] != 6U || arp[5] != 4U || opcode != 2U) {
            continue;
        }
        uint32_t spa_be = 0;
        memcpy(&spa_be, arp + 14, 4);
        arp_target_t key;
        memset(&key, 0, sizeof(key));
        key.ip_host = ntohl(spa_be);

        arp_target_t *found = (arp_target_t *)bsearch(&key, targets, count, sizeof(arp_target_t), cmp_arp_target);
        if (!found || found->replied) {
            continue;
        }

        /* Ignora MACs zerados ou broadcast */
        const unsigned char *sha = arp + 8;
        if ((sha[0] == 0 && sha[1] == 0 && sha[2] == 0 && sha[3] == 0 && sha[4] == 0 && sha[5] == 0) ||
            (sha[0] == 0xff && sha[1] == 0xff && sha[2] == 0xff && sha[3] == 0xff && sha[4] == 0xff && sha[5] == 0xff)) {
            continue;
        }

        found->replied = 1;
        (*replied_count)++;

        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        double rtt_ms = found->sent ? diff_ms_monotonic(&found->sent_ts, &now) : 0.35;

        struct in_addr ina;
        ina.s_addr = spa_be;
        char ip_str[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &ina, ip_str, sizeof(ip_str)) != NULL) {
            printf("ARP_ALIVE:%s:%02X:%02X:%02X:%02X:%02X:%02X:%.2f\n",
                   ip_str,
                   sha[0], sha[1], sha[2], sha[3], sha[4], sha[5],
                   rtt_ms);
        }
    }
}

static int run_active_arp_scan(const char *interface, int timeout_ms) {
    if (!interface || strlen(interface) == 0) {
        fprintf(stderr, "ERROR_INTERFACE: empty interface name\n");
        return 3;
    }
    if (timeout_ms < 200) timeout_ms = 200;
    if (timeout_ms > 5000) timeout_ms = 5000;

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (sock < 0) {
        fprintf(stderr, "ERROR_PERMISSION: %s\n", strerror(errno));
        return 1;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", interface);
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
        fprintf(stderr, "ERROR_INTERFACE: %s (%s)\n", interface, strerror(errno));
        close(sock);
        return 3;
    }
    int ifindex = ifr.ifr_ifindex;

    unsigned char our_mac[6];
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", interface);
    if (ioctl(sock, SIOCGIFHWADDR, &ifr) < 0) {
        fprintf(stderr, "ERROR_MAC: %s (%s)\n", interface, strerror(errno));
        close(sock);
        return 4;
    }
    memcpy(our_mac, ifr.ifr_hwaddr.sa_data, 6);

    uint32_t our_ip_be = 0;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", interface);
    if (ioctl(sock, SIOCGIFADDR, &ifr) == 0 && ifr.ifr_addr.sa_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
        our_ip_be = sin->sin_addr.s_addr;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ARP);
    sll.sll_ifindex = ifindex;
    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        fprintf(stderr, "ERROR_BIND: %s (%s)\n", interface, strerror(errno));
        close(sock);
        return 4;
    }

    size_t cap = 512;
    size_t count = 0;
    arp_target_t *targets = (arp_target_t *)calloc(cap, sizeof(arp_target_t));
    if (!targets) {
        close(sock);
        return 5;
    }

    char line[128];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *p = line;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        char *end = p + strlen(p);
        while (end > p && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) {
            *(--end) = '\0';
        }
        if (*p == '\0') continue;

        struct in_addr ina;
        if (inet_pton(AF_INET, p, &ina) != 1) continue;
        if (ina.s_addr == our_ip_be) continue;

        if (count >= 65536U) break;
        if (count == cap) {
            size_t new_cap = cap * 2U;
            if (new_cap > 65536U) new_cap = 65536U;
            arp_target_t *tmp = (arp_target_t *)realloc(targets, new_cap * sizeof(arp_target_t));
            if (!tmp) break;
            targets = tmp;
            cap = new_cap;
        }
        memset(&targets[count], 0, sizeof(arp_target_t));
        targets[count].ip_be = ina.s_addr;
        targets[count].ip_host = ntohl(ina.s_addr);
        count++;
    }

    if (count == 0) {
        printf("ARP_SCAN_DONE\n");
        fflush(stdout);
        free(targets);
        close(sock);
        return 0;
    }

    qsort(targets, count, sizeof(arp_target_t), cmp_arp_target);

    /* Remove duplicatas */
    size_t unique = 0;
    for (size_t i = 0; i < count; i++) {
        if (unique == 0 || targets[i].ip_host != targets[unique - 1].ip_host) {
            if (unique != i) {
                targets[unique] = targets[i];
            }
            unique++;
        }
    }
    count = unique;

    unsigned char frame[42];
    memset(frame, 0, sizeof(frame));
    memset(frame, 0xff, 6);               /* Ethernet DST: broadcast */
    memcpy(frame + 6, our_mac, 6);        /* Ethernet SRC */
    frame[12] = 0x08;
    frame[13] = 0x06;                     /* EtherType: ARP */
    frame[14] = 0x00;
    frame[15] = 0x01;                     /* HTYPE: Ethernet */
    frame[16] = 0x08;
    frame[17] = 0x00;                     /* PTYPE: IPv4 */
    frame[18] = 6;                        /* HLEN */
    frame[19] = 4;                        /* PLEN */
    frame[20] = 0x00;
    frame[21] = 0x01;                     /* OPCODE: ARP Request */
    memcpy(frame + 22, our_mac, 6);       /* SHA */
    memcpy(frame + 28, &our_ip_be, 4);    /* SPA */

    struct sockaddr_ll dst_sll;
    memset(&dst_sll, 0, sizeof(dst_sll));
    dst_sll.sll_family = AF_PACKET;
    dst_sll.sll_ifindex = ifindex;
    dst_sll.sll_halen = ETH_ALEN;
    memset(dst_sll.sll_addr, 0xff, ETH_ALEN);

    size_t replied_count = 0;
    int rounds = (count <= 1024U) ? 2 : 1;

    for (int r = 0; r < rounds && g_running && replied_count < count; r++) {
        for (size_t i = 0; i < count && g_running; i++) {
            if (targets[i].replied) continue;
            memcpy(frame + 38, &targets[i].ip_be, 4);
            clock_gettime(CLOCK_MONOTONIC, &targets[i].sent_ts);
            targets[i].sent = 1;
            (void)sendto(sock, frame, sizeof(frame), 0, (struct sockaddr *)&dst_sll, sizeof(dst_sll));
            if ((i & 15U) == 15U) {
                drain_arp_replies(sock, targets, count, &replied_count, 2);
            }
        }
        drain_arp_replies(sock, targets, count, &replied_count, r == 0 && rounds > 1 ? 120 : 20);
    }

    struct timespec wait_start;
    clock_gettime(CLOCK_MONOTONIC, &wait_start);
    while (g_running && replied_count < count) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        double elapsed = diff_ms_monotonic(&wait_start, &now);
        if (elapsed >= (double)timeout_ms) {
            break;
        }
        int rem = timeout_ms - (int)elapsed;
        if (rem > 50) rem = 50;
        if (rem < 5) rem = 5;
        drain_arp_replies(sock, targets, count, &replied_count, rem);
    }

    printf("ARP_SCAN_DONE\n");
    fflush(stdout);
    free(targets);
    close(sock);
    return 0;
}

int main(int argc, char *argv[]) {
    char *interface = NULL;
    int timeout_sec = 35;

    if (argc >= 2) {
        if (strcmp(argv[1], "--test-cap") == 0 || strcmp(argv[1], "-t") == 0) {
            int test_sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
            if (test_sock < 0) {
                fprintf(stderr, "ERROR_PERMISSION: %s\n", strerror(errno));
                return 1;
            }
            close(test_sock);
            printf("OK_CAP_NET_RAW\n");
            return 0;
        }
        if (strcmp(argv[1], "--cable-test") == 0 || strcmp(argv[1], "-c") == 0) {
            install_signal_handlers();
            return run_ethtool_cable_test(argc >= 3 ? argv[2] : "");
        }
        if (strcmp(argv[1], "--discover-cctv") == 0) {
            int d_timeout = (argc >= 4) ? atoi(argv[3]) : 3;
            install_signal_handlers();
            return run_cctv_l2_discovery(argc >= 3 ? argv[2] : "", d_timeout);
        }
        if (strcmp(argv[1], "--arp-scan") == 0) {
            int a_timeout_ms = (argc >= 4) ? atoi(argv[3]) : 900;
            install_signal_handlers();
            return run_active_arp_scan(argc >= 3 ? argv[2] : "", a_timeout_ms);
        }
        interface = argv[1];
    }
    if (argc >= 3) {
        timeout_sec = atoi(argv[2]);
        if (timeout_sec <= 0) timeout_sec = 30;
    }

    install_signal_handlers();

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        fprintf(stderr, "ERROR_PERMISSION: %s\n", strerror(errno));
        return 1;
    }

    if (interface && strlen(interface) > 0) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        strncpy(ifr.ifr_name, interface, sizeof(ifr.ifr_name) - 1);
        if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
            fprintf(stderr, "ERROR_INTERFACE: %s\n", strerror(errno));
            close(sock);
            return 3;
        }

        struct sockaddr_ll sll;
        memset(&sll, 0, sizeof(sll));
        sll.sll_family = AF_PACKET;
        sll.sll_ifindex = ifr.ifr_ifindex;
        sll.sll_protocol = htons(ETH_P_ALL);

        if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
            fprintf(stderr, "ERROR_BIND: %s\n", strerror(errno));
            close(sock);
            return 4;
        }
    }

    /* Timeout de recebimento de 1s para manter o loop responsivo a g_running */
    struct timeval tv;
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));

    fprintf(stderr, "SNIFFING_START: Interface=%s, Timeout=%ds\n", interface ? interface : "any", timeout_sec);

    struct timespec start_time;
    clock_gettime(CLOCK_MONOTONIC, &start_time);
    unsigned char buffer[4096];

    while (g_running) {
        if (elapsed_monotonic_sec(&start_time) >= timeout_sec) {
            fprintf(stderr, "TIMEOUT: No LLDP/CDP frames received within %d seconds\n", timeout_sec);
            close(sock);
            return 2;
        }

        ssize_t len = recvfrom(sock, buffer, sizeof(buffer), 0, NULL, NULL);
        if (len < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                continue;
            }
            fprintf(stderr, "ERROR_RECV: %s\n", strerror(errno));
            close(sock);
            return 5;
        }

        if (len < 14) continue; /* Cabecalho Ethernet minimo */

        uint16_t ethertype = (uint16_t)((buffer[12] << 8) | buffer[13]);
        ssize_t payload_offset = 14;

        /* Suporte a tag VLAN 802.1Q (0x8100) ou 802.1ad (0x88A8) */
        if ((ethertype == 0x8100 || ethertype == 0x88A8) && len >= 18) {
            ethertype = (uint16_t)((buffer[16] << 8) | buffer[17]);
            payload_offset = 18;
        }

        /* LLDP exige estritamente EtherType 0x88CC (evita capturar STP 01:80:C2:00:00:00 ou EAPOL 01:80:C2:00:00:03) */
        int is_lldp = (ethertype == 0x88CC);

        /* Cisco CDP: MAC destino 01:00:0C:CC:CC:CC e cabecalho LLC/SNAP AA AA 03 00 00 0C 20 00 (evita VTP/DTP/PAgP/UDLD) */
        int is_cdp_mac = (buffer[0] == 0x01 && buffer[1] == 0x00 && buffer[2] == 0x0c &&
                          buffer[3] == 0xcc && buffer[4] == 0xcc && buffer[5] == 0xcc);
        int is_cdp = 0;
        if (is_cdp_mac && len >= payload_offset + 8) {
            const unsigned char *llc = &buffer[payload_offset];
            if (llc[0] == 0xaa && llc[1] == 0xaa && llc[2] == 0x03 &&
                llc[3] == 0x00 && llc[4] == 0x00 && llc[5] == 0x0c &&
                llc[6] == 0x20 && llc[7] == 0x00) {
                is_cdp = 1;
            }
        }

        if (is_lldp || is_cdp) {
            printf("FRAME:");
            for (ssize_t i = 0; i < len; i++) {
                printf("%02x", buffer[i]);
            }
            printf("\n");
            fflush(stdout);

            close(sock);
            return 0;
        }
    }

    close(sock);
    return 2;
}
