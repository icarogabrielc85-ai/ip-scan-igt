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
