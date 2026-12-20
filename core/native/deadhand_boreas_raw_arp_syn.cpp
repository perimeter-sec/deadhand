//go:build ignore
// DEADHAND Boreas v2 Dual-Mode Hybrid L2 ARP/NDP & 65,535-Port Token-Bucket SYN/Poller Kernel
// SPDX-License-Identifier: MIT
// Compiled into libdeadhand_accel.so with -Werror -Wall -Wextra -D_FORTIFY_SOURCE=2 -fstack-protector-strong

#include "deadhand_poller_compat.hpp"
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <ifaddrs.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#endif

namespace {

bool has_non_empty_proxy_url(const char* proxy_url) {
    if (!proxy_url) return false;
    const char* p = proxy_url;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        ++p;
    }
    return *p != '\0';
}

#if defined(__linux__)
uint16_t compute_inet_checksum16(const uint8_t* buf, size_t len) {
    uint32_t sum = 0;
    size_t i = 0;
    while (i + 1 < len) {
        uint16_t w = (static_cast<uint16_t>(buf[i]) << 8) | static_cast<uint16_t>(buf[i + 1]);
        sum += w;
        i += 2;
    }
    if (i < len) {
        sum += static_cast<uint16_t>(buf[i]) << 8;
    }
    while ((sum >> 16) != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFU);
}
#endif

bool classify_boreas_v4_host_order(uint32_t h_ip, bool& is_loopback) {
    if ((h_ip & 0xFF000000U) == 0U || (h_ip & 0xFFFF0000U) == 0xA9FE0000U ||
        h_ip == 0x646464C8U || h_ip == 0xA83F8110U || h_ip == 0xC00000C0U ||
        (h_ip & 0xF0000000U) == 0xE0000000U || h_ip == 0xFFFFFFFFU) {
        return false;
    }
    is_loopback = ((h_ip & 0xFF000000U) == 0x7F000000U);
    return true;
}

bool check_boreas_teredo(const uint8_t* b, bool& is_loopback) {
    uint32_t srv4 = 0;
    uint32_t cli4 = 0;
    std::memcpy(&srv4, b + 4, sizeof(srv4));
    std::memcpy(&cli4, b + 12, sizeof(cli4));
    bool lb_srv = false;
    bool lb_cli = false;
    if (!classify_boreas_v4_host_order(ntohl(srv4), lb_srv)) return false;
    if (!classify_boreas_v4_host_order((~ntohl(cli4)) & 0xFFFFFFFFU, lb_cli)) return false;
    if (lb_srv || lb_cli) is_loopback = true;
    return true;
}

bool classify_boreas_v6_address(const struct in6_addr& a6, bool& is_loopback) {
    static const uint8_t kAwsImdsV6Prefix[4] = {0xfd, 0x00, 0x0e, 0xc2};
    static const uint8_t kDiscardPrefix[8] = {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    static const uint8_t kSiitPrefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0x00, 0x00};
    const uint8_t* b = a6.s6_addr;
    is_loopback = false;
    if (IN6_IS_ADDR_LINKLOCAL(&a6) || IN6_IS_ADDR_MULTICAST(&a6) || IN6_IS_ADDR_UNSPECIFIED(&a6)) {
        return false;
    }
    if (std::memcmp(b, kAwsImdsV6Prefix, 4) == 0 || std::memcmp(b, kDiscardPrefix, 8) == 0) {
        return false;
    }
    auto check_be4 = [&](const uint8_t* p4) -> bool {
        uint32_t net4 = 0;
        std::memcpy(&net4, p4, sizeof(net4));
        bool lb = false;
        if (!classify_boreas_v4_host_order(ntohl(net4), lb)) return false;
        if (lb) is_loopback = true;
        return true;
    };
    if (IN6_IS_ADDR_V4MAPPED(&a6) || IN6_IS_ADDR_V4COMPAT(&a6) || std::memcmp(b, kSiitPrefix, 12) == 0) {
        return check_be4(b + 12);
    }
    // RFC 6052 Well-Known NAT64 (64:ff9b::/96, /64, /56, /48, /40, /32) & RFC 8215 Local NAT64 (64:ff9b:1::/48)
    if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b) {
        const bool is_wk_or_l48 = (b[4] == 0x00 && (b[5] == 0x00 || b[5] == 0x01));
        if (is_wk_or_l48 && b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0) {
            return check_be4(b + 12);
        }
        if (is_wk_or_l48 && b[6] == 0 && b[7] == 0 && b[8] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 0) {
            const uint8_t v4_64[4] = {b[9], b[10], b[11], b[12]};
            return check_be4(v4_64);
        }
        if (is_wk_or_l48 && b[6] == 0 && b[8] == 0 && b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 0) {
            const uint8_t v4_56[4] = {b[7], b[9], b[10], b[11]};
            return check_be4(v4_56);
        }
        if (is_wk_or_l48 && b[8] == 0 && b[11] == 0 && b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 0) {
            const uint8_t v4_48[4] = {b[6], b[7], b[9], b[10]};
            return check_be4(v4_48);
        }
        if (b[4] == 0x00 && b[8] == 0 && b[10] == 0 && b[11] == 0 && b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 0) {
            const uint8_t v4_40[4] = {b[5], b[6], b[7], b[9]};
            return check_be4(v4_40);
        }
        if (b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 && b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 0) {
            return check_be4(b + 4);
        }
        return false;
    }
    if (b[0] == 0x20 && b[1] == 0x02) {
        return check_be4(b + 2);
    }
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) {
        if (!check_boreas_teredo(b, is_loopback)) return false;
        return true;
    }
    if ((b[8] & 0xFDU) == 0x00U && b[9] == 0x00U && b[10] == 0x5EU && b[11] == 0xFEU) {
        return check_be4(b + 12);
    }
    is_loopback = IN6_IS_ADDR_LOOPBACK(&a6);
    return true;
}

struct NeighborLookupItem {
    std::string ip_str;
    bool is_v6{false};
    bool is_loopback{false};
    struct in_addr addr4{};
    struct in6_addr addr6{};
    bool resolved{false};
    std::string mac_upper;
    std::string oui6;
    std::string method;
};

#if defined(__linux__)
std::string format_mac_upper_and_oui(const uint8_t mac[6], std::string& out_oui6) {
    static const char kHex[] = "0123456789ABCDEF";
    char mac_s[18];
    for (int i = 0; i < 6; ++i) {
        mac_s[i * 3] = kHex[(mac[i] >> 4) & 0x0F];
        mac_s[i * 3 + 1] = kHex[mac[i] & 0x0F];
        mac_s[i * 3 + 2] = (i < 5) ? ':' : '\0';
    }
    char oui_s[7];
    for (int i = 0; i < 3; ++i) {
        oui_s[i * 2] = kHex[(mac[i] >> 4) & 0x0F];
        oui_s[i * 2 + 1] = kHex[mac[i] & 0x0F];
    }
    oui_s[6] = '\0';
    out_oui6.assign(oui_s, 6);
    return std::string(mac_s, 17);
}

bool parse_hex_mac_str(const std::string& raw_mac, uint8_t out_mac[6]) {
    if (raw_mac.size() != 17) return false;
    auto hex_nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    bool any_nonzero = false;
    bool all_ff = true;
    for (int i = 0; i < 6; ++i) {
        if (i < 5 && raw_mac[static_cast<size_t>(i * 3 + 2)] != ':') return false;
        int hi = hex_nibble(raw_mac[static_cast<size_t>(i * 3)]);
        int lo = hex_nibble(raw_mac[static_cast<size_t>(i * 3 + 1)]);
        if (hi < 0 || lo < 0) return false;
        uint8_t bv = static_cast<uint8_t>((hi << 4) | lo);
        out_mac[i] = bv;
        if (bv != 0x00) any_nonzero = true;
        if (bv != 0xFF) all_ff = false;
    }
    return any_nonzero && !all_ff;
}
void read_linux_proc_arp_cache(std::vector<NeighborLookupItem>& items) {
    std::ifstream ifs("/proc/net/arp");
    if (!ifs.is_open()) return;
    std::string line;
    if (!std::getline(ifs, line)) return; // Skip header
    while (std::getline(ifs, line)) {
        std::istringstream iss(line);
        std::string ip_col, hw_type, flags_col, hw_addr;
        if (!(iss >> ip_col >> hw_type >> flags_col >> hw_addr)) continue;
        if (flags_col == "0x0" || flags_col == "0x00") continue;
        uint8_t mac_b[6] = {0};
        if (!parse_hex_mac_str(hw_addr, mac_b)) continue;
        struct in_addr row_a4{};
        if (inet_pton(AF_INET, ip_col.c_str(), &row_a4) != 1) continue;
        for (auto& it : items) {
            if (!it.resolved && !it.is_v6 && it.addr4.s_addr == row_a4.s_addr) {
                it.mac_upper = format_mac_upper_and_oui(mac_b, it.oui6);
                it.method = "proc_arp_cache";
                it.resolved = true;
            }
        }
    }
}

struct LocalIpv4IfInfo {
    std::string ifname;
    int ifindex{0};
    uint32_t addr_be{0};
    uint32_t mask_be{0};
    uint8_t mac[6]{0};
};

std::vector<LocalIpv4IfInfo> collect_local_ipv4_interfaces() {
    std::vector<LocalIpv4IfInfo> out;
    struct ifaddrs* ifa_head = nullptr;
    if (getifaddrs(&ifa_head) != 0 || !ifa_head) return out;
    int ctl_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (ctl_fd >= 0) {
        for (struct ifaddrs* cur = ifa_head; cur != nullptr; cur = cur->ifa_next) {
            if (!cur->ifa_addr || !cur->ifa_netmask || !cur->ifa_name) continue;
            if ((cur->ifa_flags & IFF_UP) == 0 || (cur->ifa_flags & IFF_LOOPBACK) != 0) continue;
            if (cur->ifa_addr->sa_family != AF_INET) continue;
            LocalIpv4IfInfo info{};
            info.ifname = cur->ifa_name;
            info.addr_be = reinterpret_cast<struct sockaddr_in*>(cur->ifa_addr)->sin_addr.s_addr;
            info.mask_be = reinterpret_cast<struct sockaddr_in*>(cur->ifa_netmask)->sin_addr.s_addr;
            struct ifreq ifr{};
            std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", cur->ifa_name);
            if (ioctl(ctl_fd, SIOCGIFINDEX, &ifr) != 0) continue;
            info.ifindex = ifr.ifr_ifindex;
            std::memset(&ifr, 0, sizeof(ifr));
            std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", cur->ifa_name);
            if (ioctl(ctl_fd, SIOCGIFHWADDR, &ifr) != 0) continue;
            std::memcpy(info.mac, ifr.ifr_hwaddr.sa_data, 6);
            bool nz = false;
            for (int k = 0; k < 6; ++k) {
                if (info.mac[k] != 0) nz = true;
            }
            if (nz && info.ifindex > 0) out.push_back(info);
        }
        close(ctl_fd);
    }
    freeifaddrs(ifa_head);
    return out;
}

void run_privileged_l2_arp_probe(std::vector<NeighborLookupItem>& items) {
    bool need_any = false;
    for (const auto& it : items) {
        if (!it.resolved && !it.is_v6 && !it.is_loopback) {
            need_any = true;
            break;
        }
    }
    if (!need_any) return;
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ARP));
    if (fd < 0) return;

    std::vector<LocalIpv4IfInfo> ifs = collect_local_ipv4_interfaces();
    if (ifs.empty()) {
        close(fd);
        return;
    }

    size_t sent_cnt = 0;
    for (const auto& it : items) {
        if (it.resolved || it.is_v6 || it.is_loopback) continue;
        for (const auto& lif : ifs) {
            if ((it.addr4.s_addr & lif.mask_be) != (lif.addr_be & lif.mask_be)) continue;
            uint8_t frame[42] = {0};
            std::memset(frame, 0xFF, 6);
            std::memcpy(frame + 6, lif.mac, 6);
            frame[12] = 0x08;
            frame[13] = 0x06; // ETH_P_ARP
            frame[14] = 0x00;
            frame[15] = 0x01; // Ethernet HTYPE=1
            frame[16] = 0x08;
            frame[17] = 0x00; // IPv4 PTYPE=0x0800
            frame[18] = 6;
            frame[19] = 4;
            frame[20] = 0x00;
            frame[21] = 0x01; // ARP Request (1)
            std::memcpy(frame + 22, lif.mac, 6);
            std::memcpy(frame + 28, &lif.addr_be, 4);
            std::memset(frame + 32, 0x00, 6);
            std::memcpy(frame + 38, &it.addr4.s_addr, 4);

            struct sockaddr_ll sll{};
            sll.sll_family = AF_PACKET;
            sll.sll_protocol = htons(ETH_P_ARP);
            sll.sll_ifindex = lif.ifindex;
            sll.sll_halen = 6;
            std::memset(sll.sll_addr, 0xFF, 6);
            if (sendto(fd, frame, sizeof(frame), 0, reinterpret_cast<struct sockaddr*>(&sll), sizeof(sll)) > 0) {
                sent_cnt++;
            }
            break;
        }
    }

    if (sent_cnt > 0) {
        int epfd = epoll_create1(EPOLL_CLOEXEC);
        if (epfd >= 0) {
            struct epoll_event ev{};
            ev.events = EPOLLIN;
            ev.data.u32 = 1U;
            if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
                auto t0 = std::chrono::steady_clock::now();
                while (true) {
                    auto el = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0
                    ).count();
                    if (el >= 120) break;
                    struct epoll_event rev{};
                    int n = epoll_wait(epfd, &rev, 1, 20);
                    if (n <= 0) continue;
                    while (true) {
                        uint8_t rbuf[128];
                        ssize_t r = recv(fd, rbuf, sizeof(rbuf), MSG_DONTWAIT);
                        if (r < 42) {
                            if (r <= 0) break;
                            continue;
                        }
                        if (rbuf[12] != 0x08 || rbuf[13] != 0x06) continue;
                        if (rbuf[20] != 0x00 || rbuf[21] != 0x02) continue; // ARP Reply (2)
                        uint32_t spa_be = 0;
                        std::memcpy(&spa_be, rbuf + 28, 4);
                        const uint8_t* sha = rbuf + 22;
                        bool nz = false;
                        for (int k = 0; k < 6; ++k) {
                            if (sha[k] != 0) nz = true;
                        }
                        if (!nz) continue;
                        for (auto& it : items) {
                            if (!it.resolved && !it.is_v6 && it.addr4.s_addr == spa_be) {
                                it.mac_upper = format_mac_upper_and_oui(sha, it.oui6);
                                it.method = "l2_arp_raw";
                                it.resolved = true;
                            }
                        }
                    }
                }
            }
            close(epfd);
        }
    }
    close(fd);
}

void run_privileged_ipv6_ndp_probe(std::vector<NeighborLookupItem>& items) {
    bool need_v6 = false;
    for (const auto& it : items) {
        if (!it.resolved && it.is_v6 && !it.is_loopback) {
            need_v6 = true;
            break;
        }
    }
    if (!need_v6) return;
    int fd = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMPV6);
    if (fd < 0) return;
    int hops = 255;
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof(hops));
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops));

    size_t sent_cnt = 0;
    for (const auto& it : items) {
        if (it.resolved || !it.is_v6 || it.is_loopback) continue;
        struct nd_neighbor_solicit ns{};
        ns.nd_ns_type = ND_NEIGHBOR_SOLICIT;
        ns.nd_ns_code = 0;
        ns.nd_ns_cksum = 0; // Kernel computes ICMPv6 checksum for IPPROTO_ICMPV6 raw sockets
        ns.nd_ns_reserved = 0;
        ns.nd_ns_target = it.addr6;
        struct sockaddr_in6 dst6{};
        dst6.sin6_family = AF_INET6;
        dst6.sin6_addr = it.addr6;
        if (sendto(fd, &ns, sizeof(ns), 0, reinterpret_cast<struct sockaddr*>(&dst6), sizeof(dst6)) > 0) {
            sent_cnt++;
        }
    }

    if (sent_cnt > 0) {
        int epfd = epoll_create1(EPOLL_CLOEXEC);
        if (epfd >= 0) {
            struct epoll_event ev{};
            ev.events = EPOLLIN;
            ev.data.u32 = 2U;
            if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
                auto t0 = std::chrono::steady_clock::now();
                while (true) {
                    auto el = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0
                    ).count();
                    if (el >= 120) break;
                    struct epoll_event rev{};
                    int n = epoll_wait(epfd, &rev, 1, 20);
                    if (n <= 0) continue;
                    while (true) {
                        uint8_t rbuf[256];
                        struct sockaddr_in6 src6{};
                        socklen_t slen = sizeof(src6);
                        ssize_t r = recvfrom(
                            fd, rbuf, sizeof(rbuf), MSG_DONTWAIT,
                            reinterpret_cast<struct sockaddr*>(&src6), &slen
                        );
                        if (r <= 0) break;
                        if (static_cast<size_t>(r) < sizeof(struct nd_neighbor_advert) + 8U) continue;
                        if (rbuf[0] != ND_NEIGHBOR_ADVERT) continue;
                        struct in6_addr tgt6{};
                        std::memcpy(&tgt6, rbuf + 8, 16);
                        size_t opt_off = sizeof(struct nd_neighbor_advert);
                        while (opt_off + 8 <= static_cast<size_t>(r)) {
                            uint8_t opt_type = rbuf[opt_off];
                            uint8_t opt_len8 = rbuf[opt_off + 1];
                            if (opt_len8 == 0) break;
                            size_t opt_bytes = static_cast<size_t>(opt_len8) * 8U;
                            if (opt_off + opt_bytes > static_cast<size_t>(r)) break;
                            if (opt_type == ND_OPT_TARGET_LINKADDR && opt_bytes >= 8) {
                                const uint8_t* mac_p = rbuf + opt_off + 2;
                                bool mac_nz = false;
                                bool mac_all_ff = true;
                                for (int mi = 0; mi < 6; ++mi) {
                                    if (mac_p[mi] != 0x00U) mac_nz = true;
                                    if (mac_p[mi] != 0xFFU) mac_all_ff = false;
                                }
                                if (mac_nz && !mac_all_ff) {
                                    for (auto& it : items) {
                                        if (!it.resolved && it.is_v6 &&
                                            (std::memcmp(&it.addr6, &tgt6, 16) == 0 ||
                                             std::memcmp(&it.addr6, &src6.sin6_addr, 16) == 0)) {
                                            it.mac_upper = format_mac_upper_and_oui(mac_p, it.oui6);
                                            it.method = "l2_ndp_raw";
                                            it.resolved = true;
                                        }
                                    }
                                }
                            }
                            opt_off += opt_bytes;
                        }
                    }
                }
            }
            close(epfd);
        }
    }
    close(fd);
}
#endif

class TokenBucketPacer {
public:
    explicit TokenBucketPacer(int max_pps) {
        int clamped = max_pps < 50 ? 50 : (max_pps > 25000 ? 25000 : max_pps);
        rate_per_sec_ = static_cast<double>(clamped);
        burst_cap_ = std::max(8.0, std::min(256.0, rate_per_sec_ * 0.05));
        tokens_ = burst_cap_;
        last_tp_ = std::chrono::steady_clock::now();
    }

    bool try_consume() {
        refill();
        if (tokens_ >= 1.0) {
            tokens_ -= 1.0;
            return true;
        }
        return false;
    }

    int next_wait_ms(int default_ms) {
        refill();
        if (tokens_ >= 1.0) return 0;
        double deficit = 1.0 - tokens_;
        int need_ms = static_cast<int>((deficit / rate_per_sec_) * 1000.0) + 1;
        return std::max(1, std::min(default_ms, need_ms));
    }

private:
    void refill() {
        auto now = std::chrono::steady_clock::now();
        double dt = std::chrono::duration<double>(now - last_tp_).count();
        if (dt > 0.0) {
            tokens_ = std::min(burst_cap_, tokens_ + dt * rate_per_sec_);
            last_tp_ = now;
        }
    }

    double rate_per_sec_{2500.0};
    double burst_cap_{64.0};
    double tokens_{64.0};
    std::chrono::steady_clock::time_point last_tp_;
};

struct PortScanTelemetry {
    int port{0};
    bool open{false};
    std::string mode;
    int64_t rtt_us{0};
    int ttl{0};
    int window{0};
    int mss{0};
    std::string tcp_opts;
};

#if defined(__linux__)
std::string parse_raw_tcp_options_sig(const uint8_t* opt_ptr, size_t opt_len, int& out_mss) {
    out_mss = 0;
    std::string sig;
    auto append_tok = [&](const std::string& t) {
        if (!sig.empty()) sig.push_back(',');
        sig += t;
    };
    size_t i = 0;
    while (i < opt_len) {
        uint8_t kind = opt_ptr[i];
        if (kind == 0) {
            append_tok("E");
            break;
        }
        if (kind == 1) {
            append_tok("N");
            i += 1;
            continue;
        }
        if (i + 1 >= opt_len) break;
        uint8_t olen = opt_ptr[i + 1];
        if (olen < 2 || i + olen > opt_len) break;
        if (kind == 2 && olen == 4) {
            uint16_t mss_v = (static_cast<uint16_t>(opt_ptr[i + 2]) << 8) | static_cast<uint16_t>(opt_ptr[i + 3]);
            out_mss = static_cast<int>(mss_v);
            append_tok("M" + std::to_string(out_mss));
        } else if (kind == 3 && olen == 3) {
            append_tok("W" + std::to_string(static_cast<int>(opt_ptr[i + 2])));
        } else if (kind == 4 && olen == 2) {
            append_tok("S");
        } else if (kind == 8 && olen == 10) {
            append_tok("T");
        } else {
            append_tok("O" + std::to_string(static_cast<int>(kind)));
        }
        i += olen;
    }
    return sig.empty() ? "NONE" : sig;
}

uint16_t compute_tcp_v4_checksum(
    uint32_t src_be,
    uint32_t dst_be,
    const uint8_t* tcp_seg,
    size_t tcp_len
) {
    std::vector<uint8_t> pseudo(12 + tcp_len, 0);
    std::memcpy(pseudo.data(), &src_be, 4);
    std::memcpy(pseudo.data() + 4, &dst_be, 4);
    pseudo[8] = 0;
    pseudo[9] = IPPROTO_TCP;
    uint16_t l_be = htons(static_cast<uint16_t>(tcp_len));
    std::memcpy(pseudo.data() + 10, &l_be, 2);
    std::memcpy(pseudo.data() + 12, tcp_seg, tcp_len);
    return compute_inet_checksum16(pseudo.data(), pseudo.size());
}

bool resolve_routed_src_ipv4(const struct in_addr& dst4, struct in_addr& out_src4, uint16_t& out_ephem_port, int& hold_udp_fd) {
    hold_udp_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (hold_udp_fd < 0) return false;
    struct sockaddr_in dsa{};
    dsa.sin_family = AF_INET;
    dsa.sin_port = htons(65534);
    dsa.sin_addr = dst4;
    if (connect(hold_udp_fd, reinterpret_cast<struct sockaddr*>(&dsa), sizeof(dsa)) != 0) {
        close(hold_udp_fd);
        hold_udp_fd = -1;
        return false;
    }
    struct sockaddr_in lsa{};
    socklen_t l_len = sizeof(lsa);
    if (getsockname(hold_udp_fd, reinterpret_cast<struct sockaddr*>(&lsa), &l_len) != 0 || lsa.sin_port == 0) {
        close(hold_udp_fd);
        hold_udp_fd = -1;
        return false;
    }
    out_src4 = lsa.sin_addr;
    out_ephem_port = ntohs(lsa.sin_port);
    return true;
}

bool try_raw_tcp_syn_v4_scan(
    const struct in_addr& dst4,
    const std::vector<int>& clean_ports,
    int eff_timeout_ms,
    int eff_pps,
    std::vector<PortScanTelemetry>& results
) {
    int raw_fd = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (raw_fd < 0) return false;

    struct in_addr src4{};
    uint16_t src_port = 0;
    int hold_udp_fd = -1;
    if (!resolve_routed_src_ipv4(dst4, src4, src_port, hold_udp_fd)) {
        close(raw_fd);
        return false;
    }

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        close(hold_udp_fd);
        close(raw_fd);
        return false;
    }
    struct epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.u32 = 1U;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, raw_fd, &ev) < 0) {
        close(epfd);
        close(hold_udp_fd);
        close(raw_fd);
        return false;
    }

    using SteadyClock = std::chrono::steady_clock;
    const uint32_t base_seq = (static_cast<uint32_t>(getpid() & 0xFFFF) << 16) ^ 0x53504354U;
    std::vector<int> port_to_idx(65536, -1);
    std::vector<SteadyClock::time_point> sent_tp(clean_ports.size());
    std::vector<bool> done_flag(clean_ports.size(), false);
    for (size_t i = 0; i < clean_ports.size(); ++i) {
        port_to_idx[static_cast<size_t>(clean_ports[i])] = static_cast<int>(i);
        results[i].port = clean_ports[i];
    }

    auto send_syn_or_rst = [&](uint16_t dport, uint32_t seq_num, uint8_t flags, bool with_syn_opts) -> bool {
        uint8_t seg[28] = {0};
        size_t seg_len = with_syn_opts ? 28U : 20U;
        uint16_t sp_be = htons(src_port);
        uint16_t dp_be = htons(dport);
        uint32_t sq_be = htonl(seq_num);
        std::memcpy(seg, &sp_be, 2);
        std::memcpy(seg + 2, &dp_be, 2);
        std::memcpy(seg + 4, &sq_be, 4);
        seg[12] = static_cast<uint8_t>((seg_len / 4U) << 4);
        seg[13] = flags;
        uint16_t win_be = htons(with_syn_opts ? 64240 : 0);
        std::memcpy(seg + 14, &win_be, 2);
        if (with_syn_opts) {
            // MSS 1460 (02 04 05 b4) + SACK Permitted (04 02) + NOP (01) + WScale 7 (03 03 07) => padded 8B options
            seg[20] = 2;
            seg[21] = 4;
            seg[22] = 0x05;
            seg[23] = 0xB4;
            seg[24] = 4;
            seg[25] = 2;
            seg[26] = 1;
            seg[27] = 1;
        }
        uint16_t csum = compute_tcp_v4_checksum(src4.s_addr, dst4.s_addr, seg, seg_len);
        seg[16] = static_cast<uint8_t>((csum >> 8) & 0xFFU);
        seg[17] = static_cast<uint8_t>(csum & 0xFFU);

        struct sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr = dst4;
        return sendto(raw_fd, seg, seg_len, 0, reinterpret_cast<struct sockaddr*>(&sin), sizeof(sin)) > 0;
    };

    TokenBucketPacer pacer(eff_pps);
    size_t next_send = 0;
    size_t pending_cnt = 0;
    auto last_send_tp = SteadyClock::now();

    while (next_send < clean_ports.size() || pending_cnt > 0) {
        while (next_send < clean_ports.size() && pending_cnt < 1024 && pacer.try_consume()) {
            int pt = clean_ports[next_send];
            uint32_t seq_i = base_seq + static_cast<uint32_t>(pt);
            sent_tp[next_send] = SteadyClock::now();
            last_send_tp = sent_tp[next_send];
            if (send_syn_or_rst(static_cast<uint16_t>(pt), seq_i, 0x02U, true)) {
                pending_cnt++;
            } else {
                done_flag[next_send] = true;
            }
            next_send++;
        }

        int wait_slice = (next_send < clean_ports.size() && pending_cnt < 1024) ? pacer.next_wait_ms(4) : 15;
        struct epoll_event rev{};
        int n = epoll_wait(epfd, &rev, 1, wait_slice);
        auto now_tp = SteadyClock::now();
        if (n > 0) {
            while (true) {
                uint8_t rbuf[256];
                ssize_t r = recv(raw_fd, rbuf, sizeof(rbuf), MSG_DONTWAIT);
                if (r <= 0) break;
                if (r < 40 || (rbuf[0] >> 4) != 4) continue;
                size_t ihl = static_cast<size_t>(rbuf[0] & 0x0FU) * 4U;
                if (ihl < 20 || static_cast<size_t>(r) < ihl + 20U) continue;
                uint32_t ip_src = 0;
                std::memcpy(&ip_src, rbuf + 12, 4);
                if (ip_src != dst4.s_addr) continue;
                int rx_ttl = static_cast<int>(rbuf[8]);

                const uint8_t* th = rbuf + ihl;
                uint16_t th_sport = (static_cast<uint16_t>(th[0]) << 8) | static_cast<uint16_t>(th[1]);
                uint16_t th_dport = (static_cast<uint16_t>(th[2]) << 8) | static_cast<uint16_t>(th[3]);
                if (th_dport != src_port) continue;
                int idx = port_to_idx[th_sport];
                if (idx < 0 || done_flag[static_cast<size_t>(idx)]) continue;

                size_t doff = static_cast<size_t>((th[12] >> 4) & 0x0FU) * 4U;
                if (doff < 20 || static_cast<size_t>(r) < ihl + doff) continue;
                uint8_t flags = th[13];
                uint32_t ack_num = (static_cast<uint32_t>(th[8]) << 24) |
                    (static_cast<uint32_t>(th[9]) << 16) |
                    (static_cast<uint32_t>(th[10]) << 8) |
                    static_cast<uint32_t>(th[11]);

                if ((flags & 0x12U) == 0x12U) { // SYN + ACK
                    uint32_t exp_ack = base_seq + static_cast<uint32_t>(th_sport) + 1U;
                    if (ack_num != exp_ack) continue;
                    uint16_t rx_win = (static_cast<uint16_t>(th[14]) << 8) | static_cast<uint16_t>(th[15]);
                    int rx_mss = 0;
                    std::string opt_sig = (doff > 20)
                        ? parse_raw_tcp_options_sig(th + 20, doff - 20, rx_mss)
                        : std::string("NONE");
                    auto rtt = std::chrono::duration_cast<std::chrono::microseconds>(
                        now_tp - sent_tp[static_cast<size_t>(idx)]
                    ).count();

                    PortScanTelemetry& rec = results[static_cast<size_t>(idx)];
                    rec.open = true;
                    rec.mode = "raw_syn";
                    rec.rtt_us = rtt > 0 ? rtt : 1;
                    rec.ttl = rx_ttl;
                    rec.window = static_cast<int>(rx_win);
                    rec.mss = rx_mss;
                    rec.tcp_opts = opt_sig;

                    done_flag[static_cast<size_t>(idx)] = true;
                    if (pending_cnt > 0) pending_cnt--;
                    // Explicit clean RST teardown
                    (void)send_syn_or_rst(th_sport, ack_num, 0x04U, false);
                } else if ((flags & 0x04U) != 0U) { // RST from closed port
                    done_flag[static_cast<size_t>(idx)] = true;
                    if (pending_cnt > 0) pending_cnt--;
                }
            }
        }

        if (next_send >= clean_ports.size()) {
            auto since_last = std::chrono::duration_cast<std::chrono::milliseconds>(now_tp - last_send_tp).count();
            if (since_last >= eff_timeout_ms) break;
        } else if (pending_cnt >= 1024) {
            for (size_t k = 0; k < next_send; ++k) {
                if (!done_flag[k]) {
                    auto el_k = std::chrono::duration_cast<std::chrono::milliseconds>(now_tp - sent_tp[k]).count();
                    if (el_k >= eff_timeout_ms) {
                        done_flag[k] = true;
                        if (pending_cnt > 0) pending_cnt--;
                    }
                }
            }
        }
    }

    close(epfd);
    close(hold_udp_fd);
    close(raw_fd);
    return true;
}

template <typename T, typename = void>
struct HasTcpiSndWnd : std::false_type {};

template <typename T>
struct HasTcpiSndWnd<T, std::void_t<decltype(std::declval<T>().tcpi_snd_wnd)>> : std::true_type {};

template <typename T>
uint32_t read_opt_tcpi_snd_wnd(const T& ti) {
    if constexpr (HasTcpiSndWnd<T>::value) {
        return static_cast<uint32_t>(ti.tcpi_snd_wnd);
    } else {
        (void)ti;
        return 0U;
    }
}
#endif

void extract_connected_socket_telemetry(int fd, bool is_v6, PortScanTelemetry& rec) {
    rec.ttl = 64;
    rec.window = 65535;
    rec.mss = 1460;
    rec.tcp_opts = "POLLER";
#if defined(__linux__)
    int ttl_v = 0;
    socklen_t tlen = sizeof(ttl_v);
    if (!is_v6 && getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl_v, &tlen) == 0 && ttl_v > 0) {
        rec.ttl = ttl_v;
    } else if (is_v6 && getsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl_v, &tlen) == 0 && ttl_v > 0) {
        rec.ttl = ttl_v;
    }
    int mss_v = 0;
    socklen_t mlen = sizeof(mss_v);
    if (getsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &mss_v, &mlen) == 0 && mss_v > 0) {
        rec.mss = mss_v;
    }
    struct tcp_info ti{};
    socklen_t tilen = sizeof(ti);
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &tilen) == 0) {
        if (ti.tcpi_snd_mss > 0) rec.mss = static_cast<int>(ti.tcpi_snd_mss);
        uint32_t snd_w = read_opt_tcpi_snd_wnd(ti);
        if (snd_w > 0U) rec.window = static_cast<int>(std::min<uint32_t>(snd_w, 65535U));
        std::string osig = "M" + std::to_string(rec.mss);
        if ((ti.tcpi_options & TCPI_OPT_SACK) != 0) osig += ",S";
        if ((ti.tcpi_options & TCPI_OPT_TIMESTAMPS) != 0) osig += ",T";
        if ((ti.tcpi_options & TCPI_OPT_WSCALE) != 0) {
            osig += ",W" + std::to_string(static_cast<int>(ti.tcpi_rcv_wscale));
        }
        rec.tcp_opts = osig;
    }
    struct linger lg{};
    lg.l_onoff = 1;
    lg.l_linger = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
#else
    (void)fd;
    (void)is_v6;
#endif
}

void run_poller_fallback_port_scan(
    bool is_v6,
    const struct in_addr& addr4,
    const struct in6_addr& addr6,
    const std::vector<int>& clean_ports,
    int eff_timeout_ms,
    int eff_pps,
    std::vector<PortScanTelemetry>& results
) {
    for (size_t i = 0; i < clean_ports.size(); ++i) {
        results[i].port = clean_ports[i];
    }
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) return;

    using SteadyClock = std::chrono::steady_clock;
    struct PollerSlot {
        int fd{-1};
        size_t idx{0};
        bool active{false};
        SteadyClock::time_point start_tp;
    };
    size_t win_sz = std::min<size_t>(256U, clean_ports.size());
    std::vector<PollerSlot> slots(win_sz);
    TokenBucketPacer pacer(eff_pps);
    size_t next_idx = 0;
    size_t active_cnt = 0;

    auto close_slot = [&](size_t s_idx) {
        PollerSlot& sl = slots[s_idx];
        if (!sl.active) return;
        epoll_ctl(epfd, EPOLL_CTL_DEL, sl.fd, nullptr);
        deadhand_close_socket(sl.fd);
        sl.fd = -1;
        sl.active = false;
        active_cnt--;
    };

    auto launch_slot = [&](size_t s_idx) -> bool {
        while (next_idx < clean_ports.size()) {
            if (!pacer.try_consume()) return false;
            size_t cur_i = next_idx++;
            int pt = clean_ports[cur_i];
            int dom = is_v6 ? AF_INET6 : AF_INET;
            int fd = deadhand_socket_nonblock(dom, SOCK_STREAM, 0);
            if (fd < 0) continue;
            auto now_tp = SteadyClock::now();
            int rc = -1;
            if (is_v6) {
                struct sockaddr_in6 sa6{};
                sa6.sin6_family = AF_INET6;
                sa6.sin6_port = htons(static_cast<uint16_t>(pt));
                sa6.sin6_addr = addr6;
                rc = connect(fd, reinterpret_cast<struct sockaddr*>(&sa6), sizeof(sa6));
            } else {
                struct sockaddr_in sa4{};
                sa4.sin_family = AF_INET;
                sa4.sin_port = htons(static_cast<uint16_t>(pt));
                sa4.sin_addr = addr4;
                rc = connect(fd, reinterpret_cast<struct sockaddr*>(&sa4), sizeof(sa4));
            }
            if (rc == 0) {
                PortScanTelemetry& rec = results[cur_i];
                rec.open = true;
                rec.mode = "poller_tcp";
                rec.rtt_us = 10;
                extract_connected_socket_telemetry(fd, is_v6, rec);
                deadhand_close_socket(fd);
                continue;
            }
            if (!deadhand_sock_in_progress()) {
                deadhand_close_socket(fd);
                continue;
            }
            struct epoll_event ev{};
            ev.events = EPOLLOUT | EPOLLERR | EPOLLHUP;
            ev.data.u32 = static_cast<uint32_t>(s_idx);
            if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
                deadhand_close_socket(fd);
                continue;
            }
            PollerSlot& sl = slots[s_idx];
            sl.fd = fd;
            sl.idx = cur_i;
            sl.active = true;
            sl.start_tp = now_tp;
            active_cnt++;
            return true;
        }
        return false;
    };

    for (size_t s = 0; s < slots.size() && next_idx < clean_ports.size(); ++s) {
        if (!launch_slot(s)) break;
    }

    std::vector<struct epoll_event> events(128);
    while (active_cnt > 0 || next_idx < clean_ports.size()) {
        for (size_t s = 0; s < slots.size() && next_idx < clean_ports.size(); ++s) {
            if (!slots[s].active) {
                if (!launch_slot(s)) break;
            }
        }
        int wait_ms = (next_idx < clean_ports.size() && active_cnt < slots.size()) ? pacer.next_wait_ms(10) : 15;
        int n = epoll_wait(epfd, events.data(), static_cast<int>(events.size()), wait_ms);
        if (n < 0 && deadhand_sock_errno() != EINTR) break;
        auto now_tp = SteadyClock::now();
        for (int i = 0; i < n; ++i) {
            size_t s_idx = static_cast<size_t>(events[static_cast<size_t>(i)].data.u32);
            if (s_idx >= slots.size() || !slots[s_idx].active) continue;
            PollerSlot& sl = slots[s_idx];
            int so_err = 0;
            if (deadhand_getsockopt_error(sl.fd, so_err) == 0 && so_err == 0) {
                auto rtt = std::chrono::duration_cast<std::chrono::microseconds>(now_tp - sl.start_tp).count();
                PortScanTelemetry& rec = results[sl.idx];
                rec.open = true;
                rec.mode = "poller_tcp";
                rec.rtt_us = rtt > 0 ? rtt : 1;
                extract_connected_socket_telemetry(sl.fd, is_v6, rec);
            }
            close_slot(s_idx);
        }
        for (size_t s = 0; s < slots.size(); ++s) {
            if (!slots[s].active) continue;
            auto el = std::chrono::duration_cast<std::chrono::milliseconds>(now_tp - slots[s].start_tp).count();
            if (el >= eff_timeout_ms) {
                close_slot(s);
            }
        }
    }
    for (size_t s = 0; s < slots.size(); ++s) {
        if (slots[s].active) close_slot(s);
    }
    deadhand_close_poller(epfd);
}

} // namespace

extern "C" {

int deadhand_cpp_boreas_raw_cap_status(const char* proxy_url) {
    if (has_non_empty_proxy_url(proxy_url)) {
        return 0; // Law 32: strictly 0 raw packet sockets when proxy_url is configured
    }
    int mask = 0;
#if defined(__linux__)
    int fd_tcp = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd_tcp >= 0) {
        mask |= 1;
        close(fd_tcp);
    }
    int fd_l2 = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ARP));
    if (fd_l2 >= 0) {
        mask |= 2;
        close(fd_l2);
    }
    int fd_ndp = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMPV6);
    if (fd_ndp >= 0) {
        mask |= 4;
        close(fd_ndp);
    }
#endif
    return mask;
}

int deadhand_cpp_boreas_arp_ndp_lookup(
    const char* ip_csv,
    const char* proxy_url,
    char* out_buf,
    size_t out_cap
) {
    if (!out_buf || out_cap == 0) return 0;
    out_buf[0] = '\0';
    if (!ip_csv || out_cap < 4) return 0;
    if (has_non_empty_proxy_url(proxy_url)) {
        return 0; // Law 32: never inspect local L2 ARP/NDP when traffic is proxy-routed
    }
    deadhand_init_net_once();

    std::vector<NeighborLookupItem> items;
    const char* p = ip_csv;
    while (*p != '\0' && items.size() < 1024) {
        while (*p == ',' || *p == '\n' || *p == '\r' || *p == ' ' || *p == '\t') ++p;
        if (*p == '\0') break;
        const char* q = p;
        while (*q != '\0' && *q != ',' && *q != '\n' && *q != '\r' && *q != ' ' && *q != '\t') ++q;
        std::string tok(p, static_cast<size_t>(q - p));
        p = q;
        if (!tok.empty() && tok.front() == '[' && tok.back() == ']' && tok.size() > 2) {
            tok = tok.substr(1, tok.size() - 2);
        }
        NeighborLookupItem item{};
        item.ip_str = tok;
        if (inet_pton(AF_INET, tok.c_str(), &item.addr4) == 1) {
            item.is_v6 = false;
            if (!classify_boreas_v4_host_order(ntohl(item.addr4.s_addr), item.is_loopback)) continue;
            items.push_back(item);
        } else if (inet_pton(AF_INET6, tok.c_str(), &item.addr6) == 1) {
            item.is_v6 = true;
            if (!classify_boreas_v6_address(item.addr6, item.is_loopback)) continue;
            items.push_back(item);
        }
    }
    if (items.empty()) return 0;

#if defined(__linux__)
    read_linux_proc_arp_cache(items);
    run_privileged_l2_arp_probe(items);
    run_privileged_ipv6_ndp_probe(items);
#endif

    std::string out_lines;
    int resolved_cnt = 0;
    for (const auto& it : items) {
        if (!it.resolved) continue;
        resolved_cnt++;
        out_lines += it.ip_str + "|" + it.mac_upper + "|" + it.oui6 + "|" + it.method + "\n";
    }
    if (out_lines.size() + 1 > out_cap) {
        return -2;
    }
    if (!out_lines.empty()) {
        std::memcpy(out_buf, out_lines.data(), out_lines.size());
    }
    out_buf[out_lines.size()] = '\0';
    return resolved_cnt;
}

int deadhand_cpp_boreas_hybrid_port_scan(
    const char* host_ip,
    const int* ports,
    size_t num_ports,
    int timeout_ms,
    int max_pps,
    const char* proxy_url,
    char* out_buf,
    size_t out_cap
) {
    if (!out_buf || out_cap == 0) return 0;
    out_buf[0] = '\0';
    if (!host_ip || !ports || num_ports == 0) return 0;
    if (has_non_empty_proxy_url(proxy_url)) {
        return -3; // Law 32: refuse direct raw/poller sockets when proxy_url is set
    }
    deadhand_init_net_once();

    std::string clean_ip(host_ip);
    while (!clean_ip.empty() && (clean_ip.front() == ' ' || clean_ip.front() == '[')) {
        clean_ip.erase(clean_ip.begin());
    }
    while (!clean_ip.empty() && (clean_ip.back() == ' ' || clean_ip.back() == ']')) {
        clean_ip.pop_back();
    }
    if (clean_ip.empty()) return 0;

    bool is_v6 = false;
    bool is_loopback = false;
    struct in_addr addr4{};
    struct in6_addr addr6{};
    if (inet_pton(AF_INET, clean_ip.c_str(), &addr4) == 1) {
        is_v6 = false;
        if (!classify_boreas_v4_host_order(ntohl(addr4.s_addr), is_loopback)) return 0;
    } else if (inet_pton(AF_INET6, clean_ip.c_str(), &addr6) == 1) {
        is_v6 = true;
        if (!classify_boreas_v6_address(addr6, is_loopback)) return 0;
    } else {
        return 0;
    }

    std::vector<bool> seen_port(65536, false);
    std::vector<int> clean_ports;
    size_t cap_n = std::min<size_t>(num_ports, 65535U);
    clean_ports.reserve(cap_n);
    for (size_t i = 0; i < num_ports && clean_ports.size() < 65535U; ++i) {
        int pt = ports[i];
        if (pt >= 1 && pt <= 65535 && !seen_port[static_cast<size_t>(pt)]) {
            seen_port[static_cast<size_t>(pt)] = true;
            clean_ports.push_back(pt);
        }
    }
    if (clean_ports.empty()) return 0;

    int eff_timeout = timeout_ms < 60 ? 60 : (timeout_ms > 5000 ? 5000 : timeout_ms);
    int eff_pps = max_pps <= 0 ? 2500 : (max_pps < 50 ? 50 : (max_pps > 25000 ? 25000 : max_pps));
    std::vector<PortScanTelemetry> results(clean_ports.size());

    bool ran_raw = false;
#if defined(__linux__)
    if (!is_v6 && !is_loopback) {
        ran_raw = try_raw_tcp_syn_v4_scan(addr4, clean_ports, eff_timeout, eff_pps, results);
    }
#endif
    if (!ran_raw) {
        run_poller_fallback_port_scan(is_v6, addr4, addr6, clean_ports, eff_timeout, eff_pps, results);
    }

    std::string out_lines;
    int open_cnt = 0;
    for (const auto& rec : results) {
        if (!rec.open) continue;
        open_cnt++;
        out_lines += std::to_string(rec.port) + "|" + rec.mode + "|" +
            std::to_string(rec.rtt_us) + "|" + std::to_string(rec.ttl) + "|" +
            std::to_string(rec.window) + "|" + std::to_string(rec.mss) + "|" +
            rec.tcp_opts + "\n";
    }
    if (out_lines.size() + 1 > out_cap) {
        return -2;
    }
    if (!out_lines.empty()) {
        std::memcpy(out_buf, out_lines.data(), out_lines.size());
    }
    out_buf[out_lines.size()] = '\0';
    return open_cnt;
}

} // extern "C"
