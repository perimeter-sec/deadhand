//go:build ignore
// DEADHAND Boreas-Class Multi-Probe Alive Discovery Kernel (C++17 Poller + Opportunistic ICMP)
// SPDX-License-Identifier: MIT
// Compiled into libdeadhand_accel.so with -Werror -Wall -Wextra -D_FORTIFY_SOURCE=2 -fstack-protector-strong

#include "deadhand_poller_compat.hpp"
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

struct BoreasTargetEntry {
    std::string raw_label;
    std::string ip_str;
    bool is_v6{false};
    bool is_loopback{false};
    int pinned_port{0};
    struct in_addr addr4{};
    struct in6_addr addr6{};
    bool alive{false};
    std::string method;
    int responsive_port{0};
    int64_t rtt_us{0};
};

uint16_t compute_rfc1071_checksum(const uint8_t* buf, size_t len) {
    uint32_t sum = 0;
    size_t i = 0;
    while (i + 1 < len) {
        uint16_t word = (static_cast<uint16_t>(buf[i]) << 8) | static_cast<uint16_t>(buf[i + 1]);
        sum += word;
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

bool classify_v4_host_order(uint32_t h_ip, bool& is_loopback) {
    if ((h_ip & 0xFF000000U) == 0U || (h_ip & 0xFFFF0000U) == 0xA9FE0000U ||
        h_ip == 0x646464C8U || h_ip == 0xA83F8110U || h_ip == 0xC00000C0U ||
        (h_ip & 0xF0000000U) == 0xE0000000U || h_ip == 0xFFFFFFFFU) {
        return false; // Block 0.0.0.0/8, IMDS 169.254/16, Alibaba 100.100.100.200, Azure 168.63.129.16, Oracle 192.0.0.192, multicast & broadcast
    }
    is_loopback = ((h_ip & 0xFF000000U) == 0x7F000000U);
    return true;
}

bool classify_v6_address(const struct in6_addr& a6, bool& is_loopback) {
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
        if (!classify_v4_host_order(ntohl(net4), lb)) return false;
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
    // RFC 3056 6to4 (2002::/16) -> IPv4 in bytes 2..5
    if (b[0] == 0x20 && b[1] == 0x02) {
        return check_be4(b + 2);
    }
    // RFC 4380 Teredo (2001:0000::/32) -> Server IPv4 in bytes 4..7, inverted Client IPv4 in bytes 12..15
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) {
        if (!check_be4(b + 4)) return false;
        uint32_t inv_net4 = 0;
        std::memcpy(&inv_net4, b + 12, sizeof(inv_net4));
        bool lb_cli = false;
        if (!classify_v4_host_order((~ntohl(inv_net4)) & 0xFFFFFFFFU, lb_cli)) return false;
        if (lb_cli) is_loopback = true;
        return true;
    }
    // RFC 5214 ISATAP
    if ((b[8] & 0xFDU) == 0x00U && b[9] == 0x00U && b[10] == 0x5EU && b[11] == 0xFEU) {
        return check_be4(b + 12);
    }
    is_loopback = IN6_IS_ADDR_LOOPBACK(&a6);
    return true;
}

bool parse_boreas_target_token(const std::string& tok, BoreasTargetEntry& out) {
    if (tok.empty() || tok.size() > 128) return false;
    out = BoreasTargetEntry{};
    out.raw_label = tok;
    std::string host_part = tok;
    int port_val = 0;

    if (tok.front() == '[') {
        size_t rb = tok.find(']');
        if (rb == std::string::npos || rb <= 1) return false;
        host_part = tok.substr(1, rb - 1);
        if (rb + 1 < tok.size()) {
            if (tok[rb + 1] != ':' || rb + 2 >= tok.size()) return false;
            for (size_t k = rb + 2; k < tok.size(); ++k) {
                if (tok[k] < '0' || tok[k] > '9') return false;
                port_val = port_val * 10 + (tok[k] - '0');
                if (port_val > 65535) return false;
            }
            if (port_val < 1) return false;
        }
    } else {
        size_t first_colon = tok.find(':');
        size_t last_colon = tok.rfind(':');
        if (first_colon != std::string::npos && first_colon == last_colon) {
            if (first_colon == 0 || first_colon + 1 >= tok.size()) return false;
            host_part = tok.substr(0, first_colon);
            for (size_t k = first_colon + 1; k < tok.size(); ++k) {
                if (tok[k] < '0' || tok[k] > '9') return false;
                port_val = port_val * 10 + (tok[k] - '0');
                if (port_val > 65535) return false;
            }
            if (port_val < 1) return false;
        }
    }

    out.ip_str = host_part;
    out.pinned_port = port_val;
    if (inet_pton(AF_INET, host_part.c_str(), &out.addr4) == 1) {
        out.is_v6 = false;
        return classify_v4_host_order(ntohl(out.addr4.s_addr), out.is_loopback);
    }
    if (inet_pton(AF_INET6, host_part.c_str(), &out.addr6) == 1) {
        out.is_v6 = true;
        return classify_v6_address(out.addr6, out.is_loopback);
    }
    return false;
}

void run_opportunistic_icmp_stage(std::vector<BoreasTargetEntry>& targets, int wait_ms) {
    bool any_eligible = false;
    for (const auto& t : targets) {
        if (!t.is_v6 && !t.is_loopback && t.pinned_port == 0) {
            any_eligible = true;
            break;
        }
    }
    if (!any_eligible) return;

    bool is_raw = true;
    int fd = deadhand_socket_nonblock(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (fd < 0) {
        is_raw = false;
        fd = deadhand_socket_nonblock(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    }
    if (fd < 0) return;

    using SteadyClock = std::chrono::steady_clock;
#if defined(_WIN32)
    const uint16_t ident = static_cast<uint16_t>(_getpid() & 0xFFFF);
#else
    const uint16_t ident = static_cast<uint16_t>(getpid() & 0xFFFF);
#endif
    auto t0 = SteadyClock::now();
    size_t sent_cnt = 0;

    for (size_t idx = 0; idx < targets.size(); ++idx) {
        const auto& t = targets[idx];
        if (t.is_v6 || t.is_loopback || t.pinned_port > 0) continue;
        uint8_t pkt[16] = {0};
        pkt[0] = 8; // ICMP Echo Request
        pkt[1] = 0;
        pkt[4] = static_cast<uint8_t>((ident >> 8) & 0xFFU);
        pkt[5] = static_cast<uint8_t>(ident & 0xFFU);
        uint16_t seq = static_cast<uint16_t>((idx + 1) & 0xFFFFU);
        pkt[6] = static_cast<uint8_t>((seq >> 8) & 0xFFU);
        pkt[7] = static_cast<uint8_t>(seq & 0xFFU);
        std::memcpy(pkt + 8, "DEADHAND1", 8);
        uint16_t csum = compute_rfc1071_checksum(pkt, sizeof(pkt));
        pkt[2] = static_cast<uint8_t>((csum >> 8) & 0xFFU);
        pkt[3] = static_cast<uint8_t>(csum & 0xFFU);

        struct sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_addr = t.addr4;
        ssize_t sr = sendto(fd, reinterpret_cast<const char*>(pkt), sizeof(pkt), 0, reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst));
        if (sr > 0) sent_cnt++;
    }

    if (sent_cnt == 0) {
        deadhand_close_socket(fd);
        return;
    }

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        deadhand_close_socket(fd);
        return;
    }
    struct epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.u32 = 0U;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
        deadhand_close_poller(epfd);
        deadhand_close_socket(fd);
        return;
    }

    int cap_ms = wait_ms < 40 ? 40 : (wait_ms > 200 ? 200 : wait_ms);
    while (true) {
        auto now_tp = SteadyClock::now();
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now_tp - t0).count();
        if (elapsed >= cap_ms) break;
        struct epoll_event rev{};
        int n = epoll_wait(epfd, &rev, 1, 15);
        if (n < 0) {
            if (deadhand_sock_errno() == EINTR) continue;
            break;
        }
        if (n == 0) continue;
        while (true) {
            uint8_t rbuf[256];
            struct sockaddr_in src{};
            socklen_t slen = sizeof(src);
            ssize_t r = recvfrom(fd, reinterpret_cast<char*>(rbuf), sizeof(rbuf), MSG_DONTWAIT, reinterpret_cast<struct sockaddr*>(&src), &slen);
            if (r < 0 && deadhand_sock_errno() == EINTR) continue;
            if (r <= 0) break;
            size_t icmp_off = 0;
            if (is_raw) {
                if (r < 20 || (rbuf[0] >> 4) != 4) continue;
                size_t ihl = static_cast<size_t>(rbuf[0] & 0x0FU) * 4U;
                if (ihl < 20) continue;
                icmp_off = ihl;
            }
            if (static_cast<size_t>(r) < icmp_off + 16) continue;
            if (rbuf[icmp_off] != 0 || rbuf[icmp_off + 1] != 0) continue; // ICMP Echo Reply type=0, code=0
            if (is_raw) {
                uint16_t rx_id = (static_cast<uint16_t>(rbuf[icmp_off + 4]) << 8) | static_cast<uint16_t>(rbuf[icmp_off + 5]);
                if (rx_id != ident) continue;
            }
            if (std::memcmp(rbuf + icmp_off + 8, "DEADHAND1", 8) != 0) continue;
            auto rtt = std::chrono::duration_cast<std::chrono::microseconds>(SteadyClock::now() - t0).count();
            for (auto& t : targets) {
                if (!t.is_v6 && !t.alive && t.addr4.s_addr == src.sin_addr.s_addr) {
                    t.alive = true;
                    t.method = is_raw ? "icmp_raw" : "icmp_dgram";
                    t.responsive_port = 0;
                    t.rtt_us = rtt > 0 ? rtt : 1;
                }
            }
        }
    }
    deadhand_close_poller(epfd);
    deadhand_close_socket(fd);
}

} // namespace

extern "C" {

int deadhand_cpp_boreas_alive_probe(
    const char* ip_csv,
    const int* tcp_ports,
    size_t num_ports,
    int timeout_ms,
    int max_concurrency,
    char* out_buf,
    size_t out_cap
) {
    if (!out_buf || out_cap == 0) return 0;
    out_buf[0] = '\0';
    if (!ip_csv) return 0;

    int eff_timeout = timeout_ms < 50 ? 50 : (timeout_ms > 5000 ? 5000 : timeout_ms);
    int win_cap = max_concurrency < 8 ? 8 : (max_concurrency > 512 ? 512 : max_concurrency);

    std::vector<BoreasTargetEntry> targets;
    const char* p = ip_csv;
    while (*p != '\0' && targets.size() < 4096) {
        while (*p == ',' || *p == '\n' || *p == '\r' || *p == ' ' || *p == '\t') ++p;
        if (*p == '\0') break;
        const char* q = p;
        while (*q != '\0' && *q != ',' && *q != '\n' && *q != '\r' && *q != ' ' && *q != '\t') ++q;
        std::string tok(p, static_cast<size_t>(q - p));
        BoreasTargetEntry ent;
        if (parse_boreas_target_token(tok, ent)) {
            targets.push_back(ent);
        }
        p = q;
    }
    if (targets.empty()) return 0;

    std::vector<int> default_ports = {443, 80, 22, 445, 3389, 5985, 8443};
    std::vector<int> clean_ports;
    if (tcp_ports && num_ports > 0) {
        for (size_t i = 0; i < num_ports && clean_ports.size() < 128; ++i) {
            if (tcp_ports[i] >= 1 && tcp_ports[i] <= 65535) {
                clean_ports.push_back(tcp_ports[i]);
            }
        }
    }
    if (clean_ports.empty()) {
        clean_ports = default_ports;
    }

    run_opportunistic_icmp_stage(targets, eff_timeout / 2);

    struct ProbeTask {
        size_t target_idx;
        int port;
    };
    std::vector<ProbeTask> tasks;
    for (size_t ti = 0; ti < targets.size(); ++ti) {
        if (targets[ti].pinned_port > 0) {
            tasks.push_back({ti, targets[ti].pinned_port});
        } else {
            for (int pt : clean_ports) {
                tasks.push_back({ti, pt});
            }
        }
    }

    int epfd = !tasks.empty() ? epoll_create1(EPOLL_CLOEXEC) : -1;
    if (epfd >= 0) {
        using SteadyClock = std::chrono::steady_clock;
        struct EpollSlot {
            int fd{-1};
            size_t target_idx{0};
            int port{0};
            bool active{false};
            SteadyClock::time_point start_tp;
        };
        std::vector<EpollSlot> slots(static_cast<size_t>(win_cap));
        size_t next_idx = 0;
        size_t active_cnt = 0;

        auto close_slot = [&](size_t s_idx) {
            EpollSlot& sl = slots[s_idx];
            if (!sl.active) return;
            epoll_ctl(epfd, EPOLL_CTL_DEL, sl.fd, nullptr);
            deadhand_close_socket(sl.fd);
            sl.fd = -1;
            sl.active = false;
            active_cnt--;
        };

        auto launch_slot = [&](size_t s_idx, SteadyClock::time_point now_tp) -> bool {
            while (next_idx < tasks.size()) {
                ProbeTask tk = tasks[next_idx++];
                BoreasTargetEntry& tgt = targets[tk.target_idx];
                if (tgt.alive && tgt.method == "tcp_open") continue;

                int dom = tgt.is_v6 ? AF_INET6 : AF_INET;
                int fd = deadhand_socket_nonblock(dom, SOCK_STREAM, 0);
                if (fd < 0) continue;
                int rc = -1;
                if (tgt.is_v6) {
                    struct sockaddr_in6 sa6{};
                    sa6.sin6_family = AF_INET6;
                    sa6.sin6_port = htons(static_cast<uint16_t>(tk.port));
                    sa6.sin6_addr = tgt.addr6;
                    rc = connect(fd, reinterpret_cast<struct sockaddr*>(&sa6), sizeof(sa6));
                } else {
                    struct sockaddr_in sa4{};
                    sa4.sin_family = AF_INET;
                    sa4.sin_port = htons(static_cast<uint16_t>(tk.port));
                    sa4.sin_addr = tgt.addr4;
                    rc = connect(fd, reinterpret_cast<struct sockaddr*>(&sa4), sizeof(sa4));
                }
                if (rc == 0) {
                    deadhand_close_socket(fd);
                    tgt.alive = true;
                    tgt.method = "tcp_open";
                    tgt.responsive_port = tk.port;
                    if (tgt.rtt_us <= 0) tgt.rtt_us = 10;
                    continue;
                }
                int c_err = deadhand_sock_errno();
                if (c_err == ECONNREFUSED && !tgt.is_loopback && tgt.pinned_port == 0) {
                    deadhand_close_socket(fd);
                    if (!tgt.alive) {
                        tgt.alive = true;
                        tgt.method = "tcp_rst";
                        tgt.responsive_port = 0;
                        tgt.rtt_us = 15;
                    }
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
                EpollSlot& sl = slots[s_idx];
                sl.fd = fd;
                sl.target_idx = tk.target_idx;
                sl.port = tk.port;
                sl.active = true;
                sl.start_tp = now_tp;
                active_cnt++;
                return true;
            }
            return false;
        };

        auto t_start = SteadyClock::now();
        for (size_t s = 0; s < slots.size() && next_idx < tasks.size(); ++s) {
            launch_slot(s, t_start);
        }

        std::vector<struct epoll_event> events(128);
        while (active_cnt > 0) {
            int n = epoll_wait(epfd, events.data(), static_cast<int>(events.size()), 15);
            if (n < 0) {
                if (deadhand_sock_errno() == EINTR) continue;
                break;
            }
            auto now_tp = SteadyClock::now();
            for (int i = 0; i < n; ++i) {
                size_t s_idx = static_cast<size_t>(events[static_cast<size_t>(i)].data.u32);
                if (s_idx >= slots.size() || !slots[s_idx].active) continue;
                EpollSlot& sl = slots[s_idx];
                int so_err = 0;
                int g_rc = deadhand_getsockopt_error(sl.fd, so_err);
                auto rtt = std::chrono::duration_cast<std::chrono::microseconds>(now_tp - sl.start_tp).count();
                BoreasTargetEntry& tgt = targets[sl.target_idx];
                if (g_rc == 0 && so_err == 0) {
                    tgt.alive = true;
                    tgt.method = "tcp_open";
                    tgt.responsive_port = sl.port;
                    tgt.rtt_us = rtt > 0 ? rtt : 1;
                } else if (g_rc == 0 && so_err == ECONNREFUSED && !tgt.is_loopback && tgt.pinned_port == 0) {
                    if (!tgt.alive) {
                        tgt.alive = true;
                        tgt.method = "tcp_rst";
                        tgt.responsive_port = 0;
                        tgt.rtt_us = rtt > 0 ? rtt : 1;
                    }
                }
                close_slot(s_idx);
                launch_slot(s_idx, now_tp);
            }
            for (size_t s = 0; s < slots.size(); ++s) {
                if (!slots[s].active) continue;
                BoreasTargetEntry& tgt = targets[slots[s].target_idx];
                auto el_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now_tp - slots[s].start_tp).count();
                if ((tgt.alive && tgt.method == "tcp_open") || el_ms >= eff_timeout) {
                    close_slot(s);
                    launch_slot(s, now_tp);
                }
            }
        }
        for (size_t s = 0; s < slots.size(); ++s) {
            if (slots[s].active) {
                close_slot(s);
            }
        }
        deadhand_close_poller(epfd);
    }

    std::string out_lines;
    int alive_cnt = 0;
    for (const auto& t : targets) {
        if (!t.alive) continue;
        alive_cnt++;
        std::string ln = t.raw_label + "|" + t.method + "|" +
            std::to_string(t.responsive_port) + "|" + std::to_string(t.rtt_us) + "\n";
        if (out_lines.size() + ln.size() < out_cap) {
            out_lines += ln;
        }
    }
    size_t copy_n = out_lines.size() < (out_cap - 1) ? out_lines.size() : (out_cap - 1);
    if (copy_n > 0) {
        std::memcpy(out_buf, out_lines.data(), copy_n);
    }
    out_buf[copy_n] = '\0';
    return alive_cnt;
}

int deadhand_cpp_boreas_alive_probe_ex(
    const char* ip_csv,
    const int* tcp_ports,
    size_t num_ports,
    int timeout_ms,
    int max_concurrency,
    const char* proxy_url,
    char* out_buf,
    size_t out_cap
) {
    if (!out_buf || out_cap == 0) return 0;
    out_buf[0] = '\0';
    if (proxy_url) {
        const char* p = proxy_url;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (*p != '\0') {
            return -3; // Law 32: refuse direct raw/poller sockets when proxy_url is set
        }
    }
    return deadhand_cpp_boreas_alive_probe(
        ip_csv, tcp_ports, num_ports, timeout_ms, max_concurrency, out_buf, out_cap
    );
}

} // extern "C"
