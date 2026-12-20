//go:build ignore
// DEADHAND Native C++17 Accelerator Engine (Portable Poller + OpenSSL HMAC + Fast Hashing)
// SPDX-License-Identifier: MIT
// Compiled with: g++ -O3 -std=c++17 -shared -fPIC deadhand_accel.cpp -o libdeadhand_accel.so -lssl -lcrypto

#include "deadhand_poller_compat.hpp"
#include <array>
#include <chrono>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <string>
#include <vector>

extern "C" {

uint32_t deadhand_mmh3_32(const uint8_t* data, size_t len, uint32_t seed) {
    if (!data) len = 0;
    const uint32_t c1 = 0xcc9e2d51U;
    const uint32_t c2 = 0x1b873593U;
    uint32_t h1 = seed;
    const size_t nblocks = len / 4;
    for (size_t i = 0; i < nblocks; ++i) {
        uint32_t k1;
        std::memcpy(&k1, data + i * 4, sizeof(uint32_t));
        k1 *= c1;
        k1 = (k1 << 15) | (k1 >> 17);
        k1 *= c2;
        h1 ^= k1;
        h1 = (h1 << 13) | (h1 >> 19);
        h1 = h1 * 5 + 0xe6546b64U;
    }
    const uint8_t* tail = data ? (data + nblocks * 4) : nullptr;
    uint32_t k1 = 0;
    switch (len & 3) {
        case 3: k1 ^= static_cast<uint32_t>(tail[2]) << 16; [[fallthrough]];
        case 2: k1 ^= static_cast<uint32_t>(tail[1]) << 8;  [[fallthrough]];
        case 1:
            k1 ^= static_cast<uint32_t>(tail[0]);
            k1 *= c1;
            k1 = (k1 << 15) | (k1 >> 17);
            k1 *= c2;
            h1 ^= k1;
    }
    h1 ^= static_cast<uint32_t>(len);
    h1 ^= h1 >> 16;
    h1 *= 0x85ebca6bU;
    h1 ^= h1 >> 13;
    h1 *= 0xc2b2ae35U;
    h1 ^= h1 >> 16;
    return h1;
}

double deadhand_shannon_entropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    uint32_t freq[256] = {0};
    for (size_t i = 0; i < len; ++i) {
        freq[data[i]]++;
    }
    double ent = 0.0;
    const double inv_len = 1.0 / static_cast<double>(len);
    for (int i = 0; i < 256; ++i) {
        if (freq[i] > 0) {
            double p = static_cast<double>(freq[i]) * inv_len;
            ent -= p * std::log2(p);
        }
    }
    return ent;
}

uint64_t deadhand_simhash64(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0ULL;
    uint64_t ones_cnt[64] = {0};
    uint64_t total_tokens = 0ULL;
    uint64_t batch[7];
    size_t batch_n = 0;
    uint64_t rolling = 14695981039346656037ULL;
    size_t tok_len = 0;

    auto csa64 = [](uint64_t u, uint64_t v, uint64_t w, uint64_t& carry, uint64_t& sum) {
        uint64_t t = u ^ v;
        sum = t ^ w;
        carry = (u & v) | (t & w);
    };
    auto flush_batch7 = [&]() {
        uint64_t c1, s1, c2, s2, c3, ones, fours, twos;
        csa64(batch[0], batch[1], batch[2], c1, s1);
        csa64(batch[3], batch[4], batch[5], c2, s2);
        csa64(s1, s2, batch[6], c3, ones);
        csa64(c1, c2, c3, fours, twos);
        for (int b = 0; b < 64; ++b) {
            ones_cnt[b] += (((fours >> b) & 1ULL) << 2) + (((twos >> b) & 1ULL) << 1) + ((ones >> b) & 1ULL);
        }
        batch_n = 0;
    };
    auto push_token = [&](uint64_t h) {
        total_tokens++;
        batch[batch_n++] = h;
        if (batch_n == 7) {
            flush_batch7();
        }
    };

    for (size_t i = 0; i < len; ++i) {
        uint8_t c = data[i];
        bool is_alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '<' || c == '/';
        if (is_alnum) {
            if (c >= 'A' && c <= 'Z') c += 32;
            rolling ^= static_cast<uint64_t>(c);
            rolling *= 1099511628211ULL;
            tok_len++;
        } else {
            if (tok_len >= 2) {
                push_token(rolling);
            }
            rolling = 14695981039346656037ULL;
            tok_len = 0;
        }
    }
    if (tok_len >= 2) {
        push_token(rolling);
    }
    for (size_t r = 0; r < batch_n; ++r) {
        uint64_t hr = batch[r];
        for (int b = 0; b < 64; ++b) {
            ones_cnt[b] += (hr >> b) & 1ULL;
        }
    }
    uint64_t out = 0ULL;
    for (int b = 0; b < 64; ++b) {
        if (ones_cnt[b] * 2ULL > total_tokens) out |= (1ULL << b);
    }
    return out;
}

int deadhand_jwt_verify_wordlist_bin(
    const uint8_t* signing_input,
    size_t signing_len,
    const uint8_t* target_sig,
    size_t sig_len,
    int alg_bits,
    const uint8_t* wordlist_buf,
    size_t wordlist_len,
    char* matched_out,
    size_t matched_cap
) {
    if (matched_out && matched_cap > 0) {
        matched_out[0] = '\0';
    }
    if (!signing_input || signing_len == 0 || !target_sig || sig_len == 0 || !wordlist_buf || wordlist_len == 0 || !matched_out || matched_cap < 2) {
        return 0;
    }
    const EVP_MD* md = nullptr;
    if (alg_bits == 256) md = EVP_sha256();
    else if (alg_bits == 384) md = EVP_sha384();
    else if (alg_bits == 512) md = EVP_sha512();
    else return 0;

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    size_t pos = 0;
    while (pos < wordlist_len) {
        size_t end = pos;
        while (end < wordlist_len && wordlist_buf[end] != 0) ++end;
        size_t wlen = end - pos;
        if (wlen > 0 && wlen <= static_cast<size_t>(INT_MAX)) {
            digest_len = 0;
            const unsigned char* rc_h = HMAC(
                md, wordlist_buf + pos, static_cast<int>(wlen),
                signing_input, signing_len, digest, &digest_len
            );
            if (rc_h != nullptr && digest_len == sig_len && CRYPTO_memcmp(digest, target_sig, sig_len) == 0) {
                OPENSSL_cleanse(digest, sizeof(digest));
                if (wlen + 1 > matched_cap) {
                    matched_out[0] = '\0';
                    return -2;
                }
                std::memcpy(matched_out, wordlist_buf + pos, wlen);
                matched_out[wlen] = '\0';
                return 1;
            }
        }
        if (end >= wordlist_len) break;
        pos = end + 1;
    }
    OPENSSL_cleanse(digest, sizeof(digest));
    return 0;
}

int deadhand_jwt_verify_wordlist(
    const uint8_t* signing_input,
    size_t signing_len,
    const uint8_t* target_sig,
    size_t sig_len,
    int alg_bits,
    const char* wordlist_nl,
    char* matched_out,
    size_t matched_cap
) {
    if (matched_out && matched_cap > 0) {
        matched_out[0] = '\0';
    }
    if (!signing_input || signing_len == 0 || !target_sig || sig_len == 0 || !wordlist_nl || !matched_out || matched_cap < 2) return 0;
    const EVP_MD* md = nullptr;
    if (alg_bits == 256) md = EVP_sha256();
    else if (alg_bits == 384) md = EVP_sha384();
    else if (alg_bits == 512) md = EVP_sha512();
    else return 0;

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    const char* p = wordlist_nl;
    while (*p) {
        const char* nl = std::strchr(p, '\n');
        size_t wlen = nl ? static_cast<size_t>(nl - p) : std::strlen(p);
        if (wlen > 0 && p[wlen - 1] == '\r') wlen--;
        if (wlen > 0 && wlen <= static_cast<size_t>(INT_MAX)) {
            digest_len = 0;
            const unsigned char* rc_h = HMAC(md, p, static_cast<int>(wlen), signing_input, signing_len, digest, &digest_len);
            if (rc_h != nullptr && digest_len == sig_len && CRYPTO_memcmp(digest, target_sig, sig_len) == 0) {
                OPENSSL_cleanse(digest, sizeof(digest));
                if (wlen + 1 > matched_cap) {
                    matched_out[0] = '\0';
                    return -2;
                }
                std::memcpy(matched_out, p, wlen);
                matched_out[wlen] = '\0';
                return 1;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    OPENSSL_cleanse(digest, sizeof(digest));
    return 0;
}

static bool is_prohibited_v4_host_order(uint32_t h_ip) {
    return ((h_ip & 0xFF000000U) == 0U) ||
           ((h_ip & 0xFFFF0000U) == 0xA9FE0000U) ||
           (h_ip == 0x646464C8U) ||
           (h_ip == 0xA83F8110U) ||
           (h_ip == 0xC00000C0U) ||
           ((h_ip & 0xF0000000U) == 0xE0000000U) ||
           (h_ip == 0xFFFFFFFFU);
}

static bool is_prohibited_embedded_v6(const struct in6_addr& addr6) {
    static const uint8_t kAwsImdsPrefix[4] = {0xfd, 0x00, 0x0e, 0xc2};
    static const uint8_t kDiscardPrefix[8] = {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    static const uint8_t kSiitPrefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0x00, 0x00};
    const uint8_t* b = addr6.s6_addr;
    if (std::memcmp(b, kAwsImdsPrefix, 4) == 0 || std::memcmp(b, kDiscardPrefix, 8) == 0) {
        return true;
    }
    auto check_be4 = [](const uint8_t* p4) -> bool {
        uint32_t net4 = 0;
        std::memcpy(&net4, p4, sizeof(net4));
        return is_prohibited_v4_host_order(ntohl(net4));
    };
    if (IN6_IS_ADDR_V4MAPPED(&addr6) || IN6_IS_ADDR_V4COMPAT(&addr6) || std::memcmp(b, kSiitPrefix, 12) == 0) {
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
        // Reserved or non-RFC-6052/8215 64:ff9b::/32 suffix layout (within IETF 0000::/8) fails closed.
        return true;
    }
    // RFC 3056 6to4 (2002::/16) -> IPv4 in bytes 2..5
    if (b[0] == 0x20 && b[1] == 0x02) {
        if (check_be4(b + 2)) return true;
    }
    // RFC 4380 Teredo (2001:0000::/32) -> Server IPv4 in bytes 4..7, inverted Client IPv4 in bytes 12..15
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) {
        if (check_be4(b + 4)) return true;
        uint32_t inv_net4 = 0;
        std::memcpy(&inv_net4, b + 12, sizeof(inv_net4));
        if (is_prohibited_v4_host_order((~ntohl(inv_net4)) & 0xFFFFFFFFU)) return true;
    }
    // RFC 5214 ISATAP (interface identifier ::0000:5efe:w.x.y.z or ::0200:5efe:w.x.y.z)
    if ((b[8] & 0xFDU) == 0x00U && b[9] == 0x00U && b[10] == 0x5EU && b[11] == 0xFEU) {
        if (check_be4(b + 12)) return true;
    }
    return false;
}

static bool parse_probe_ip_checked(
    const char* raw,
    size_t len,
    bool& is_v6,
    struct in_addr& addr4,
    struct in6_addr& addr6,
    std::string* clean_out = nullptr
) {
    if (!raw || len == 0 || len >= 96) return false;
    const char* s = raw;
    size_t n = len;
    if (n >= 2 && s[0] == '[' && s[n - 1] == ']') {
        s++;
        n -= 2;
    }
    if (n == 0 || n >= 64) return false;
    std::string ip_s(s, n);
    if (inet_pton(AF_INET, ip_s.c_str(), &addr4) == 1) {
        if (is_prohibited_v4_host_order(ntohl(addr4.s_addr))) return false;
        is_v6 = false;
        if (clean_out) *clean_out = ip_s;
        return true;
    }
    if (inet_pton(AF_INET6, ip_s.c_str(), &addr6) == 1) {
        if (IN6_IS_ADDR_LINKLOCAL(&addr6) || IN6_IS_ADDR_MULTICAST(&addr6) || IN6_IS_ADDR_UNSPECIFIED(&addr6)) {
            return false;
        }
        if (is_prohibited_embedded_v6(addr6)) {
            return false;
        }
        is_v6 = true;
        if (clean_out) *clean_out = ip_s;
        return true;
    }
    return false;
}

int deadhand_epoll_tcp_probe(
    const char* ip_str,
    const int* ports,
    size_t num_ports,
    int timeout_ms,
    char* out_buf,
    size_t out_cap
) {
    if (!ip_str || !ports || num_ports == 0 || !out_buf || out_cap < 32) return 0;
    out_buf[0] = '\0';
    if (timeout_ms < 40) timeout_ms = 40;
    if (timeout_ms > 15000) timeout_ms = 15000;
    struct in_addr addr4{};
    struct in6_addr addr6{};
    bool is_v6 = false;
    if (!parse_probe_ip_checked(ip_str, std::strlen(ip_str), is_v6, addr4, addr6)) {
        return 0;
    }

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) return 0;

    using SteadyClock = std::chrono::steady_clock;
    auto t_start = SteadyClock::now();
    struct Slot {
        int fd;
        int port;
        bool connected;
        bool done;
        SteadyClock::time_point conn_tp;
        std::string hex_banner;
    };
    std::vector<Slot> slots;
    slots.reserve(num_ports < 512 ? num_ports : 512);

    for (size_t i = 0; i < num_ports && slots.size() < 512; ++i) {
        if (ports[i] < 1 || ports[i] > 65535) continue;
        int domain = is_v6 ? AF_INET6 : AF_INET;
        int fd = deadhand_socket_nonblock(domain, SOCK_STREAM, 0);
        if (fd < 0) continue;
        int rc = -1;
        if (is_v6) {
            struct sockaddr_in6 sa6{};
            sa6.sin6_family = AF_INET6;
            sa6.sin6_port = htons(static_cast<uint16_t>(ports[i]));
            sa6.sin6_addr = addr6;
            rc = connect(fd, reinterpret_cast<struct sockaddr*>(&sa6), sizeof(sa6));
        } else {
            struct sockaddr_in sa{};
            sa.sin_family = AF_INET;
            sa.sin_port = htons(static_cast<uint16_t>(ports[i]));
            sa.sin_addr = addr4;
            rc = connect(fd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa));
        }
        if (rc < 0 && !deadhand_sock_in_progress()) {
            deadhand_close_socket(fd);
            continue;
        }
        int idx = static_cast<int>(slots.size());
        struct epoll_event ev{};
        ev.events = ((rc == 0) ? 0U : EPOLLOUT) | EPOLLIN | EPOLLET;
        ev.data.u32 = static_cast<uint32_t>(idx);
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
            deadhand_close_socket(fd);
            continue;
        }
        slots.push_back({fd, ports[i], rc == 0, false, t_start, ""});
    }

    std::vector<struct epoll_event> events(64);
    size_t remaining = slots.size();
    const int banner_grace_ms = timeout_ms < 120 ? timeout_ms : 110;
    auto mark_tcp_done = [&](Slot& s) {
        if (!s.done) {
            s.done = true;
            epoll_ctl(epfd, EPOLL_CTL_DEL, s.fd, nullptr);
            remaining--;
        }
    };

    while (remaining > 0) {
        auto now_tp = SteadyClock::now();
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now_tp - t_start).count();
        if (elapsed >= static_cast<int64_t>(timeout_ms)) break;
        int left_ms = timeout_ms - static_cast<int>(elapsed);
        int wait_slice = left_ms > 35 ? 35 : left_ms;
        int n = epoll_wait(epfd, events.data(), static_cast<int>(events.size()), wait_slice);
        if (n < 0) {
            if (deadhand_sock_errno() == EINTR) continue;
            break;
        }
        auto post_tp = SteadyClock::now();
        for (int i = 0; i < n; ++i) {
            size_t ui = static_cast<size_t>(i);
            if (events[ui].data.u32 >= slots.size()) continue;
            Slot& s = slots[events[ui].data.u32];
            if (s.done) continue;
            uint32_t ev = events[ui].events;
            if (ev & (EPOLLERR | EPOLLHUP)) {
                int err = 0;
                deadhand_getsockopt_error(s.fd, err);
                if (err != 0 || (!s.connected && !(ev & EPOLLOUT))) {
                    mark_tcp_done(s); continue;
                }
            }
            if (!s.connected && (ev & EPOLLOUT)) {
                int err = 0;
                if (deadhand_getsockopt_error(s.fd, err) == 0 && err == 0) {
                    s.connected = true;
                    s.conn_tp = post_tp;
                    struct epoll_event mod_ev{};
                    mod_ev.events = EPOLLIN | EPOLLET;
                    mod_ev.data.u32 = events[ui].data.u32;
                    (void)epoll_ctl(epfd, EPOLL_CTL_MOD, s.fd, &mod_ev);
                } else {
                    mark_tcp_done(s); continue;
                }
            }
            if (s.connected && (ev & (EPOLLIN | EPOLLHUP))) {
                uint8_t buf[256];
                static const char* hx = "0123456789abcdef";
                while (s.hex_banner.size() < 256) {
                    ssize_t r = recv(s.fd, reinterpret_cast<char*>(buf), sizeof(buf), MSG_DONTWAIT);
                    if (r > 0) {
                        for (ssize_t k = 0; k < r && s.hex_banner.size() < 256; ++k) {
                            s.hex_banner.push_back(hx[(buf[k] >> 4) & 0xF]);
                            s.hex_banner.push_back(hx[buf[k] & 0xF]);
                        }
                    } else if (r == 0) {
                        mark_tcp_done(s);
                        break;
                    } else if (deadhand_sock_errno() == EINTR) {
                        continue;
                    } else {
                        break;
                    }
                }
                if (!s.done && !s.hex_banner.empty()) {
                    mark_tcp_done(s);
                }
            }
        }
        for (auto& s : slots) {
            if (!s.done && s.connected) {
                auto c_ms = std::chrono::duration_cast<std::chrono::milliseconds>(post_tp - s.conn_tp).count();
                if (c_ms >= banner_grace_ms) {
                    mark_tcp_done(s);
                }
            }
        }
    }

    std::string res;
    int open_cnt = 0;
    for (auto& s : slots) {
        if (s.connected && s.hex_banner.empty()) {
            uint8_t buf[128];
            ssize_t r = recv(s.fd, reinterpret_cast<char*>(buf), sizeof(buf), MSG_DONTWAIT);
            if (r > 0) {
                static const char* hx = "0123456789abcdef";
                for (ssize_t k = 0; k < r; ++k) {
                    s.hex_banner.push_back(hx[(buf[k] >> 4) & 0xF]);
                    s.hex_banner.push_back(hx[buf[k] & 0xF]);
                }
            }
        }
        deadhand_close_socket(s.fd);
        if (s.connected) {
            open_cnt++;
            std::string line = std::to_string(s.port) + ":" + s.hex_banner + "\n";
            if (res.size() + line.size() < out_cap) {
                res += line;
            }
        }
    }
    deadhand_close_poller(epfd);
    size_t cn = res.size() < (out_cap - 1) ? res.size() : (out_cap - 1);
    std::memcpy(out_buf, res.data(), cn);
    out_buf[cn] = '\0';
    return open_cnt;
}

struct MultiHostSpec {
    std::string ip_str;
    struct in_addr addr4{};
    struct in6_addr addr6{};
    bool is_v6{false};
    int canary_hits{0};
    int total_connected{0};
    bool syn_proxy{false};
};

struct MultiProbeResult {
    size_t host_idx;
    int port;
    bool is_canary;
    std::string hex_banner;
};

int deadhand_epoll_multi_host_probe(
    const char* ips_nl,
    const int* ports,
    size_t num_ports,
    int timeout_ms,
    int max_concurrency,
    char* out_buf,
    size_t out_cap
) {
    if (!ips_nl || !ports || num_ports == 0 || !out_buf || out_cap < 32) return 0;
    out_buf[0] = '\0';
    if (timeout_ms < 40) timeout_ms = 40;
    if (timeout_ms > 15000) timeout_ms = 15000;
    int win_cap = (max_concurrency >= 16 && max_concurrency <= 512) ? max_concurrency : 256;

    std::vector<MultiHostSpec> hosts;
    const char* p = ips_nl;
    while (*p && hosts.size() < 1024) {
        const char* nl = std::strchr(p, '\n');
        size_t len = nl ? static_cast<size_t>(nl - p) : std::strlen(p);
        const char* s = p;
        while (len > 0 && (*s == ' ' || *s == '\t')) { s++; len--; }
        while (len > 0 && (s[len - 1] == '\r' || s[len - 1] == ' ' || s[len - 1] == '\t')) len--;
        if (len > 0 && len < 96) {
            MultiHostSpec hs{};
            if (parse_probe_ip_checked(s, len, hs.is_v6, hs.addr4, hs.addr6, &hs.ip_str)) {
                hosts.push_back(hs);
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (hosts.empty()) return 0;

    static const int CANARY_A = 54329;
    static const int CANARY_B = 61983;
    bool caller_has_a = false;
    bool caller_has_b = false;
    std::vector<int> clean_ports;
    clean_ports.reserve(num_ports + 2);
    for (size_t i = 0; i < num_ports && clean_ports.size() < 1024; ++i) {
        int pt = ports[i];
        if (pt < 1 || pt > 65535) continue;
        if (pt == CANARY_A) caller_has_a = true;
        if (pt == CANARY_B) caller_has_b = true;
        clean_ports.push_back(pt);
    }
    if (clean_ports.empty()) return 0;

    struct TaskItem {
        size_t host_idx;
        int port;
        bool is_canary;
    };
    std::vector<TaskItem> tasks;
    tasks.reserve(hosts.size() * (clean_ports.size() + 2));
    for (size_t h = 0; h < hosts.size(); ++h) {
        if (!caller_has_a) tasks.push_back({h, CANARY_A, true});
        if (!caller_has_b) tasks.push_back({h, CANARY_B, true});
        for (int pt : clean_ports) {
            tasks.push_back({h, pt, false});
        }
    }

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) return 0;

    using SteadyClock = std::chrono::steady_clock;
    struct ActiveSlot {
        int fd{-1};
        size_t host_idx{0};
        int port{0};
        bool is_canary{false};
        bool connected{false};
        bool active{false};
        SteadyClock::time_point start_tp;
        SteadyClock::time_point conn_tp;
        std::string hex_banner;
    };
    std::vector<ActiveSlot> slots(static_cast<size_t>(win_cap));
    std::vector<MultiProbeResult> raw_hits;
    size_t next_task = 0;
    size_t active_cnt = 0;
    const int banner_grace_ms = timeout_ms < 110 ? timeout_ms : 90;

    auto launch_into_slot = [&](size_t s_idx, SteadyClock::time_point now_tp) -> bool {
        while (next_task < tasks.size()) {
            TaskItem tk = tasks[next_task++];
            MultiHostSpec& hs = hosts[tk.host_idx];
            int domain = hs.is_v6 ? AF_INET6 : AF_INET;
            int fd = deadhand_socket_nonblock(domain, SOCK_STREAM, 0);
            if (fd < 0) continue;
            int rc = -1;
            if (hs.is_v6) {
                struct sockaddr_in6 sa6{};
                sa6.sin6_family = AF_INET6;
                sa6.sin6_port = htons(static_cast<uint16_t>(tk.port));
                sa6.sin6_addr = hs.addr6;
                rc = connect(fd, reinterpret_cast<struct sockaddr*>(&sa6), sizeof(sa6));
            } else {
                struct sockaddr_in sa{};
                sa.sin_family = AF_INET;
                sa.sin_port = htons(static_cast<uint16_t>(tk.port));
                sa.sin_addr = hs.addr4;
                rc = connect(fd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa));
            }
            if (rc < 0 && !deadhand_sock_in_progress()) {
                deadhand_close_socket(fd);
                continue;
            }
            struct epoll_event ev{};
            ev.events = ((rc == 0) ? 0U : EPOLLOUT) | EPOLLIN | EPOLLET;
            ev.data.u32 = static_cast<uint32_t>(s_idx);
            if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
                deadhand_close_socket(fd);
                continue;
            }
            ActiveSlot& sl = slots[s_idx];
            sl.fd = fd;
            sl.host_idx = tk.host_idx;
            sl.port = tk.port;
            sl.is_canary = tk.is_canary;
            sl.connected = (rc == 0);
            sl.active = true;
            sl.start_tp = now_tp;
            sl.conn_tp = now_tp;
            sl.hex_banner.clear();
            active_cnt++;
            return true;
        }
        return false;
    };

    auto finish_slot = [&](size_t s_idx) {
        ActiveSlot& sl = slots[s_idx];
        if (!sl.active) return;
        if (sl.connected && sl.hex_banner.empty()) {
            uint8_t buf[128];
            ssize_t r = recv(sl.fd, reinterpret_cast<char*>(buf), sizeof(buf), MSG_DONTWAIT);
            if (r > 0) {
                static const char* hx = "0123456789abcdef";
                for (ssize_t k = 0; k < r && sl.hex_banner.size() < 256; ++k) {
                    sl.hex_banner.push_back(hx[(buf[k] >> 4) & 0xF]);
                    sl.hex_banner.push_back(hx[buf[k] & 0xF]);
                }
            }
        }
        epoll_ctl(epfd, EPOLL_CTL_DEL, sl.fd, nullptr);
        deadhand_close_socket(sl.fd);
        sl.fd = -1;
        sl.active = false;
        active_cnt--;
        if (sl.connected) {
            MultiHostSpec& hs = hosts[sl.host_idx];
            if (sl.is_canary) {
                if (sl.hex_banner.empty()) hs.canary_hits++;
                if (hs.canary_hits >= 2) hs.syn_proxy = true;
            } else {
                hs.total_connected++;
                raw_hits.push_back({sl.host_idx, sl.port, false, sl.hex_banner});
            }
        }
    };

    auto t0 = SteadyClock::now();
    for (int i = 0; i < win_cap && next_task < tasks.size(); ++i) {
        launch_into_slot(static_cast<size_t>(i), t0);
    }

    std::vector<struct epoll_event> events(128);
    while (active_cnt > 0) {
        int n = epoll_wait(epfd, events.data(), static_cast<int>(events.size()), 25);
        if (n < 0) {
            if (deadhand_sock_errno() == EINTR) continue;
            break;
        }
        auto post_tp = SteadyClock::now();
        for (int i = 0; i < n; ++i) {
            size_t ui = static_cast<size_t>(i);
            size_t s_idx = static_cast<size_t>(events[ui].data.u32);
            if (s_idx >= slots.size()) continue;
            ActiveSlot& sl = slots[s_idx];
            if (!sl.active) continue;
            uint32_t ev = events[ui].events;
            if (ev & (EPOLLERR | EPOLLHUP)) {
                int err = 0;
                deadhand_getsockopt_error(sl.fd, err);
                if (err != 0 || (!sl.connected && !(ev & EPOLLOUT))) {
                    finish_slot(s_idx);
                    launch_into_slot(s_idx, post_tp);
                    continue;
                }
            }
            if (!sl.connected && (ev & EPOLLOUT)) {
                int err = 0;
                if (deadhand_getsockopt_error(sl.fd, err) == 0 && err == 0) {
                    sl.connected = true;
                    sl.conn_tp = post_tp;
                    struct epoll_event mod_ev{};
                    mod_ev.events = EPOLLIN | EPOLLET;
                    mod_ev.data.u32 = static_cast<uint32_t>(s_idx);
                    (void)epoll_ctl(epfd, EPOLL_CTL_MOD, sl.fd, &mod_ev);
                } else {
                    finish_slot(s_idx);
                    launch_into_slot(s_idx, post_tp);
                    continue;
                }
            }
            if (sl.connected && (ev & (EPOLLIN | EPOLLHUP))) {
                uint8_t buf[256];
                static const char* hx = "0123456789abcdef";
                bool got_eof = false;
                while (sl.hex_banner.size() < 256) {
                    ssize_t r = recv(sl.fd, reinterpret_cast<char*>(buf), sizeof(buf), MSG_DONTWAIT);
                    if (r > 0) {
                        for (ssize_t k = 0; k < r && sl.hex_banner.size() < 256; ++k) {
                            sl.hex_banner.push_back(hx[(buf[k] >> 4) & 0xF]);
                            sl.hex_banner.push_back(hx[buf[k] & 0xF]);
                        }
                    } else if (r == 0) {
                        got_eof = true;
                        break;
                    } else if (deadhand_sock_errno() == EINTR) {
                        continue;
                    } else {
                        break;
                    }
                }
                if (got_eof || !sl.hex_banner.empty()) {
                    finish_slot(s_idx);
                    launch_into_slot(s_idx, post_tp);
                }
            }
        }
        for (size_t s_idx = 0; s_idx < slots.size(); ++s_idx) {
            ActiveSlot& sl = slots[s_idx];
            if (!sl.active) continue;
            if (sl.connected) {
                auto c_ms = std::chrono::duration_cast<std::chrono::milliseconds>(post_tp - sl.conn_tp).count();
                if (c_ms >= banner_grace_ms) {
                    finish_slot(s_idx);
                    launch_into_slot(s_idx, post_tp);
                }
            } else {
                auto el_ms = std::chrono::duration_cast<std::chrono::milliseconds>(post_tp - sl.start_tp).count();
                if (el_ms >= timeout_ms) {
                    finish_slot(s_idx);
                    launch_into_slot(s_idx, post_tp);
                }
            }
        }
    }
    for (size_t s_idx = 0; s_idx < slots.size(); ++s_idx) {
        if (slots[s_idx].active) {
            finish_slot(s_idx);
        }
    }
    deadhand_close_poller(epfd);

    std::string res;
    int open_cnt = 0;
    for (const auto& hit : raw_hits) {
        const MultiHostSpec& hs = hosts[hit.host_idx];
        if (hs.syn_proxy && hit.hex_banner.empty()) {
            continue;
        }
        open_cnt++;
        std::string line = hs.ip_str + ":" + std::to_string(hit.port) + ":" + hit.hex_banner + "\n";
        if (res.size() + line.size() < out_cap) {
            res += line;
        }
    }
    size_t cn = res.size() < (out_cap - 1) ? res.size() : (out_cap - 1);
    std::memcpy(out_buf, res.data(), cn);
    out_buf[cn] = '\0';
    return open_cnt;
}

static size_t build_udp_probe_payload(int port, uint8_t* dst) {
    if (port == 53 || port == 5353) {
        static const uint8_t dns_q[] = {
            0x53, 0x50, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, 'v', 'e', 'r', 's', 'i', 'o', 'n', 0x04, 'b', 'i', 'n', 'd', 0x00,
            0x00, 0x10, 0x00, 0x03
        };
        std::memcpy(dst, dns_q, sizeof(dns_q));
        return sizeof(dns_q);
    }
    if (port == 123) {
        std::memset(dst, 0, 48);
        dst[0] = 0x1b;
        return 48;
    }
    if (port == 137) {
        static const uint8_t nb_q[] = {
            0x80, 0xf0, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20,
            'C', 'K', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
            'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
            0x00, 0x00, 0x21, 0x00, 0x01
        };
        std::memcpy(dst, nb_q, sizeof(nb_q));
        return sizeof(nb_q);
    }
    if (port == 161) {
        static const uint8_t snmp_q[] = {
            0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
            0xa0, 0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
            0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00,
            0x05, 0x00
        };
        std::memcpy(dst, snmp_q, sizeof(snmp_q));
        return sizeof(snmp_q);
    }
    if (port == 500) {
        static const uint8_t ike_q[] = {
            0x53, 0x50, 0x45, 0x43, 0x54, 0x52, 0x45, 0x31,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x20, 0x22, 0x08, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x1c
        };
        std::memcpy(dst, ike_q, sizeof(ike_q));
        return sizeof(ike_q);
    }
    if (port == 623) {
        static const uint8_t ipmi_q[] = {
            0x06, 0x00, 0xff, 0x06, 0x00, 0x00, 0x11, 0xbe,
            0x80, 0x00, 0x00, 0x00
        };
        std::memcpy(dst, ipmi_q, sizeof(ipmi_q));
        return sizeof(ipmi_q);
    }
    if (port == 1900) {
        static const char ssdp_q[] =
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
        std::memcpy(dst, ssdp_q, sizeof(ssdp_q) - 1);
        return sizeof(ssdp_q) - 1;
    }
    if (port == 11211) {
        static const uint8_t mc_q[] = {
            0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            'v', 'e', 'r', 's', 'i', 'o', 'n', '\r', '\n'
        };
        std::memcpy(dst, mc_q, sizeof(mc_q));
        return sizeof(mc_q);
    }
    static const uint8_t def_q[] = {'P', 'I', 'N', 'G'};
    std::memcpy(dst, def_q, sizeof(def_q));
    return sizeof(def_q);
}

int deadhand_udp_service_probe(
    const char* ip_str,
    const int* ports,
    size_t num_ports,
    int timeout_ms,
    char* out_buf,
    size_t out_cap
) {
    if (!ip_str || !ports || num_ports == 0 || !out_buf || out_cap < 32) return 0;
    out_buf[0] = '\0';
    if (timeout_ms < 40) timeout_ms = 40;
    if (timeout_ms > 5000) timeout_ms = 5000;

    struct in_addr addr4{};
    struct in6_addr addr6{};
    bool is_v6 = false;
    if (!parse_probe_ip_checked(ip_str, std::strlen(ip_str), is_v6, addr4, addr6)) {
        return 0;
    }

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) return 0;

    struct UdpSlot {
        int fd;
        int port;
        bool done;
        std::string hex_resp;
    };
    std::vector<UdpSlot> slots;
    slots.reserve(num_ports < 64 ? num_ports : 64);

    for (size_t i = 0; i < num_ports && slots.size() < 64; ++i) {
        int pt = ports[i];
        if (pt < 1 || pt > 65535) continue;
        int domain = is_v6 ? AF_INET6 : AF_INET;
        int fd = deadhand_socket_nonblock(domain, SOCK_DGRAM, 0);
        if (fd < 0) continue;
        int rc = -1;
        if (is_v6) {
            struct sockaddr_in6 sa6{};
            sa6.sin6_family = AF_INET6;
            sa6.sin6_port = htons(static_cast<uint16_t>(pt));
            sa6.sin6_addr = addr6;
            rc = connect(fd, reinterpret_cast<struct sockaddr*>(&sa6), sizeof(sa6));
        } else {
            struct sockaddr_in sa{};
            sa.sin_family = AF_INET;
            sa.sin_port = htons(static_cast<uint16_t>(pt));
            sa.sin_addr = addr4;
            rc = connect(fd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa));
        }
        if (rc < 0) {
            deadhand_close_socket(fd);
            continue;
        }
        uint8_t pkt[128];
        size_t pkt_len = build_udp_probe_payload(pt, pkt);
        ssize_t s_rc = send(fd, reinterpret_cast<const char*>(pkt), pkt_len, MSG_DONTWAIT);
        if (s_rc < 0 && !deadhand_sock_would_block()) {
            deadhand_close_socket(fd);
            continue;
        }
        uint32_t idx = static_cast<uint32_t>(slots.size());
        struct epoll_event ev{};
        ev.events = EPOLLIN | EPOLLERR | EPOLLET;
        ev.data.u32 = idx;
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
            deadhand_close_socket(fd);
            continue;
        }
        slots.push_back({fd, pt, false, ""});
    }

    using SteadyClock = std::chrono::steady_clock;
    auto t_start = SteadyClock::now();
    size_t remaining = slots.size();
    std::vector<struct epoll_event> events(32);

    while (remaining > 0) {
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - t_start).count();
        if (elapsed >= static_cast<int64_t>(timeout_ms)) break;
        int left_ms = timeout_ms - static_cast<int>(elapsed);
        int wait_slice = left_ms > 30 ? 30 : left_ms;
        int n = epoll_wait(epfd, events.data(), static_cast<int>(events.size()), wait_slice);
        if (n < 0) {
            if (deadhand_sock_errno() == EINTR) continue;
            break;
        }
        for (int i = 0; i < n; ++i) {
            size_t ui = static_cast<size_t>(i);
            size_t idx = static_cast<size_t>(events[ui].data.u32);
            if (idx >= slots.size()) continue;
            UdpSlot& s = slots[idx];
            if (s.done) continue;
            if (events[ui].events & EPOLLERR) {
                s.done = true;
                epoll_ctl(epfd, EPOLL_CTL_DEL, s.fd, nullptr);
                remaining--;
                continue;
            }
            if (events[ui].events & EPOLLIN) {
                uint8_t buf[256];
                ssize_t r = -1;
                do {
                    r = recv(s.fd, reinterpret_cast<char*>(buf), sizeof(buf), MSG_DONTWAIT);
                } while (r < 0 && deadhand_sock_errno() == EINTR);
                if (r > 0) {
                    static const char* hx = "0123456789abcdef";
                    for (ssize_t k = 0; k < r && s.hex_resp.size() < 256; ++k) {
                        s.hex_resp.push_back(hx[(buf[k] >> 4) & 0xF]);
                        s.hex_resp.push_back(hx[buf[k] & 0xF]);
                    }
                }
                s.done = true;
                epoll_ctl(epfd, EPOLL_CTL_DEL, s.fd, nullptr);
                remaining--;
            }
        }
    }

    std::string res;
    int open_cnt = 0;
    for (auto& s : slots) {
        deadhand_close_socket(s.fd);
        if (!s.hex_resp.empty()) {
            open_cnt++;
            std::string line = std::to_string(s.port) + ":" + s.hex_resp + "\n";
            if (res.size() + line.size() < out_cap) {
                res += line;
            }
        }
    }
    deadhand_close_poller(epfd);
    size_t cn = res.size() < (out_cap - 1) ? res.size() : (out_cap - 1);
    std::memcpy(out_buf, res.data(), cn);
    out_buf[cn] = '\0';
    return open_cnt;
}

static inline uint8_t ascii_lower_u8(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c + 32) : c;
}

static inline bool match_ci(const uint8_t* p, size_t rem, const char* lit, size_t n) {
    if (rem < n) return false;
    if (n >= 2 && ascii_lower_u8(p[1]) != static_cast<uint8_t>(lit[1])) return false;
    if (n >= 3 && ascii_lower_u8(p[n - 1]) != static_cast<uint8_t>(lit[n - 1])) return false;
    if (ascii_lower_u8(p[0]) != static_cast<uint8_t>(lit[0])) return false;
    for (size_t k = 2; k + 1 < n; ++k) {
        if (ascii_lower_u8(p[k]) != static_cast<uint8_t>(lit[k])) return false;
    }
    return true;
}

uint32_t deadhand_js_token_mask(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0U;
    uint32_t mask = 0U;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = data[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        const uint8_t* p = data + i;
        const size_t rem = len - i;
        switch (c) {
            case '/':
                if (!(mask & 1U)) {
                    if (match_ci(p, rem, "/api/", 5) || match_ci(p, rem, "/v1/", 4) ||
                        match_ci(p, rem, "/v2/", 4) || match_ci(p, rem, "/v3/", 4) ||
                        match_ci(p, rem, "/graphql", 8) || match_ci(p, rem, "/auth/", 6) ||
                        match_ci(p, rem, "/admin/", 7) || match_ci(p, rem, "/internal/", 10) ||
                        match_ci(p, rem, "/live/", 6) || match_ci(p, rem, "/stream/", 8) ||
                        match_ci(p, rem, "/news/", 6) || match_ci(p, rem, "/tv/", 4) ||
                        match_ci(p, rem, "/radio/", 7) || match_ci(p, rem, "/channels/", 10)) {
                        mask |= 1U;
                    }
                }
                if (!(mask & 8U) && match_ci(p, rem, "/assets/", 8)) {
                    mask |= 8U;
                }
                break;
            case '.':
                if (!(mask & 1U)) {
                    if (match_ci(p, rem, ".get", 4) || match_ci(p, rem, ".post", 5) ||
                        match_ci(p, rem, ".put", 4) || match_ci(p, rem, ".delete", 7) ||
                        match_ci(p, rem, ".patch", 6)) {
                        mask |= 1U;
                    }
                }
                break;
            case 'h':
                if (!(mask & 1U) && (match_ci(p, rem, "http://", 7) || match_ci(p, rem, "https://", 8))) {
                    mask |= 1U;
                }
                break;
            case 'w':
                if (!(mask & 1U) && (match_ci(p, rem, "ws://", 5) || match_ci(p, rem, "wss://", 6))) {
                    mask |= 1U;
                }
                break;
            case 'i':
                if (!(mask & 2U) && match_ci(p, rem, "innerhtml", 9)) mask |= 2U;
                break;
            case 'o':
                if (!(mask & 2U) && match_ci(p, rem, "outerhtml", 9)) mask |= 2U;
                break;
            case 'd':
                if (!(mask & 2U) && (match_ci(p, rem, "document.write", 14) || match_ci(p, rem, "dangerouslysetinnerhtml", 23))) {
                    mask |= 2U;
                }
                break;
            case 'e':
                if (!(mask & 2U) && match_ci(p, rem, "eval", 4)) mask |= 2U;
                break;
            case 'p':
                if (!(mask & 2U) && match_ci(p, rem, "postmessage", 11)) mask |= 2U;
                break;
            case 's':
                if (!(mask & 2U) && match_ci(p, rem, "settimeout", 10)) mask |= 2U;
                if (!(mask & 4U) && (match_ci(p, rem, "secret_key", 10) || match_ci(p, rem, "secretkey", 9) || match_ci(p, rem, "secret-key", 10))) {
                    mask |= 4U;
                }
                if (!(mask & 8U) && match_ci(p, rem, "static/js/", 10)) mask |= 8U;
                if (!(mask & 16U) && match_ci(p, rem, "sourcemappingurl=", 17)) mask |= 16U;
                break;
            case 'a':
                if (!(mask & 4U)) {
                    if (match_ci(p, rem, "api_key", 7) || match_ci(p, rem, "apikey", 6) || match_ci(p, rem, "api-key", 7) ||
                        match_ci(p, rem, "access_token", 12) || match_ci(p, rem, "accesstoken", 11) || match_ci(p, rem, "access-token", 12) ||
                        match_ci(p, rem, "authorization", 13)) {
                        mask |= 4U;
                    }
                }
                if (!(mask & 8U) && match_ci(p, rem, "assets/", 7)) mask |= 8U;
                break;
            case 'b':
                if (!(mask & 4U) && (match_ci(p, rem, "base_url", 8) || match_ci(p, rem, "baseurl", 7) || match_ci(p, rem, "bearer ", 7))) {
                    mask |= 4U;
                }
                break;
            case 'v':
                if (!(mask & 4U) && match_ci(p, rem, "vite_", 5)) mask |= 4U;
                break;
            case '"':
                if (!(mask & 16U) && match_ci(p, rem, "\"sourcescontent\"", 16)) mask |= 16U;
                break;
            default:
                break;
        }
        if (mask == 0x1FU) break;
    }
    return mask;
}

int deadhand_hamming64(uint64_t a, uint64_t b) {
    return __builtin_popcountll(a ^ b);
}

uint64_t deadhand_structural_hash(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0ULL;
    size_t pos = 0;
    while (pos < len && data[pos] <= 0x20) pos++;
    if (pos >= len) return 0ULL;

    uint64_t h = 14695981039346656037ULL;
    auto mix = [&](uint8_t b) {
        h ^= static_cast<uint64_t>(b);
        h *= 1099511628211ULL;
    };

    uint8_t first = data[pos];
    if (first == '{' || first == '[') {
        bool in_str = false;
        bool esc = false;
        uint8_t key_buf[48];
        size_t key_len = 0;
        for (size_t i = pos; i < len; ++i) {
            uint8_t c = data[i];
            if (in_str) {
                if (esc) {
                    esc = false;
                } else if (c == '\\') {
                    esc = true;
                } else if (c == '"') {
                    in_str = false;
                    size_t k = i + 1;
                    while (k < len && data[k] <= 0x20) k++;
                    if (k < len && data[k] == ':') {
                        mix('"');
                        for (size_t m = 0; m < key_len; ++m) mix(key_buf[m]);
                        mix(':');
                    }
                    key_len = 0;
                } else if (key_len < sizeof(key_buf)) {
                    if (c >= 'A' && c <= 'Z') c += 32;
                    key_buf[key_len++] = c;
                }
            } else {
                if (c == '"') {
                    in_str = true;
                    key_len = 0;
                } else if (c == '{' || c == '}' || c == '[' || c == ']') {
                    mix(c);
                }
            }
        }
        return h;
    }

    bool has_lt = false;
    size_t scan_lim = len < 512 ? len : 512;
    for (size_t i = pos; i < scan_lim; ++i) {
        if (data[i] == '<') { has_lt = true; break; }
    }
    if (has_lt) {
        size_t mixed_count = 0;
        for (size_t i = pos; i < len; ++i) {
            if (data[i] == '<' && i + 1 < len) {
                if (i + 3 < len && data[i + 1] == '!' && data[i + 2] == '-' && data[i + 3] == '-') {
                    size_t c_end = i + 4;
                    bool closed = false;
                    while (c_end + 2 < len) {
                        if (data[c_end] == '-' && data[c_end + 1] == '-' && data[c_end + 2] == '>') {
                            i = c_end + 2;
                            closed = true;
                            break;
                        }
                        c_end++;
                    }
                    if (!closed) break;
                    continue;
                }
                size_t k = i + 1;
                bool closing = false;
                if (data[k] == '/') { closing = true; k++; }
                if (k < len && ((data[k] >= 'a' && data[k] <= 'z') || (data[k] >= 'A' && data[k] <= 'Z'))) {
                    mix('<');
                    if (closing) mix('/');
                    size_t tlen = 0;
                    while (k < len && tlen < 24) {
                        uint8_t tc = data[k];
                        bool ok = (tc >= 'a' && tc <= 'z') || (tc >= 'A' && tc <= 'Z') || (tc >= '0' && tc <= '9');
                        if (!ok) break;
                        if (tc >= 'A' && tc <= 'Z') tc += 32;
                        mix(tc);
                        k++;
                        tlen++;
                    }
                    mixed_count++;
                    bool in_sq = false;
                    bool in_dq = false;
                    while (k < len) {
                        uint8_t ch = data[k];
                        if (!in_dq && ch == '\'') {
                            in_sq = !in_sq;
                        } else if (!in_sq && ch == '"') {
                            in_dq = !in_dq;
                        } else if (!in_sq && !in_dq && ch == '>') {
                            break;
                        }
                        k++;
                    }
                    i = (k < len) ? k : (len - 1);
                }
            }
        }
        if (mixed_count > 0) {
            return h;
        }
    }

    bool line_start = true;
    size_t w_len = 0;
    size_t pt_lim = (len - pos) > 4096 ? (pos + 4096) : len;
    for (size_t i = pos; i < pt_lim; ++i) {
        uint8_t c = data[i];
        if (c == '\n') {
            mix('\n');
            line_start = true;
            w_len = 0;
            continue;
        }
        if (c <= 0x20) {
            if (w_len > 0) line_start = false;
            continue;
        }
        if (c == ':' || c == '=' || c == '[' || c == ']') {
            mix(c);
            line_start = false;
            continue;
        }
        if (line_start && w_len < 16) {
            if (c >= 'A' && c <= 'Z') c += 32;
            mix(c);
            w_len++;
        }
    }
    return h;
}

static inline bool match_cs(const uint8_t* p, size_t rem, const char* lit, size_t n) {
    if (rem < n) return false;
    return std::memcmp(p, lit, n) == 0;
}

uint32_t deadhand_secret_prefilter_mask(const uint8_t* data, size_t len) {
    if (!data || len < 4) return 0U;
    uint32_t mask = 0U;
    for (size_t i = 0; i + 3 < len; ++i) {
        const uint8_t* p = data + i;
        const size_t rem = len - i;
        switch (p[0]) {
            case 'A':
                if (!(mask & 1U) && (match_cs(p, rem, "AKIA", 4) || match_cs(p, rem, "ASIA", 4) || match_cs(p, rem, "AIza", 4))) {
                    mask |= 1U;
                }
                if (!(mask & 8U) && (match_cs(p, rem, "AIzaSy", 6) || (match_cs(p, rem, "AQ.", 3) && rem >= 30))) {
                    mask |= 8U;
                }
                break;
            case 'g':
                if (!(mask & 2U) && (match_cs(p, rem, "ghp_", 4) || match_cs(p, rem, "github_pat_", 11) || match_cs(p, rem, "glpat-", 6))) {
                    mask |= 2U;
                }
                if (!(mask & 8U) && match_cs(p, rem, "gsk_", 4)) {
                    mask |= 8U;
                }
                break;
            case 'n':
                if (!(mask & 2U) && match_cs(p, rem, "npm_", 4)) mask |= 2U;
                break;
            case 's':
                if (!(mask & 4U) && match_cs(p, rem, "sk_live_", 8)) mask |= 4U;
                if (!(mask & 8U) && (match_cs(p, rem, "sk-ant-", 7) || match_cs(p, rem, "sk-proj-", 8))) mask |= 8U;
                break;
            case 'r':
                if (!(mask & 4U) && match_cs(p, rem, "rk_live_", 8)) mask |= 4U;
                break;
            case 'x':
                if (!(mask & 4U) && (match_cs(p, rem, "xoxb-", 5) || match_cs(p, rem, "xoxp-", 5))) mask |= 4U;
                break;
            case 'S':
                if (!(mask & 4U) && match_cs(p, rem, "SG.", 3) && rem >= 24) mask |= 4U;
                break;
            case 'h':
                if (!(mask & 8U) && match_cs(p, rem, "hf_", 3) && rem >= 24) mask |= 8U;
                break;
            case '-':
                if (!(mask & 16U) && match_cs(p, rem, "-----BEGIN ", 11)) mask |= 16U;
                break;
            case 'e':
                if (!(mask & 16U) && match_cs(p, rem, "eyJ", 3) && rem >= 24) mask |= 16U;
                break;
            default:
                break;
        }
        if (mask == 0x1FU) break;
    }
    return mask;
}

uint32_t deadhand_cpp_abi_version() {
    return 1000U;
}

uint64_t deadhand_fnv1a64_ci(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0ULL;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = data[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return h;
}

int deadhand_dual_baseline_threshold(int base_len, int base_jitter) {
    int64_t j4 = base_jitter > 0 ? (static_cast<int64_t>(base_jitter) * 4LL) : 0LL;
    int64_t pct12 = base_len > 0 ? static_cast<int64_t>(static_cast<double>(base_len) * 0.12) : 0LL;
    int64_t thr = 500LL;
    if (j4 > thr) thr = j4;
    if (pct12 > thr) thr = pct12;
    if (thr > static_cast<int64_t>(INT_MAX)) thr = static_cast<int64_t>(INT_MAX);
    return static_cast<int>(thr);
}

uint32_t deadhand_nvt_body_sig_mask(const uint8_t* data, size_t len) {
    if (!data || len < 4) return 0U;
    static const auto kNvtPair = []() {
        std::array<uint8_t, 65536> t{};
        auto add_pair = [&](char c0, char c1, uint8_t bits) {
            uint8_t l0 = static_cast<uint8_t>(c0), l1 = static_cast<uint8_t>(c1);
            uint8_t u0 = (l0 >= 'a' && l0 <= 'z') ? static_cast<uint8_t>(l0 - 32) : l0;
            uint8_t u1 = (l1 >= 'a' && l1 <= 'z') ? static_cast<uint8_t>(l1 - 32) : l1;
            t[static_cast<uint16_t>(l0) | (static_cast<uint16_t>(l1) << 8)] |= bits;
            t[static_cast<uint16_t>(u0) | (static_cast<uint16_t>(l1) << 8)] |= bits;
            t[static_cast<uint16_t>(l0) | (static_cast<uint16_t>(u1) << 8)] |= bits;
            t[static_cast<uint16_t>(u0) | (static_cast<uint16_t>(u1) << 8)] |= bits;
        };
        add_pair('"', 'b', 1U); add_pair('"', 'p', 1U);
        add_pair('p', 'r', 1U); add_pair('#', ' ', 1U);
        add_pair('r', 'e', 2U); add_pair('[', 'c', 2U);
        add_pair('d', 'b', 2U); add_pair('a', 'p', 2U); add_pair('a', 'w', 2U);
        add_pair('"', '_', 4U); add_pair('"', 'o', 4U); add_pair('"', 's', 4U);
        add_pair('"', 'm', 8U); add_pair('"', 'j', 8U); add_pair('"', 'c', 8U);
        add_pair('o', 'l', 8U);
        add_pair('a', 'c', 16U); add_pair('p', 'h', 16U);
        add_pair('w', 'e', 16U); add_pair('t', 'r', 16U); add_pair('s', 'e', 16U);
        return t;
    }();
    uint32_t mask = 0U;
    const size_t lim = len - 3;
    size_t i = 0;
    while (i + 4 <= lim) {
        uint32_t inv = ~mask;
        uint16_t w0 = static_cast<uint16_t>(data[i]) | (static_cast<uint16_t>(data[i + 1]) << 8);
        uint16_t w1 = static_cast<uint16_t>(data[i + 1]) | (static_cast<uint16_t>(data[i + 2]) << 8);
        uint16_t w2 = static_cast<uint16_t>(data[i + 2]) | (static_cast<uint16_t>(data[i + 3]) << 8);
        uint16_t w3 = static_cast<uint16_t>(data[i + 3]) | (static_cast<uint16_t>(data[i + 4]) << 8);
        if (((kNvtPair[w0] | kNvtPair[w1] | kNvtPair[w2] | kNvtPair[w3]) & inv) == 0U) {
            i += 4;
            continue;
        }
        for (size_t s = 0; s < 4; ++s, ++i) {
            uint16_t ws = static_cast<uint16_t>(data[i]) | (static_cast<uint16_t>(data[i + 1]) << 8);
            if ((static_cast<uint32_t>(kNvtPair[ws]) & ~mask) == 0U) continue;
            const uint8_t* p = data + i;
            const size_t rem = len - i;
            switch (ascii_lower_u8(p[0])) {
                case '"':
                    if (!(mask & 1U) && (match_ci(p, rem, "\"beans\"", 7) || match_ci(p, rem, "\"propertysources\"", 17))) mask |= 1U;
                    if (!(mask & 4U) && (match_ci(p, rem, "\"__schema\"", 10) || match_ci(p, rem, "\"openapi\"", 9) || match_ci(p, rem, "\"swagger\"", 9))) mask |= 4U;
                    if (!(mask & 8U) && (match_ci(p, rem, "\"models\"", 8) || match_ci(p, rem, "\"jsonrpc\"", 9) || match_ci(p, rem, "\"collections\"", 13))) mask |= 8U;
                    break;
                case 'r':
                    if (!(mask & 2U) && match_ci(p, rem, "ref: refs/heads/", 16)) mask |= 2U;
                    break;
                case '[':
                    if (!(mask & 2U) && match_ci(p, rem, "[core]", 6)) mask |= 2U;
                    break;
                case 'd':
                    if (!(mask & 2U) && match_ci(p, rem, "db_password", 11)) mask |= 2U;
                    break;
                case 'a':
                    if (!(mask & 2U) && (match_ci(p, rem, "app_key=", 8) || match_ci(p, rem, "aws_secret", 10))) mask |= 2U;
                    if (!(mask & 16U) && match_ci(p, rem, "active connections:", 19)) mask |= 16U;
                    break;
                case 'p':
                    if (!(mask & 1U) && match_ci(p, rem, "process_cpu_seconds_total", 25)) mask |= 1U;
                    if (!(mask & 16U) && match_ci(p, rem, "phpinfo()", 9)) mask |= 16U;
                    break;
                case '#':
                    if (!(mask & 1U) && match_ci(p, rem, "# help ", 7)) mask |= 1U;
                    break;
                case 'o':
                    if (!(mask & 8U) && match_ci(p, rem, "ollama", 6)) mask |= 8U;
                    break;
                case 'w':
                    if (!(mask & 16U) && match_ci(p, rem, "werkzeug", 8)) mask |= 16U;
                    break;
                case 't':
                    if (!(mask & 16U) && match_ci(p, rem, "traceback", 9)) mask |= 16U;
                    break;
                case 's':
                    if (!(mask & 16U) && match_ci(p, rem, "server-status", 13)) mask |= 16U;
                    break;
                default:
                    break;
            }
        }
        if (mask == 0x1FU) return mask;
    }
    for (; i < lim; ++i) {
        uint16_t ws = static_cast<uint16_t>(data[i]) | (static_cast<uint16_t>(data[i + 1]) << 8);
        if ((static_cast<uint32_t>(kNvtPair[ws]) & ~mask) == 0U) continue;
        const uint8_t* p = data + i;
        const size_t rem = len - i;
        uint8_t c = ascii_lower_u8(p[0]);
        switch (c) {
            case '"':
                if (!(mask & 1U) && (match_ci(p, rem, "\"beans\"", 7) || match_ci(p, rem, "\"propertysources\"", 17))) mask |= 1U;
                if (!(mask & 4U) && (match_ci(p, rem, "\"__schema\"", 10) || match_ci(p, rem, "\"openapi\"", 9) || match_ci(p, rem, "\"swagger\"", 9))) mask |= 4U;
                if (!(mask & 8U) && (match_ci(p, rem, "\"models\"", 8) || match_ci(p, rem, "\"jsonrpc\"", 9) || match_ci(p, rem, "\"collections\"", 13))) mask |= 8U;
                break;
            case 'r':
                if (!(mask & 2U) && match_ci(p, rem, "ref: refs/heads/", 16)) mask |= 2U;
                break;
            case '[':
                if (!(mask & 2U) && match_ci(p, rem, "[core]", 6)) mask |= 2U;
                break;
            case 'd':
                if (!(mask & 2U) && match_ci(p, rem, "db_password", 11)) mask |= 2U;
                break;
            case 'a':
                if (!(mask & 2U) && (match_ci(p, rem, "app_key=", 8) || match_ci(p, rem, "aws_secret", 10))) mask |= 2U;
                if (!(mask & 16U) && match_ci(p, rem, "active connections:", 19)) mask |= 16U;
                break;
            case 'p':
                if (!(mask & 1U) && match_ci(p, rem, "process_cpu_seconds_total", 25)) mask |= 1U;
                if (!(mask & 16U) && match_ci(p, rem, "phpinfo()", 9)) mask |= 16U;
                break;
            case '#':
                if (!(mask & 1U) && match_ci(p, rem, "# help ", 7)) mask |= 1U;
                break;
            case 'o':
                if (!(mask & 8U) && match_ci(p, rem, "ollama", 6)) mask |= 8U;
                break;
            case 'w':
                if (!(mask & 16U) && match_ci(p, rem, "werkzeug", 8)) mask |= 16U;
                break;
            case 't':
                if (!(mask & 16U) && match_ci(p, rem, "traceback", 9)) mask |= 16U;
                break;
            case 's':
                if (!(mask & 16U) && match_ci(p, rem, "server-status", 13)) mask |= 16U;
                break;
            default:
                break;
        }
        if (mask == 0x1FU) break;
    }
    return mask;
}

int deadhand_soft200_is_clone(
    int base_len,
    int base_jitter,
    uint64_t base_struct_hash,
    uint64_t base_simhash,
    const uint8_t* cand_data,
    size_t cand_len,
    int max_hamming
) {
    if (!cand_data || cand_len == 0 || base_len <= 0) return 0;
    int h_lim = (max_hamming >= 0 && max_hamming <= 16) ? max_hamming : 4;
    int thr = deadhand_dual_baseline_threshold(base_len, base_jitter);
    size_t u_base = static_cast<size_t>(base_len);
    size_t u_diff = cand_len >= u_base ? (cand_len - u_base) : (u_base - cand_len);

    uint64_t c_struct = deadhand_structural_hash(cand_data, cand_len);
    if (base_struct_hash != 0ULL && c_struct == base_struct_hash) {
        size_t struct_tol = static_cast<size_t>(thr);
        size_t pct20 = static_cast<size_t>(static_cast<double>(base_len) * 0.20);
        if (pct20 > struct_tol) struct_tol = pct20;
        if (u_diff <= struct_tol) return 1;
    }

    if (base_simhash != 0ULL && u_diff <= static_cast<size_t>(thr)) {
        uint64_t c_sim = deadhand_simhash64(cand_data, cand_len);
        if (c_sim != 0ULL && deadhand_hamming64(base_simhash, c_sim) <= h_lim) {
            return 1;
        }
    }
    return 0;
}

} // extern "C"
