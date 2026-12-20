//go:build ignore
// DEADHAND Cross-Platform C++17 Non-Blocking Socket & Poller Abstraction (ABI=1000)
// SPDX-License-Identifier: MIT
// Native Linux epoll passthrough, macOS/BSD kqueue translation, and Windows WinSock2 WSAPoll translation.
#pragma once

#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <process.h>
#include <winsock2.h>
#include <ws2tcpip.h>
using socklen_t = int;
using ssize_t = intptr_t;
#ifndef MSG_DONTWAIT
#define MSG_DONTWAIT 0
#endif
#ifndef EINPROGRESS
#define EINPROGRESS WSAEWOULDBLOCK
#endif
#elif defined(__linux__)
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#if !defined(__linux__)
#define EPOLL_CLOEXEC 1
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define EPOLL_CTL_MOD 3
#define EPOLLIN  0x001U
#define EPOLLOUT 0x004U
#define EPOLLERR 0x008U
#define EPOLLHUP 0x010U
#define EPOLLET  0x80000000U

union epoll_data_t {
    void* ptr;
    int fd;
    uint32_t u32;
    uint64_t u64;
};

struct epoll_event {
    uint32_t events;
    epoll_data_t data;
};
#endif

inline void deadhand_init_net_once() {
#if defined(_WIN32)
    static std::once_flag flag;
    std::call_once(flag, []() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    });
#endif
}

inline int deadhand_close_socket(int fd) {
    if (fd < 0) return 0;
#if defined(_WIN32)
    return closesocket(static_cast<SOCKET>(fd));
#else
    return close(fd);
#endif
}

inline int deadhand_socket_nonblock(int domain, int sock_type, int proto) {
    deadhand_init_net_once();
#if defined(__linux__)
    return socket(domain, sock_type | SOCK_NONBLOCK | SOCK_CLOEXEC, proto);
#elif defined(_WIN32)
    SOCKET s = socket(domain, sock_type, proto);
    if (s == INVALID_SOCKET) return -1;
    if (s > static_cast<SOCKET>(INT_MAX)) {
        closesocket(s);
        return -1;
    }
    u_long mode = 1;
    if (ioctlsocket(s, FIONBIO, &mode) != 0) {
        closesocket(s);
        return -1;
    }
    return static_cast<int>(s);
#else
    int fd = socket(domain, sock_type, proto);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        close(fd);
        return -1;
    }
    int cfl = fcntl(fd, F_GETFD, 0);
    if (cfl >= 0) {
        (void)fcntl(fd, F_SETFD, cfl | FD_CLOEXEC);
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    return fd;
#endif
}

inline int deadhand_sock_errno() {
#if defined(_WIN32)
    int werr = WSAGetLastError();
    if (werr == WSAEWOULDBLOCK || werr == WSAEINPROGRESS) return EINPROGRESS;
    if (werr == WSAECONNREFUSED) return ECONNREFUSED;
    if (werr == WSAEINTR) return EINTR;
    return werr;
#else
    return errno;
#endif
}

inline bool deadhand_sock_in_progress() {
#if defined(_WIN32)
    int werr = WSAGetLastError();
    return werr == WSAEWOULDBLOCK || werr == WSAEINPROGRESS;
#else
    return errno == EINPROGRESS;
#endif
}

inline bool deadhand_sock_would_block() {
#if defined(_WIN32)
    int werr = WSAGetLastError();
    return werr == WSAEWOULDBLOCK;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

inline int deadhand_getsockopt_error(int fd, int& out_err) {
    out_err = 0;
    socklen_t elen = static_cast<socklen_t>(sizeof(out_err));
#if defined(_WIN32)
    int rc = getsockopt(static_cast<SOCKET>(fd), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&out_err), &elen);
    if (rc == 0 && out_err == WSAECONNREFUSED) out_err = ECONNREFUSED;
    return rc;
#else
    return getsockopt(fd, SOL_SOCKET, SO_ERROR, &out_err, &elen);
#endif
}

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
inline int epoll_create1(int /*flags*/) {
    int kq = kqueue();
    if (kq >= 0) {
        int cfl = fcntl(kq, F_GETFD, 0);
        if (cfl >= 0) (void)fcntl(kq, F_SETFD, cfl | FD_CLOEXEC);
    }
    return kq;
}

inline int epoll_ctl(int kq, int op, int fd, struct epoll_event* ev) {
    struct kevent kev[2];
    int n = 0;
    if (op == EPOLL_CTL_ADD || op == EPOLL_CTL_MOD) {
        if (!ev) return -1;
        if (op == EPOLL_CTL_MOD) {
            struct kevent dkev{};
            if (!(ev->events & EPOLLIN)) {
                EV_SET(&dkev, fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
                (void)kevent(kq, &dkev, 1, nullptr, 0, nullptr);
            }
            if (!(ev->events & EPOLLOUT)) {
                EV_SET(&dkev, fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
                (void)kevent(kq, &dkev, 1, nullptr, 0, nullptr);
            }
        }
        uint16_t kflags = EV_ADD | EV_ENABLE | ((ev->events & EPOLLET) ? EV_CLEAR : 0);
        void* uptr = reinterpret_cast<void*>(static_cast<uintptr_t>(ev->data.u32));
        if (ev->events & EPOLLIN) {
            EV_SET(&kev[n++], fd, EVFILT_READ, kflags, 0, 0, uptr);
        }
        if (ev->events & EPOLLOUT) {
            EV_SET(&kev[n++], fd, EVFILT_WRITE, kflags, 0, 0, uptr);
        }
        return (n == 0 || kevent(kq, kev, n, nullptr, 0, nullptr) >= 0) ? 0 : -1;
    }
    if (op == EPOLL_CTL_DEL) {
        EV_SET(&kev[0], fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
        EV_SET(&kev[1], fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
        (void)kevent(kq, &kev[0], 1, nullptr, 0, nullptr);
        (void)kevent(kq, &kev[1], 1, nullptr, 0, nullptr);
        return 0;
    }
    return -1;
}

inline int epoll_wait(int kq, struct epoll_event* events, int maxevents, int timeout_ms) {
    if (!events || maxevents <= 0) return 0;
    int cap = maxevents > 256 ? 256 : maxevents;
    std::vector<struct kevent> kev(static_cast<size_t>(cap));
    struct timespec ts{};
    struct timespec* tsp = nullptr;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = static_cast<long>(timeout_ms % 1000) * 1000000L;
        tsp = &ts;
    }
    int n = kevent(kq, nullptr, 0, kev.data(), cap, tsp);
    if (n <= 0) return n;
    for (int i = 0; i < n; ++i) {
        uint32_t mask = 0;
        if (kev[static_cast<size_t>(i)].filter == EVFILT_READ) mask |= EPOLLIN;
        if (kev[static_cast<size_t>(i)].filter == EVFILT_WRITE) mask |= EPOLLOUT;
        if (kev[static_cast<size_t>(i)].flags & EV_EOF) mask |= EPOLLHUP;
        if (kev[static_cast<size_t>(i)].flags & EV_ERROR) mask |= EPOLLERR;
        events[i].events = mask;
        events[i].data.u32 = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(kev[static_cast<size_t>(i)].udata));
    }
    return n;
}
#elif defined(_WIN32)
struct DeadHandWinPollerEntry {
    int fd;
    uint32_t events;
    epoll_data_t data;
};

struct DeadHandWinPollerTable {
    std::mutex mu;
    std::vector<std::vector<DeadHandWinPollerEntry>> instances;
    std::vector<bool> active;
};

inline DeadHandWinPollerTable& deadhand_win_poller_table() {
    static DeadHandWinPollerTable tbl;
    return tbl;
}

inline int epoll_create1(int /*flags*/) {
    deadhand_init_net_once();
    auto& tbl = deadhand_win_poller_table();
    std::lock_guard<std::mutex> lk(tbl.mu);
    for (size_t i = 0; i < tbl.active.size(); ++i) {
        if (!tbl.active[i]) {
            tbl.active[i] = true;
            tbl.instances[i].clear();
            return static_cast<int>(i + 1);
        }
    }
    tbl.instances.emplace_back();
    tbl.active.push_back(true);
    return static_cast<int>(tbl.instances.size());
}

inline int deadhand_close_poller(int epfd) {
    if (epfd <= 0) return 0;
    auto& tbl = deadhand_win_poller_table();
    std::lock_guard<std::mutex> lk(tbl.mu);
    size_t idx = static_cast<size_t>(epfd - 1);
    if (idx < tbl.active.size()) {
        tbl.active[idx] = false;
        tbl.instances[idx].clear();
    }
    return 0;
}

inline int epoll_ctl(int epfd, int op, int fd, struct epoll_event* ev) {
    if (epfd <= 0) return -1;
    auto& tbl = deadhand_win_poller_table();
    std::lock_guard<std::mutex> lk(tbl.mu);
    size_t idx = static_cast<size_t>(epfd - 1);
    if (idx >= tbl.active.size() || !tbl.active[idx]) return -1;
    auto& vec = tbl.instances[idx];
    for (size_t i = 0; i < vec.size(); ++i) {
        if (vec[i].fd == fd) {
            if (op == EPOLL_CTL_DEL) {
                vec.erase(vec.begin() + static_cast<ptrdiff_t>(i));
                return 0;
            }
            if (!ev) return -1;
            vec[i].events = ev->events;
            vec[i].data = ev->data;
            return 0;
        }
    }
    if (op == EPOLL_CTL_ADD && ev) {
        vec.push_back({fd, ev->events, ev->data});
        return 0;
    }
    return (op == EPOLL_CTL_DEL) ? 0 : -1;
}

inline int epoll_wait(int epfd, struct epoll_event* events, int maxevents, int timeout_ms) {
    if (epfd <= 0 || !events || maxevents <= 0) return 0;
    std::vector<DeadHandWinPollerEntry> snap;
    {
        auto& tbl = deadhand_win_poller_table();
        std::lock_guard<std::mutex> lk(tbl.mu);
        size_t idx = static_cast<size_t>(epfd - 1);
        if (idx >= tbl.active.size() || !tbl.active[idx]) return -1;
        snap = tbl.instances[idx];
    }
    if (snap.empty()) {
        if (timeout_ms > 0) Sleep(static_cast<DWORD>(timeout_ms));
        return 0;
    }
    std::vector<WSAPOLLFD> pfds(snap.size());
    for (size_t i = 0; i < snap.size(); ++i) {
        pfds[i].fd = static_cast<SOCKET>(snap[i].fd);
        pfds[i].events = static_cast<SHORT>(
            ((snap[i].events & EPOLLIN) ? POLLRDNORM : 0) |
            ((snap[i].events & EPOLLOUT) ? POLLWRNORM : 0)
        );
        pfds[i].revents = 0;
    }
    int rc = WSAPoll(pfds.data(), static_cast<ULONG>(pfds.size()), timeout_ms);
    if (rc <= 0) return rc;
    int out_n = 0;
    for (size_t i = 0; i < pfds.size() && out_n < maxevents; ++i) {
        SHORT rev = pfds[i].revents;
        if (rev == 0) continue;
        uint32_t mask = 0;
        if (rev & (POLLRDNORM | POLLRDBAND)) mask |= EPOLLIN;
        if (rev & POLLWRNORM) mask |= EPOLLOUT;
        if (rev & POLLHUP) mask |= EPOLLHUP;
        if (rev & (POLLERR | POLLNVAL)) mask |= EPOLLERR;
        events[out_n].events = mask;
        events[out_n].data = snap[i].data;
        out_n++;
    }
    return out_n;
}
#endif

#if !defined(_WIN32)
inline int deadhand_close_poller(int epfd) {
    return (epfd >= 0) ? close(epfd) : 0;
}
#endif
