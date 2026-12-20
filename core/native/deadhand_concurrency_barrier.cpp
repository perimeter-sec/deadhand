//go:build ignore
// DEADHAND C++17 Deterministic Thread Barrier & Statistical Latency Variance Kernel (ABI v1000)
// SPDX-License-Identifier: MIT
// Provides generation-safe POSIX/C++17 thread barrier synchronization,
// robust Modified Z-Score latency variance verification, and state-drift scoring.

#include <algorithm>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <thread>
#include <vector>

namespace {

class GenerationBarrier {
public:
    explicit GenerationBarrier(size_t parties)
        : total_(parties == 0 ? 1 : parties), waiting_(0), gen_(0) {}

    bool arrive_and_wait(int timeout_ms) {
        std::unique_lock<std::mutex> lk(mu_);
        const uint64_t my_gen = gen_;
        if (++waiting_ >= total_) {
            waiting_ = 0;
            ++gen_;
            lk.unlock();
            cv_.notify_all();
            return true;
        }
        const int clamped_ms = timeout_ms <= 0 ? 1000 : (timeout_ms < 10 ? 10 : (timeout_ms > 10000 ? 10000 : timeout_ms));
        const auto dur = std::chrono::milliseconds(clamped_ms);
        const bool ok = cv_.wait_for(lk, dur, [&] { return gen_ != my_gen; });
        if (!ok && gen_ == my_gen && waiting_ > 0) {
            --waiting_;
        }
        return ok;
    }

private:
    size_t total_;
    size_t waiting_;
    uint64_t gen_;
    std::mutex mu_;
    std::condition_variable cv_;
};

} // namespace

extern "C" {

int deadhand_cpp_barrier_selftest(int worker_count, int timeout_ms, int64_t* out_spread_us) {
    if (out_spread_us) {
        *out_spread_us = 0;
    }
    if (worker_count < 1) {
        return 0;
    }
    const size_t n = static_cast<size_t>(worker_count > 32 ? 32 : worker_count);
    GenerationBarrier barrier(n);
    std::vector<int64_t> wake_ns(n, 0);
    std::vector<int> passed(n, 0);
    std::vector<std::thread> pool;
    pool.reserve(n);

    const auto t0 = std::chrono::steady_clock::now();
    try {
        for (size_t i = 0; i < n; ++i) {
            pool.emplace_back([&, i]() {
                if (barrier.arrive_and_wait(timeout_ms)) {
                    const auto dt = std::chrono::steady_clock::now() - t0;
                    wake_ns[i] = std::chrono::duration_cast<std::chrono::nanoseconds>(dt).count();
                    passed[i] = 1;
                }
            });
        }
    } catch (...) {
    }
    for (auto& th : pool) {
        if (th.joinable()) {
            th.join();
        }
    }

    int ok_total = 0;
    int64_t min_ns = INT64_MAX;
    int64_t max_ns = 0;
    for (size_t i = 0; i < n; ++i) {
        if (passed[i]) {
            ++ok_total;
            if (wake_ns[i] < min_ns) min_ns = wake_ns[i];
            if (wake_ns[i] > max_ns) max_ns = wake_ns[i];
        }
    }
    if (out_spread_us) {
        *out_spread_us = (ok_total >= 2 && max_ns >= min_ns) ? ((max_ns - min_ns) / 1000) : 0;
    }
    return ok_total;
}

double deadhand_cpp_mad_latency_us(const int64_t* samples_us, size_t count) {
    if (!samples_us || count < 2) {
        return 0.0;
    }
    const size_t cap = count > 4096 ? 4096 : count;
    std::vector<double> vals(cap);
    for (size_t i = 0; i < cap; ++i) {
        vals[i] = static_cast<double>(samples_us[i] < 0 ? 0 : samples_us[i]);
    }
    std::sort(vals.begin(), vals.end());
    const double median = (cap % 2 == 1)
        ? vals[cap / 2]
        : 0.5 * (vals[(cap / 2) - 1] + vals[cap / 2]);

    std::vector<double> devs(cap);
    for (size_t i = 0; i < cap; ++i) {
        devs[i] = std::fabs(vals[i] - median);
    }
    std::sort(devs.begin(), devs.end());
    const double mad = (cap % 2 == 1)
        ? devs[cap / 2]
        : 0.5 * (devs[(cap / 2) - 1] + devs[cap / 2]);
    const double scaled = mad * 1.4826;
    return (std::isfinite(scaled) && scaled >= 0.0) ? scaled : 0.0;
}

int deadhand_cpp_idempotency_drift_score(
    const int* status_codes,
    const int* body_lengths,
    size_t count
) {
    if (!status_codes || !body_lengths || count < 2) {
        return 0;
    }
    const size_t cap = count > 512 ? 512 : count;
    int ok_2xx = 0;
    int conflict_4xx = 0;
    int server_5xx = 0;
    int min_len = body_lengths[0] < 0 ? 0 : body_lengths[0];
    int max_len = min_len;

    for (size_t i = 0; i < cap; ++i) {
        const int sc = status_codes[i];
        const int bl = body_lengths[i] < 0 ? 0 : body_lengths[i];
        if (sc >= 200 && sc < 300) {
            ++ok_2xx;
        } else if (sc == 409 || sc == 429 || sc == 400 || sc == 422) {
            ++conflict_4xx;
        } else if (sc >= 500 && sc < 600) {
            ++server_5xx;
        }
        if (bl < min_len) min_len = bl;
        if (bl > max_len) max_len = bl;
    }

    if (ok_2xx >= 2 && conflict_4xx >= 1) {
        return 85;
    }
    if (ok_2xx >= 1 && server_5xx >= 1) {
        return 75;
    }
    if (ok_2xx == static_cast<int>(cap) && (max_len - min_len) > 512) {
        return 60;
    }
    return 0;
}

double deadhand_cpp_chronos_jitter_zscore(
    const int64_t* baseline_us,
    size_t base_count,
    int64_t candidate_us
) {
    if (!baseline_us || base_count < 3 || candidate_us <= 0) {
        return 0.0;
    }
    const size_t cap = base_count > 1024 ? 1024 : base_count;
    std::vector<double> vals(cap);
    for (size_t i = 0; i < cap; ++i) {
        vals[i] = static_cast<double>(baseline_us[i] < 0 ? 0 : baseline_us[i]);
    }
    std::sort(vals.begin(), vals.end());
    const double median = (cap % 2 == 1)
        ? vals[cap / 2]
        : 0.5 * (vals[(cap / 2) - 1] + vals[cap / 2]);

    std::vector<double> devs(cap);
    for (size_t i = 0; i < cap; ++i) {
        devs[i] = std::fabs(vals[i] - median);
    }
    std::sort(devs.begin(), devs.end());
    const double mad = (cap % 2 == 1)
        ? devs[cap / 2]
        : 0.5 * (devs[(cap / 2) - 1] + devs[cap / 2]);

    const double q1 = vals[cap / 4];
    const double q3 = vals[(cap * 3) / 4];
    const double iqr_scale = (q3 - q1) * 0.7413;
    double scale = mad * 1.4826;
    if (iqr_scale > scale) scale = iqr_scale;
    const double min_floor = std::max(500.0, median * 0.08);
    if (scale < min_floor) scale = min_floor;
    if (!std::isfinite(scale) || scale <= 0.0) {
        return 0.0;
    }

    const double delta = static_cast<double>(candidate_us) - median;
    if (!std::isfinite(delta) || delta <= 0.0) {
        return 0.0;
    }
    const double z = delta / scale;
    return (std::isfinite(z) && z > 0.0) ? z : 0.0;
}

int deadhand_cpp_concurrency_variance_gate(
    const int64_t* burst_us,
    const int* status_codes,
    const int* body_lengths,
    size_t count
) {
    if (!burst_us || !status_codes || !body_lengths || count < 3) {
        return 0;
    }
    const size_t cap = count > 256 ? 256 : count;
    const int drift = deadhand_cpp_idempotency_drift_score(status_codes, body_lengths, cap);
    if (drift == 0) {
        return 0;
    }
    bool all_positive_us = (burst_us[0] > 0);
    int64_t min_us = burst_us[0] < 0 ? 0 : burst_us[0];
    int64_t max_us = min_us;
    for (size_t i = 1; i < cap; ++i) {
        if (burst_us[i] <= 0) all_positive_us = false;
        const int64_t v = burst_us[i] < 0 ? 0 : burst_us[i];
        if (v < min_us) min_us = v;
        if (v > max_us) max_us = v;
    }
    const int64_t spread_us = max_us - min_us;
    const double mad_sigma = deadhand_cpp_mad_latency_us(burst_us, cap);
    int score = drift;
    if (all_positive_us) {
        if (spread_us <= 25000 && mad_sigma <= 15000.0) {
            score += 10;
        } else if (spread_us > 500000) {
            score -= 15;
        }
    }
    if (score < 0) score = 0;
    if (score > 96) score = 96;
    return score;
}

} // extern "C"
