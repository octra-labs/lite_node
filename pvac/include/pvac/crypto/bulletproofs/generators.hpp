// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#pragma once

#include <cstdint>
#include <vector>
#include <mutex>
#include <limits>
#include <stdexcept>
#include <algorithm>
#include <thread>
#include <exception>
#include <system_error>
#include "../../core/hash.hpp"
#include "../ristretto255.hpp"

namespace pvac {
namespace bp {

inline constexpr size_t BP_MAX_VECTOR_SIZE = static_cast<size_t>(1) << 20;

template<size_t ceiling>
inline size_t lane_count(size_t count) {
    static_assert(ceiling > 0 && ceiling <= 8);
    return std::min({ceiling, std::max(size_t{1}, size_t{std::thread::hardware_concurrency()}),
        std::max(size_t{1}, count / 4096)});
}

template<size_t ceiling = 4, class F, class Launch>
inline void lane_run(size_t first, size_t last, F worker, Launch launch) {
    if (last < first || last > BP_MAX_VECTOR_SIZE)
        throw std::runtime_error("pvac: generator interval rejected");
    if (first == last) return;
    const size_t count = last - first;
    const size_t lanes = lane_count<ceiling>(count);
    if (lanes == 1) {
        worker(first, last);
        return;
    }
    std::vector<std::exception_ptr> errors(lanes);
    std::vector<std::thread> threads;
    threads.reserve(lanes);
    const auto execute = [&](size_t lane) {
        const size_t from = first + count * lane / lanes;
        const size_t to = first + count * (lane + 1) / lanes;
        try { worker(from, to); }
        catch (...) { errors[lane] = std::current_exception(); }
    };
    try {
        for (size_t lane = 0; lane < lanes; ++lane)
            threads.push_back(launch([&, lane] { execute(lane); }));
    } catch (const std::system_error&) {
        for (size_t lane = threads.size(); lane < lanes; ++lane) execute(lane);
    } catch (...) {
        for (auto& thread : threads) thread.join();
        throw;
    }
    for (auto& thread : threads) thread.join();
    for (const auto& error : errors)
        if (error) std::rethrow_exception(error);
}

template<size_t ceiling = 4, class F>
inline void lane_run(size_t first, size_t last, F worker) {
    lane_run<ceiling>(first, last, worker,
        [](auto task) { return std::thread(std::move(task)); });
}

inline ExtPoint generator_map(const char* domain, uint64_t index) {

    Sha256 h;
    h.init();
    size_t dlen = strlen(domain);
    h.update(reinterpret_cast<const uint8_t*>(domain), dlen);
    uint8_t idx_bytes[8];
    for (int i = 0; i < 8; i++) idx_bytes[i] = (uint8_t)(index >> (i * 8));
    h.update(idx_bytes, 8);
    uint8_t hash[32];
    h.finish(hash);

    hash[31] &= 0x7f;

    Fe25519 r0 = fe_frombytes(hash);
    Fe25519 d = ed_d();
    Fe25519 sqrtm1 = fe_sqrtm1();
    Fe25519 one_minus_d_sq = rist_one_minus_d_sq();
    Fe25519 d_minus_one_sq = rist_d_minus_one_sq();
    Fe25519 sqrt_ad_minus_one = rist_sqrt_ad_minus_one();

    Fe25519 r = fe_mul(sqrtm1, fe_sq(r0));
    Fe25519 u = fe_mul(fe_add(r, fe_one()), one_minus_d_sq);
    Fe25519 v = fe_mul(fe_sub(fe_neg(fe_one()), fe_mul(r, d)), fe_add(r, d));

    auto [was_square, s_result] = fe_invsqrt(u, v);

    Fe25519 s_prime = fe_neg(fe_abs(fe_mul(s_result, r0)));
    s_result = fe_cmov(s_prime, s_result, was_square);
    Fe25519 c = fe_cmov(r, fe_neg(fe_one()), was_square);

    Fe25519 N = fe_sub(fe_mul(fe_mul(c, fe_sub(r, fe_one())), d_minus_one_sq), v);
    Fe25519 w0 = fe_mul(fe_add(s_result, s_result), v);
    Fe25519 w1 = fe_mul(N, sqrt_ad_minus_one);
    Fe25519 w2 = fe_sub(fe_one(), fe_sq(s_result));
    Fe25519 w3 = fe_add(fe_one(), fe_sq(s_result));

    return {
        fe_mul(w0, w3),
        fe_mul(w2, w1),
        fe_mul(w1, w3),
        fe_mul(w0, w2)
    };
}

inline RistrettoPoint hash_to_ristretto_point(const char* domain, uint64_t index) {
    return rist_encode(generator_map(domain, index));
}

class GeneratorTable {
    mutable std::vector<RistrettoPoint> G_;
    mutable std::vector<RistrettoPoint> H_;
    mutable std::mutex mtx_;

    void ensure_size(size_t n) const {
        if (n > BP_MAX_VECTOR_SIZE)
            throw std::runtime_error("pvac: generator size rejected");
        if (G_.size() != H_.size())
            throw std::runtime_error("pvac: generator table shape rejected");
        if (G_.size() >= n) return;
        size_t old = G_.size();
        const auto room = std::max(n, std::min(2 * old, BP_MAX_VECTOR_SIZE));
        if (G_.capacity() < n) G_.reserve(room);
        if (H_.capacity() < n) H_.reserve(room);
        try {
            G_.resize(n);
            H_.resize(n);
            lane_run(old, n, [&](size_t from, size_t to) {
                for (size_t i = from; i < to; ++i) {
                    G_[i] = hash_to_ristretto_point("pvac.bp.gen.G", i);
                    H_[i] = hash_to_ristretto_point("pvac.bp.gen.H", i);
                }
            });
        } catch (...) {
            G_.resize(old);
            H_.resize(old);
            throw;
        }
    }

public:
    GeneratorTable() = default;

    RistrettoPoint G(size_t i) const {
        if (i >= BP_MAX_VECTOR_SIZE)
            throw std::runtime_error("pvac: generator size rejected");
        std::lock_guard<std::mutex> lock(mtx_);
        ensure_size(i + 1);
        return G_[i];
    }

    RistrettoPoint H(size_t i) const {
        if (i >= BP_MAX_VECTOR_SIZE)
            throw std::runtime_error("pvac: generator size rejected");
        std::lock_guard<std::mutex> lock(mtx_);
        ensure_size(i + 1);
        return H_[i];
    }

    void precompute(size_t n) const {
        std::lock_guard<std::mutex> lock(mtx_);
        ensure_size(n);
    }

    std::vector<RistrettoPoint> G_vec(size_t n) const {
        std::lock_guard<std::mutex> lock(mtx_);
        ensure_size(n);
        return std::vector<RistrettoPoint>(G_.begin(), G_.begin() + n);
    }

    std::vector<RistrettoPoint> H_vec(size_t n) const {
        std::lock_guard<std::mutex> lock(mtx_);
        ensure_size(n);
        return std::vector<RistrettoPoint>(H_.begin(), H_.begin() + n);
    }
};

inline const GeneratorTable& generators() {
    static GeneratorTable table;
    return table;
}

inline const RistrettoPoint& pedersen_B() {
    static RistrettoPoint B = rist_G();
    return B;
}

inline const RistrettoPoint& pedersen_B_blinding() {
    static RistrettoPoint B_bl = rist_H();
    return B_bl;
}

inline size_t next_power_of_2(size_t n) {
    if (n == 0) return 1;
    if (n > BP_MAX_VECTOR_SIZE)
        throw std::runtime_error("pvac: vector size rejected");
    size_t out = 1;
    while (out < n) {
        if (out > BP_MAX_VECTOR_SIZE / 2)
            throw std::runtime_error("pvac: vector size overflow");
        out <<= 1;
    }
    return out;
}

inline size_t log2_size(size_t n) {
    if (n == 0 || n > BP_MAX_VECTOR_SIZE || (n & (n - 1)))
        throw std::runtime_error("pvac: log2 size rejected");
    size_t r = 0;
    while ((1ULL << r) < n) r++;
    return r;
}

}
}