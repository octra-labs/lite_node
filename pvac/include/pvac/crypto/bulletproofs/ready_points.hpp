// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#pragma once

#include <atomic>
#include <memory>
#include "generators.hpp"
#include "inner_product.hpp"

namespace pvac {
namespace bp {

inline ProverPoint generator_terms(const ExtPoint& p, const Fe25519& inverse) {
    if (fe_is_zero(p.T)) return prover_point(rist_encode(p));
    const auto x = fe_mul(p.X, inverse);
    const auto y = fe_mul(p.Y, inverse);
    const auto t = fe_mul(p.T, inverse);
    const bool turn = fe_is_negative(t);
    const auto first = turn ? fe_mul(y, fe_sqrtm1()) : x;
    const auto second = turn ? fe_mul(x, fe_sqrtm1()) : y;
    const bool negate = fe_is_negative(first);
    const auto a = fe_cneg(first, negate);
    const auto b = fe_cneg(second, negate);
    return {fe_sub(b, a), fe_add(b, a), fe_mul(fe_cneg(t, turn), ed_2d())};
}

class ReadyPoints {
    const std::vector<ProverPoint> g_;
    const std::vector<ProverPoint> h_;

    static std::vector<ProverPoint> series(const char* domain, size_t n) {
        std::vector<ProverPoint> points(n);
        lane_run(0, n, [&](size_t first, size_t last) {
            constexpr size_t chunk = 128;
            std::array<ExtPoint, chunk> block;
            std::array<Fe25519, chunk> prefix;
            while (first < last) {
                const auto count = std::min(chunk, last - first);
                auto product = fe_one();
                for (size_t i = 0; i < count; ++i) {
                    block[i] = generator_map(domain, first + i);
                    prefix[i] = product;
                    product = fe_mul(product, block[i].Z);
                }
                if (fe_is_zero(product)) throw std::runtime_error("pvac: generator scale is zero");
                auto inverse = fe_inv(product);
                for (size_t i = count; i-- > 0;) {
                    points[first + i] = generator_terms(block[i], fe_mul(inverse, prefix[i]));
                    inverse = fe_mul(inverse, block[i].Z);
                }
                first += count;
            }
        });
        return points;
    }

    explicit ReadyPoints(size_t n)
        : g_(series("pvac.bp.gen.G", n)), h_(series("pvac.bp.gen.H", n)) {}

    ReadyPoints(std::vector<ProverPoint> g, std::vector<ProverPoint> h)
        : g_(std::move(g)), h_(std::move(h)) {}

    friend class ReadyTable;

public:
    size_t size() const { return g_.size(); }
    const ProverPoint& G(size_t i) const { return g_.at(i); }
    const ProverPoint& H(size_t i) const { return h_.at(i); }
};

class ReadyTable {
    std::mutex build_;
    std::shared_ptr<const ReadyPoints> points_;
    std::atomic<size_t> sums_{0};
    std::atomic<size_t> rejected_{0};

public:
    void restore(std::vector<ProverPoint> g, std::vector<ProverPoint> h);

    void build(size_t n) {
        if (n == 0 || n > BP_MAX_VECTOR_SIZE)
            throw std::runtime_error("pvac: ready size rejected");
        std::lock_guard<std::mutex> lock(build_);
        if (std::atomic_load(&points_))
            throw std::runtime_error("pvac: ready table already exists");
        std::shared_ptr<const ReadyPoints> points(new ReadyPoints(n));
        std::atomic_store(&points_, std::move(points));
    }

    std::shared_ptr<const ReadyPoints> get(size_t n) const {
        auto points = std::atomic_load(&points_);
        return points && n > 0 && n <= points->size() ? points : nullptr;
    }

    size_t size() const {
        const auto points = std::atomic_load(&points_);
        return points ? points->size() : 0;
    }

    size_t sums() const { return sums_.load(std::memory_order_relaxed); }
    void summed() { sums_.fetch_add(1, std::memory_order_relaxed); }
    size_t rejected() const { return rejected_.load(std::memory_order_relaxed); }
    void reject() { rejected_.fetch_add(1, std::memory_order_relaxed); }
};

inline ReadyTable& ready_table() {
    static ReadyTable table;
    return table;
}

inline size_t ready_width(size_t count) {
    return msm_window(count);
}

inline RistrettoPoint ready_sum(
    const ReadyPoints& points,
    const std::vector<Scalar>& scalars,
    size_t n,
    const std::vector<RistrettoPoint>& rest
) {
    if (n == 0 || n > points.size() || rest.size() > scalars.size()
        || scalars.size() - rest.size() != 2 * n || scalars.size() < 3)
        throw std::runtime_error("pvac: ready point count rejected");
    std::vector<ProverPoint> decoded;
    decoded.reserve(rest.size());
    for (const auto& point : rest) decoded.push_back(prover_point(point));
    std::vector<std::array<uint8_t, 32>> bytes(scalars.size());
    for (size_t i = 0; i < scalars.size(); ++i) sc_tobytes(bytes[i].data(), scalars[i]);
    const size_t width = ready_width(scalars.size());
    const size_t count = (size_t{1} << width) - 1;
    const size_t windows = (256 + width - 1) / width;
    const auto collect = [&](std::vector<ExtPoint>& buckets, size_t window) {
        std::fill(buckets.begin(), buckets.end(), ext_identity());
        const size_t bit = window * width;
        for (size_t i = 0; i < scalars.size(); ++i) {
            const size_t index = msm_digit(bytes[i], bit, width);
            if (index == 0) continue;
            const auto& point = i < n ? points.G(i)
                : i < 2 * n ? points.H(i - n) : decoded[i - 2 * n];
            buckets[index - 1] = prover_add(buckets[index - 1], point);
        }
        ExtPoint running = ext_identity();
        ExtPoint sum = ext_identity();
        for (size_t i = count; i > 0; --i) {
            running = ext_add(running, buckets[i - 1]);
            sum = ext_add(sum, running);
        }
        return sum;
    };
    std::vector<ExtPoint> sums, serial;
    if (lane_count<8>(n) == 1) {
        serial.resize(count);
    } else {
        sums.resize(windows);
        lane_run<8>(0, n, [&](size_t first, size_t last) {
            const size_t begin = windows * first / n;
            const size_t end = windows * last / n;
            std::vector<ExtPoint> buckets(count);
            for (size_t window = begin; window < end; ++window) sums[window] = collect(buckets, window);
        });
    }
    ExtPoint result = ext_identity();
    for (size_t window = windows; window > 0; --window) {
        for (size_t bit = 0; bit < width; ++bit) result = ext_double(result);
        result = ext_add(result, sums.empty() ? collect(serial, window - 1) : sums[window - 1]);
    }
    const auto encoded = rist_encode(result);
    ready_table().summed();
    return encoded;
}

inline auto ready_prefix(size_t count) {
    constexpr char domain[] = "pvac.ready.points";
    constexpr auto n = sizeof(domain) - 1;
    std::array<uint8_t, n + 8> bytes;
    std::copy_n(domain, n, bytes.begin());
    for (size_t i = 0; i < 8; ++i) bytes[n + i] = uint8_t(uint64_t{count} >> (8 * i));
    return bytes;
}

inline constexpr size_t point_bytes = 96;
using PointBlock = std::array<uint8_t, point_bytes * 128>;

template<class Write>
inline void ready_bytes(const ReadyPoints& points, Write write) {
    const auto prefix = ready_prefix(points.size());
    write(prefix.data(), prefix.size());
    PointBlock block;
    for (bool second : {false, true}) {
        for (size_t i = 0; i < points.size();) {
            const auto rows = std::min(points.size() - i, block.size() / point_bytes);
            for (size_t j = 0; j < rows; ++j) {
                const auto& point = second ? points.H(i + j) : points.G(i + j);
                auto* row = block.data() + j * point_bytes;
                fe_tobytes(row, point.minus);
                fe_tobytes(row + 32, point.plus);
                fe_tobytes(row + 64, point.product);
            }
            write(block.data(), rows * point_bytes);
            i += rows;
        }
    }
}

inline std::array<uint8_t, 32> ready_digest(const ReadyPoints& points) {
    Sha256 digest;
    digest.init();
    ready_bytes(points, [&](const uint8_t* bytes, size_t size) { digest.update(bytes, size); });
    std::array<uint8_t, 32> result;
    digest.finish(result.data());
    return result;
}

inline constexpr size_t ready_capacity = 1048576;

inline constexpr std::array<uint8_t, 32> ready_hash{
    0xec, 0x99, 0x23, 0xec, 0x13, 0x41, 0x51, 0xb1,
    0x33, 0x5d, 0xcb, 0xda, 0xe7, 0x82, 0x49, 0x0e,
    0xa2, 0x24, 0x4f, 0xf2, 0xe2, 0x3d, 0x07, 0xa2,
    0x59, 0xb8, 0xb5, 0xa3, 0x4c, 0x79, 0x2f, 0xd0
};

inline void ReadyTable::restore(std::vector<ProverPoint> g, std::vector<ProverPoint> h) {
    if (g.size() != ready_capacity || h.size() != ready_capacity)
        throw std::runtime_error("pvac: point image row count");
    std::lock_guard<std::mutex> lock(build_);
    if (std::atomic_load(&points_)) throw std::runtime_error("pvac: ready table already exists");
    std::shared_ptr<const ReadyPoints> points(new ReadyPoints(std::move(g), std::move(h)));
    if (ready_digest(*points) != ready_hash) throw std::runtime_error("pvac: decoded point digest");
    std::atomic_store(&points_, std::move(points));
}

inline bool ready_check() {
    const auto points = ready_table().get(ready_capacity);
    return points && points->size() == ready_capacity && ready_digest(*points) == ready_hash;
}

}
}