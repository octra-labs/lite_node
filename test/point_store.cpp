// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#include <cstdio>
#include <cstdlib>
#include <new>
#include "pvac/crypto/bulletproofs/generators.hpp"

namespace {
thread_local bool counting = false;
thread_local size_t bytes = 0;
thread_local size_t calls = 0;
thread_local size_t fail_at = 0;
}

void* operator new(std::size_t n) {
    if (counting) {
        ++calls;
        if (fail_at && calls == fail_at) throw std::bad_alloc();
        bytes += n;
    }
    if (auto p = std::malloc(n ? n : 1)) return p;
    throw std::bad_alloc();
}

void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

int main() {
    using namespace pvac::bp;
    constexpr size_t count = 512;
    GeneratorTable series;
    counting = true;
    for (size_t i = 0; i < count; ++i) {
        series.G(i);
        series.H(i);
    }
    counting = false;
    std::printf("event = point_store rows = %zu bytes = %zu allocations = %zu\n", count, bytes, calls);
    if (bytes > 8 * count * sizeof(pvac::RistrettoPoint)) {
        std::fputs("point table copied its prefix on growth\n", stderr);
        return 1;
    }
    for (size_t fault : {size_t{1}, size_t{2}}) {
        GeneratorTable table;
        table.precompute(32);
        const auto first = table.G(0), last = table.H(31);
        calls = 0;
        fail_at = fault;
        bool refused = false;
        counting = true;
        try { table.precompute(33); } catch (const std::bad_alloc&) { refused = true; }
        counting = false;
        if (!refused || table.G(0) != first || table.H(31) != last) return 2;
        if (table.G(32) != series.G(32) || table.H(32) != series.H(32)) return 3;
    }
    std::puts("event = point_store recovery = passed");
}