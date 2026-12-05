// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

extern "C" {
#include <caml/mlvalues.h>
#include <caml/memory.h>
#include <caml/fail.h>
#include <caml/threads.h>
}

#include <cstdio>
#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>
#include "pvac/crypto/bulletproofs/ready_points.hpp"

enum class ReadyFault { None, Memory, Failed };

template<class F>
static intnat ready_run(F run) {
    intnat result = 0;
    ReadyFault fault = ReadyFault::None;
    char error[256]{};
    caml_enter_blocking_section();
    try { result = run(); }
    catch (const std::bad_alloc&) { fault = ReadyFault::Memory; }
    catch (const std::exception& value) {
        fault = ReadyFault::Failed;
        std::snprintf(error, sizeof(error), "%s", value.what());
    }
    catch (...) { fault = ReadyFault::Failed; }
    caml_leave_blocking_section();
    switch (fault) {
        case ReadyFault::None: break;
        case ReadyFault::Memory: caml_raise_out_of_memory();
        case ReadyFault::Failed: caml_failwith(error[0] ? error : "ready operation failed");
    }
    return result;
}

extern "C" CAMLprim value octra_ready_build(value size) {
    CAMLparam1(size);
    const intnat n = Long_val(size);
    if (n <= 0) caml_invalid_argument("ready size must be positive");
    ready_run([=] { pvac::bp::ready_table().build(static_cast<size_t>(n)); return intnat{0}; });
    CAMLreturn(Val_unit);
}

extern "C" CAMLprim value octra_ready_check(value unit) {
    CAMLparam1(unit);
    const auto result = ready_run([] { return pvac::bp::ready_check() ? 1 : 0; });
    CAMLreturn(Val_bool(result));
}

extern "C" CAMLprim value octra_ready_read(value file) {
    CAMLparam1(file);
    const int fd = Int_val(file);
    ready_run([fd] {
        using namespace pvac;
        using namespace pvac::bp;
        auto prefix = ready_prefix(ready_capacity);
        const auto length = prefix.size() + 2 * ready_capacity * point_bytes;
        struct stat info;
        if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size != off_t(length))
            throw std::runtime_error("pvac: point image size");
        Sha256 hash;
        hash.init();
        auto read = [&](uint8_t* dest, size_t n) {
            size_t used = 0;
            while (used < n) {
                const auto got = ::read(fd, dest + used, n - used);
                if (got < 0 && errno == EINTR) continue;
                if (got <= 0) throw std::runtime_error("pvac: point image read");
                used += size_t(got);
            }
            hash.update(dest, n);
        };
        auto header = prefix;
        read(header.data(), header.size());
        if (header != prefix) throw std::runtime_error("pvac: point image header");
        PointBlock block;
        auto series = [&] {
            std::vector<ProverPoint> rows(ready_capacity);
            for (size_t i = 0; i < rows.size();) {
                const auto count = std::min(rows.size() - i, block.size() / point_bytes);
                read(block.data(), count * point_bytes);
                for (size_t j = 0; j < count; ++j) {
                    const auto* row = block.data() + j * point_bytes;
                    rows[i + j] = {fe_frombytes(row), fe_frombytes(row + 32), fe_frombytes(row + 64)};
                }
                i += count;
            }
            return rows;
        };
        auto g = series();
        auto h = series();
        uint8_t extra;
        ssize_t end;
        do { end = ::read(fd, &extra, 1); } while (end < 0 && errno == EINTR);
        if (end != 0) throw std::runtime_error("pvac: point image length changed");
        std::array<uint8_t, 32> sum;
        hash.finish(sum.data());
        if (sum != ready_hash) throw std::runtime_error("pvac: point image digest");
        ready_table().restore(std::move(g), std::move(h));
        return 0;
    });
    CAMLreturn(Val_unit);
}

extern "C" CAMLprim value octra_ready_write(value file) {
    CAMLparam1(file);
    const int fd = Int_val(file);
    ready_run([fd] {
        using namespace pvac::bp;
        const auto points = ready_table().get(ready_capacity);
        if (!points || !ready_check()) throw std::runtime_error("pvac: point image not prepared");
        ready_bytes(*points, [fd](const uint8_t* bytes, size_t n) {
            while (n != 0) {
                const auto sent = ::write(fd, bytes, n);
                if (sent < 0 && errno == EINTR) continue;
                if (sent <= 0) throw std::runtime_error("pvac: point image write");
                bytes += sent;
                n -= size_t(sent);
            }
        });
        return 0;
    });
    CAMLreturn(Val_unit);
}

extern "C" CAMLprim value octra_ready_capacity(value unit) {
    CAMLparam1(unit);
    CAMLreturn(Val_long(pvac::bp::ready_capacity));
}

extern "C" CAMLprim value octra_ready_gates(value unit) {
    CAMLparam1(unit);
    const auto result = ready_run([] { return pvac::bp::ready_table().size(); });
    CAMLreturn(Val_long(result));
}

extern "C" CAMLprim value octra_ready_sums(value unit) {
    CAMLparam1(unit);
    const auto result = ready_run([] { return pvac::bp::ready_table().sums(); });
    CAMLreturn(Val_long(result));
}

extern "C" CAMLprim value octra_ready_rejected(value unit) {
    CAMLparam1(unit);
    const auto result = ready_run([] { return pvac::bp::ready_table().rejected(); });
    CAMLreturn(Val_long(result));
}