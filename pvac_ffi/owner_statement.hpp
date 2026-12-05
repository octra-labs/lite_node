// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#pragma once

#include "pvac/pvac.hpp"
#include "pvac/crypto/legacy_profile.hpp"
#include <algorithm>

namespace owner_source {

using Bytes = std::array<uint8_t, 32>;

struct Statement {
    Bytes signer;
    Bytes source;
    pvac::RistrettoPoint amount;
};

inline bool matrix_matches(const uint8_t* bytes) {
    pvac::PubKey historical;
    historical.prm = pvac::Params{};
    historical.canon_tag = pvac::load_le64(bytes);
    pvac::legacy_v1_matrix(historical);
    return std::equal(historical.H_digest.begin(), historical.H_digest.end(), bytes + 8);
}

inline bool public_matches(const Statement& tx, const uint8_t* bytes, size_t size) {
    return bytes && size == 136 && std::equal(tx.signer.begin(), tx.signer.end(), bytes)
        && std::equal(tx.source.begin(), tx.source.end(), bytes + 32)
        && std::equal(tx.amount.begin(), tx.amount.end(), bytes + 64)
        && matrix_matches(bytes + 96);
}

}