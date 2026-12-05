// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#pragma once

#include "keygen.hpp"
#include "legacy_profile.hpp"

namespace pvac {

inline constexpr auto alias_checked_circuit = CircuitPrfProfile::MIMC_X5_V7;

inline bool supports_alias_rejection(const PubKey& pk) {
    return pk.circuit_prf_profile == alias_checked_circuit;
}

inline constexpr Params balance_terms{337, 8192, 16384, 192, 128, 128, 120.0, 0.55, 16.0,
    1200000, 4096, 16384, 1, 8, 0.48, 0.52, 8};

inline bool balance_key(const PubKey& pk) {
    const auto& terms = balance_terms;
    if (!legacy_params_equal(pk.prm, terms) || !supports_alias_rejection(pk))
        return false;
    if (pk.circuit_prf_key_commit == RistrettoPoint{} || !pubkey_powers_ok(pk))
        return false;
    ExtPoint point;
    if (!rist_decode(point, pk.circuit_prf_key_commit) || !fp_is_reduced(pk.omega_B)
        || ct::fp_is_one(pk.omega_B) || !ct::fp_is_one(fp_pow_u64(pk.omega_B, terms.B)))
        return false;
    if (pk.H.size() != static_cast<size_t>(terms.n_bits))
        return false;
    const auto permutation = gen_ubk_public(pk.canon_tag, terms.m_bits);
    if (pk.ubk.perm != permutation.perm || pk.ubk.inv != permutation.inv)
        return false;
    PubKey expected;
    expected.prm = terms;
    expected.canon_tag = pk.canon_tag;
    gen_H(expected);
    if (pk.H_digest != expected.H_digest)
        return false;
    for (size_t i = 0; i < expected.H.size(); ++i) {
        if (pk.H[i].nbits != expected.H[i].nbits || pk.H[i].w != expected.H[i].w)
            return false;
    }
    return true;
}

}