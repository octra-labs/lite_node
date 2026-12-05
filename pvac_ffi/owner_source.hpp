// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#pragma once

#include "pvac_serialize.hpp"
#include "owner_statement.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <memory>

namespace owner_source {

enum class Result { match, signer, source, format, owner, amount };

inline Bytes stored_hash(const std::vector<uint8_t>& image) {
    pvac::Sha256 hash;
    hash.init();
    constexpr char prefix[] = "hfhe_v1|";
    hash.update(prefix, sizeof(prefix) - 1);
    constexpr size_t chunk = 3 * 1024;
    std::array<uint8_t, 4 * (chunk / 3) + 1> text;
    for (size_t offset = 0; offset < image.size();) {
        const size_t size = std::min(image.size() - offset, chunk);
        const int count = EVP_EncodeBlock(text.data(), image.data() + offset, static_cast<int>(size));
        hash.update(text.data(), count);
        offset += size;
    }
    Bytes digest;
    hash.finish(digest.data());
    return digest;
}

inline bool signer_matches(const Bytes& seed, const Bytes& signer) {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()),
        EVP_PKEY_free);
    Bytes actual;
    size_t size = actual.size();
    return key && EVP_PKEY_get_raw_public_key(key.get(), actual.data(), &size) == 1
        && size == actual.size() && actual == signer;
}

inline Result read(const Bytes& source, const std::vector<uint8_t>& image, pvac::Cipher& cipher) {
    if (stored_hash(image) != source) return Result::source;
    pvac_ser::Reader reader(image.data(), image.size());
    const auto wire = reader.header(pvac_ser::TAG_CIPHER);
    if (wire != pvac_ser::VERSION_V1 && wire != pvac_ser::VERSION_V2) return Result::format;
    std::string error;
    if (!pvac_ser::deserialize_cipher_checked(image.data(), image.size(), cipher, error)
        || cipher.slots != 1 || cipher.L.empty()) return Result::format;
    return Result::match;
}

inline Result check(const Statement& statement, const std::vector<uint8_t>& image,
    const Bytes& seed, const Bytes& blind) {
    if (!signer_matches(seed, statement.signer)) return Result::signer;
    pvac::Cipher cipher;
    const auto input = read(statement.source, image, cipher);
    if (input != Result::match) return input;
    pvac::PubKey pk;
    pvac::SecKey sk;
    pvac::keygen_from_seed(pvac::Params{}, pk, sk, seed.data());
    if (!pvac::is_cipher_compatible_with_pubkey(pk, cipher)) return Result::format;
    for (const auto& layer : cipher.L) {
        if (layer.rule == pvac::RRule::BASE &&
            layer.seed.ztag != pvac::prg_layer_ztag(pk.canon_tag, layer.seed.nonce))
            return Result::owner;
    }
    pvac::legacy_v1_matrix(pk);
    int64_t raw = 0;
    if (!pvac::fp_to_i64(pvac::dec_value_legacy_mask(pk, sk, cipher), raw) || raw < 0)
        return Result::amount;
    const auto point = pvac::pedersen_commit(pvac::bp::sc_from_u64(raw), pvac::sc_reduce256(blind.data()));
    return point == statement.amount ? Result::match : Result::amount;
}

}