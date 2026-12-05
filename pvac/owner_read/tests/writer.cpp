// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#include "pvac_serialize.hpp"
#include <openssl/evp.h>
#include <charconv>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <memory>
#include <string_view>

static uint64_t number(std::string_view text) {
    uint64_t value{};
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value);
    if (result.ec != std::errc{} || result.ptr != end) throw std::invalid_argument("expected a number");
    return value;
}

static int sample(const char* file, uint64_t wallet, uint64_t raw, bool history) {
    if (wallet > 255 || raw > INT64_MAX) return 2;
    std::array<uint8_t, 32> seed{}, nonce{}, signer{};
    seed.fill(static_cast<uint8_t>(wallet));
    nonce.fill(73);
    pvac::PubKey pk;
    pvac::SecKey sk;
    pvac::keygen_from_seed(pvac::Params{}, pk, sk, seed.data());
    auto ct = pvac::enc_value_seeded(pk, sk, raw, nonce.data());
    if (history) {
        for (uint8_t step = 1; step <= 26; ++step) {
            nonce[0] = step;
            const auto change = pvac::enc_value_seeded(pk, sk, 1, nonce.data());
            ct = step % 2 ? pvac::ct_add(pk, ct, change) : pvac::ct_sub(pk, ct, change);
        }
    }
    const auto image = pvac_ser::serialize_cipher(ct);
    const auto value = pvac::dec_value(pk, sk, pvac_ser::deserialize_cipher(image.data(), image.size()));
    if (value.hi != 0 || value.lo != raw) return 1;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ed(
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()), EVP_PKEY_free);
    size_t len = signer.size();
    if (!ed || EVP_PKEY_get_raw_public_key(ed.get(), signer.data(), &len) != 1 || len != signer.size()) return 1;
    std::ofstream output(file, std::ios::binary);
    output.write(reinterpret_cast<const char*>(image.data()), image.size());
    output.close();
    if (!output) return 1;
    const auto point = pvac::pedersen_commit(pvac::bp::sc_from_u64(raw), pvac::bp::sc_from_u64(63));
    std::cout << std::hex << std::setfill('0');
    for (const auto& part : {signer, point, pk.H_digest}) {
        for (const auto byte : part) std::cout << std::setw(2) << unsigned(byte);
        std::cout << '\n';
    }
    std::cout << pk.canon_tag << '\n';
    return 0;
}

int main(int argc, char** argv) {
    if (argc == 5) {
        const std::string_view mode(argv[1]);
        if (mode == "--sample" || mode == "--history")
            return sample(argv[2], number(argv[3]), number(argv[4]), mode == "--history");
    }
    if (argc != 2) return 2;
    std::ifstream input(argv[1], std::ios::binary);
    if (!input) return 2;
    const std::vector<uint8_t> bytes{std::istreambuf_iterator<char>(input), {}};
    const auto cipher = pvac_ser::deserialize_cipher(bytes.data(), bytes.size());
    std::array<uint8_t, 32> seed;
    seed.fill(31);
    pvac::PubKey key;
    pvac::SecKey secret;
    pvac::keygen_from_seed(pvac::Params{}, key, secret, seed.data());
    const auto value = pvac::dec_value(key, secret, cipher);
    if (value.lo != 7 || value.hi != 0) return 1;
    std::cout << std::hex << std::setfill('0');
    for (const auto byte : key.H_digest) std::cout << std::setw(2) << unsigned(byte);
    std::cout << '\n';
    for (const auto& layer : cipher.L) {
        if (layer.rule != pvac::RRule::BASE) return 1;
        const auto mask = pvac::prf_R(key, secret, layer.seed);
        std::cout << layer.seed.ztag << ' ' << layer.seed.nonce.lo << ' ' << layer.seed.nonce.hi
            << ' ' << std::setw(16) << mask.hi << std::setw(16) << mask.lo << '\n';
    }
    const auto print = [](const auto& point) {
        for (auto byte : point) std::cout << std::setw(2) << unsigned(byte);
        std::cout << '\n';
    };
    print(pvac::rist_H());
    print(pvac::pedersen_commit(pvac::bp::sc_from_u64(7), pvac::bp::sc_from_u64(63)));
}