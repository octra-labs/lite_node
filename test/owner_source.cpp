// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#include "owner_source.hpp"
#include <charconv>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string_view>

using owner_source::Bytes;
using owner_source::Result;
using owner_source::Statement;

static Bytes bytes(std::string_view hex) {
    Bytes data;
    if (hex.size() != 2 * data.size()) throw std::invalid_argument("digest length");
    for (size_t i = 0; i < data.size(); ++i) {
        const char* start = hex.data() + 2 * i;
        const auto result = std::from_chars(start, start + 2, data[i], 16);
        if (result.ec != std::errc{} || result.ptr != start + 2)
            throw std::invalid_argument("digest digit");
    }
    return data;
}

static void expect(const char* name, Result expected, Result actual) {
    if (actual != expected) throw std::runtime_error(name);
    std::cout << name << ": ok\n";
}

static void public_checks(std::vector<uint8_t> result) {
    const Statement tx{
        bytes("43046bfe4092b3e94994eada15dcc20d8aaa07b658fd3954eb8e0efb8bdca5de"),
        bytes("dddc00655f89c131662c7bc860f607b74dc4b2cc57153b6f4675b5b744e19166"),
        bytes("64e271c289f70f17f2cfb015ec4d1717af7cd9ac34c83840581d5b7887e9e961")
    };
    const auto matches = [&] { return owner_source::public_matches(tx, result.data(), result.size()); };
    if (!matches()) throw std::runtime_error("public statement differs");
    for (size_t offset : {0, 32, 64, 96, 104}) {
        result[offset] ^= 1;
        if (matches()) throw std::runtime_error("changed public statement accepted");
        result[offset] ^= 1;
    }
    result.pop_back();
    if (matches()) throw std::runtime_error("short public statement accepted");
    std::cout << "public source, signer, amount and matrix: ok\n";
}

static void destination(const Bytes& blind, const Statement& statement) {
    Bytes seed{};
    seed.fill(92);
    pvac::PubKey pk;
    pvac::SecKey sk;
    pvac::keygen_from_seed(pvac::Params{}, pk, sk, seed.data());
    const auto cipher = pvac::enc_value(pk, sk, 7);
    const auto rule = pvac::ScalarRule::Wide;
    const auto opening = pvac::sc_reduce256(blind.data());
    const auto proof = pvac::make_zero_proof_amount_range(pk, sk, cipher, 7, opening, rule, true);
    if (!pvac::verify_zero_amount_range(pk, cipher, proof, statement.amount, rule, true))
        throw std::runtime_error("destination amount");
    const auto different = pvac::pedersen_commit(pvac::bp::sc_from_u64(8), opening);
    if (pvac::verify_zero_amount_range(pk, cipher, proof, different, rule, true))
        throw std::runtime_error("destination accepts different amount");
    std::cout << "destination range and changed amount: ok\n";
}

static void run(std::vector<uint8_t> image) {
    const auto signer = bytes("43046bfe4092b3e94994eada15dcc20d8aaa07b658fd3954eb8e0efb8bdca5de");
    const auto digest = bytes("dddc00655f89c131662c7bc860f607b74dc4b2cc57153b6f4675b5b744e19166");
    Bytes seed, blind{};
    seed.fill(31);
    blind[0] = 63;
    const auto point = [&](uint64_t raw) {
        return pvac::pedersen_commit(pvac::bp::sc_from_u64(raw), pvac::sc_reduce256(blind.data()));
    };
    const Statement statement{signer, digest, point(7)};
    std::vector<uint8_t> public_bytes;
    for (const auto& part : {signer, digest, statement.amount})
        public_bytes.insert(public_bytes.end(), part.begin(), part.end());
    const auto matrix = bytes("a35d9c4afd3f846abd53a542a662a4fc1b0b84050904adbfaf38f1bdd122de19");
    public_bytes.insert(public_bytes.end(), {0xfb, 0x65, 0x0c, 0xcf, 0xe0, 0x1b, 0x06, 0xa6});
    public_bytes.insert(public_bytes.end(), matrix.begin(), matrix.end());
    public_checks(public_bytes);
    const auto check = [&](Statement input, Bytes secret, Bytes opening) {
        return owner_source::check(input, image, secret, opening);
    };
    expect("old writer 7 raw", Result::match, check(statement, seed, blind));
    expect("8 raw", Result::amount, check({signer, digest, point(8)}, seed, blind));
    Bytes other = blind;
    ++other[0];
    expect("other opening", Result::amount, check(statement, seed, other));
    other = seed;
    ++other[0];
    expect("other seed", Result::signer, check(statement, other, blind));
    other = signer;
    ++other[0];
    expect("other signer", Result::signer, check({other, digest, point(7)}, seed, blind));
    auto stored = pvac_ser::deserialize_cipher(image.data(), image.size());
    if (stored.L.front().rule != pvac::RRule::BASE) throw std::runtime_error("first layer");
    auto changed = image;
    pvac_ser::Reader reader(changed.data(), changed.size());
    reader.header(pvac_ser::TAG_CIPHER);
    reader.u64();
    reader.u64();
    reader.u8();
    changed.at(changed.size() - reader.remaining()) ^= 1;
    expect("other layer owner", Result::owner, owner_source::check(
        {signer, owner_source::stored_hash(changed), point(7)}, changed, seed, blind));
    image.push_back(0);
    expect("changed bytes", Result::source, check(statement, seed, blind));
    expect("trailing byte", Result::format,
           check({signer, owner_source::stored_hash(image), point(7)}, seed, blind));
    destination(blind, statement);
}

int main(int argc, char** argv) {
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--public") {
            std::ifstream file(argv[2], std::ios::binary);
            if (!file) return 2;
            public_checks({std::istreambuf_iterator<char>(file), {}});
            return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--source") {
            const std::vector<uint8_t> image{std::istreambuf_iterator<char>(std::cin), {}};
            pvac::Cipher cipher;
            expect("stored source", Result::match, owner_source::read(bytes(argv[2]), image, cipher));
            std::cout << "layers = " << cipher.L.size() << "\nedges = " << cipher.E.size() << '\n';
            return 0;
        }
        if (argc != 2) return 2;
        std::ifstream file(argv[1], std::ios::binary);
        if (!file) return 2;
        run({std::istreambuf_iterator<char>(file), {}});
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}