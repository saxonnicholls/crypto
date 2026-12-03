//
//  xwing_oracles_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  X-Wing against another implementation (@noble/post-quantum's ml_kem768_x25519), tests/fixtures/oracles/xwing.txt:
//  from each row's seed the same encapsulation key, from its eseed the same ciphertext and shared secret, and from
//  the ciphertext with one bit flipped (in the ML-KEM part, or in the X25519 part) the same other secret.
//
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/kem/xwing.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/oracles.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace xwing = snicholls::crypto::xwing;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::oracle_rows;
using snicholls::crypto::test::to_hex;

TEST(CryptoKemXWingOracles, TheSameSeedsGiveTheKeysCiphertextsAndSecretsOfAnotherImplementation)
{
    const auto sha = [](std::span<const std::uint8_t> bytes) { return to_hex(snicholls::crypto::detail::sha256::hash(bytes)); };
    int rows = 0, in_x25519 = 0;
    for (const auto& f : oracle_rows("xwing.txt")) {
        ASSERT_EQ(f.size(), 7u);
        const auto seed = hex_bytes(f[0]), eseed = hex_bytes(f[2]);
        ASSERT_EQ(seed.size(), 32u);
        ASSERT_EQ(eseed.size(), 64u);
        const auto pair = xwing::generate_key_derand(std::span<const std::uint8_t, 32>(seed.data(), 32));
        EXPECT_EQ(sha(pair.ek.bytes()), f[1]) << f[0];
        const auto made = xwing::encapsulate_derand(pair.ek, std::span<const std::uint8_t, 64>(eseed.data(), 64));
        EXPECT_EQ(sha(made.ct), f[3]) << f[0];
        EXPECT_EQ(to_hex(made.shared_secret.reveal()), f[4]) << f[0];
        EXPECT_TRUE(xwing::decapsulate(pair.dk, made.ct) == made.shared_secret);
        auto modified = made.ct;
        const std::size_t at = std::stoul(f[5]);
        modified.at(at) ^= 1;
        EXPECT_EQ(to_hex(xwing::decapsulate(pair.dk, modified).reveal()), f[6]) << f[0] << " byte " << at;
        in_x25519 += at >= xwing::ciphertext_size - 32 ? 1 : 0;
        ++rows;
    }
    EXPECT_EQ(rows, 40);
    EXPECT_EQ(in_x25519, 10);   // every fourth row modifies the X25519 part
}
