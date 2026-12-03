//
//  ml_kem_oracles_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  ML-KEM against another implementation (@noble/post-quantum), tests/fixtures/oracles/ml_kem.txt: from each row's
//  seed the same keys, from its m the same ciphertext and shared secret, and from the ciphertext with one bit
//  flipped the same implicitly rejected secret, byte for byte (keys and ciphertexts by their SHA-256).
//
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/mlkem/ml_kem.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/oracles.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace mlkem = snicholls::crypto::mlkem;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::oracle_rows;
using snicholls::crypto::test::to_hex;

namespace {

std::string sha(std::span<const std::uint8_t> bytes) { return to_hex(snicholls::crypto::detail::sha256::hash(bytes)); }

// One row, when it is of rank K
template <std::size_t K>
bool replay(const std::vector<std::string>& f)
{
    if (f[0] != (K == 2 ? "512" : K == 3 ? "768" : "1024"))
        return false;
    const auto seed = hex_bytes(f[1]), m = hex_bytes(f[4]);
    EXPECT_EQ(seed.size(), 64u);
    EXPECT_EQ(m.size(), 32u);
    if (seed.size() != 64 || m.size() != 32)
        return true;
    const auto pair = mlkem::keygen_internal<K>(std::span<const std::uint8_t, 32>(seed.data(), 32), std::span<const std::uint8_t, 32>(seed.data() + 32, 32));
    EXPECT_EQ(sha(pair.ek.bytes()), f[2]) << f[1];
    EXPECT_EQ(sha(pair.dk.reveal()), f[3]) << f[1];
    const auto made = mlkem::encaps_internal<K>(pair.ek, std::span<const std::uint8_t, 32>(m.data(), 32));
    EXPECT_EQ(sha(made.ct), f[5]) << f[1];
    EXPECT_EQ(to_hex(made.shared_secret.reveal()), f[6]) << f[1];
    EXPECT_TRUE(mlkem::decaps<K>(pair.dk, made.ct) == made.shared_secret);
    auto modified = made.ct;
    modified.at(std::stoul(f[7])) ^= 1;
    EXPECT_EQ(to_hex(mlkem::decaps<K>(pair.dk, modified).reveal()), f[8]) << f[1] << " byte " << f[7];
    return true;
}

} // namespace

TEST(CryptoMlKemOracles, TheSameSeedsGiveTheKeysCiphertextsAndSecretsOfAnotherImplementation)
{
    int rows = 0, replayed = 0;
    for (const auto& f : oracle_rows("ml_kem.txt")) {
        ASSERT_EQ(f.size(), 9u);
        replayed += replay<2>(f) || replay<3>(f) || replay<4>(f) ? 1 : 0;
        ++rows;
    }
    EXPECT_EQ(rows, 72);
    EXPECT_EQ(replayed, rows);
}
