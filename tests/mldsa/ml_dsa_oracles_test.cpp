//
//  ml_dsa_oracles_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  ML-DSA against another implementation (@noble/post-quantum), tests/fixtures/oracles/ml_dsa.txt: from each row's
//  seed the same public key, from its message and context the same deterministic signature (by SHA-256), and on the
//  row's modification of the signature, the key, the message or the context the same verdict.
//
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/mldsa/ml_dsa.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/oracles.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace mldsa = snicholls::crypto::mldsa;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::oracle_rows;
using snicholls::crypto::test::to_hex;

namespace {

std::string sha(std::span<const std::uint8_t> bytes) { return to_hex(snicholls::crypto::detail::sha256::hash(bytes)); }

// One row, when it is of parameter set P: false for another set
template <class P>
bool replay(const std::vector<std::string>& f, std::string_view set, int& refused)
{
    if (f[0] != set)
        return false;
    const auto seed = hex_bytes(f[1]);
    auto message = hex_bytes(f[3]), context = hex_bytes(f[4]);
    EXPECT_EQ(seed.size(), 32u);
    if (seed.size() != 32)
        return true;
    const auto pair = mldsa::keygen_internal<P>(std::span<const std::uint8_t, 32>(seed.data(), 32));
    EXPECT_EQ(sha(pair.public_key.bytes), f[2]) << f[1];
    const auto made = mldsa::sign_deterministic(pair.private_key, message, context);
    EXPECT_TRUE(made.is_ok());
    if (!made.is_ok())
        return true;
    EXPECT_EQ(sha(made.unwrap().bytes), f[5]) << f[1];

    // What the oracle was given to verify
    std::vector<std::uint8_t> signature(made.unwrap().bytes.begin(), made.unwrap().bytes.end());
    std::vector<std::uint8_t> key(pair.public_key.bytes.begin(), pair.public_key.bytes.end());
    const std::string& how = f[6];
    if (how.rfind("sig:", 0) == 0)
        signature.at(std::stoul(how.substr(4))) ^= 1;
    else if (how.rfind("pk:", 0) == 0)
        key.at(std::stoul(how.substr(3))) ^= 1;
    else if (how == "msg")
        message.push_back(0);
    else if (how == "ctx")
        context.push_back(0);
    else if (how == "short")
        signature.pop_back();
    else if (how == "long")
        signature.push_back(0);
    else
        EXPECT_EQ(how, "none");
    const auto read_key = mldsa::public_key<P>::from_bytes(key);
    const auto read_signature = mldsa::signature<P>::from_bytes(signature);
    const bool valid = read_key.is_ok() && read_signature.is_ok() &&
                       mldsa::verify(read_key.unwrap(), message, context, read_signature.unwrap()).is_ok();
    EXPECT_EQ(valid ? "valid" : "invalid", f[7]) << f[0] << " " << f[1] << " " << how;
    refused += valid ? 0 : 1;
    return true;
}

} // namespace

TEST(CryptoMlDsaOracles, TheSameSeedsGiveTheKeysSignaturesAndVerdictsOfAnotherImplementation)
{
    int rows = 0, replayed = 0, refused = 0;
    for (const auto& f : oracle_rows("ml_dsa.txt")) {
        ASSERT_EQ(f.size(), 8u);
        replayed += replay<mldsa::ml_dsa_44>(f, "44", refused) || replay<mldsa::ml_dsa_65>(f, "65", refused) ||
                            replay<mldsa::ml_dsa_87>(f, "87", refused)
                        ? 1
                        : 0;
        ++rows;
    }
    EXPECT_EQ(rows, 162);
    EXPECT_EQ(replayed, rows);
    EXPECT_EQ(refused, 126);   // seven of every nine rows are modified
}
