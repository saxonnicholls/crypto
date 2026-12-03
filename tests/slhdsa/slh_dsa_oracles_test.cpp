//
//  slh_dsa_oracles_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  SLH-DSA against another implementation (@noble/post-quantum), tests/fixtures/oracles/slh_dsa.txt: from each
//  row's seeds the same public key, from its message and context the same deterministic signature (by SHA-256), and
//  on the row's modification of the signature, the key, the message or the context the same verdict. All twelve
//  parameter sets; the six small ones, whose signatures take seconds, sign once each.
//
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/slhdsa/slh_dsa.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/oracles.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace slhdsa = snicholls::crypto::slhdsa;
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
    constexpr std::size_t n = P::n;
    const auto seed = hex_bytes(f[1]);
    auto message = hex_bytes(f[3]), context = hex_bytes(f[4]);
    EXPECT_EQ(seed.size(), 3 * n);
    if (seed.size() != 3 * n)
        return true;
    const auto sk = slhdsa::keygen_internal<P>(std::span<const std::uint8_t, n>(seed.data(), n), std::span<const std::uint8_t, n>(seed.data() + n, n),
                                               std::span<const std::uint8_t, n>(seed.data() + 2 * n, n));
    const auto pk = sk.public_key();
    EXPECT_EQ(sha(pk.bytes), f[2]) << f[1];
    std::vector<std::uint8_t> signature(P::signature_size);
    const auto made = slhdsa::sign_deterministic<P>(sk, message, context, std::span<std::uint8_t, P::signature_size>(signature));
    EXPECT_TRUE(made.is_ok());
    if (!made.is_ok())
        return true;
    EXPECT_EQ(sha(signature), f[5]) << f[0] << " " << f[1];

    // What the oracle was given to verify
    std::vector<std::uint8_t> key(pk.bytes.begin(), pk.bytes.end());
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
    const auto read_key = slhdsa::public_key<P>::from_bytes(key);
    const bool valid = read_key.is_ok() && slhdsa::verify(read_key.unwrap(), message, signature, context).is_ok();
    EXPECT_EQ(valid ? "valid" : "invalid", f[7]) << f[0] << " " << f[1] << " " << how;
    refused += valid ? 0 : 1;
    return true;
}

} // namespace

TEST(CryptoSlhDsaOracles, TheSameSeedsGiveTheKeysSignaturesAndVerdictsOfAnotherImplementation)
{
    int rows = 0, replayed = 0, refused = 0;
    for (const auto& f : oracle_rows("slh_dsa.txt")) {
        ASSERT_EQ(f.size(), 8u);
        replayed += replay<slhdsa::sha2_128f>(f, "sha2_128f", refused) || replay<slhdsa::sha2_128s>(f, "sha2_128s", refused) ||
                            replay<slhdsa::sha2_192f>(f, "sha2_192f", refused) || replay<slhdsa::sha2_192s>(f, "sha2_192s", refused) ||
                            replay<slhdsa::sha2_256f>(f, "sha2_256f", refused) || replay<slhdsa::sha2_256s>(f, "sha2_256s", refused) ||
                            replay<slhdsa::shake_128f>(f, "shake_128f", refused) || replay<slhdsa::shake_128s>(f, "shake_128s", refused) ||
                            replay<slhdsa::shake_192f>(f, "shake_192f", refused) || replay<slhdsa::shake_192s>(f, "shake_192s", refused) ||
                            replay<slhdsa::shake_256f>(f, "shake_256f", refused) || replay<slhdsa::shake_256s>(f, "shake_256s", refused)
                        ? 1
                        : 0;
        ++rows;
    }
    EXPECT_EQ(rows, 66);       // six fast sets with ten rows each, six small ones with one
    EXPECT_EQ(replayed, rows);
    EXPECT_EQ(refused, 48);    // eight of every fast set's ten rows are modified
}
