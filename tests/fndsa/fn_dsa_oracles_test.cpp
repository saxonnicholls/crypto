//
//  fn_dsa_oracles_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  FN-DSA (Falcon, round 3) verification against another implementation (@noble/post-quantum),
//  tests/fixtures/oracles/fn_dsa.txt: signatures it made, in the compressed and the padded encoding, verify here; on
//  each row's modification of the signature, the key or the message the verdict is the same; and its signed
//  messages open to their messages.
//
#include <snicholls/crypto/fndsa/fn_dsa.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/oracles.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace fndsa = snicholls::crypto::fndsa;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::oracle_rows;

namespace {

// One row, when it is of parameter set P: false for the other set
template <class P>
bool replay(const std::vector<std::string>& f, std::string_view set, int& refused, int& opened)
{
    if (f[0] != set)
        return false;
    const auto encoding = f[1] == "padded" ? fndsa::signature_encoding::padded : fndsa::signature_encoding::compressed;
    const auto other = f[1] == "padded" ? fndsa::signature_encoding::compressed : fndsa::signature_encoding::padded;
    auto key = hex_bytes(f[2]), message = hex_bytes(f[3]), signature = hex_bytes(f[4]);
    const std::string& how = f[5];
    if (how == "none") {
        // as it was made: valid in its encoding and in no other
        const auto read = fndsa::public_key<P>::from_bytes(key);
        EXPECT_TRUE(read.is_ok());
        if (read.is_ok()) {
            EXPECT_TRUE(fndsa::verify(read.unwrap(), message, signature, encoding).is_ok()) << f[0] << " " << f[1];
            // a padded signature with no padding at all is also a compressed one; nothing else is both
            const bool both = f[1] == "padded" && signature.back() != 0;
            EXPECT_EQ(fndsa::verify(read.unwrap(), message, signature, other).is_ok(), both) << f[0] << " " << f[1];
            if (!f[7].empty()) {
                const auto signed_message = hex_bytes(f[7]);
                const auto inside = fndsa::open(read.unwrap(), signed_message);
                EXPECT_TRUE(inside.is_ok());
                if (inside.is_ok()) {
                    EXPECT_EQ(std::vector<std::uint8_t>(inside.unwrap().begin(), inside.unwrap().end()), message);
                    ++opened;
                }
            }
        }
    }
    if (how.rfind("sig:", 0) == 0)
        signature.at(std::stoul(how.substr(4))) ^= 1;
    else if (how.rfind("pk:", 0) == 0)
        key.at(std::stoul(how.substr(3))) ^= 1;
    else if (how == "msg")
        message.push_back(0);
    else if (how == "short")
        signature.pop_back();
    else if (how == "long")
        signature.push_back(0);
    else
        EXPECT_EQ(how, "none");
    const auto read = fndsa::public_key<P>::from_bytes(key);
    const bool valid = read.is_ok() && fndsa::verify(read.unwrap(), message, signature, encoding).is_ok();
    EXPECT_EQ(valid ? "valid" : "invalid", f[6]) << f[0] << " " << f[1] << " " << how;
    refused += valid ? 0 : 1;
    return true;
}

} // namespace

TEST(CryptoFnDsaOracles, SignaturesOfAnotherImplementationVerifyAndItsVerdictsAreTheSame)
{
    int rows = 0, replayed = 0, refused = 0, opened = 0;
    for (const auto& f : oracle_rows("fn_dsa.txt")) {
        ASSERT_EQ(f.size(), 8u);
        replayed += replay<fndsa::fn_dsa_512>(f, "512", refused, opened) || replay<fndsa::fn_dsa_1024>(f, "1024", refused, opened) ? 1 : 0;
        ++rows;
    }
    EXPECT_EQ(rows, 60);       // two sets, two encodings, fifteen rows each
    EXPECT_EQ(replayed, rows);
    EXPECT_EQ(refused, 36);    // nine of every fifteen are modified
    EXPECT_EQ(opened, 12);     // the unmodified rows of the compressed encoding carry a signed message
}
