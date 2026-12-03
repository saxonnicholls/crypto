//
//  lms_oracles_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  LMS and HSS verification against another implementation (pyhsslms), tests/fixtures/oracles/hss.txt: keys and
//  signatures it made, of one to three levels on each of the four hash functions and every Winternitz parameter,
//  verify here, and its verdict on each modification is this library's, except where the two follow different
//  rules, which the fixture states and the last test counts: levels on different hash functions (RFC 8554 allows
//  them, NIST SP 800-208 does not, and this library follows SP 800-208) and bytes after the last signature.
//
#include <snicholls/crypto/lms/lms.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/oracles.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace lms = snicholls::crypto::lms;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::oracle_rows;

namespace {

// Whether a row's levels are on more than one hash function: the LMS typecodes come in families of five
bool mixed(const std::string& levels)
{
    std::set<unsigned long> families;
    for (std::size_t at = 0; at < levels.size(); at = levels.find(',', at) == std::string::npos ? levels.size() : levels.find(',', at) + 1)
        families.insert((std::stoul(levels.substr(at, 8), nullptr, 16) - 5) / 5);
    return families.size() > 1;
}

} // namespace

TEST(CryptoLmsOracles, SignaturesOfAnotherImplementationVerifyAndEachSideKeepsItsRule)
{
    int rows = 0, accepted = 0, only_there = 0, mixed_levels = 0, trailing = 0;
    for (const auto& f : oracle_rows("hss.txt")) {
        ASSERT_EQ(f.size(), 7u);
        auto key = hex_bytes(f[1]), message = hex_bytes(f[2]), signature = hex_bytes(f[3]);
        const std::string& how = f[4];
        if (how.rfind("sig:", 0) == 0)
            signature.at(std::stoul(how.substr(4))) ^= 1;
        else if (how.rfind("key:", 0) == 0)
            key.at(std::stoul(how.substr(4))) ^= 1;
        else if (how == "msg")
            message.push_back(0);
        else if (how == "short")
            signature.pop_back();
        else if (how == "long")
            signature.push_back(0);
        else
            ASSERT_EQ(how, "none");
        const auto read = lms::hss_public_key::parse(key);
        const bool valid = read.is_ok() && lms::verify(read.unwrap(), message, signature).is_ok();
        EXPECT_EQ(valid ? "valid" : "invalid", f[6]) << f[0] << " " << how;
        accepted += valid ? 1 : 0;
        if (f[5] != f[6]) {
            // the two stated rules, and nothing else
            EXPECT_EQ(f[5], "valid");
            EXPECT_TRUE(how == "long" || (how == "none" && mixed(f[0]))) << f[0] << " " << how;
            mixed_levels += how == "none" ? 1 : 0;
            trailing += how == "long" ? 1 : 0;
            ++only_there;
        }
        ++rows;
    }
    EXPECT_EQ(rows, 50);
    EXPECT_EQ(accepted, 22);       // 16 of one level, 4 of two and 2 of three, each on one hash function
    EXPECT_EQ(mixed_levels, 7);    // RFC 8554 accepts them; SP 800-208 and this library do not
    EXPECT_EQ(trailing, 3);        // a byte after the last signature
    EXPECT_EQ(only_there, 10);
}
