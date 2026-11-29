//
//  ethereum_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// Ethereum addresses against EIP-55's own test vectors and the accounts of private keys 1 and 2 (as foundry's
// `cast wallet address` prints them).
#include <snicholls/crypto/address/ethereum.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace a = snicholls::crypto::address;
namespace k1 = snicholls::crypto::secp256k1;
using snicholls::crypto::errc;
using snicholls::crypto::test::hex;

namespace {
template <class V>
std::string text_of(const V& v) { return std::string(v.data(), v.size()); }

k1::private_key key_of(std::uint8_t last)
{
    std::array<std::uint8_t, 32> d{};
    d[31] = last;
    return k1::private_key::from_bytes(d).unwrap();
}
} // namespace

namespace {
// EIP-55, "Test Cases"
constexpr std::string_view eip55_vectors[] = {
    "0x52908400098527886E0F7030069857D2E4169EE7", "0x8617E340B3D01FA5F11F306F4090FD50E238070D",   // all caps
    "0xde709f2102306220921060314715629080e2fb77", "0x27b1fdb04752bbc536007a920d24acb045561c26",   // all lower
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
};

constexpr bool same(const a::ethereum_address_text& t, std::string_view s)
{
    if (s.size() != t.size())
        return false;
    for (std::size_t i = 0; i < t.size(); ++i)
        if (t[i] != s[i])
            return false;
    return true;
}
} // namespace

// At compile time: the encoding of EIP-55's first mixed-case vector, and its decoding back
static_assert(same(a::eip55_encode(hex<20>("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed")), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"));
static_assert(a::eip55_decode("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap_unchecked() ==
              hex<20>("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"));

TEST(CryptoAddressEthereum, Eip55VectorsDecodeAndEncodeBack)
{
    for (const auto v : eip55_vectors) {
        const auto account = a::eip55_decode(v);
        ASSERT_TRUE(account) << v;
        EXPECT_EQ(text_of(a::eip55_encode(*account)), v);
    }
}

TEST(CryptoAddressEthereum, AccountsOfPrivateKeysOneAndTwo)
{
    EXPECT_EQ(text_of(a::ethereum_address_of(key_of(1).public_key())), "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
    EXPECT_EQ(text_of(a::ethereum_address_of(key_of(2).public_key())), "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF");
    EXPECT_EQ(a::ethereum_account_of(key_of(1).public_key()), hex<20>("7e5f4552091a69125d5dfcb7b8c2659029395bdf"));
}

TEST(CryptoAddressEthereum, EveryCaseFlipOfALetterIsRefused)
{
    const std::string good = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    int flipped = 0;
    for (std::size_t i = 2; i < good.size(); ++i) {
        std::string bad = good;
        if (bad[i] >= 'a' && bad[i] <= 'f')
            bad[i] = static_cast<char>(bad[i] - 'a' + 'A');
        else if (bad[i] >= 'A' && bad[i] <= 'F')
            bad[i] = static_cast<char>(bad[i] - 'A' + 'a');
        else
            continue;
        ++flipped;
        const auto r = a::eip55_decode(bad);
        ASSERT_FALSE(r) << bad;
        EXPECT_EQ(r.unwrap_err(), errc::invalid_checksum);
        // one flip leaves mixed case, so the lenient policy refuses it too
        EXPECT_FALSE(a::eip55_decode(bad, a::eip55_policy::single_case_allowed));
    }
    EXPECT_GT(flipped, 10);
}

TEST(CryptoAddressEthereum, SingleCaseNeedsThePolicy)
{
    const std::string lower = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
    const std::string upper = "0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED";
    for (const auto& t : {lower, upper}) {
        const auto strict = a::eip55_decode(t);
        ASSERT_FALSE(strict);
        EXPECT_EQ(strict.unwrap_err(), errc::invalid_checksum);
        const auto lenient = a::eip55_decode(t, a::eip55_policy::single_case_allowed);
        ASSERT_TRUE(lenient);
        EXPECT_EQ(*lenient, hex<20>("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"));
    }
    // EIP-55's all-lower and all-caps vectors are their own checksummed form: accepted strictly
    EXPECT_TRUE(a::eip55_decode("0xde709f2102306220921060314715629080e2fb77"));
    EXPECT_TRUE(a::eip55_decode("0x52908400098527886E0F7030069857D2E4169EE7"));
}

TEST(CryptoAddressEthereum, MalformedTextIsRefused)
{
    EXPECT_EQ(a::eip55_decode("").unwrap_err(), errc::invalid_length);
    EXPECT_EQ(a::eip55_decode("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe").unwrap_err(), errc::invalid_length);
    EXPECT_EQ(a::eip55_decode("5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed00").unwrap_err(), errc::invalid_version);
    EXPECT_EQ(a::eip55_decode("0X5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap_err(), errc::invalid_version);
    EXPECT_EQ(a::eip55_decode("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeg").unwrap_err(), errc::invalid_character);
    EXPECT_EQ(a::eip55_decode("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe ").unwrap_err(), errc::invalid_character);
}
