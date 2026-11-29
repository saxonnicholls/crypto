//
//  tron_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// TRON addresses: the addresses of private keys 1 and 2 (base58check of 0x41 and the Ethereum account, computed
// independently with Python's hashlib), TRON's zero address, the round trip and the refusals.
#include <snicholls/crypto/address/tron.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <string>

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

static_assert(a::tron_payload(hex<20>("7e5f4552091a69125d5dfcb7b8c2659029395bdf")) ==
              hex<21>("417e5f4552091a69125d5dfcb7b8c2659029395bdf"));
static_assert(a::tron_decode("TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC").unwrap_unchecked() ==
              hex<20>("7e5f4552091a69125d5dfcb7b8c2659029395bdf"));

TEST(CryptoAddressTron, AddressesOfPrivateKeysOneAndTwo)
{
    EXPECT_EQ(text_of(a::tron_address_of(key_of(1).public_key())), "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC");
    EXPECT_EQ(text_of(a::tron_address_of(key_of(2).public_key())), "TDvSsdrNM5eeXNL3czpa6AxLDHZA9nwe9K");
}

TEST(CryptoAddressTron, TheZeroAccountIsTronsBlackHoleForm)
{
    // 0x41 and twenty zero bytes: the address TRON's documentation gives for the zero account
    EXPECT_EQ(text_of(a::tron_encode(a::ethereum_account{})), "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb");
}

TEST(CryptoAddressTron, RoundTrip)
{
    const auto account = hex<20>("a614f803b6fd780986a42c78ec9c7f77e6ded13c");   // USDT's TRC-20 contract
    const auto text = a::tron_encode(account);
    EXPECT_EQ(text_of(text), "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t");
    const auto back = a::tron_decode(text_of(text));
    ASSERT_TRUE(back);
    EXPECT_EQ(*back, account);
}

TEST(CryptoAddressTron, OtherNetworksAndDamageAreRefused)
{
    // a Bitcoin P2PKH address: valid base58check of 21 bytes, version 0x00
    EXPECT_EQ(a::tron_decode("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH").unwrap_err(), errc::invalid_version);
    EXPECT_EQ(a::tron_decode("TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HD").unwrap_err(), errc::invalid_checksum);
    EXPECT_EQ(a::tron_decode("TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2H0").unwrap_err(), errc::invalid_character);
    EXPECT_FALSE(a::tron_decode(""));
    EXPECT_FALSE(a::tron_decode("TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2"));
}
