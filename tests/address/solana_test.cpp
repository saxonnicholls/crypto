//
//  solana_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// Solana addresses: the program ids' bytes, RFC 8032 test 1's key as an address and secret key text, and program
// addresses and associated token accounts computed by the Solana tools (solana-cli 2.3.8,
// `solana find-program-derived-address`), one of which needs the second bump.
#include <snicholls/crypto/address/solana.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace a = snicholls::crypto::address;
namespace ed = snicholls::crypto::ed25519;
using snicholls::crypto::errc;
using snicholls::crypto::test::hex;

namespace {
template <class V>
std::string text_of(const V& v) { return std::string(v.data(), v.size()); }

a::solana_key key(std::string_view text) { return a::solana_decode(text).unwrap(); }

std::span<const std::uint8_t> bytes(std::string_view s) { return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()}; }

constexpr std::string_view wallet_text = "FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z";   // RFC 8032 test 1's public key
constexpr std::string_view usdc = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
constexpr std::string_view usdt = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";
} // namespace

static_assert(a::solana_system_program == a::solana_key{});
static_assert(a::solana_token_program == hex<32>("06ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a9"));
static_assert(a::solana_token_2022_program == hex<32>("06ddf6e1ee758fde18425dbce46ccddab61afc4d83b90d27febdf928d8a18bfc"));
static_assert(a::solana_associated_token_program == hex<32>("8c97258f4e2489f1bb3d1029148e0d830b5a1399daff1084048e7bd8dbe9f859"));
// A wallet's key is on the curve; the program addresses above are ids, and the ATA program's is not required to be
static_assert(a::solana_is_on_curve(hex<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")));

TEST(CryptoAddressSolana, WalletAddressAndSecretKeyText)
{
    const auto pair = ed::key_pair::from_seed(hex<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
    EXPECT_EQ(text_of(a::solana_address_of(pair.public_key())), wallet_text);
    EXPECT_EQ(text_of(a::solana_keypair_text(pair)),
              "49W385L4rePHy6PAaQUovbD2aacgN4HsKXSMeUzRg4fmwXszN91JuMFrQRj3vMDpZuRF3ZknQBuRBoWQJEfXstMw");
    EXPECT_EQ(text_of(a::solana_encode(a::solana_system_program)), "11111111111111111111111111111111");
}

TEST(CryptoAddressSolana, DecodeIsExactlyThirtyTwoBytes)
{
    EXPECT_EQ(key(wallet_text), hex<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
    EXPECT_EQ(a::solana_decode("1111111111111111111111111111111").unwrap_err(), errc::invalid_length);     // 31 bytes
    EXPECT_FALSE(a::solana_decode("111111111111111111111111111111111"));                                     // 33 bytes
    EXPECT_EQ(a::solana_decode("FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS960").unwrap_err(), errc::invalid_character);
    EXPECT_FALSE(a::solana_decode(""));
    // a Bitcoin address is valid base58 of 25 bytes
    EXPECT_EQ(a::solana_decode("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH").unwrap_err(), errc::invalid_length);
}

TEST(CryptoAddressSolana, AssociatedTokenAccountsAgreeWithTheSolanaTools)
{
    const auto wallet = key(wallet_text);
    EXPECT_EQ(text_of(a::solana_encode(a::associated_token_address(wallet, key(usdc)).unwrap())),
              "HU2S9ByyqbnCD2SVfvr9qoLtDTtyTnMZoMaw1xpr6cTb");
    // bump 254: the hash at bump 255 is a curve point
    EXPECT_EQ(text_of(a::solana_encode(a::associated_token_address(wallet, key(usdt)).unwrap())),
              "D2iy7FM23h5qpEqFd9kTiJdyH1e14ogNMWM9ccKpchCc");
    EXPECT_EQ(text_of(a::solana_encode(a::associated_token_address(wallet, key(usdc), a::solana_token_2022_program).unwrap())),
              "VM2GEGSS8zhuHTM4KD9BJiNPJx14sJzDcZwfZTm219F");
}

TEST(CryptoAddressSolana, FindProgramAddressGivesTheBump)
{
    const auto wallet = key(wallet_text);
    const auto mint = key(usdt);
    const std::array<std::span<const std::uint8_t>, 3> seeds{wallet, a::solana_token_program, mint};
    const auto found = a::find_program_address(seeds, a::solana_associated_token_program).unwrap();
    EXPECT_EQ(found.bump, 254);
    // create_program_address with that bump gives the same address, and with 255 says the hash is on the curve
    const std::array<std::uint8_t, 1> b254{254}, b255{255};
    const std::array<std::span<const std::uint8_t>, 4> with254{wallet, a::solana_token_program, mint, b254};
    const std::array<std::span<const std::uint8_t>, 4> with255{wallet, a::solana_token_program, mint, b255};
    EXPECT_EQ(a::create_program_address(with254, a::solana_associated_token_program).unwrap(), found.address);
    EXPECT_EQ(a::create_program_address(with255, a::solana_associated_token_program).unwrap_err(), errc::invalid_public_key);
    EXPECT_FALSE(a::solana_is_on_curve(found.address));
}

TEST(CryptoAddressSolana, TextSeedsAndNoSeeds)
{
    const std::array<std::span<const std::uint8_t>, 2> seeds{bytes("hello"), bytes("world")};
    const auto hw = a::find_program_address(seeds, a::solana_token_program).unwrap();
    EXPECT_EQ(text_of(a::solana_encode(hw.address)), "2QTtE1yFCNiwLRNYF3XxBxJMn5d2qzKft4UNUgDcrER9");
    EXPECT_EQ(hw.bump, 255);
    const auto none = a::find_program_address({}, a::solana_token_program).unwrap();
    EXPECT_EQ(text_of(a::solana_encode(none.address)), "29aDZ12ST2mQkLeVfoeKkkm7WA83MCyiGU3Zf8MjDDGV");
}

TEST(CryptoAddressSolana, SeedLimits)
{
    const std::array<std::uint8_t, 33> long_seed{};
    const std::array<std::span<const std::uint8_t>, 1> too_long{long_seed};
    EXPECT_EQ(a::find_program_address(too_long, a::solana_token_program).unwrap_err(), errc::invalid_length);
    std::array<std::span<const std::uint8_t>, 17> many{};
    EXPECT_EQ(a::create_program_address(many, a::solana_token_program).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(a::find_program_address(std::span<const std::span<const std::uint8_t>>(many).first(16), a::solana_token_program).unwrap_err(),
              errc::invalid_length);
    EXPECT_TRUE(a::find_program_address(std::span<const std::span<const std::uint8_t>>(many).first(15), a::solana_token_program));
}

TEST(CryptoAddressSolana, OnCurveFollowsTheValidatorNotRfc8032)
{
    // y = 1 with the sign bit set: x = 0, which RFC 8032 decoding refuses and Solana accepts as a point
    auto y1 = a::solana_key{};
    y1[0] = 1;
    y1[31] = 0x80;
    EXPECT_TRUE(a::solana_is_on_curve(y1));
    EXPECT_FALSE(snicholls::crypto::curve25519::point::decode(y1).has_value());
    // y = 2 has no x
    auto y2 = a::solana_key{};
    y2[0] = 2;
    EXPECT_FALSE(a::solana_is_on_curve(y2));
}
