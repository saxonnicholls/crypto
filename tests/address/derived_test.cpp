//
//  derived_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// The address of an extended public key's child. The parent is the m/44'/60'/0'/0 key of the development mnemonic
// every local EVM node uses ("test test test test test test test test test test test junk"), whose first accounts
// are published in those nodes' documentation; the TRON texts are base58check of 0x41 and the same accounts,
// computed independently with Python's hashlib. Every address is also compared with the private derivation of the
// same path from BIP-32 vector 1's seed.
#include <snicholls/crypto/address/derived.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace a = snicholls::crypto::address;
namespace hd = snicholls::crypto::hd;
using snicholls::crypto::errc;
using snicholls::crypto::test::hex;

namespace {
template <class V>
std::string text_of(const V& v) { return std::string(v.data(), v.size()); }

template <class V>
constexpr bool same(const V& text, std::string_view expected) noexcept
{
    return std::string_view(text.data(), text.size()) == expected;
}

constexpr std::string_view development_account =
    "xpub6DyUKdwoLWmUJ4Tn9Bbsdtx7B5Ws18mEN19e5HT52ikE53FiUheSQXrZUNPovqfyKmw4579A1Mm3GXXKM39N64uooBfJ4tNAzFsEbodRTx4";

// Parsed once, in a constant expression: the three addresses below then cost one public derivation each
constexpr hd::extended_public_key parent = hd::extended_public_key::parse(development_account).unwrap_unchecked();

const auto seed = hex<16>("000102030405060708090a0b0c0d0e0f");   // BIP-32 vector 1
} // namespace

static_assert(same(a::ethereum_address_at(parent, 0).unwrap_unchecked(), "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"));
static_assert(same(a::ethereum_address_at(parent, 1).unwrap_unchecked(), "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"));
static_assert(same(a::ethereum_address_at(parent, 2).unwrap_unchecked(), "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"));
static_assert(a::ethereum_account_at(parent, 0).unwrap_unchecked() == hex<20>("f39fd6e51aad88f6f4ce6ab8827279cfffb92266"));
static_assert(same(a::tron_address_at(parent, 0).unwrap_unchecked(), "TYBNgWfhGuNzdLtjKtxXTfskAhTbMcqbaG"));
static_assert(a::ethereum_address_at(parent, hd::hardened(0)).unwrap_err() == errc::hardened_required);

TEST(CryptoAddressDerived, TheDevelopmentMnemonicsFirstAccounts)
{
    const char* const ethereum[] = {"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                                    "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"};
    const char* const tron[] = {"TYBNgWfhGuNzdLtjKtxXTfskAhTbMcqbaG", "TLEaY8XoqpBmndLsjcfThgdKLN1ssNuUcF",
                                "TFTsyAaajS3DTEbekme2wm9fNcypguDHp4"};
    for (std::uint32_t i = 0; i < 3; ++i) {
        EXPECT_EQ(text_of(a::ethereum_address_at(parent, i).unwrap()), ethereum[i]);
        EXPECT_EQ(text_of(a::tron_address_at(parent, i).unwrap()), tron[i]);
    }
}

TEST(CryptoAddressDerived, EveryAddressIsThePrivateDerivationsAddress)
{
    // The account's key, then each child both ways: publicly from the account's extended public key, and privately
    // from the seed along the whole path
    const auto master = hd::extended_private_key::from_seed(seed).unwrap();
    for (const char* const account_path : {"m/44'/60'/0'/0", "m/44'/195'/0'/0", "m/44'/60'/7'/1"}) {
        const auto account = master.derive(hd::derivation_path::parse(account_path).unwrap()).unwrap();
        const hd::extended_public_key pub = account.public_key();
        for (const std::uint32_t i : {0u, 1u, 2u, 3u, 5u, 8u, 13u, 21u, 34u, 55u, 89u, 144u, 1000u, 65535u, 65536u, 1000000u,
                                      0x12345678u, 0x7ffffffeu, 0x7fffffffu}) {
            const auto key = account.derive_child(i).unwrap().public_key().key;
            const auto account_bytes = a::ethereum_account_at(pub, i);
            ASSERT_TRUE(account_bytes) << account_path << "/" << i;
            EXPECT_EQ(*account_bytes, a::ethereum_account_of(key)) << account_path << "/" << i;
            EXPECT_EQ(text_of(a::ethereum_address_at(pub, i).unwrap()), text_of(a::ethereum_address_of(key)));
            EXPECT_EQ(text_of(a::tron_address_at(pub, i).unwrap()), text_of(a::tron_address_of(key)));
        }
    }
}

TEST(CryptoAddressDerived, TronsTextNamesTheSameTwentyBytes)
{
    for (std::uint32_t i = 0; i < 40; ++i) {
        const auto tron = a::tron_address_at(parent, i).unwrap();
        const auto ethereum = a::ethereum_address_at(parent, i).unwrap();
        const auto bytes = a::ethereum_account_at(parent, i).unwrap();
        EXPECT_EQ(a::tron_decode(text_of(tron)).unwrap(), bytes) << i;
        EXPECT_EQ(a::eip55_decode(text_of(ethereum)).unwrap(), bytes) << i;
    }
}

TEST(CryptoAddressDerived, APathBelowTheParent)
{
    // From the account level (m/44'/60'/0'), change 0 and index 7 are two public steps
    const auto master = hd::extended_private_key::from_seed(seed).unwrap();
    const auto account = master.derive(hd::derivation_path::parse("m/44'/60'/0'").unwrap()).unwrap().public_key();
    const auto leaf = master.derive(hd::derivation_path::parse("m/44'/60'/0'/0/7").unwrap()).unwrap().public_key().key;
    const auto path = hd::derivation_path::parse("m/0/7").unwrap();
    EXPECT_EQ(a::ethereum_account_at(account, path).unwrap(), a::ethereum_account_of(leaf));
    EXPECT_EQ(text_of(a::ethereum_address_at(account, path).unwrap()), text_of(a::ethereum_address_of(leaf)));
    EXPECT_EQ(text_of(a::tron_address_at(account, path).unwrap()), text_of(a::tron_address_of(leaf)));
    // One step by path is the step by index
    EXPECT_EQ(a::ethereum_account_at(parent, hd::derivation_path::parse("m/5").unwrap()).unwrap(),
              a::ethereum_account_at(parent, 5).unwrap());
    // The empty path names the parent's own key
    EXPECT_EQ(a::ethereum_account_at(parent, hd::derivation_path{}).unwrap(), a::ethereum_account_of(parent.key));
}

TEST(CryptoAddressDerived, AHardenedIndexIsRefusedNeverMadeNonHardened)
{
    for (const std::uint32_t i : {0x80000000u, 0x80000001u, 0xffffffffu}) {
        EXPECT_EQ(a::ethereum_account_at(parent, i).unwrap_err(), errc::hardened_required);
        EXPECT_EQ(a::ethereum_address_at(parent, i).unwrap_err(), errc::hardened_required);
        EXPECT_EQ(a::tron_address_at(parent, i).unwrap_err(), errc::hardened_required);
    }
    for (const char* const text : {"m/0'", "m/0/1'", "m/44'/60'/0'/0/0"}) {
        const auto path = hd::derivation_path::parse(text).unwrap();
        EXPECT_EQ(a::ethereum_account_at(parent, path).unwrap_err(), errc::hardened_required) << text;
        EXPECT_EQ(a::ethereum_address_at(parent, path).unwrap_err(), errc::hardened_required) << text;
        EXPECT_EQ(a::tron_address_at(parent, path).unwrap_err(), errc::hardened_required) << text;
    }
}

TEST(CryptoAddressDerived, SiblingsAndParentsDiffer)
{
    EXPECT_NE(a::ethereum_account_at(parent, 0).unwrap(), a::ethereum_account_at(parent, 1).unwrap());
    EXPECT_NE(a::ethereum_account_at(parent, 0).unwrap(), a::ethereum_account_of(parent.key));
    const auto other = parent.derive_child(0).unwrap();
    EXPECT_NE(a::ethereum_account_at(parent, 1).unwrap(), a::ethereum_account_at(other, 1).unwrap());
}
