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

// BIP-84's test vectors: the account m/84'/0'/0' of the mnemonic "abandon ... about", as the BIP prints its zpub,
// and the addresses the BIP gives below it
constexpr std::string_view bip84_account_text =
    "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
constexpr hd::extended_public_key bip84_account = hd::extended_public_key::parse(bip84_account_text, hd::bip84_mainnet).unwrap_unchecked();
constexpr hd::extended_public_key bip84_receive = bip84_account.derive_child(0).unwrap_unchecked();

// BIP-86's test vectors: the account m/86'/0'/0' of the same mnemonic, an ordinary xpub
constexpr hd::extended_public_key bip86_account =
    hd::extended_public_key::parse("xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ")
        .unwrap_unchecked();
constexpr hd::extended_public_key bip86_receive = bip86_account.derive_child(0).unwrap_unchecked();
constexpr hd::extended_public_key bip86_change = bip86_account.derive_child(1).unwrap_unchecked();
} // namespace

static_assert(same(a::p2tr_address_at(bip86_receive, 0).unwrap_unchecked(), "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"));
static_assert(same(a::p2tr_address_at(bip86_receive, 1).unwrap_unchecked(), "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh"));
static_assert(same(a::p2tr_address_at(bip86_change, 0).unwrap_unchecked(), "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7"));
static_assert(a::p2tr_address_at(bip86_receive, hd::hardened(0)).unwrap_err() == errc::hardened_required);

static_assert(same(a::p2wpkh_address_at(bip84_receive, 0).unwrap_unchecked(), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"));
static_assert(same(a::p2wpkh_address_at(bip84_receive, 1).unwrap_unchecked(), "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"));
static_assert(a::p2wpkh_address_at(bip84_receive, hd::hardened(0)).unwrap_err() == errc::hardened_required);
static_assert(a::p2pkh_address_at(bip84_receive, hd::hardened(0)).unwrap_err() == errc::hardened_required);
static_assert(a::p2sh_p2wpkh_address_at(bip84_receive, hd::hardened(0)).unwrap_err() == errc::hardened_required);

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

TEST(CryptoAddressDerivedBitcoin, Bip84sVectorsFromItsAccountKey)
{
    // From the account's zpub, the receive chain and the change chain are a path of two public steps
    const auto path = [](const char* text) { return hd::derivation_path::parse(text).unwrap(); };
    EXPECT_EQ(text_of(a::p2wpkh_address_at(bip84_account, path("m/0/0")).unwrap()), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    EXPECT_EQ(text_of(a::p2wpkh_address_at(bip84_account, path("m/0/1")).unwrap()), "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
    EXPECT_EQ(text_of(a::p2wpkh_address_at(bip84_account, path("m/1/0")).unwrap()), "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el");
    EXPECT_EQ(text_of(a::p2wpkh_address_at(bip84_receive, 0).unwrap()), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    // the same key on the test network, and its other two kinds of address
    EXPECT_EQ(text_of(a::p2wpkh_address_at(bip84_receive, 0, a::bitcoin_testnet).unwrap()).substr(0, 4), "tb1q");
    EXPECT_EQ(text_of(a::p2pkh_address_at(bip84_receive, 0).unwrap())[0], '1');
    EXPECT_EQ(text_of(a::p2sh_p2wpkh_address_at(bip84_receive, 0).unwrap())[0], '3');
    // the text's version is checked when it is parsed, with the versions the caller accepts
    EXPECT_FALSE(hd::extended_public_key::parse(bip84_account_text));
}

TEST(CryptoAddressDerivedBitcoin, EveryAddressIsThePrivateDerivationsAddress)
{
    const auto master = hd::extended_private_key::from_seed(seed).unwrap();
    for (const char* const chain_path : {"m/84'/0'/0'/0", "m/49'/0'/3'/1", "m/44'/1'/0'/0"}) {
        const auto chain = master.derive(hd::derivation_path::parse(chain_path).unwrap()).unwrap();
        const hd::extended_public_key pub = chain.public_key();
        for (const auto* network : {&a::bitcoin_mainnet, &a::bitcoin_testnet, &a::bitcoin_regtest})
            for (const std::uint32_t i : {0u, 1u, 2u, 19u, 20u, 1000u, 0x7fffffffu}) {
                const auto key = chain.derive_child(i).unwrap().public_key().key;
                EXPECT_EQ(text_of(a::p2wpkh_address_at(pub, i, *network).unwrap()), text_of(a::p2wpkh_address(key, *network).unwrap())) << chain_path << "/" << i;
                EXPECT_EQ(text_of(a::p2sh_p2wpkh_address_at(pub, i, *network).unwrap()), text_of(a::p2sh_p2wpkh_address(key, *network))) << chain_path << "/" << i;
                EXPECT_EQ(text_of(a::p2pkh_address_at(pub, i, *network).unwrap()), text_of(a::p2pkh_address(key, *network))) << chain_path << "/" << i;
            }
    }
}

TEST(CryptoAddressDerivedBitcoin, AHardenedIndexIsRefusedAndAPathIsItsSteps)
{
    for (const std::uint32_t i : {0x80000000u, 0xffffffffu}) {
        EXPECT_EQ(a::p2wpkh_address_at(bip84_receive, i).unwrap_err(), errc::hardened_required);
        EXPECT_EQ(a::p2sh_p2wpkh_address_at(bip84_receive, i).unwrap_err(), errc::hardened_required);
        EXPECT_EQ(a::p2pkh_address_at(bip84_receive, i).unwrap_err(), errc::hardened_required);
    }
    const auto hardened = hd::derivation_path::parse("m/0/1'").unwrap();
    EXPECT_EQ(a::p2wpkh_address_at(bip84_account, hardened).unwrap_err(), errc::hardened_required);
    EXPECT_EQ(a::p2sh_p2wpkh_address_at(bip84_account, hardened).unwrap_err(), errc::hardened_required);
    EXPECT_EQ(a::p2pkh_address_at(bip84_account, hardened).unwrap_err(), errc::hardened_required);
    const auto two = hd::derivation_path::parse("m/0/7").unwrap();
    EXPECT_EQ(text_of(a::p2pkh_address_at(bip84_account, two).unwrap()), text_of(a::p2pkh_address_at(bip84_receive, 7).unwrap()));
    EXPECT_EQ(text_of(a::p2sh_p2wpkh_address_at(bip84_account, two).unwrap()), text_of(a::p2sh_p2wpkh_address_at(bip84_receive, 7).unwrap()));
    // a network whose HRP no bech32 text may carry
    constexpr a::bitcoin_network bad{"B C", 0x00, 0x05, 0x80};
    EXPECT_EQ(a::p2wpkh_address_at(bip84_receive, 0, bad).unwrap_err(), errc::invalid_hrp);
}

TEST(CryptoAddressDerivedBitcoin, TaprootAddressesAlongAPathAndOnTheTestNetwork)
{
    const auto path = [](const char* text) { return hd::derivation_path::parse(text).unwrap(); };
    const auto text = [](const auto& t) { return std::string(t.data(), t.size()); };
    EXPECT_EQ(text(a::p2tr_address_at(bip86_account, path("m/0/0")).unwrap()), "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr");
    EXPECT_EQ(text(a::p2tr_address_at(bip86_account, path("m/1/0")).unwrap()), "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7");
    EXPECT_EQ(a::p2tr_address_at(bip86_account, path("m/0/1'")).unwrap_err(), errc::hardened_required);
    // the same key on a test network: another prefix, the same output key
    const auto test = text(a::p2tr_address_at(bip86_receive, 0, a::bitcoin_testnet).unwrap());
    EXPECT_EQ(test.substr(0, 4), "tb1p");
    EXPECT_EQ(a::segwit_decode("tb", test).unwrap().program, a::segwit_decode("bc", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr").unwrap().program);
    // and it is the address of the child's key
    const auto child = bip86_receive.derive_child(5).unwrap();
    EXPECT_EQ(text(a::p2tr_address_at(bip86_receive, 5).unwrap()), text(a::p2tr_address(child.key).unwrap()));
}
