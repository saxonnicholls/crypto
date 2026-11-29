//
//  bitcoin_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// Bitcoin addresses and WIF keys: BIP-173's P2WPKH example, BIP-84's and BIP-49's test vectors from the mnemonic
// down, private key 1's legacy address and WIF keys (the Bitcoin wiki's), the round trip and the refusals.
#include <snicholls/crypto/address/bitcoin.hpp>
#include <snicholls/crypto/bip39/mnemonic.hpp>
#include <snicholls/crypto/hd/bip32.hpp>
#include <snicholls/crypto/hd/path.hpp>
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

namespace {
namespace hd = snicholls::crypto::hd;
constexpr const char* abandon = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

hd::extended_private_key derive(const char* path)
{
    const auto m = snicholls::crypto::bip39::parse(abandon).unwrap();
    const auto seed = snicholls::crypto::bip39::to_seed(m).unwrap();
    const auto master = hd::extended_private_key::from_seed(seed.reveal()).unwrap();
    return master.derive(hd::derivation_path::parse(path).unwrap()).unwrap();
}
} // namespace

// HASH160 of private key 1's compressed public key (BIP-173's example program)
static_assert(a::public_key_hash(k1::private_key::from_bytes(hex<32>("0000000000000000000000000000000000000000000000000000000000000001"))
                                     .unwrap_unchecked()
                                     .public_key()) == hex<20>("751e76e8199196d454941c45d1b3a323f1433bd6"));

TEST(CryptoAddressBitcoin, Bip173ExampleAndPrivateKeyOne)
{
    const auto pub = key_of(1).public_key();
    EXPECT_EQ(text_of(a::p2wpkh_address(pub).unwrap()), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    EXPECT_EQ(text_of(a::p2wpkh_address(pub, a::bitcoin_testnet).unwrap()), "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
    EXPECT_EQ(text_of(a::p2pkh_address(pub)), "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
    EXPECT_EQ(text_of(a::wif_encode(key_of(1))), "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn");
    EXPECT_EQ(text_of(a::wif_encode(key_of(1), a::bitcoin_mainnet, false)), "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf");
}

TEST(CryptoAddressBitcoin, Bip84TestVector)
{
    const auto first = derive("m/84'/0'/0'/0/0");
    EXPECT_EQ(text_of(a::p2wpkh_address(first.private_key().public_key()).unwrap()), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    EXPECT_EQ(text_of(a::wif_encode(first.private_key())), "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d");
    const auto second = derive("m/84'/0'/0'/0/1");
    EXPECT_EQ(text_of(a::p2wpkh_address(second.private_key().public_key()).unwrap()), "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
    EXPECT_EQ(text_of(a::wif_encode(second.private_key())), "Kxpf5b8p3qX56DKEe5NqWbNUP9MnqoRFzZwHRtsFqhzuvUJsYZCy");
    const auto change = derive("m/84'/0'/0'/1/0");
    EXPECT_EQ(text_of(a::p2wpkh_address(change.private_key().public_key()).unwrap()), "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el");
    EXPECT_EQ(text_of(a::wif_encode(change.private_key())), "KxuoxufJL5csa1Wieb2kp29VNdn92Us8CoaUG3aGtPtcF3AzeXvF");
}

TEST(CryptoAddressBitcoin, Bip49TestVectorOnTestnet)
{
    const auto first = derive("m/49'/1'/0'/0/0");
    EXPECT_EQ(text_of(a::wif_encode(first.private_key(), a::bitcoin_testnet)), "cULrpoZGXiuC19Uhvykx7NugygA3k86b3hmdCeyvHYQZSxojGyXJ");
    EXPECT_EQ(text_of(a::p2sh_p2wpkh_address(first.private_key().public_key(), a::bitcoin_testnet)),
              "2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2");
}

TEST(CryptoAddressBitcoin, WifRoundTripKeepsTheCompressionFlag)
{
    for (const bool compressed : {true, false}) {
        for (const auto* net : {&a::bitcoin_mainnet, &a::bitcoin_testnet}) {
            const auto text = a::wif_encode(key_of(7), *net, compressed);
            const auto back = a::wif_decode(text_of(text), *net);
            ASSERT_TRUE(back);
            EXPECT_EQ(back->compressed, compressed);
            EXPECT_EQ(back->key.public_key(), key_of(7).public_key());
        }
    }
}

TEST(CryptoAddressBitcoin, WifRefusals)
{
    const std::string main = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
    EXPECT_EQ(a::wif_decode(main, a::bitcoin_testnet).unwrap_err(), errc::invalid_version);
    EXPECT_EQ(a::wif_decode("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWm").unwrap_err(), errc::invalid_checksum);
    // an address is base58check too, of the wrong length
    EXPECT_EQ(a::wif_decode("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH").unwrap_err(), errc::invalid_length);
    // version, 32 bytes, flag 0x02
    auto bad_flag = hex<34>("80000000000000000000000000000000000000000000000000000000000000000102");
    EXPECT_EQ(a::wif_decode(text_of(a::base58check_encode_exact(bad_flag))).unwrap_err(), errc::non_canonical);
    // the zero key, and the group order
    const auto zero = hex<34>("80000000000000000000000000000000000000000000000000000000000000000001");
    EXPECT_EQ(a::wif_decode(text_of(a::base58check_encode_exact(zero))).unwrap_err(), errc::invalid_private_key);
    const auto order = hex<34>("80fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036414101");
    EXPECT_EQ(a::wif_decode(text_of(a::base58check_encode_exact(order))).unwrap_err(), errc::invalid_private_key);
}

TEST(CryptoAddressBitcoin, ANetworkWithABadHrpIsRefused)
{
    const a::bitcoin_network bad{"", 0x00, 0x05, 0x80};
    EXPECT_FALSE(a::p2wpkh_address(key_of(1).public_key(), bad));
}
