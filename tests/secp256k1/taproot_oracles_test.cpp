//
//  taproot_oracles_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  Taproot against bitcoinjs and tiny-secp256k1 (tests/fixtures/oracles/taproot.txt): the output key, its parity,
//  the address and the tweaked private key, with and without a merkle root; and the P2TR column of key_addresses.txt.
//
#include <snicholls/crypto/secp256k1/taproot.hpp>

#include <snicholls/crypto/address/bitcoin.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/oracles.hpp>
#include <gtest/gtest.h>

#include <string>

using namespace snicholls::crypto::secp256k1;
namespace address = snicholls::crypto::address;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::oracle_rows;
using snicholls::crypto::test::to_hex;

TEST(CryptoSecp256k1TaprootOracles, OutputKeysAndTweakedPrivateKeysAreTheOracles)
{
    int rows = 0, with_root = 0, odd = 0;
    for (const auto& f : oracle_rows("taproot.txt")) {
        const auto key = private_key::from_bytes(hex<32>(f[0])).unwrap();
        const auto internal = xonly_public_key_of(key);
        EXPECT_EQ(to_hex(internal.bytes), f[2]) << f[0];
        const bool rooted = !f[1].empty();
        const auto output = rooted ? taproot_output_key(internal, hex<32>(f[1])) : taproot_output_key(internal);
        ASSERT_TRUE(output) << f[0];
        EXPECT_EQ(to_hex(output->key.bytes), f[3]) << f[0];
        EXPECT_EQ(std::to_string(output->parity), f[4]) << f[0];
        const auto text = address::p2tr_output_address(output->key).unwrap();
        EXPECT_EQ(std::string(text.data(), text.size()), f[5]) << f[0];
        const auto tweaked = rooted ? taproot_tweaked_key(key, hex<32>(f[1])) : taproot_tweaked_key(key);
        ASSERT_TRUE(tweaked) << f[0];
        EXPECT_EQ(to_hex(tweaked->reveal()), f[6]) << f[0];
        if (!rooted) {
            const auto of_key = address::p2tr_address(key.public_key()).unwrap();
            EXPECT_EQ(std::string(of_key.data(), of_key.size()), f[5]) << f[0];
        }
        ++rows;
        with_root += rooted;
        odd += output->parity;
    }
    EXPECT_EQ(rows, 304);
    EXPECT_GE(with_root, 100);
    EXPECT_GT(odd, 100);
    EXPECT_LT(odd, 204);
}

TEST(CryptoSecp256k1TaprootOracles, TheTaprootAddressOfAPublicKeyIsBitcoinjss)
{
    int rows = 0;
    for (const auto& f : oracle_rows("key_addresses.txt")) {
        const auto compressed = hex_bytes(f[0]);
        const auto key = public_key::parse(compressed).unwrap();
        const auto output = taproot_output_key(xonly_public_key{key.point().x.to_bytes()}).unwrap();
        EXPECT_EQ(to_hex(output.key.bytes), f[4]) << f[0];
        const auto text = address::p2tr_address(key).unwrap();
        EXPECT_EQ(std::string(text.data(), text.size()), f[5]) << f[0];
        ++rows;
    }
    EXPECT_EQ(rows, 400);
}
