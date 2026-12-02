//
//  derived_oracles_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  The address of an extended public key's child against ethers' HDNodeWallet and bitcoinjs' bip32 (the child key
//  and its Ethereum address) and the base58check oracles (TRON's text), tests/fixtures/oracles/xpub_addresses.txt;
//  Bitcoin's three addresses of each child on both networks against bitcoinjs, xpub_bitcoin_addresses.txt.
//
#include <snicholls/crypto/address/derived.hpp>
#include <snicholls/crypto/test/oracles.hpp>
#include <gtest/gtest.h>

#include <cstdint>
#include <string>

namespace a = snicholls::crypto::address;
namespace hd = snicholls::crypto::hd;
using snicholls::crypto::errc;
using snicholls::crypto::test::oracle_rows;
using snicholls::crypto::test::text_of;

TEST(CryptoAddressDerivedOracles, ChildAddressesAgreeWithEveryOracle)
{
    int rows = 0, refused = 0;
    for (const auto& f : oracle_rows("xpub_addresses.txt")) {
        const auto parent = hd::extended_public_key::parse(f[0]).unwrap();
        const auto index = static_cast<std::uint32_t>(std::stoul(f[1]));
        const auto ethereum = a::ethereum_address_at(parent, index);
        const auto tron = a::tron_address_at(parent, index);
        if (f[2].empty()) {   // the reader gives a "-" field as empty
            // every oracle refuses a hardened child of a public key
            EXPECT_EQ(ethereum.unwrap_err(), errc::hardened_required) << f[0] << " " << f[1];
            EXPECT_EQ(tron.unwrap_err(), errc::hardened_required) << f[0] << " " << f[1];
            ++refused;
        } else {
            ASSERT_TRUE(ethereum && tron) << f[0] << " " << f[1];
            EXPECT_EQ(text_of(parent.derive_child(index).unwrap().to_text()), f[2]) << f[0] << " " << f[1];
            EXPECT_EQ(text_of(*ethereum), f[3]) << f[0] << " " << f[1];
            EXPECT_EQ(text_of(*tron), f[4]) << f[0] << " " << f[1];
        }
        ++rows;
    }
    EXPECT_EQ(rows, 420);
    EXPECT_EQ(refused, 84);
}

TEST(CryptoAddressDerivedOracles, BitcoinChildAddressesAgreeWithBitcoinjs)
{
    int rows = 0;
    for (const auto& f : oracle_rows("xpub_bitcoin_addresses.txt")) {
        const auto parent = hd::extended_public_key::parse(f[0]).unwrap();
        const auto index = static_cast<std::uint32_t>(std::stoul(f[1]));
        std::size_t column = 2;
        for (const auto* network : {&a::bitcoin_mainnet, &a::bitcoin_testnet}) {
            EXPECT_EQ(text_of(a::p2pkh_address_at(parent, index, *network).unwrap()), f[column]) << f[0] << " " << f[1];
            EXPECT_EQ(text_of(a::p2sh_p2wpkh_address_at(parent, index, *network).unwrap()), f[column + 1]) << f[0] << " " << f[1];
            EXPECT_EQ(text_of(a::p2wpkh_address_at(parent, index, *network).unwrap()), f[column + 2]) << f[0] << " " << f[1];
            column += 3;
        }
        ++rows;
    }
    EXPECT_EQ(rows, 96);
}
