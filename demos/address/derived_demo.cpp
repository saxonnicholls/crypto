//
//  derived_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// A deposit address for each customer from an account's extended public key alone: the Ethereum, TRON and Bitcoin
// addresses of its children, at compile time and at run time, and a hardened index refused. The key is the development
// mnemonic's ("test test ... junk"), published in every local EVM node's documentation; the Bitcoin key is BIP-84's
// own test vector.
#include <snicholls/crypto/address/derived.hpp>

#include <cstdio>
#include <string>
#include <string_view>

int main()
{
    //! [derived]
    namespace address = snicholls::crypto::address;
    namespace hd = snicholls::crypto::hd;

    // The account's extended public key (m/44'/60'/0'/0): no private key is needed, or held
    static constexpr auto account =
        hd::extended_public_key::parse(
            "xpub6DyUKdwoLWmUJ4Tn9Bbsdtx7B5Ws18mEN19e5HT52ikE53FiUheSQXrZUNPovqfyKmw4579A1Mm3GXXKM39N64uooBfJ4tNAzFsEbodRTx4")
            .unwrap_unchecked();

    // A fixed address, such as a treasury's, checked when the program is compiled
    static constexpr address::ethereum_address_text treasury = address::ethereum_address_at(account, 0).unwrap_unchecked();
    static_assert(std::string_view(treasury.data(), treasury.size()) == "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");

    // Customer 1's deposit address on the EVM chains and on TRON, and the 20 bytes a transfer's log carries
    const auto ethereum = address::ethereum_address_at(account, 1);
    const auto tron = address::tron_address_at(account, 1);
    const auto bytes = address::ethereum_account_at(account, 1);

    // The same child named by a path below the key; from a key one level up it would be "m/0/1"
    const auto by_path = address::ethereum_address_at(account, hd::derivation_path::parse("m/1").unwrap());

    // A hardened child cannot be derived from a public key, and is not quietly made non-hardened
    const auto hardened = address::ethereum_address_at(account, hd::hardened(1));

    // Bitcoin: a BIP-84 account's zpub, read with the versions this wallet accepts; the receive chain is its child 0
    static constexpr auto bitcoin_account =
        hd::extended_public_key::parse(
            "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs", hd::bip84_mainnet)
            .unwrap_unchecked();
    const auto bitcoin = address::p2wpkh_address_at(bitcoin_account, hd::derivation_path::parse("m/0/1").unwrap());
    //! [derived]
    if (!bitcoin || std::string(bitcoin->data(), bitcoin->size()) != "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g")
        return 1;
    std::printf("bitcoin    %.*s\n", static_cast<int>(bitcoin->size()), bitcoin->data());
    if (!ethereum || !tron || !bytes || !by_path)
        return 1;
    const std::string e(ethereum->data(), ethereum->size()), t(tron->data(), tron->size()), p(by_path->data(), by_path->size());
    std::printf("treasury   %.*s\ncustomer 1 %s\n           %s\nhardened   %s\n", static_cast<int>(treasury.size()), treasury.data(), e.c_str(),
                t.c_str(), std::string(snicholls::crypto::to_string(hardened.unwrap_err())).c_str());
    return e == "0x70997970C51812dc3A010C7d01b50e0d17dc79C8" && t == "TLEaY8XoqpBmndLsjcfThgdKLN1ssNuUcF" && p == e &&
                   address::tron_decode(t).unwrap() == *bytes && !hardened &&
                   hardened.unwrap_err() == snicholls::crypto::errc::hardened_required
               ? 0
               : 1;
}
