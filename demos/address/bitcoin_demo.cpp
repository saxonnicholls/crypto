//
//  bitcoin_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// Bitcoin: the three single-key addresses of one key, and the key in Wallet Import Format.
#include <snicholls/crypto/address/bitcoin.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <cstdio>
#include <string>

int main()
{
    //! [bitcoin]
    namespace address = snicholls::crypto::address;
    namespace secp256k1 = snicholls::crypto::secp256k1;
    // Private key 1: a published test key
    const auto key = secp256k1::private_key::from_bytes(
                         snicholls::crypto::test::hex<32>("0000000000000000000000000000000000000000000000000000000000000001"))
                         .unwrap();
    const auto pub = key.public_key();
    const auto segwit = address::p2wpkh_address(pub);                               // bc1q..., BIP-84
    const auto nested = address::p2sh_p2wpkh_address(pub);                          // 3..., BIP-49
    const auto legacy = address::p2pkh_address(pub);                                // 1..., BIP-44
    const auto testnet = address::p2wpkh_address(pub, address::bitcoin_testnet);    // tb1q...
    const auto hash = address::public_key_hash(pub);                                // HASH160 of the compressed key
    address::wif_text wif = address::wif_encode(key);                               // K... : key material
    const auto back = address::wif_decode(std::string_view(wif.data(), wif.size()));
    const auto wrong_network = address::wif_decode(std::string_view(wif.data(), wif.size()), address::bitcoin_testnet);
    //! [bitcoin]
    const std::string s(segwit->data(), segwit->size()), n(nested.data(), nested.size()), l(legacy.data(), legacy.size()),
        t(testnet->data(), testnet->size()), w(wif.data(), wif.size());
    std::printf("segwit  %s\nnested  %s\nlegacy  %s\ntestnet %s\nhash160 %s\nWIF     %s (a published test key)\n", s.c_str(), n.c_str(),
                l.c_str(), t.c_str(), snicholls::crypto::test::to_hex(hash).c_str(), w.c_str());
    const bool ok = s == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" && n == "3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN" &&
                    l == "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH" && t == "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx" &&
                    w == "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn" && back && back->compressed &&
                    back->key.public_key() == pub && !wrong_network &&
                    wrong_network.unwrap_err() == snicholls::crypto::errc::invalid_version;
    snicholls::crypto::secure_wipe(wif);
    return ok ? 0 : 1;
}
