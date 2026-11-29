//
//  tron_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// TRON addresses: a key's address, the 21 bytes TRON's interfaces carry, and another network's address refused.
#include <snicholls/crypto/address/tron.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <cstdio>
#include <string>

int main()
{
    //! [tron]
    namespace address = snicholls::crypto::address;
    namespace secp256k1 = snicholls::crypto::secp256k1;
    // Private key 1: a published test key
    const auto key = secp256k1::private_key::from_bytes(
                         snicholls::crypto::test::hex<32>("0000000000000000000000000000000000000000000000000000000000000001"))
                         .unwrap();
    const address::tron_address_text text = address::tron_address_of(key.public_key());       // T...
    const auto account = address::tron_decode("TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC");          // the 20 bytes
    const auto payload = address::tron_payload(*account);                                     // 41... for TRON's JSON
    const auto again = address::tron_encode(*account);
    const auto bitcoin = address::tron_decode("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");          // not TRON's version byte
    //! [tron]
    const std::string t(text.data(), text.size());
    std::printf("address %s\npayload %s\na Bitcoin address: %s\n", t.c_str(), snicholls::crypto::test::to_hex(payload).c_str(),
                std::string(snicholls::crypto::to_string(bitcoin.unwrap_err())).c_str());
    return t == "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC" && account && *account == address::ethereum_account_of(key.public_key()) &&
                   payload[0] == address::tron_version && std::string(again.data(), again.size()) == t && !bitcoin &&
                   bitcoin.unwrap_err() == snicholls::crypto::errc::invalid_version
               ? 0
               : 1;
}
