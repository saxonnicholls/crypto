//
//  ethereum_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// Ethereum addresses: a key's account, its EIP-55 text, and a mistyped letter caught by the checksum.
#include <snicholls/crypto/address/ethereum.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <cstdio>
#include <string>

int main()
{
    //! [ethereum]
    namespace address = snicholls::crypto::address;
    namespace secp256k1 = snicholls::crypto::secp256k1;
    // Private key 1: a published test key, never one that could hold funds
    const auto key = secp256k1::private_key::from_bytes(
                         snicholls::crypto::test::hex<32>("0000000000000000000000000000000000000000000000000000000000000001"))
                         .unwrap();
    const address::ethereum_account account = address::ethereum_account_of(key.public_key());   // 20 bytes
    const address::ethereum_address_text text = address::eip55_encode(account);                 // 0x7E5F...
    const auto same = address::ethereum_address_of(key.public_key());                           // both steps
    const auto decoded = address::eip55_decode("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
    const auto typo = address::eip55_decode("0x7e5F4552091A69125d5DfCb7b8C2659029395Bdf");       // E -> e
    const auto lower = address::eip55_decode("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",       // no checksum: opt in
                                             address::eip55_policy::single_case_allowed);
    //! [ethereum]
    const std::string t(text.data(), text.size());
    std::printf("account %s\naddress %s\ndecoded back: %s; typo: %s; lower case with the policy: %s\n",
                snicholls::crypto::test::to_hex(account).c_str(), t.c_str(), decoded && *decoded == account ? "yes" : "no",
                std::string(snicholls::crypto::to_string(typo.unwrap_err())).c_str(), lower ? "accepted" : "refused");
    return t == "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf" && same == text && decoded && *decoded == account && !typo &&
                   typo.unwrap_err() == snicholls::crypto::errc::invalid_checksum && lower && *lower == account
               ? 0
               : 1;
}
