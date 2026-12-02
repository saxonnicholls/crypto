//
//  taproot_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// Taproot keys: BIP-86's first address from its key, the private key that signs for it, and a key that also
// commits to a script. Published test keys only: BIP-86's and BIP-341's.
#include <snicholls/crypto/address/bitcoin.hpp>
#include <snicholls/crypto/hd/bip32.hpp>
#include <snicholls/crypto/secp256k1/taproot.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <array>
#include <cstdio>
#include <string>

int main()
{
    using namespace snicholls::crypto::secp256k1;
    namespace address = snicholls::crypto::address;
    namespace hd = snicholls::crypto::hd;
    using snicholls::crypto::test::hex;
    using snicholls::crypto::test::to_hex;

    //! [taproot]
    // BIP-86's first receiving key, m/86'/0'/0'/0/0 of the mnemonic "abandon ... about"
    const auto wallet_key = hd::extended_private_key::parse(
                                    "xprvA449goEeU9okwCzzZaxiy475EQGQzBkc65su82nXEvcwzfSskb2hAt2WymrjyRL6kpbVTGL3cKtp9herYXSjjQ1j4stsXXiRF7kXkCacK3T")
                                    .unwrap();
    const private_key& key = wallet_key.private_key();

    // The address: the key is the internal key, tweaked with no script tree
    const xonly_public_key internal = xonly_public_key_of(key);
    const taproot_output output = taproot_output_key(internal).unwrap();
    const auto text = address::p2tr_address(key.public_key()).unwrap();

    // Spending by the key path: one BIP-340 signature by the tweaked key, over the transaction's signature hash
    const private_key signing_key = taproot_tweaked_key(key).unwrap();
    const std::array<std::uint8_t, 32> sighash{0x25, 0x14};   // a stand-in for BIP-341's signature hash
    const std::array<std::uint8_t, 32> aux{};                 // fresh random bytes in real use
    const schnorr_signature sig = schnorr_sign(signing_key, sighash, aux);
    const bool verifies = static_cast<bool>(schnorr_verify(output.key, sighash, sig));

    // A key that also commits to a script: the tree's root goes into the tweak (BIP-341's second vector)
    const xonly_public_key owner{hex<32>("187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27")};
    const auto script = hex<34>("20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac");
    const taproot_hash root = taproot_merkle_root(tapleaf_hash(script), {});   // one leaf is the whole tree
    const taproot_output with_script = taproot_output_key(owner, root).unwrap();
    const auto script_address = address::p2tr_output_address(with_script.key).unwrap();
    //! [taproot]

    const std::string a(text.data(), text.size());
    const std::string sa(script_address.data(), script_address.size());
    std::printf("internal key   %s\noutput key     %s (y is %s)\naddress        %s\n", to_hex(internal.bytes).c_str(),
                to_hex(output.key.bytes).c_str(), output.parity ? "odd" : "even", a.c_str());
    std::printf("the tweaked key signs for the output key: %s\n", verifies ? "yes" : "no");
    std::printf("with a script  %s\n", sa.c_str());
    const bool untweaked_refused = !schnorr_verify(output.key, sighash, schnorr_sign(key, sighash, aux));
    std::printf("the wallet's own key does not: %s\n", untweaked_refused ? "refused" : "ACCEPTED");
    return verifies && untweaked_refused && to_hex(output.key.bytes) == "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c" &&
                   a == "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr" && xonly_public_key_of(signing_key) == output.key &&
                   taproot_tweak(owner, root) == hex<32>("cbd8679ba636c1110ea247542cfbd964131a6be84f873f7f3b62a777528ed001") &&
                   sa == "bc1pz37fc4cn9ah8anwm4xqqhvxygjf9rjf2resrw8h8w4tmvcs0863sa2e586" &&
                   tapbranch_hash(root, root) == tapbranch_hash(root, root)
               ? 0
               : 1;
}
