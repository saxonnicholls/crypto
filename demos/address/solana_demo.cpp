//
//  solana_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// Solana: a wallet's address, its USDC account (a program-derived address), and the secret key as wallets import it.
#include <snicholls/crypto/address/solana.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <array>
#include <cstdio>
#include <span>
#include <string>

int main()
{
    //! [solana]
    namespace address = snicholls::crypto::address;
    namespace ed25519 = snicholls::crypto::ed25519;
    // RFC 8032 test 1's seed: a published test key
    const auto pair = ed25519::key_pair::from_seed(
        snicholls::crypto::test::hex<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
    const address::solana_address_text wallet = address::solana_address_of(pair.public_key());
    const address::solana_key wallet_key = pair.public_key().bytes;
    // Where this wallet holds USDC: its associated token account for USDC's mint
    const auto usdc_mint = address::solana_decode("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v").unwrap();
    const auto usdc_account = address::associated_token_address(wallet_key, usdc_mint).unwrap();
    // The same, step by step: seeds (wallet, token program, mint) under the Associated Token Account program
    const std::array<std::span<const std::uint8_t>, 3> seeds{wallet_key, address::solana_token_program, usdc_mint};
    const auto found = address::find_program_address(seeds, address::solana_associated_token_program).unwrap();
    const bool wallet_on_curve = address::solana_is_on_curve(wallet_key);            // true: it has a private key
    const bool account_on_curve = address::solana_is_on_curve(usdc_account);         // false: nobody can sign for it
    auto secret = address::solana_keypair_text(pair);                                // key material, for Phantom
    //! [solana]
    const std::string w(wallet.data(), wallet.size());
    const auto usdc_text = address::solana_encode(usdc_account);
    const std::string u(usdc_text.data(), usdc_text.size()), s(secret.data(), secret.size());
    std::printf("wallet       %s (on the curve: %s)\nUSDC account %s (bump %u, on the curve: %s)\nsecret key   %s (a published test key)\n",
                w.c_str(), wallet_on_curve ? "yes" : "no", u.c_str(), static_cast<unsigned>(found.bump),
                account_on_curve ? "yes" : "no", s.c_str());
    const bool ok = w == "FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z" && u == "HU2S9ByyqbnCD2SVfvr9qoLtDTtyTnMZoMaw1xpr6cTb" &&
                    found.address == usdc_account && found.bump == 255 && wallet_on_curve && !account_on_curve &&
                    s == "49W385L4rePHy6PAaQUovbD2aacgN4HsKXSMeUzRg4fmwXszN91JuMFrQRj3vMDpZuRF3ZknQBuRBoWQJEfXstMw";
    snicholls::crypto::secure_wipe(secret);
    return ok ? 0 : 1;
}
