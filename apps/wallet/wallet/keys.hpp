//
//  keys.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// The wallet's key logic, with no operating system in it: from a BIP-39 seed and a derivation path to the address,
// public key and private key a wallet shows for that chain. A mobile app or a server uses this header as it is.
//
//   chain     default path          curve      address                       private key as wallets import it
//   EVM       m/44'/60'/0'/0/0      secp256k1  0x..., EIP-55                 0x and 64 hex digits (MetaMask)
//   Bitcoin   m/84'/0'/0'/0/0       secp256k1  bc1q... (BIP-84); 49' gives   WIF, compressed
//                                              3..., 44' gives 1...
//   TRON      m/44'/195'/0'/0/0     secp256k1  T...                          64 hex digits (TronLink)
//   Solana    m/44'/501'/0'/0'      Ed25519    base58 of the public key      base58 of seed and public key (Phantom)
//
// The chain of a path is read from its coin type (the second component), so any path the user gives is shown in
// the right form; Bitcoin's address kind follows the purpose (the first component), and coin type 1 is testnet.

#ifndef snicholls_crypto_apps_wallet_keys_hpp
#define snicholls_crypto_apps_wallet_keys_hpp

#include <snicholls/crypto/address/bitcoin.hpp>
#include <snicholls/crypto/address/ethereum.hpp>
#include <snicholls/crypto/address/solana.hpp>
#include <snicholls/crypto/address/tron.hpp>
#include <snicholls/crypto/bip39/mnemonic.hpp>
#include <snicholls/crypto/hd/bip32.hpp>
#include <snicholls/crypto/hd/path.hpp>
#include <snicholls/crypto/hd/slip10.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace snicholls::wallet {

enum class chain : std::uint8_t { evm, bitcoin, tron, solana };

inline constexpr std::array<chain, 4> all_chains{chain::evm, chain::bitcoin, chain::tron, chain::solana};

constexpr std::string_view chain_name(chain c) noexcept
{
    switch (c) {
    case chain::evm: return "EVM";
    case chain::bitcoin: return "BTC";
    case chain::tron: return "TRON";
    case chain::solana: return "SOL";
    }
    return "?";
}

constexpr std::string_view chain_description(chain c) noexcept
{
    switch (c) {
    case chain::evm: return "Ethereum, BNB Smart Chain, Base, Arbitrum, Optimism, Polygon";
    case chain::bitcoin: return "Bitcoin";
    case chain::tron: return "TRON";
    case chain::solana: return "Solana";
    }
    return "";
}

// Overwrites a string's characters before it is released; a std::string is not a safe home for a secret, so the
// wallet keeps key text in one only for as long as it takes to print it
inline void wipe(std::string& s) noexcept
{
    volatile char* p = s.data();
    for (std::size_t i = 0; i < s.capacity(); ++i)
        p[i] = 0;
    s.clear();
}

inline std::string to_hex(std::span<const std::uint8_t> bytes)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string s;
    s.reserve(bytes.size() * 2);
    for (const std::uint8_t b : bytes) {
        s.push_back(digits[b >> 4]);
        s.push_back(digits[b & 0xf]);
    }
    return s;
}

template <class Text>
std::string text_of(const Text& t) { return std::string(t.data(), t.size()); }

// The standard path of a chain. Solana's wallets count accounts, not addresses, so there `index` moves the account
inline std::string default_path(chain c, std::uint32_t account = 0, std::uint32_t index = 0, bool testnet = false)
{
    const std::string a = std::to_string(account), i = std::to_string(index);
    switch (c) {
    case chain::evm: return "m/44'/60'/" + a + "'/0/" + i;
    case chain::bitcoin: return std::string("m/84'/") + (testnet ? "1" : "0") + "'/" + a + "'/0/" + i;
    case chain::tron: return "m/44'/195'/" + a + "'/0/" + i;
    case chain::solana: return "m/44'/501'/" + std::to_string(account + index) + "'/0'";
    }
    return "m";
}

// The chain a path belongs to, from its SLIP-44 coin type
inline std::optional<chain> chain_of(const crypto::hd::derivation_path& path) noexcept
{
    if (path.size() < 2 || !crypto::hd::is_hardened(path[1]))
        return std::nullopt;
    switch (path[1] & ~crypto::hd::hardened_bit) {
    case 60: return chain::evm;
    case 0:
    case 1: return chain::bitcoin;
    case 195: return chain::tron;
    case 501: return chain::solana;
    default: return std::nullopt;
    }
}

struct account {
    chain which = chain::evm;
    std::string path;
    std::string address;
    std::string address_note;       // Bitcoin: the kind of address, and the legacy form of the same key
    std::string public_key;
    std::string private_key;        // empty unless asked for
    std::string private_key_note;   // the format, and what imports it

    account() = default;
    account(account&&) noexcept = default;
    account& operator=(account&&) noexcept = default;
    account(const account&) = delete;
    account& operator=(const account&) = delete;
    ~account() { wipe(private_key); }
};

// One account from a seed. Returns nothing and sets `error` when the path does not parse, is not valid for the
// chain's curve (Solana's must be hardened throughout), or names an invalid child (probability about 2^-127)
inline std::optional<account> derive(std::span<const std::uint8_t> seed, chain c, std::string_view path_text, bool with_private,
                                     std::string& error)
{
    namespace hd = crypto::hd;
    namespace address = crypto::address;
    const auto path = hd::derivation_path::parse(path_text);
    if (!path) {
        error = "not a derivation path: " + std::string(path_text) + " (write it as m/44'/60'/0'/0/0)";
        return std::nullopt;
    }
    account out;
    out.which = c;
    out.path = std::string(path_text);
    if (c == chain::solana) {
        const auto master = hd::slip10_ed25519_key::from_seed(seed);
        if (!master) {
            error = "the seed is not valid";
            return std::nullopt;
        }
        const auto node = master->derive(*path);
        if (!node) {
            error = "Solana keys are Ed25519 (SLIP-10): every component of the path must be hardened, as in m/44'/501'/0'/0'";
            return std::nullopt;
        }
        const auto pair = node->key_pair();
        out.address = text_of(address::solana_address_of(pair.public_key()));
        out.public_key = out.address;
        if (with_private) {
            auto text = address::solana_keypair_text(pair);
            out.private_key = text_of(text);
            crypto::secure_wipe(text);
            out.private_key_note = "base58 of the 64-byte secret key (Phantom, Solflare)";
        }
        return out;
    }
    const auto master = hd::extended_private_key::from_seed(seed);
    if (!master) {
        error = "the seed is not valid";
        return std::nullopt;
    }
    const auto node = master->derive(*path);
    if (!node) {
        error = "this path has no valid key (BIP-32 says to use the next index)";
        return std::nullopt;
    }
    const auto& key = node->private_key();
    const auto pub = key.public_key();
    if (c == chain::evm) {
        out.address = text_of(address::ethereum_address_of(pub));
        out.public_key = "0x" + to_hex(pub.uncompressed());
        if (with_private) {
            out.private_key = "0x" + to_hex(key.reveal());
            out.private_key_note = "0x and 64 hex digits (MetaMask, ethers, foundry)";
        }
    } else if (c == chain::tron) {
        out.address = text_of(address::tron_address_of(pub));
        out.public_key = "0x" + to_hex(pub.uncompressed());
        if (with_private) {
            out.private_key = to_hex(key.reveal());
            out.private_key_note = "64 hex digits (TronLink)";
        }
    } else {
        const std::uint32_t purpose = path->size() > 0 ? ((*path)[0] & ~hd::hardened_bit) : 84;
        const bool testnet = path->size() > 1 && ((*path)[1] & ~hd::hardened_bit) == 1;
        const auto& network = testnet ? address::bitcoin_testnet : address::bitcoin_mainnet;
        const std::string legacy = text_of(address::p2pkh_address(pub, network));
        if (purpose == 49) {
            out.address = text_of(address::p2sh_p2wpkh_address(pub, network));
            out.address_note = "segwit nested in P2SH (BIP-49)";
        } else if (purpose == 44) {
            out.address = legacy;
            out.address_note = "legacy P2PKH (BIP-44)";
        } else {
            const auto segwit = address::p2wpkh_address(pub, network);
            if (!segwit) {
                error = "could not encode the segwit address";
                return std::nullopt;
            }
            out.address = text_of(*segwit);
            out.address_note = "native segwit (BIP-84); legacy form of the same key: " + legacy;
        }
        if (testnet)
            out.address_note += "; testnet";
        out.public_key = "0x" + to_hex(pub.compressed());
        if (with_private) {
            auto wif = address::wif_encode(key, network);
            out.private_key = text_of(wif);
            crypto::secure_wipe(wif);
            out.private_key_note = "WIF, compressed (Electrum, Sparrow, Bitcoin Core)";
        }
    }
    return out;
}

}

#endif
