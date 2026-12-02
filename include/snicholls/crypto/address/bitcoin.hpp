//
//  bitcoin.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief Bitcoin's single-key addresses (P2TR, P2WPKH, P2SH-P2WPKH, P2PKH) and Wallet Import Format keys.
/// \ingroup address
///
/// \overview
/// The addresses a wallet shows for one secp256k1 key: taproot's is of the key tweaked (BIP-341), the others are
/// over HASH160 of the compressed public key.
///
/// | Function | Standard | Path | Text |
/// |---|---|---|---|
/// | `p2tr_address` | BIP-341, BIP-350 | BIP-86, `m/86'/0'/0'/0/0` | `bc1p...`, taproot |
/// | `p2wpkh_address` | BIP-141, BIP-173 | BIP-84, `m/84'/0'/0'/0/0` | `bc1q...`, native segwit |
/// | `p2sh_p2wpkh_address` | BIP-141, BIP-16 | BIP-49, `m/49'/0'/0'/0/0` | `3...`, segwit nested in P2SH |
/// | `p2pkh_address` | the original | BIP-44, `m/44'/0'/0'/0/0` | `1...`, legacy |
///
/// and the private key as other wallets import it: `wif_encode` / `wif_decode`, base58check of the network's version
/// byte, the 32 bytes and, for a key whose public key is used compressed, 0x01.
///
/// A `bitcoin_network` holds the prefixes; `bitcoin_mainnet`, `bitcoin_testnet` (testnet3, testnet4 and signet share
/// them) and `bitcoin_regtest` are given.
///
/// \relations
/// - `address/bech32.hpp` (`segwit_encode`, `segwit_decode`, `witness_program::script_pubkey`) and
///   `address/base58check.hpp`: the encodings underneath.
/// - `hd/path.hpp`: `bip84_path`, `bip49_path`, `bip44_path`. `hd/bip32.hpp`: the keys.
/// - Group: \ref address.
///
/// \impls
/// One. `p2tr_address` takes a wallet's key as the internal key and tweaks it with no script tree, as BIP-86 says;
/// `p2tr_output_address` writes the text of an output key already made (`secp256k1/taproot.hpp`), for a key that
/// commits to scripts. Signing for either is BIP-340's, with `taproot_tweaked_key`.
///
/// \contracts
/// - `constexpr`, `noexcept`, no allocation.
/// - The address functions are **variable time; public data only**.
/// - **`wif_encode` and `wif_decode` handle a private key.** Base58 is a base conversion of the whole number and is
///   not constant time (base58.hpp, "Known issues"): the time taken depends on the key's value, as in every wallet.
///   Use them only at the boundary with a person, never in a loop an attacker can time. Their working buffers are
///   wiped; the text returned by `wif_encode` is key material and the caller's to wipe.
/// - `wif_decode` is strict: the version byte must be the network's, the payload 33 bytes (uncompressed) or 34 bytes
///   ending 0x01 (compressed), and the key in range.
///
/// \errors
/// base58check's and bech32's; `errc::invalid_version` (another network's version byte),
/// `errc::invalid_length` (a payload that is not 33 or 34 bytes), `errc::non_canonical` (a compression flag that is
/// not 0x01), `errc::invalid_private_key` (zero, or not below the group order), `errc::invalid_hrp` (a network whose
/// HRP is not valid bech32), `errc::invalid_tweak` (`p2tr_address`: a key whose tweak gives no output key,
/// probability about 2^-128).
///
/// \examples
/// \snippet address/bitcoin_demo.cpp bitcoin
///
/// \perf
/// A HASH160 and one encoding: two to three microseconds (`benchmarks/address/base58_benchmark.cpp`,
/// `bech32_benchmark.cpp`).
///
/// \testing
/// `tests/address/bitcoin_test.cpp`: BIP-86's taproot vectors, BIP-173's P2WPKH example, BIP-84's and BIP-49's test vectors from the mnemonic
/// down (addresses and WIF), private key 1's legacy address and both WIF forms, the round trip, and the refusals
/// (another network, a bad flag, a truncated key). `demos/address/bitcoin_demo.cpp`.
///
/// \deps
/// `address/base58check.hpp`, `address/bech32.hpp`, `secp256k1/keys.hpp`, `secp256k1/taproot.hpp`.
///
/// \gotchas
/// - A taproot address is not of the key itself: the private key that spends from `p2tr_address(key)` is
///   `taproot_tweaked_key` of the wallet's key.
/// - A WIF key says whether its public key is compressed, and the two forms have different addresses. Every address
///   here is of the compressed key; segwit forbids the uncompressed one.
/// - testnet and regtest share base58 version bytes and differ only in the bech32 HRP (`tb` / `bcrt`).
///
/// \status
/// Experimental (0.6).

#ifndef snicholls_crypto_address_bitcoin_hpp
#define snicholls_crypto_address_bitcoin_hpp

#include <snicholls/core/result.hpp>
#include <snicholls/crypto/address/base58check.hpp>
#include <snicholls/crypto/address/bech32.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/secp256k1/keys.hpp>
#include <snicholls/crypto/secp256k1/taproot.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

namespace snicholls::crypto::address {

/// \brief A Bitcoin network's address and key prefixes.
/// \ingroup address
struct bitcoin_network {
    std::string_view hrp;          ///< The bech32 human-readable part (`bc`).
    std::uint8_t p2pkh_version;    ///< The base58check version of a P2PKH address (0x00, `1...`).
    std::uint8_t p2sh_version;     ///< The base58check version of a P2SH address (0x05, `3...`).
    std::uint8_t wif_version;      ///< The base58check version of a WIF private key (0x80).
};

/// \brief Bitcoin's main network.
/// \ingroup address
inline constexpr bitcoin_network bitcoin_mainnet{"bc", 0x00, 0x05, 0x80};
/// \brief Bitcoin's test networks: testnet3, testnet4 and signet.
/// \ingroup address
inline constexpr bitcoin_network bitcoin_testnet{"tb", 0x6f, 0xc4, 0xef};
/// \brief A local regression-test network.
/// \ingroup address
inline constexpr bitcoin_network bitcoin_regtest{"bcrt", 0x6f, 0xc4, 0xef};

/// \brief A WIF private key as text: 51 or 52 characters. Key material.
/// \ingroup address
using wif_text = base58check_text<34>;

/// \brief A private key and whether its public key is used compressed, as a WIF key states.
/// \ingroup address
struct wif_key {
    secp256k1::private_key key;   ///< The key.
    bool compressed;              ///< Whether addresses are of the compressed public key.
};

/// \brief HASH160 of a public key's compressed form: the witness program of P2WPKH, the hash of P2PKH.
/// \ingroup address
/// \param key The public key.
/// \return RIPEMD-160(SHA-256(the 33 bytes)).
[[nodiscard]] constexpr std::array<std::uint8_t, 20> public_key_hash(const secp256k1::public_key& key) noexcept
{
    return crypto::detail::hash160(key.compressed());
}

/// \brief The native segwit address of a key (P2WPKH, `bc1q...`). Variable time; public data only.
/// \ingroup address
/// \param key The public key.
/// \param network The network.
/// \return The address, or `errc::invalid_hrp` for a network whose HRP is not valid.
[[nodiscard]] constexpr result<bech32_text<>, errc> p2wpkh_address(const secp256k1::public_key& key,
                                                                    const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    return segwit_encode(network.hrp, 0, public_key_hash(key));
}

/// \brief The taproot address of an output key (P2TR, `bc1p...`). Variable time; public data only.
/// \ingroup address
/// \param output_key The output key Q, already tweaked (`secp256k1::taproot_output_key`). Not an internal key.
/// \param network The network.
/// \return The address, or `errc::invalid_hrp` for a network whose HRP is not valid.
[[nodiscard]] constexpr result<bech32_text<>, errc> p2tr_output_address(const secp256k1::xonly_public_key& output_key,
                                                                         const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    return segwit_encode(network.hrp, 1, output_key.bytes);
}

/// \brief The taproot address of a key with no script tree (BIP-86, `bc1p...`). Variable time; public data only.
/// \ingroup address
/// \param key The wallet's public key: its x is the internal key, tweaked here.
/// \param network The network.
/// \return The address of the output key, or `errc::invalid_tweak` / `errc::invalid_hrp`.
[[nodiscard]] constexpr result<bech32_text<>, errc> p2tr_address(const secp256k1::public_key& key,
                                                                  const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    const auto output = secp256k1::taproot_output_key(secp256k1::xonly_public_key{key.point().x.to_bytes()});
    if (!output)
        return err(output.unwrap_err());
    return p2tr_output_address(output->key, network);
}

/// \brief The legacy address of a key (P2PKH, `1...`). Variable time; public data only.
/// \ingroup address
/// \param key The public key (its compressed form is hashed).
/// \param network The network.
/// \return The address.
[[nodiscard]] constexpr base58check_text<21> p2pkh_address(const secp256k1::public_key& key,
                                                            const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    const auto h = public_key_hash(key);
    std::array<std::uint8_t, 21> payload{};
    payload[0] = network.p2pkh_version;
    for (std::size_t i = 0; i < 20; ++i)
        payload[1 + i] = h[i];
    return base58check_encode_exact(payload);
}

/// \brief The address of a key's P2WPKH nested in P2SH (BIP-49, `3...`). Variable time; public data only.
/// \ingroup address
/// \param key The public key.
/// \param network The network.
/// \return The address: base58check of the P2SH version and HASH160(0x00 0x14 HASH160(key)).
[[nodiscard]] constexpr base58check_text<21> p2sh_p2wpkh_address(const secp256k1::public_key& key,
                                                                  const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    const auto h = public_key_hash(key);
    std::array<std::uint8_t, 22> redeem{};
    redeem[0] = 0x00;
    redeem[1] = 0x14;
    for (std::size_t i = 0; i < 20; ++i)
        redeem[2 + i] = h[i];
    const auto script_hash = crypto::detail::hash160(redeem);
    std::array<std::uint8_t, 21> payload{};
    payload[0] = network.p2sh_version;
    for (std::size_t i = 0; i < 20; ++i)
        payload[1 + i] = script_hash[i];
    return base58check_encode_exact(payload);
}

/// \brief A private key in Wallet Import Format. Key material; not constant time (see the file's contracts).
/// \ingroup address
/// \param key The private key.
/// \param network The network.
/// \param compressed Whether the public key is used compressed (true for every address in this header).
/// \return The text: wipe it when done.
[[nodiscard]] constexpr wif_text wif_encode(const secp256k1::private_key& key, const bitcoin_network& network = bitcoin_mainnet,
                                            bool compressed = true) noexcept
{
    std::array<std::uint8_t, 34> payload{};
    payload[0] = network.wif_version;
    const auto d = key.reveal();
    for (std::size_t i = 0; i < 32; ++i)
        payload[1 + i] = d[i];
    payload[33] = 0x01;
    auto text = base58check_encode<34>(std::span<const std::uint8_t>(payload).first(compressed ? 34 : 33)).unwrap_unchecked();
    secure_wipe(payload);
    return text;
}

/// \brief The private key a WIF text holds. Key material; not constant time (see the file's contracts).
/// \ingroup address
/// \param text The text.
/// \param network The network expected.
/// \return The key and its compression flag, or the errors listed for the file.
[[nodiscard]] constexpr result<wif_key, errc> wif_decode(std::string_view text,
                                                          const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    auto decoded = base58check_decode<34>(text);
    if (!decoded)
        return err(decoded.unwrap_err());
    std::array<std::uint8_t, 34> payload{};
    const std::size_t n = decoded->size();
    for (std::size_t i = 0; i < n; ++i) {
        payload[i] = (*decoded)[i];
        (*decoded)[i] = 0;
    }
    errc failure{};
    bool failed = false;
    if (n != 33 && n != 34) {
        failure = errc::invalid_length;
        failed = true;
    } else if (payload[0] != network.wif_version) {
        failure = errc::invalid_version;
        failed = true;
    } else if (n == 34 && payload[33] != 0x01) {
        failure = errc::non_canonical;
        failed = true;
    }
    if (failed) {
        secure_wipe(payload);
        return err(failure);
    }
    auto key = secp256k1::private_key::from_bytes(std::span<const std::uint8_t, 32>(payload.data() + 1, 32));
    secure_wipe(payload);
    if (!key)
        return err(key.unwrap_err());
    return ok(wif_key{std::move(*key), n == 34});
}

}

#endif
