//
//  derived.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief The address of an extended public key's child: one account's receiving addresses, without its private key.
/// \ingroup address
///
/// \overview
/// A service that gives every customer an address of their own holds an account's extended public key (`xpub...`)
/// and no private key: BIP-32's public derivation gives child `i`'s public key, and the chain's rule gives that
/// key's address. This header is the two steps together, for the chains whose address is a function of a secp256k1
/// key alone.
///
/// - `ethereum_account_at(parent, i)`, `ethereum_address_at(parent, i)`: the 20 bytes and the EIP-55 text of child
///   `i`. With the parent at `m/44'/60'/0'/0` these are the addresses a wallet shows for that account.
/// - `tron_address_at(parent, i)`: TRON's text of the same 20 bytes (wallets keep TRON at `m/44'/195'/0'/0`).
/// - Each also takes a `derivation_path` of non-hardened indices below the parent, such as `m/0/7` from an
///   account's key, where the leading `m` is the parent.
///
/// \relations
/// - `hd/bip32.hpp`: `extended_public_key`, its `parse` (the `xpub` text) and `derive_child` (CKDpub).
/// - `address/ethereum.hpp`, `address/tron.hpp`: the address of one key.
/// - Bitcoin's addresses of a child key need a network and a kind (`address/bitcoin.hpp`); Solana's keys are
///   Ed25519, hardened throughout, and have no public derivation.
/// - Group: \ref address.
///
/// \impls
/// One.
///
/// \contracts
/// - `constexpr`, `noexcept`, no allocation.
/// - **Variable time; public data only.** An extended public key is public data in this sense: nothing here needs
///   constant time. It is still not to be published: see the gotchas.
/// - Complexity: one HMAC-SHA-512, one multiplication of the base point and one addition per step of the path; one
///   Keccak-256 block for the account, another for the EIP-55 case, or two SHA-256 for TRON's checksum.
///
/// \errors
/// `errc::hardened_required` for an index at or above 2^31 (a hardened child cannot be derived from a public key,
/// and is never silently made non-hardened); `errc::invalid_derivation` where BIP-32 says the index has no key
/// (probability below 2^-127: take the next index).
///
/// \examples
/// \snippet address/derived_demo.cpp derived
///
/// \perf
/// The cost of `extended_public_key::derive_child`, on the order of a hundred microseconds; the address adds a
/// microsecond or two (`benchmarks/address/derived_benchmark.cpp`, BENCHMARKS.md). Reading the `xpub` text costs
/// about a tenth of a derivation: parse it once and keep the key. In a constant expression an address costs tens
/// of millions of evaluation steps: raise the compiler's limit (`-fconstexpr-steps`, `-fconstexpr-ops-limit`) as
/// this library's own tests do.
///
/// \testing
/// `tests/address/derived_test.cpp`: the first three accounts of the development mnemonic every local EVM node
/// uses, as `static_assert`s from its account's `xpub` text; every address against the private derivation of the
/// same path; TRON's text decoding to the Ethereum bytes; hardened indices refused.
/// `tests/address/derived_oracles_test.cpp`: child keys and addresses by ethers and bitcoinjs' bip32, TRON's text
/// by the base58check oracles (`tests/fixtures/oracles/xpub_addresses.txt`). `demos/address/derived_demo.cpp`.
///
/// \deps
/// `hd/bip32.hpp`, `hd/path.hpp`, `address/ethereum.hpp`, `address/tron.hpp`.
///
/// \gotchas
/// - An extended public key names every address below it, past and future: whoever holds it can follow the whole
///   account. Keep it as carefully as customer data.
/// - An extended public key and the private key of any one non-hardened child give the parent's private key, so
///   every sibling's. Never hand out a child's private key from an account whose extended public key is held
///   elsewhere.
/// - The same parent gives an Ethereum address and a TRON address over the same 20 bytes. Wallets derive the two
///   chains at different coin types, so use the extended public key of the path the funds' wallet uses.
///
/// \status
/// Experimental (0.6).

#ifndef snicholls_crypto_address_derived_hpp
#define snicholls_crypto_address_derived_hpp

#include <snicholls/core/result.hpp>
#include <snicholls/crypto/address/ethereum.hpp>
#include <snicholls/crypto/address/tron.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/hd/bip32.hpp>
#include <snicholls/crypto/hd/path.hpp>

#include <cstdint>

namespace snicholls::crypto::address {

/// \brief The Ethereum account of child `index` of an extended public key. Variable time; public data only.
/// \ingroup address
/// \param parent The extended public key the addresses hang from (for a wallet's account, `m/44'/60'/0'/0`).
/// \param index The child, below 2^31.
/// \return The 20 bytes, or `errc::hardened_required` / `errc::invalid_derivation`.
[[nodiscard]] constexpr result<ethereum_account, errc> ethereum_account_at(const hd::extended_public_key& parent,
                                                                           std::uint32_t index) noexcept
{
    const auto child = parent.derive_child(index);
    if (!child)
        return err(child.unwrap_err());
    return ok(ethereum_account_of(child->key));
}

/// \brief The Ethereum account at a path of non-hardened indices below an extended public key. Variable time;
/// public data only.
/// \ingroup address
/// \param parent The extended public key; the path's leading "m" is this key.
/// \param path The indices, each below 2^31. The empty path "m" names the parent's own key.
/// \return The 20 bytes, or `errc::hardened_required` / `errc::invalid_derivation`.
[[nodiscard]] constexpr result<ethereum_account, errc> ethereum_account_at(const hd::extended_public_key& parent,
                                                                           const hd::derivation_path& path) noexcept
{
    const auto child = parent.derive(path);
    if (!child)
        return err(child.unwrap_err());
    return ok(ethereum_account_of(child->key));
}

/// \brief The EIP-55 address of child `index` of an extended public key. Variable time; public data only.
/// \ingroup address
/// \param parent The extended public key the addresses hang from.
/// \param index The child, below 2^31.
/// \return The text, or `errc::hardened_required` / `errc::invalid_derivation`.
[[nodiscard]] constexpr result<ethereum_address_text, errc> ethereum_address_at(const hd::extended_public_key& parent,
                                                                                std::uint32_t index) noexcept
{
    const auto account = ethereum_account_at(parent, index);
    if (!account)
        return err(account.unwrap_err());
    return ok(eip55_encode(*account));
}

/// \brief The EIP-55 address at a path of non-hardened indices below an extended public key. Variable time; public
/// data only.
/// \ingroup address
/// \param parent The extended public key; the path's leading "m" is this key.
/// \param path The indices, each below 2^31.
/// \return The text, or `errc::hardened_required` / `errc::invalid_derivation`.
[[nodiscard]] constexpr result<ethereum_address_text, errc> ethereum_address_at(const hd::extended_public_key& parent,
                                                                                const hd::derivation_path& path) noexcept
{
    const auto account = ethereum_account_at(parent, path);
    if (!account)
        return err(account.unwrap_err());
    return ok(eip55_encode(*account));
}

/// \brief The TRON address of child `index` of an extended public key. Variable time; public data only.
/// \ingroup address
/// \param parent The extended public key the addresses hang from (for a wallet's account, `m/44'/195'/0'/0`).
/// \param index The child, below 2^31.
/// \return The text, or `errc::hardened_required` / `errc::invalid_derivation`.
[[nodiscard]] constexpr result<tron_address_text, errc> tron_address_at(const hd::extended_public_key& parent,
                                                                        std::uint32_t index) noexcept
{
    const auto account = ethereum_account_at(parent, index);
    if (!account)
        return err(account.unwrap_err());
    return ok(tron_encode(*account));
}

/// \brief The TRON address at a path of non-hardened indices below an extended public key. Variable time; public
/// data only.
/// \ingroup address
/// \param parent The extended public key; the path's leading "m" is this key.
/// \param path The indices, each below 2^31.
/// \return The text, or `errc::hardened_required` / `errc::invalid_derivation`.
[[nodiscard]] constexpr result<tron_address_text, errc> tron_address_at(const hd::extended_public_key& parent,
                                                                        const hd::derivation_path& path) noexcept
{
    const auto account = ethereum_account_at(parent, path);
    if (!account)
        return err(account.unwrap_err());
    return ok(tron_encode(*account));
}

}

#endif
