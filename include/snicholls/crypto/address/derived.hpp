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
/// - `p2tr_address_at(parent, i, network)`, `p2wpkh_address_at`, `p2sh_p2wpkh_address_at`, `p2pkh_address_at`:
///   Bitcoin's four addresses of child `i`: taproot (`bc1p...`, the parent at `m/86'/0'/a'/0`), native segwit
///   (`bc1q...`, at `m/84'/0'/a'/0`), segwit nested in P2SH (`3...`, at `m/49'/0'/a'/0`) and legacy (`1...`, at
///   `m/44'/0'/a'/0`).
/// - Each also takes a `derivation_path` of non-hardened indices below the parent, such as `m/0/7` from an
///   account's key, where the leading `m` is the parent.
///
/// \relations
/// - `hd/bip32.hpp`: `extended_public_key`, its `parse` (the `xpub` text) and `derive_child` (CKDpub).
/// - `address/ethereum.hpp`, `address/tron.hpp`: the address of one key.
/// - `address/bitcoin.hpp`: Bitcoin's addresses of one key, and its networks. A taproot address (`bc1p...`,
///   BIP-86) is of the child key tweaked (`secp256k1/taproot.hpp`), which needs no secret.
/// - Solana's keys are Ed25519, hardened throughout, and have no public derivation: there is no Solana address
///   of an extended public key.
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
///   Keccak-256 block for the account, another for the EIP-55 case, or two SHA-256 for TRON's checksum; for
///   Bitcoin a SHA-256 and a RIPEMD-160 of the key, then bech32's or base58check's checksum.
///
/// \errors
/// `errc::invalid_hrp` from `p2wpkh_address_at` and `p2tr_address_at` for a network whose HRP is not valid;
/// `errc::invalid_tweak` from `p2tr_address_at` (probability about 2^-128). `errc::hardened_required` for an index at or above 2^31 (a hardened child cannot be derived from a public key,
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
/// by the base58check oracles (`tests/fixtures/oracles/xpub_addresses.txt`); Bitcoin's three addresses of each
/// child by bitcoinjs, on both networks (`xpub_bitcoin_addresses.txt`). BIP-84's and BIP-49's own test vectors
/// are `static_assert`s from their account keys. `demos/address/derived_demo.cpp`.
///
/// \deps
/// `hd/bip32.hpp`, `hd/path.hpp`, `address/ethereum.hpp`, `address/tron.hpp`, `address/bitcoin.hpp`.
///
/// \gotchas
/// - An extended public key names every address below it, past and future: whoever holds it can follow the whole
///   account. Keep it as carefully as customer data.
/// - An extended public key and the private key of any one non-hardened child give the parent's private key, so
///   every sibling's. Never hand out a child's private key from an account whose extended public key is held
///   elsewhere.
/// - An extended public key's text says which kind of address its wallet meant (`xpub`, `ypub`, `zpub`), and
///   these functions do not read it: the caller parses with the versions it accepts and chooses the function.
///   The wrong one gives a valid address of the same key that the wallet does not watch.
/// - The same parent gives an Ethereum address and a TRON address over the same 20 bytes. Wallets derive the two
///   chains at different coin types, so use the extended public key of the path the funds' wallet uses.
///
/// \status
/// Experimental (0.6).

#ifndef snicholls_crypto_address_derived_hpp
#define snicholls_crypto_address_derived_hpp

#include <snicholls/core/result.hpp>
#include <snicholls/crypto/address/base58check.hpp>
#include <snicholls/crypto/address/bech32.hpp>
#include <snicholls/crypto/address/bitcoin.hpp>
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


/// \brief The native segwit address (P2WPKH, `bc1q...`) of child `index` of an extended public key. Variable time;
/// public data only.
/// \ingroup address
/// \param parent The extended public key the addresses hang from (for a BIP-84 wallet, `m/84'/0'/a'/0`).
/// \param index The child, below 2^31.
/// \param network The network.
/// \return The text, or `errc::hardened_required` / `errc::invalid_derivation` / `errc::invalid_hrp`.
[[nodiscard]] constexpr result<bech32_text<>, errc> p2wpkh_address_at(const hd::extended_public_key& parent, std::uint32_t index,
                                                                      const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    const auto child = parent.derive_child(index);
    if (!child)
        return err(child.unwrap_err());
    return p2wpkh_address(child->key, network);
}

/// \brief The native segwit address at a path of non-hardened indices below an extended public key. Variable time;
/// public data only.
/// \ingroup address
/// \param parent The extended public key; the path's leading "m" is this key.
/// \param path The indices, each below 2^31: `m/0/7` from a BIP-84 account's key.
/// \param network The network.
/// \return The text, or `errc::hardened_required` / `errc::invalid_derivation` / `errc::invalid_hrp`.
[[nodiscard]] constexpr result<bech32_text<>, errc> p2wpkh_address_at(const hd::extended_public_key& parent, const hd::derivation_path& path,
                                                                      const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    const auto child = parent.derive(path);
    if (!child)
        return err(child.unwrap_err());
    return p2wpkh_address(child->key, network);
}

/// \brief The taproot address (P2TR, BIP-86, `bc1p...`) of child `index` of an extended public key. Variable time;
/// public data only.
/// \ingroup address
/// \param parent The extended public key the addresses hang from (for a BIP-86 wallet, `m/86'/0'/a'/0`).
/// \param index The child, below 2^31.
/// \param network The network.
/// \return The text, or `errc::hardened_required` / `errc::invalid_derivation` / `errc::invalid_tweak` /
/// `errc::invalid_hrp`.
[[nodiscard]] constexpr result<bech32_text<>, errc> p2tr_address_at(const hd::extended_public_key& parent, std::uint32_t index,
                                                                    const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    const auto child = parent.derive_child(index);
    if (!child)
        return err(child.unwrap_err());
    return p2tr_address(child->key, network);
}

/// \brief The taproot address at a path of non-hardened indices below an extended public key. Variable time; public
/// data only.
/// \ingroup address
/// \param parent The extended public key; the path's leading "m" is this key.
/// \param path The indices, each below 2^31: `m/0/7` from a BIP-86 account's key.
/// \param network The network.
/// \return The text, or `errc::hardened_required` / `errc::invalid_derivation` / `errc::invalid_tweak` /
/// `errc::invalid_hrp`.
[[nodiscard]] constexpr result<bech32_text<>, errc> p2tr_address_at(const hd::extended_public_key& parent, const hd::derivation_path& path,
                                                                    const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    const auto child = parent.derive(path);
    if (!child)
        return err(child.unwrap_err());
    return p2tr_address(child->key, network);
}

/// \brief The address of child `index`'s P2WPKH nested in P2SH (BIP-49, `3...`). Variable time; public data only.
/// \ingroup address
/// \param parent The extended public key the addresses hang from (for a BIP-49 wallet, `m/49'/0'/a'/0`).
/// \param index The child, below 2^31.
/// \param network The network.
/// \return The text, or `errc::hardened_required` / `errc::invalid_derivation`.
[[nodiscard]] constexpr result<base58check_text<21>, errc> p2sh_p2wpkh_address_at(const hd::extended_public_key& parent, std::uint32_t index,
                                                                                  const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    const auto child = parent.derive_child(index);
    if (!child)
        return err(child.unwrap_err());
    return ok(p2sh_p2wpkh_address(child->key, network));
}

/// \brief The nested segwit address at a path of non-hardened indices below an extended public key. Variable time;
/// public data only.
/// \ingroup address
/// \param parent The extended public key; the path's leading "m" is this key.
/// \param path The indices, each below 2^31.
/// \param network The network.
/// \return The text, or `errc::hardened_required` / `errc::invalid_derivation`.
[[nodiscard]] constexpr result<base58check_text<21>, errc> p2sh_p2wpkh_address_at(const hd::extended_public_key& parent,
                                                                                  const hd::derivation_path& path,
                                                                                  const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    const auto child = parent.derive(path);
    if (!child)
        return err(child.unwrap_err());
    return ok(p2sh_p2wpkh_address(child->key, network));
}

/// \brief The legacy address (P2PKH, `1...`) of child `index` of an extended public key. Variable time; public
/// data only.
/// \ingroup address
/// \param parent The extended public key the addresses hang from (for a BIP-44 wallet, `m/44'/0'/a'/0`).
/// \param index The child, below 2^31.
/// \param network The network.
/// \return The text, or `errc::hardened_required` / `errc::invalid_derivation`.
[[nodiscard]] constexpr result<base58check_text<21>, errc> p2pkh_address_at(const hd::extended_public_key& parent, std::uint32_t index,
                                                                            const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    const auto child = parent.derive_child(index);
    if (!child)
        return err(child.unwrap_err());
    return ok(p2pkh_address(child->key, network));
}

/// \brief The legacy address at a path of non-hardened indices below an extended public key. Variable time; public
/// data only.
/// \ingroup address
/// \param parent The extended public key; the path's leading "m" is this key.
/// \param path The indices, each below 2^31.
/// \param network The network.
/// \return The text, or `errc::hardened_required` / `errc::invalid_derivation`.
[[nodiscard]] constexpr result<base58check_text<21>, errc> p2pkh_address_at(const hd::extended_public_key& parent, const hd::derivation_path& path,
                                                                            const bitcoin_network& network = bitcoin_mainnet) noexcept
{
    const auto child = parent.derive(path);
    if (!child)
        return err(child.unwrap_err());
    return ok(p2pkh_address(child->key, network));
}

}

#endif
