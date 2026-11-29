//
//  tron.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief TRON addresses: base58check of 0x41 and the 20-byte account, `T...`.
/// \ingroup address
///
/// \overview
/// TRON takes Ethereum's account (the last 20 bytes of the Keccak-256 of the public key) and writes it as Bitcoin
/// does: a version byte, 0x41 on every TRON network, then base58check, which gives 34 characters beginning with `T`.
/// TRON's own JSON interfaces also use the 21 bytes in hexadecimal (`41...`); `tron_payload` gives those bytes.
///
/// - `tron_encode(account)` / `tron_decode(text)`: between the 20 bytes and the text.
/// - `tron_payload(account)`: 0x41 and the account, the form TRON's protobuf and HTTP interfaces carry.
/// - `tron_address_of(public_key)`: the address of a key.
///
/// \relations
/// - `address/ethereum.hpp`: the account. A TRC-20 contract call encodes addresses as the EVM does, the 20 bytes
///   without the 0x41.
/// - `address/base58check.hpp`: the text.
/// - Group: \ref address.
///
/// \impls
/// One.
///
/// \contracts
/// - `constexpr`, `noexcept`, no allocation.
/// - **Variable time; public data only.**
/// - `tron_decode` accepts only a 21-byte payload whose first byte is 0x41.
///
/// \errors
/// base58check's (`errc::invalid_character`, `errc::invalid_checksum`, `errc::invalid_length`) and
/// `errc::invalid_version` (the payload does not begin 0x41: a Bitcoin address, for instance).
///
/// \examples
/// \snippet address/tron_demo.cpp tron
///
/// \perf
/// base58check's: about a microsecond and a half (`benchmarks/address/base58_benchmark.cpp`).
///
/// \testing
/// `tests/address/tron_test.cpp`: the addresses of published keys against TRON's documentation, the round trip,
/// a Bitcoin address and a corrupted character refused. `demos/address/tron_demo.cpp`.
///
/// \deps
/// `address/base58check.hpp`, `address/ethereum.hpp`.
///
/// \gotchas
/// The same key has an Ethereum address and a TRON address over the same 20 bytes when the same derivation path is
/// used; wallets derive TRON at coin type 195, so in practice the bytes differ.
///
/// \status
/// Experimental (0.6).

#ifndef snicholls_crypto_address_tron_hpp
#define snicholls_crypto_address_tron_hpp

#include <snicholls/core/result.hpp>
#include <snicholls/crypto/address/base58check.hpp>
#include <snicholls/crypto/address/ethereum.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/secp256k1/keys.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace snicholls::crypto::address {

/// \brief TRON's address version byte, on every TRON network.
/// \ingroup address
inline constexpr std::uint8_t tron_version = 0x41;

/// \brief A TRON address as text: 34 characters beginning `T`.
/// \ingroup address
using tron_address_text = base58check_text<21>;

/// \brief 0x41 and the account: the 21 bytes TRON's interfaces carry (in hexadecimal, `41...`).
/// \ingroup address
/// \param account The 20 bytes.
/// \return The 21 bytes.
[[nodiscard]] constexpr std::array<std::uint8_t, 21> tron_payload(const ethereum_account& account) noexcept
{
    std::array<std::uint8_t, 21> p{};
    p[0] = tron_version;
    for (std::size_t i = 0; i < 20; ++i)
        p[1 + i] = account[i];
    return p;
}

/// \brief The text of an account. Variable time; public data only.
/// \ingroup address
/// \param account The 20 bytes.
/// \return The address.
[[nodiscard]] constexpr tron_address_text tron_encode(const ethereum_account& account) noexcept
{
    return base58check_encode_exact(tron_payload(account));
}

/// \brief The account a TRON address names. Variable time; public data only.
/// \ingroup address
/// \param text The address.
/// \return The 20 bytes, or base58check's errors, or `errc::invalid_version`.
[[nodiscard]] constexpr result<ethereum_account, errc> tron_decode(std::string_view text) noexcept
{
    const auto payload = base58check_decode_exact<21>(text);
    if (!payload)
        return err(payload.unwrap_err());
    if ((*payload)[0] != tron_version)
        return err(errc::invalid_version);
    ethereum_account account{};
    for (std::size_t i = 0; i < 20; ++i)
        account[i] = (*payload)[1 + i];
    return ok(account);
}

/// \brief The TRON address of a public key. Variable time; public data only.
/// \ingroup address
/// \param key The public key.
/// \return The address.
[[nodiscard]] constexpr tron_address_text tron_address_of(const secp256k1::public_key& key) noexcept
{
    return tron_encode(ethereum_account_of(key));
}

}

#endif
