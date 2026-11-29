//
//  ethereum.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief Ethereum addresses: the account of a public key, and the EIP-55 mixed-case checksum text.
/// \ingroup address
///
/// \overview
/// An Ethereum account is the last 20 bytes of the Keccak-256 of a secp256k1 public key's 64 bytes (x then y, without
/// the 0x04 prefix). Every EVM chain uses the same form: Ethereum, BNB Smart Chain, Base, Arbitrum, Optimism, Polygon.
/// Its text is `0x` and 40 hexadecimal digits; EIP-55 puts a checksum in the case of the letters, so one mistyped
/// character is caught with probability about 0.9986 on average.
///
/// - `ethereum_account_of(public_key)`: the 20 bytes.
/// - `eip55_encode(account)`: the checksummed text, always 42 characters.
/// - `eip55_decode(text, policy)`: the 20 bytes of a text, its checksum verified.
/// - `ethereum_address_of(public_key)`: both steps.
///
/// \relations
/// - `secp256k1/keys.hpp`: the public key. `secp256k1/ecdsa.hpp`: `recover_ethereum` gives the key a transaction's
///   signature names, whose account this header computes.
/// - `address/tron.hpp`: the same 20 bytes behind TRON's base58check text.
/// - Keccak-256 is core's (`hash/sha3.hpp`).
/// - Group: \ref address.
///
/// \impls
/// One.
///
/// \contracts
/// - `constexpr`, `noexcept`, no allocation.
/// - **Variable time; public data only.** Public keys and addresses are public.
/// - `eip55_decode` is strict: exactly `0x` (lower-case x) and 40 hexadecimal digits. Mixed case must be the EIP-55
///   case exactly. Text with letters all in one case carries no checksum: it is refused under
///   `eip55_policy::checksum_required` (the default) unless it happens to be its own checksummed form, and accepted
///   under `eip55_policy::single_case_allowed`.
///
/// \errors
/// `errc::invalid_length` (not 42 characters), `errc::invalid_version` (does not begin `0x`),
/// `errc::invalid_character` (not a hexadecimal digit), `errc::invalid_checksum` (the case is not EIP-55's).
///
/// \examples
/// \snippet address/ethereum_demo.cpp ethereum
///
/// \perf
/// One Keccak-256 block for the account and one for the checksum: about a microsecond each. No benchmark of its own;
/// Keccak's is core's.
///
/// \testing
/// `tests/address/ethereum_test.cpp`: EIP-55's own test vectors (also as `static_assert`s), the accounts of private
/// keys 1 and 2, every single-character case flip of an address refused, the strictness rules.
/// `demos/address/ethereum_demo.cpp`.
///
/// \deps
/// `<array>`, `<cstdint>`, `<span>`, `<string_view>`; core's `result.hpp`; `secp256k1/keys.hpp`.
///
/// \gotchas
/// - EIP-55 does not name the chain: the same text is valid on every EVM chain, so the checksum cannot catch a
///   payment sent on the wrong network. (EIP-1191's chain-specific checksum is not implemented; few wallets accept it.)
/// - An exchange's lower-case address has no checksum. Accept it only with `single_case_allowed`, knowingly.
///
/// \status
/// Experimental (0.6).

#ifndef snicholls_crypto_address_ethereum_hpp
#define snicholls_crypto_address_ethereum_hpp

#include <snicholls/core/result.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/secp256k1/keys.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace snicholls::crypto::address {

/// \brief An Ethereum account: 20 bytes.
/// \ingroup address
using ethereum_account = std::array<std::uint8_t, 20>;

/// \brief An Ethereum address as text: `0x` and 40 hexadecimal digits, not NUL-terminated.
/// \ingroup address
using ethereum_address_text = std::array<char, 42>;

/// \brief What `eip55_decode` accepts when the letters are all in one case.
/// \ingroup address
enum class eip55_policy : std::uint8_t {
    checksum_required,     ///< Only the EIP-55 case is accepted.
    single_case_allowed,   ///< All-lower-case or all-upper-case digits are accepted without a checksum.
};

namespace detail {

constexpr char lower_hex_digit(unsigned v) noexcept { return static_cast<char>(v < 10 ? '0' + v : 'a' + (v - 10)); }

// 0 to 15, or -1
constexpr int hex_digit_value(char c) noexcept
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

}

/// \brief The account of a public key: the last 20 bytes of Keccak-256(x || y). Variable time; public data only.
/// \ingroup address
/// \param key The public key.
/// \return The account.
[[nodiscard]] constexpr ethereum_account ethereum_account_of(const secp256k1::public_key& key) noexcept
{
    const auto xy = key.xy();
    const auto h = crypto::detail::keccak256::hash(xy);
    ethereum_account a{};
    for (std::size_t i = 0; i < 20; ++i)
        a[i] = h[12 + i];
    return a;
}

/// \brief The EIP-55 text of an account. Variable time; public data only.
/// \ingroup address
/// \param account The 20 bytes.
/// \return `0x` and 40 digits, a letter in upper case where the matching nibble of the Keccak-256 of the lower-case
///         digits is 8 or more.
[[nodiscard]] constexpr ethereum_address_text eip55_encode(const ethereum_account& account) noexcept
{
    std::array<std::uint8_t, 40> lower{};
    for (std::size_t i = 0; i < 20; ++i) {
        lower[2 * i] = static_cast<std::uint8_t>(detail::lower_hex_digit(account[i] >> 4));
        lower[2 * i + 1] = static_cast<std::uint8_t>(detail::lower_hex_digit(account[i] & 0xf));
    }
    const auto h = crypto::detail::keccak256::hash(lower);
    ethereum_address_text text{};
    text[0] = '0';
    text[1] = 'x';
    for (std::size_t i = 0; i < 40; ++i) {
        const unsigned nibble = (i % 2 == 0) ? (h[i / 2] >> 4) : (h[i / 2] & 0xf);
        const char c = static_cast<char>(lower[i]);
        text[2 + i] = (c >= 'a' && nibble >= 8) ? static_cast<char>(c - 'a' + 'A') : c;
    }
    return text;
}

/// \brief The account an address text names, its checksum verified. Variable time; public data only.
/// \ingroup address
/// \param text `0x` and 40 hexadecimal digits.
/// \param policy Whether digits all in one case are accepted without a checksum.
/// \return The account, or `errc::invalid_length`, `errc::invalid_version`, `errc::invalid_character`,
///         `errc::invalid_checksum`.
[[nodiscard]] constexpr result<ethereum_account, errc> eip55_decode(std::string_view text,
                                                                     eip55_policy policy = eip55_policy::checksum_required) noexcept
{
    if (text.size() != 42)
        return err(errc::invalid_length);
    if (text[0] != '0' || text[1] != 'x')
        return err(errc::invalid_version);
    ethereum_account account{};
    bool any_lower = false, any_upper = false;
    for (std::size_t i = 0; i < 40; ++i) {
        const char c = text[2 + i];
        const int v = detail::hex_digit_value(c);
        if (v < 0)
            return err(errc::invalid_character);
        any_lower = any_lower || (c >= 'a' && c <= 'f');
        any_upper = any_upper || (c >= 'A' && c <= 'F');
        account[i / 2] = static_cast<std::uint8_t>((account[i / 2] << 4) | static_cast<unsigned>(v));
    }
    const auto canonical = eip55_encode(account);
    bool same = true;
    for (std::size_t i = 0; i < 42; ++i)
        same = same && canonical[i] == text[i];
    if (same)
        return ok(account);
    if (policy == eip55_policy::single_case_allowed && !(any_lower && any_upper))
        return ok(account);
    return err(errc::invalid_checksum);
}

/// \brief The EIP-55 address of a public key. Variable time; public data only.
/// \ingroup address
/// \param key The public key.
/// \return The text.
[[nodiscard]] constexpr ethereum_address_text ethereum_address_of(const secp256k1::public_key& key) noexcept
{
    return eip55_encode(ethereum_account_of(key));
}

}

#endif
