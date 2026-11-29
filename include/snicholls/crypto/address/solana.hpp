//
//  solana.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief Solana addresses: base58 of 32 bytes, program-derived addresses, and a wallet's token accounts.
/// \ingroup address
///
/// \overview
/// A Solana address is 32 bytes in base58, with no version byte and no checksum. For a wallet those bytes are its
/// Ed25519 public key. For an account a program owns they are a **program-derived address**: a SHA-256 of seeds, a
/// bump byte and the program's id, chosen so that it is *not* a point on the curve and so has no private key.
///
/// A wallet does not hold tokens at its own address. Each token (each mint) has an **associated token account**, the
/// program-derived address of (wallet, token program, mint) under the Associated Token Account program; USDC is sent
/// to and from that address, and reading a balance means reading it. This is why Solana needs more here than base58.
///
/// - `solana_encode(key)` / `solana_decode(text)`: between 32 bytes and the text.
/// - `solana_address_of(public_key)`: a wallet's address.
/// - `solana_keypair_text(key_pair)`: the 64-byte secret key (seed, then public key) in base58, as Phantom and
///   Solflare import it. Key material.
/// - `create_program_address(seeds, program)`, `find_program_address(seeds, program)`: Solana's two functions.
/// - `associated_token_address(wallet, mint, token_program)`: a wallet's account for a token.
/// - `solana_is_on_curve(key)`: whether 32 bytes are a curve point, by Solana's rule.
/// - The program ids: `solana_system_program`, `solana_token_program`, `solana_token_2022_program`,
///   `solana_associated_token_program`.
///
/// \relations
/// - `curve25519/ed25519.hpp`: the keys. `hd/slip10.hpp`: their derivation (`m/44'/501'/0'/0'`).
/// - `address/base58.hpp`: the text.
/// - Group: \ref address.
///
/// \impls
/// One.
///
/// \contracts
/// - `constexpr`, `noexcept`, no allocation.
/// - Everything but `solana_keypair_text` is **variable time; public data only**: addresses, mints and program ids
///   are public.
/// - `solana_keypair_text` handles the seed. Base58 is not constant time (base58.hpp, "Known issues"): use it only at
///   the boundary with a person. Its buffers are wiped; the text is the caller's to wipe.
/// - `solana_decode` accepts only text that decodes to exactly 32 bytes.
/// - `solana_is_on_curve` follows Solana's validator (curve25519-dalek's decompression): bit 255 is ignored and y is
///   reduced, so it answers whether x exists. It is deliberately looser than `curve25519::point::decode`, which RFC
///   8032 makes strict; using the strict rule here would disagree with the chain on a handful of encodings.
///
/// \errors
/// `errc::invalid_character`, `errc::invalid_length` (text not of 32 bytes; more than 16 seeds; a seed over 32
/// bytes), `errc::invalid_public_key` (`create_program_address`: the hash is on the curve, try another bump),
/// `errc::invalid_derivation` (`find_program_address`: no bump from 255 to 0 gave an address; probability 2^-256).
///
/// \examples
/// \snippet address/solana_demo.cpp solana
///
/// \perf
/// `find_program_address` is one SHA-256 and one field square root a try (about 15 us), and half of all tries
/// succeed, so two tries on average.
///
/// \testing
/// `tests/address/solana_test.cpp`: the program ids' bytes, RFC 8032 test 1's key as an address, the system
/// program's all-zero address, associated token accounts and program addresses computed by the Solana tools
/// (`solana find-program-derived-address`, `spl-token address`), the on-curve rule, the refusals.
/// `demos/address/solana_demo.cpp`.
///
/// \deps
/// `address/base58.hpp`, `curve25519/ed25519.hpp`, `curve25519/edwards.hpp`.
///
/// \gotchas
/// - No checksum: a mistyped Solana address is very likely still 32 bytes of valid base58. Check that the recipient
///   exists, or is at least on the curve, before sending.
/// - A token sent to a wallet's own address rather than its associated token account is not what wallets do; and a
///   recipient's associated token account may not exist yet, in which case the sender creates it.
/// - Tokens of the Token-2022 program have a different associated account from the same mint under the original
///   program: pass the program that owns the mint.
///
/// \status
/// Experimental (0.6).

#ifndef snicholls_crypto_address_solana_hpp
#define snicholls_crypto_address_solana_hpp

#include <snicholls/core/result.hpp>
#include <snicholls/crypto/address/base58.hpp>
#include <snicholls/crypto/curve25519/ed25519.hpp>
#include <snicholls/crypto/curve25519/edwards.hpp>
#include <snicholls/crypto/curve25519/field.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace snicholls::crypto::address {

/// \brief A Solana address: 32 bytes, a public key or a program-derived address.
/// \ingroup address
using solana_key = std::array<std::uint8_t, 32>;

/// \brief A Solana address as text: 32 to 44 base58 characters.
/// \ingroup address
using solana_address_text = base58_text<32>;

/// \brief A Solana secret key as text: base58 of the seed and the public key, 64 bytes. Key material.
/// \ingroup address
using solana_keypair_text_type = base58_text<64>;

/// \brief The most seeds a program address takes.
/// \ingroup address
inline constexpr std::size_t solana_max_seeds = 16;
/// \brief The longest seed, in bytes.
/// \ingroup address
inline constexpr std::size_t solana_max_seed_length = 32;

/// \brief The text of 32 bytes. Variable time; public data only.
/// \ingroup address
/// \param key The bytes.
/// \return The address.
[[nodiscard]] constexpr solana_address_text solana_encode(const solana_key& key) noexcept
{
    return base58_encode<32>(key).unwrap_unchecked();
}

/// \brief The 32 bytes an address names. Variable time; public data only.
/// \ingroup address
/// \param text The address.
/// \return The bytes, or `errc::invalid_character` / `errc::invalid_length`.
[[nodiscard]] constexpr result<solana_key, errc> solana_decode(std::string_view text) noexcept
{
    const auto bytes = base58_decode<32>(text);
    if (!bytes)
        return err(bytes.unwrap_err());
    if (bytes->size() != 32)
        return err(errc::invalid_length);
    solana_key key{};
    for (std::size_t i = 0; i < 32; ++i)
        key[i] = (*bytes)[i];
    return ok(key);
}

namespace detail {

// A program id written in the source as its base58 text; a wrong literal is a compile error
consteval solana_key solana_literal(std::string_view text)
{
    const auto k = solana_decode(text);
    if (!k)
        throw "not a Solana address";
    return *k;
}

}

/// \brief The System program (`11111111111111111111111111111111`): it owns wallets and moves SOL.
/// \ingroup address
inline constexpr solana_key solana_system_program = detail::solana_literal("11111111111111111111111111111111");
/// \brief The SPL Token program: USDC, USDT and most tokens.
/// \ingroup address
inline constexpr solana_key solana_token_program = detail::solana_literal("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
/// \brief The Token-2022 program: newer tokens (PYUSD among them).
/// \ingroup address
inline constexpr solana_key solana_token_2022_program = detail::solana_literal("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
/// \brief The Associated Token Account program.
/// \ingroup address
inline constexpr solana_key solana_associated_token_program =
    detail::solana_literal("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");

/// \brief The address of a wallet's public key. Variable time; public data only.
/// \ingroup address
/// \param key The Ed25519 public key.
/// \return The address.
[[nodiscard]] constexpr solana_address_text solana_address_of(const ed25519::public_key& key) noexcept
{
    return solana_encode(key.bytes);
}

/// \brief A key pair's 64-byte secret key in base58, as wallets import it. Key material; not constant time.
/// \ingroup address
/// \param pair The key pair.
/// \return The text: wipe it when done.
[[nodiscard]] constexpr solana_keypair_text_type solana_keypair_text(const ed25519::key_pair& pair) noexcept
{
    std::array<std::uint8_t, 64> secret{};
    const auto seed = pair.seed().reveal();
    for (std::size_t i = 0; i < 32; ++i) {
        secret[i] = seed[i];
        secret[32 + i] = pair.public_key().bytes[i];
    }
    auto text = base58_encode<64>(secret).unwrap_unchecked();
    secure_wipe(secret);
    return text;
}

/// \brief Whether 32 bytes are a point of the curve, by Solana's rule. Variable time; public data only.
/// \ingroup address
/// \param key The bytes.
/// \return Whether an x exists for the y the low 255 bits hold (y reduced mod p, the sign bit ignored).
[[nodiscard]] constexpr bool solana_is_on_curve(const solana_key& key) noexcept
{
    using curve25519::field_element;
    const field_element y = field_element::from_bytes(key);
    const field_element one = field_element::from_u64(1);
    const field_element yy = y.square();
    std::uint64_t found = 0;
    (void)field_element::sqrt_ratio(yy - one, curve25519::point::d() * yy + one, found);
    return found != 0;
}

/// \brief The program address of seeds and a program, if their hash is off the curve. Variable time; public data only.
/// \ingroup address
/// \param seeds At most 16 seeds of at most 32 bytes each (a bump, if any, is the caller's last seed).
/// \param program The program's id.
/// \return SHA-256(seeds || program || "ProgramDerivedAddress"), or `errc::invalid_length`, or
///         `errc::invalid_public_key` when that hash is a curve point.
[[nodiscard]] constexpr result<solana_key, errc> create_program_address(std::span<const std::span<const std::uint8_t>> seeds,
                                                                         const solana_key& program) noexcept
{
    if (seeds.size() > solana_max_seeds)
        return err(errc::invalid_length);
    crypto::detail::sha256 h;
    for (const auto seed : seeds) {
        if (seed.size() > solana_max_seed_length)
            return err(errc::invalid_length);
        h.update(seed);
    }
    h.update(program);
    h.update(std::string_view("ProgramDerivedAddress"));
    const solana_key address = h.finish();
    if (solana_is_on_curve(address))
        return err(errc::invalid_public_key);
    return ok(address);
}

/// \brief A program-derived address and the bump that made it.
/// \ingroup address
struct program_address {
    solana_key address{};     ///< The address.
    std::uint8_t bump = 0;    ///< The bump seed: the highest byte for which the hash is off the curve.
};

/// \brief The canonical program address of seeds: the first of bumps 255, 254, ... to be off the curve.
/// \ingroup address
/// \param seeds At most 15 seeds of at most 32 bytes each.
/// \param program The program's id.
/// \return The address and its bump, or `errc::invalid_length`, or `errc::invalid_derivation`.
[[nodiscard]] constexpr result<program_address, errc> find_program_address(std::span<const std::span<const std::uint8_t>> seeds,
                                                                            const solana_key& program) noexcept
{
    if (seeds.size() >= solana_max_seeds)
        return err(errc::invalid_length);
    std::array<std::span<const std::uint8_t>, solana_max_seeds> all{};
    for (std::size_t i = 0; i < seeds.size(); ++i)
        all[i] = seeds[i];
    for (int bump = 255; bump >= 0; --bump) {
        const std::array<std::uint8_t, 1> b{static_cast<std::uint8_t>(bump)};
        all[seeds.size()] = b;
        const auto a = create_program_address(std::span<const std::span<const std::uint8_t>>(all).first(seeds.size() + 1), program);
        if (a)
            return ok(program_address{*a, b[0]});
        if (a.unwrap_err() != errc::invalid_public_key)
            return err(a.unwrap_err());
    }
    return err(errc::invalid_derivation);
}

/// \brief A wallet's associated token account for a mint. Variable time; public data only.
/// \ingroup address
/// \param wallet The wallet's address.
/// \param mint The token's mint (USDC's is `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`).
/// \param token_program The program that owns the mint: `solana_token_program` or `solana_token_2022_program`.
/// \return The account's address, or `errc::invalid_derivation`.
[[nodiscard]] constexpr result<solana_key, errc> associated_token_address(const solana_key& wallet, const solana_key& mint,
                                                                           const solana_key& token_program = solana_token_program) noexcept
{
    const std::array<std::span<const std::uint8_t>, 3> seeds{wallet, token_program, mint};
    const auto found = find_program_address(seeds, solana_associated_token_program);
    if (!found)
        return err(found.unwrap_err());
    return ok(found->address);
}

}

#endif
