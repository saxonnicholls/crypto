//
//  shamir.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief Shamir's secret sharing over GF(2^8): a secret split into n shares, any k of which give it back.
/// \ingroup sharing
///
/// \overview
/// A key that must not sit whole in one place is split among holders: `split` gives each a share, and `combine`
/// rebuilds the key from any `threshold` of them. Fewer than the threshold say nothing about the secret at all,
/// whatever computing power is brought: every value of the secret is equally consistent with them.
///
/// Each byte of the secret is the constant term of its own random polynomial of degree `threshold - 1` over
/// GF(2^8) (the field of AES, polynomial x^8 + x^4 + x^3 + x + 1). Share number x holds each polynomial's value
/// at x; `combine` interpolates the value at 0.
///
/// - `split(secret, threshold, random)`: `Shares` shares, numbered 1 to `Shares`.
/// - `combine(shares, threshold)`: the secret from the first `threshold` of the shares given, and a check that any
///   further shares given lie on the same polynomials.
/// - `combine(shares)`: the same, with every share given taken as needed.
/// - `share<N>`: its number and its N bytes; `to_bytes` and `from_bytes` for a share at rest, the number first.
///
/// \relations
/// - Randomness comes through snicholls-core's `random_source_like`; this library never asks the system itself.
/// - `secret.hpp`: a share is secret, and is kept as one.
/// - Group: \ref sharing.
///
/// \impls
/// One. The field arithmetic is by shifts and masks: no table is indexed by a secret byte.
///
/// \contracts
/// - **Constant time** in the secret, the coefficients drawn and every share's bytes. A share's number, how many
///   shares are given and the threshold are public.
/// - What is revealed on purpose (`ct::declassify`): whether shares beyond the threshold agree with the first
///   `threshold`. That verdict is the function's answer.
/// - `constexpr`, `noexcept`, no allocation. Secrets and intermediates are wiped.
/// - Complexity: `split` is `Shares * threshold` field multiplications a byte; `combine` is on the order of
///   `threshold^2` inversions once and `threshold` multiplications a byte, and as much again for each further share.
///
/// \errors
/// `errc::invalid_threshold`: a threshold below 2 or above the number of shares, or fewer shares than the
/// threshold. `errc::invalid_share`: a share numbered 0 (`from_bytes`), or two shares with the same number.
/// `errc::inconsistent_shares`: a share beyond the threshold does not lie on the polynomials of the first
/// `threshold`. `errc::random_failed`: the random source failed; nothing is returned.
///
/// \examples
/// \snippet sharing/shamir_demo.cpp shamir
///
/// \perf
/// `benchmarks/sharing/shamir_benchmark.cpp`, BENCHMARKS.md. A 32-byte key split 2-of-3 or combined is a few
/// microseconds.
///
/// \testing
/// `tests/sharing/shamir_test.cpp`: the field against the AES specification's own products and inverses; every
/// subset of shares of small splits; shares that are wrong, repeated or too few; a source of randomness that
/// fails. `tests/sharing/shamir_oracles_test.cpp`: shares made here combined by another implementation, and its
/// layout read here (`tests/fixtures/oracles/shamir.txt`).
///
/// \deps
/// `constant_time.hpp`, `secret.hpp`, `error.hpp`; snicholls-core's `result` and `concepts/random_source.hpp`.
///
/// \gotchas
/// - **Shamir's scheme does not detect a wrong share.** Exactly `threshold` shares always combine to *something*:
///   with one of them wrong, corrupted or from another split, to a wrong secret and no error. Give more than the
///   threshold to have them checked against each other, or check the result some other way (a key that opens
///   what it should). A holder who lies can also choose what the others rebuild.
/// - A share is as long as the secret plus one byte, and says nothing of the threshold or of which split it
///   belongs to: keep those beside it.
/// - Shares of two different splits of the same secret must never be mixed, and a secret is not split again with
///   the same numbers handed to the same holders for a different threshold: each split draws new polynomials.
/// - This is the layout with the number **first**. HashiCorp Vault's `shamir` package and the libraries that
///   follow it write the same bytes with the number **last**; `to_bytes` and `from_bytes` are not theirs.
/// - The threshold is at least 2: a threshold of 1 would hand every holder the secret.
///
/// \status
/// Experimental (0.7).

#ifndef snicholls_crypto_sharing_shamir_hpp
#define snicholls_crypto_sharing_shamir_hpp

#include <snicholls/core/concepts/random_source.hpp>
#include <snicholls/core/result.hpp>
#include <snicholls/crypto/constant_time.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace snicholls::crypto::shamir {

/// \cond
namespace detail {

// GF(2^8) with the AES polynomial, by shifts and masks: constant time in both operands
[[nodiscard]] constexpr std::uint8_t multiply(std::uint8_t a, std::uint8_t b) noexcept
{
    std::uint32_t product = 0, shifted = a;
    for (unsigned i = 0; i < 8; ++i) {
        product ^= shifted & (0u - ((static_cast<std::uint32_t>(b) >> i) & 1u));
        const std::uint32_t carry = (shifted >> 7) & 1u;
        shifted = ((shifted << 1) & 0xffu) ^ (0x1bu & (0u - carry));
    }
    return static_cast<std::uint8_t>(product);
}

// a^254, which is 1 / a for every a but 0 (and 0 for 0): a public exponent, so a fixed chain
[[nodiscard]] constexpr std::uint8_t invert(std::uint8_t a) noexcept
{
    std::uint8_t result = 1, power = a;
    for (unsigned bit = 0; bit < 8; ++bit) {
        if (bit != 0)   // 254 is every bit but the lowest
            result = multiply(result, power);
        power = multiply(power, power);
    }
    return result;
}

// The weight share i has in the value at `at`, among shares numbered xs[0..count): prod (at ^ xj) / (xi ^ xj)
[[nodiscard]] constexpr std::uint8_t weight(std::span<const std::uint8_t> xs, std::size_t i, std::uint8_t at) noexcept
{
    std::uint8_t top = 1, bottom = 1;
    for (std::size_t j = 0; j < xs.size(); ++j) {
        if (j == i)
            continue;
        top = multiply(top, static_cast<std::uint8_t>(at ^ xs[j]));
        bottom = multiply(bottom, static_cast<std::uint8_t>(xs[i] ^ xs[j]));
    }
    return multiply(top, invert(bottom));
}

} // namespace detail
/// \endcond

/// \brief One share of an N-byte secret: its number and its bytes. Secret: wiped when it goes; copied only by `clone`.
/// \ingroup sharing
/// \tparam N The secret's length in bytes.
template <std::size_t N>
class share {
public:
    /// \brief The share's length at rest: its number, then its bytes.
    static constexpr std::size_t size_bytes = N + 1;

    /// \brief A share from its number and its bytes.
    /// \param x The share's number, 1 to 255. Public.
    /// \param y The share's bytes (secret), given up with `std::move`.
    /// \return The share, or `errc::invalid_share` for the number 0, where the secret itself is.
    [[nodiscard]] static constexpr result<share, errc> make(std::uint8_t x, secret_bytes<N>&& y) noexcept
    {
        if (x == 0)
            return err(errc::invalid_share);
        return ok(share(x, std::move(y)));
    }

    /// \brief A share from its form at rest. The number is public data; the bytes are read in constant time.
    /// \param bytes The number, then the N bytes.
    /// \return The share, or `errc::invalid_share` for the number 0.
    [[nodiscard]] static constexpr result<share, errc> from_bytes(std::span<const std::uint8_t, N + 1> bytes) noexcept
    {
        return make(bytes[0], secret_bytes<N>(bytes.template subspan<1, N>()));
    }

    /// \brief The share's form at rest. Secret.
    /// \return The number, then the N bytes.
    [[nodiscard]] constexpr secret_bytes<N + 1> to_bytes() const noexcept
    {
        std::array<std::uint8_t, N + 1> out{};
        out[0] = x_;
        const auto& y = y_.reveal();
        for (std::size_t i = 0; i < N; ++i)
            out[1 + i] = y[i];
        return secret_bytes<N + 1>(std::move(out));
    }

    /// \brief The share's number. Public.
    /// \return 1 to 255.
    [[nodiscard]] constexpr std::uint8_t x() const noexcept { return x_; }

    /// \brief The share's bytes. Secret.
    /// \return Them.
    [[nodiscard]] constexpr const secret_bytes<N>& y() const noexcept { return y_; }

    /// \brief A copy, made on purpose.
    /// \return The same share.
    [[nodiscard]] constexpr share clone() const noexcept { return share(x_, y_.clone()); }

    /// \brief An empty share, numbered 0: a place for `split` to fill. It is no share of anything.
    constexpr share() noexcept = default;

private:
    constexpr share(std::uint8_t x, secret_bytes<N>&& y) noexcept : x_(x), y_(std::move(y)) {}

    std::uint8_t x_ = 0;
    secret_bytes<N> y_;
};

/// \brief Split a secret into `Shares` shares, any `threshold` of which give it back. Constant time in the secret.
/// \ingroup sharing
/// \tparam N The secret's length in bytes.
/// \tparam Shares How many shares to make, 2 to 255. They are numbered 1 to `Shares`.
/// \tparam Random A `random_source_like`.
/// \param secret The secret.
/// \param threshold How many shares rebuild it: 2 to `Shares`. Public.
/// \param random The source of randomness: `threshold - 1` bytes are drawn for each byte of the secret, in order.
/// \return The shares, or `errc::invalid_threshold` / `errc::random_failed`.
template <std::size_t Shares, std::size_t N, random_source_like Random>
[[nodiscard]] constexpr result<std::array<share<N>, Shares>, errc> split(const secret_bytes<N>& secret, std::size_t threshold, Random& random) noexcept
{
    static_assert(Shares >= 2 && Shares <= 255, "2 to 255 shares");
    static_assert(N >= 1, "a secret of at least one byte");
    if (threshold < 2 || threshold > Shares)
        return err(errc::invalid_threshold);
    std::array<std::array<std::uint8_t, N>, Shares> values{};
    std::array<std::byte, 254> drawn{};              // one polynomial's coefficients above the constant: threshold - 1 of them
    std::array<std::uint8_t, 255> coefficients{};
    const auto& bytes = secret.reveal();
    bool failed = false;
    for (std::size_t i = 0; i < N && !failed; ++i) {
        failed = random_failed(random.fill(drawn.data(), threshold - 1));
        coefficients[0] = bytes[i];
        for (std::size_t c = 1; c < threshold; ++c)
            coefficients[c] = std::to_integer<std::uint8_t>(drawn[c - 1]);
        for (std::size_t s = 0; s < Shares; ++s) {
            const std::uint8_t x = static_cast<std::uint8_t>(s + 1);
            std::uint8_t value = 0;
            for (std::size_t c = threshold; c-- > 0;)   // Horner, from the highest coefficient
                value = static_cast<std::uint8_t>(detail::multiply(value, x) ^ coefficients[c]);
            values[s][i] = value;
        }
    }
    secure_wipe(drawn);
    secure_wipe(coefficients);
    if (failed) {
        for (auto& v : values)
            secure_wipe(v);
        return err(errc::random_failed);
    }
    std::array<share<N>, Shares> out{};
    for (std::size_t s = 0; s < Shares; ++s) {
        out[s] = share<N>::make(static_cast<std::uint8_t>(s + 1), secret_bytes<N>(std::move(values[s]))).unwrap_unchecked();
        secure_wipe(values[s]);
    }
    return ok(std::move(out));
}

/// \brief Rebuild a secret from its shares, and check any shares beyond the threshold against the others.
/// Constant time in the shares' bytes.
/// \ingroup sharing
/// \tparam N The secret's length in bytes.
/// \param shares At least `threshold` shares of one split, in any order, no two with the same number.
/// \param threshold The split's threshold, 2 or more. Public.
/// \return The secret the first `threshold` shares give; `errc::invalid_threshold` for a threshold below 2 or
/// fewer shares than it; `errc::invalid_share` for a number given twice, or 0; `errc::inconsistent_shares` when
/// a further share does not agree with the first `threshold`. With exactly `threshold` shares nothing can be
/// checked: wrong shares give a wrong secret (the file's gotchas).
template <std::size_t N>
[[nodiscard]] constexpr result<secret_bytes<N>, errc> combine(std::span<const share<N>> shares, std::size_t threshold) noexcept
{
    if (threshold < 2 || shares.size() < threshold || shares.size() > 255)
        return err(threshold < 2 || shares.size() < threshold ? errc::invalid_threshold : errc::invalid_share);
    std::array<std::uint8_t, 255> numbers{};
    for (std::size_t i = 0; i < shares.size(); ++i) {
        numbers[i] = shares[i].x();
        if (numbers[i] == 0)
            return err(errc::invalid_share);
        for (std::size_t j = 0; j < i; ++j)
            if (numbers[j] == numbers[i])
                return err(errc::invalid_share);
    }
    const std::span<const std::uint8_t> first(numbers.data(), threshold);
    // The value of each byte's polynomial at `at`, from the first `threshold` shares
    const auto interpolate = [&](std::uint8_t at, std::array<std::uint8_t, N>& out) {
        for (std::size_t i = 0; i < threshold; ++i) {
            const std::uint8_t w = detail::weight(first, i, at);
            const auto& y = shares[i].y().reveal();
            for (std::size_t b = 0; b < N; ++b)
                out[b] = static_cast<std::uint8_t>(out[b] ^ detail::multiply(y[b], w));
        }
    };
    std::uint64_t differences = 0;
    for (std::size_t extra = threshold; extra < shares.size(); ++extra) {
        std::array<std::uint8_t, N> expected{};
        interpolate(numbers[extra], expected);
        const auto& y = shares[extra].y().reveal();
        for (std::size_t b = 0; b < N; ++b)
            differences |= static_cast<std::uint64_t>(expected[b] ^ y[b]);
        secure_wipe(expected);
    }
    if (ct::declassify(differences) != 0)
        return err(errc::inconsistent_shares);
    std::array<std::uint8_t, N> secret{};
    interpolate(0, secret);
    secret_bytes<N> out(std::move(secret));
    secure_wipe(secret);
    return ok(std::move(out));
}

/// \brief Rebuild a secret from exactly the shares given, each of them needed. Constant time in the shares' bytes.
/// \ingroup sharing
/// \tparam N The secret's length in bytes.
/// \param shares The shares, as many as the split's threshold, no two with the same number.
/// \return The secret they give; `errc::invalid_threshold` for fewer than 2; `errc::invalid_share` for a number
/// given twice. Nothing is checked: wrong shares give a wrong secret.
template <std::size_t N>
[[nodiscard]] constexpr result<secret_bytes<N>, errc> combine(std::span<const share<N>> shares) noexcept
{
    return combine<N>(shares, shares.size());
}

} // namespace snicholls::crypto::shamir

#endif /* snicholls_crypto_sharing_shamir_hpp */
