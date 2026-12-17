//
//  kem_conformance.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief `check_kem` and `check_same_kem`: the conformance kit of the `kem_like` contract, for one implementation
/// and for two implementations of one mechanism.
/// \ingroup kem
///
/// \overview
/// Drives any `kem_like` mechanism through what the concept cannot express and returns the failures as text, so
/// any test framework can report them (an empty list is a pass). The checks:
///
/// - a generated key pair round-trips: decapsulating an encapsulation gives its shared secret;
/// - two encapsulations to one key differ, in ciphertext and in shared secret;
/// - the derandomised forms are functions of their seeds, and their results round-trip too;
/// - keys survive `*_key_bytes` and `parse_*_key`, and the parsed keys do what the originals did;
/// - a key of any other length is refused (empty, one byte short, one byte long);
/// - a ciphertext with one bit changed, at its first, middle and last byte, does not give the sender's secret
///   (an error or another secret, as the mechanism has it), and neither does another key pair's secret key;
/// - a random source that fails gives `errc::random_failed` from `generate_key` and from `encapsulate`.
///
/// `check_same_kem` holds two implementations of one mechanism to the same answers: the same sizes; from the same
/// seeds the same keys, ciphertext and shared secret, byte for byte; each reads the other's keys and opens the
/// other's ciphertext; and a changed ciphertext or a public key that is not one gets the same answer from both. It
/// is the acceptance test of a second implementation (a vectorised one beside the portable one): pass `check_kem`
/// on its own, then `check_same_kem` against the reference.
///
/// Neither tests the mechanism's known answers (each has its own vectors) or its timing.
///
/// \relations
/// - `kem/kem.hpp`: the concept. Models: `mlkem::ml_kem<K>`, `xwing::x_wing`.
/// - `kem/kem_interface.hpp`: an implementation of `kem_interface` is given to the kit through
///   `kem_from_interface`.
/// - Group: \ref kem.
///
/// \impls
/// One kit for every model.
///
/// \contracts
/// - A test kit: it allocates (its report is a `std::vector<std::string>`) and is not `constexpr`; only
///   `std::bad_alloc` from building the report can escape it. The mechanisms it drives do not allocate.
/// - Variable time; it is given test keys only.
///
/// \errors
/// Failures are data: one line each.
///
/// \examples
/// \snippet kem/kem_conformance_demo.cpp kit
/// \snippet kem/kem_conformance_demo.cpp same
///
/// \perf
/// Not benchmarked: a test kit. About six key generations, eight encapsulations and fifteen decapsulations.
///
/// \testing
/// `tests/kem/kem_conformance_test.cpp`: the models pass, and mechanisms broken on purpose in each way the kit
/// looks for are caught; a mechanism is the same as itself behind the virtual interface, and one that differs in
/// a byte, in its sizes or in what it refuses is not. `demos/kem/kem_conformance_demo.cpp`.
///
/// \deps
/// `kem/kem.hpp`; `<string>`, `<vector>`; snicholls-core's `concepts/random_source.hpp`.
///
/// \gotchas
/// - "Two encapsulations differ" needs a random source that does not repeat: a test source with a seed is fine, a
///   source that returns constant bytes is reported.
/// - `check_same_kem` compares what the two do on the kit's inputs, four seeds and a handful of bad inputs: it
///   finds a difference, it does not prove there is none. Differential fuzzing does the rest.
///
/// \status
/// Experimental (0.8); `check_same_kem` since 0.9.

#ifndef snicholls_crypto_kem_kem_conformance_hpp
#define snicholls_crypto_kem_kem_conformance_hpp

#include <snicholls/core/concepts/random_source.hpp>
#include <snicholls/crypto/constant_time.hpp>
#include <snicholls/crypto/kem/kem.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <system_error>
#include <vector>

namespace snicholls::crypto {

namespace detail {

// A source that always fails: what generate_key and encapsulate must fail closed on
struct kem_failing_random {
    std::errc fill(std::byte*, std::size_t) noexcept { return std::errc::resource_unavailable_try_again; }
};

// Bytes from a random source; false when it failed
template <random_source_like Random>
[[nodiscard]] bool kem_draw(Random& random, std::span<std::uint8_t> out)
{
    std::vector<std::byte> bytes(out.size());
    const bool ok = !random_failed(random.fill(bytes.data(), bytes.size()));
    for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = std::to_integer<std::uint8_t>(bytes[i]);
    return ok;
}

} // namespace detail

/// \brief Runs every check of the `kem_like` contract on the mechanism `K`.
/// \ingroup kem
/// \tparam K The mechanism under test.
/// \tparam Random A `random_source_like`.
/// \param random The source of the kit's keys and seeds: any source that does not repeat. Test keys only.
/// \return The failures, one line each; empty when the mechanism conforms.
template <kem_like K, random_source_like Random>
[[nodiscard]] std::vector<std::string> check_kem(Random& random)
{
    std::vector<std::string> failures;
    const auto fail = [&failures](const char* what) { failures.emplace_back(what); };
    const auto span_of = [](const typename K::ciphertext_type& c) { return std::span<const std::uint8_t, K::ciphertext_size>(c); };
    const auto draw = [&random](std::span<std::uint8_t> out) { return detail::kem_draw(random, out); };

    // Generated keys: the round trip, and two encapsulations that differ
    auto pair = K::generate_key(random);
    auto other = K::generate_key(random);
    if (!pair.is_ok() || !other.is_ok()) {
        fail("generate_key failed with a working random source");
        return failures;
    }
    auto first = K::encapsulate(pair.unwrap().public_key, random);
    auto second = K::encapsulate(pair.unwrap().public_key, random);
    if (!first.is_ok() || !second.is_ok()) {
        fail("encapsulate failed with a working random source and a generated key");
        return failures;
    }
    {
        auto opened = K::decapsulate(pair.unwrap().secret_key, span_of(first.unwrap().ciphertext));
        if (!opened.is_ok() || !(opened.unwrap() == first.unwrap().shared_secret))
            fail("decapsulate did not give the shared secret of encapsulate");
        if (first.unwrap().ciphertext == second.unwrap().ciphertext)
            fail("two encapsulations to one key gave the same ciphertext");
        if (first.unwrap().shared_secret == second.unwrap().shared_secret)
            fail("two encapsulations to one key gave the same shared secret");
        if (ct::is_zero(first.unwrap().shared_secret.reveal()))
            fail("the shared secret is all zero");
    }

    // Another key pair's secret key does not open it
    {
        auto opened = K::decapsulate(other.unwrap().secret_key, span_of(first.unwrap().ciphertext));
        if (opened.is_ok() && opened.unwrap() == first.unwrap().shared_secret)
            fail("another key pair's secret key gave the sender's shared secret");
    }

    // A changed ciphertext: an error or another secret, never the sender's
    for (const std::size_t at : {std::size_t{0}, K::ciphertext_size / 2, K::ciphertext_size - 1}) {
        auto changed = first.unwrap().ciphertext;
        changed[at] ^= 0x01;
        auto opened = K::decapsulate(pair.unwrap().secret_key, span_of(changed));
        if (opened.is_ok() && opened.unwrap() == first.unwrap().shared_secret)
            fail("a ciphertext with one bit changed gave the sender's shared secret");
    }

    // The derandomised forms are functions of their seeds
    {
        std::array<std::uint8_t, K::key_seed_size> key_seed{};
        std::array<std::uint8_t, K::encapsulation_seed_size> seed{};
        if (!draw(key_seed) || !draw(seed)) {
            fail("the random source failed while drawing seeds");
            return failures;
        }
        auto a = K::derive_key_pair(key_seed);
        auto b = K::derive_key_pair(key_seed);
        if (!a.is_ok() || !b.is_ok()) {
            fail("derive_key_pair failed on a random seed");
        } else {
            if (K::public_key_bytes(a.unwrap().public_key) != K::public_key_bytes(b.unwrap().public_key) ||
                !(K::secret_key_bytes(a.unwrap().secret_key) == K::secret_key_bytes(b.unwrap().secret_key)))
                fail("derive_key_pair gave two key pairs for one seed");
            if (K::public_key_bytes(a.unwrap().public_key) == K::public_key_bytes(pair.unwrap().public_key))
                fail("derive_key_pair gave the key pair of another seed");
            auto x = K::encapsulate_derand(a.unwrap().public_key, seed);
            auto y = K::encapsulate_derand(b.unwrap().public_key, seed);
            if (!x.is_ok() || !y.is_ok()) {
                fail("encapsulate_derand failed on a random seed");
            } else {
                if (x.unwrap().ciphertext != y.unwrap().ciphertext || !(x.unwrap().shared_secret == y.unwrap().shared_secret))
                    fail("encapsulate_derand gave two encapsulations for one seed");
                auto opened = K::decapsulate(a.unwrap().secret_key, span_of(x.unwrap().ciphertext));
                if (!opened.is_ok() || !(opened.unwrap() == x.unwrap().shared_secret))
                    fail("decapsulate did not give the shared secret of encapsulate_derand");
            }
        }
    }

    // Keys to bytes and back: the same keys, doing the same thing
    {
        const auto public_bytes = K::public_key_bytes(pair.unwrap().public_key);
        const auto secret_raw = K::secret_key_bytes(pair.unwrap().secret_key);
        auto public_again = K::parse_public_key(public_bytes);
        auto secret_again = K::parse_secret_key(secret_raw.reveal());
        if (!public_again.is_ok() || K::public_key_bytes(public_again.unwrap()) != public_bytes) {
            fail("a public key did not survive public_key_bytes and parse_public_key");
        } else if (!secret_again.is_ok() || !(K::secret_key_bytes(secret_again.unwrap()) == secret_raw)) {
            fail("a secret key did not survive secret_key_bytes and parse_secret_key");
        } else {
            auto made = K::encapsulate(public_again.unwrap(), random);
            if (!made.is_ok()) {
                fail("encapsulate failed on a parsed public key");
            } else {
                auto opened = K::decapsulate(secret_again.unwrap(), span_of(made.unwrap().ciphertext));
                if (!opened.is_ok() || !(opened.unwrap() == made.unwrap().shared_secret))
                    fail("parsed keys did not round-trip an encapsulation");
            }
        }

        // Any other length is refused
        std::vector<std::uint8_t> longer(public_bytes.begin(), public_bytes.end());
        longer.push_back(0);
        const std::span<const std::uint8_t> exact(public_bytes);
        if (K::parse_public_key(exact.first(0)).is_ok() || K::parse_public_key(exact.first(K::public_key_size - 1)).is_ok() ||
            K::parse_public_key(longer).is_ok())
            fail("parse_public_key accepted a key of the wrong length");
        std::vector<std::uint8_t> long_secret(secret_raw.reveal().begin(), secret_raw.reveal().end());
        long_secret.push_back(0);
        const std::span<const std::uint8_t> exact_secret(secret_raw.reveal());
        if (K::parse_secret_key(exact_secret.first(0)).is_ok() ||
            K::parse_secret_key(exact_secret.first(K::secret_key_size - 1)).is_ok() || K::parse_secret_key(long_secret).is_ok())
            fail("parse_secret_key accepted a key of the wrong length");
        for (auto& b : long_secret)
            b = 0;
    }

    // A random source that fails: nothing is made
    {
        detail::kem_failing_random none;
        auto no_pair = K::generate_key(none);
        if (no_pair.is_ok() || no_pair.unwrap_err() != errc::random_failed)
            fail("generate_key did not report random_failed when the random source failed");
        auto no_encapsulation = K::encapsulate(pair.unwrap().public_key, none);
        if (no_encapsulation.is_ok() || no_encapsulation.unwrap_err() != errc::random_failed)
            fail("encapsulate did not report random_failed when the random source failed");
    }
    return failures;
}

/// \brief Holds two implementations of one mechanism to the same answers.
/// \ingroup kem
/// \tparam A One implementation: usually the reference.
/// \tparam B The other.
/// \tparam Random A `random_source_like`.
/// \param random The source of the kit's seeds. Test keys only.
/// \return The failures, one line each; empty when the two agree everywhere the kit looks.
template <kem_like A, kem_like B, random_source_like Random>
[[nodiscard]] std::vector<std::string> check_same_kem(Random& random)
{
    std::vector<std::string> failures;
    if constexpr (A::public_key_size != B::public_key_size || A::secret_key_size != B::secret_key_size ||
                  A::ciphertext_size != B::ciphertext_size || A::shared_secret_size != B::shared_secret_size ||
                  A::key_seed_size != B::key_seed_size || A::encapsulation_seed_size != B::encapsulation_seed_size) {
        static_cast<void>(random);
        failures.emplace_back("the two implementations do not have the same sizes");
    } else {
        const auto fail = [&failures](const char* what) { failures.emplace_back(what); };
        using ciphertext_span = std::span<const std::uint8_t, A::ciphertext_size>;
        // What decapsulation gave, to compare: 0 and the secret, or the error and nothing
        struct opened {
            int error = 0;
            std::array<std::uint8_t, A::shared_secret_size> secret{};
            bool operator==(const opened&) const = default;
        };
        const auto open_with = [](auto made) {
            opened out;
            if (!made.is_ok()) {
                out.error = static_cast<int>(made.unwrap_err());
            } else {
                for (std::size_t i = 0; i < A::shared_secret_size; ++i)
                    out.secret[i] = made.unwrap().reveal()[i];
            }
            return out;
        };

        for (int round = 0; round < 4; ++round) {
            std::array<std::uint8_t, A::key_seed_size> key_seed{};
            std::array<std::uint8_t, A::encapsulation_seed_size> seed{};
            if (!detail::kem_draw(random, key_seed) || !detail::kem_draw(random, seed)) {
                fail("the random source failed while drawing seeds");
                return failures;
            }

            // The same seed, the same key pair
            auto a = A::derive_key_pair(key_seed);
            auto b = B::derive_key_pair(key_seed);
            if (!a.is_ok() || !b.is_ok()) {
                fail("derive_key_pair failed on a random seed");
                return failures;
            }
            const auto public_bytes = A::public_key_bytes(a.unwrap().public_key);
            const auto secret_raw = A::secret_key_bytes(a.unwrap().secret_key);
            if (public_bytes != B::public_key_bytes(b.unwrap().public_key))
                fail("the two gave different public keys for one seed");
            if (!(secret_raw == B::secret_key_bytes(b.unwrap().secret_key)))
                fail("the two gave different secret keys for one seed");

            // The same seed, the same ciphertext and shared secret
            auto x = A::encapsulate_derand(a.unwrap().public_key, seed);
            auto y = B::encapsulate_derand(b.unwrap().public_key, seed);
            if (!x.is_ok() || !y.is_ok()) {
                fail("encapsulate_derand failed on a random seed");
                return failures;
            }
            if (x.unwrap().ciphertext != y.unwrap().ciphertext)
                fail("the two gave different ciphertexts for one seed");
            if (!(x.unwrap().shared_secret == y.unwrap().shared_secret))
                fail("the two gave different shared secrets for one seed");

            // Each reads the other's keys, and opens what the other made with them
            auto public_in_b = B::parse_public_key(public_bytes);
            auto secret_in_b = B::parse_secret_key(secret_raw.reveal());
            auto public_in_a = A::parse_public_key(B::public_key_bytes(b.unwrap().public_key));
            auto secret_in_a = A::parse_secret_key(B::secret_key_bytes(b.unwrap().secret_key).reveal());
            if (!public_in_a.is_ok() || !public_in_b.is_ok() || !secret_in_a.is_ok() || !secret_in_b.is_ok()) {
                fail("one did not read the other's keys");
            } else {
                auto from_a = A::encapsulate(public_in_a.unwrap(), random);
                auto from_b = B::encapsulate(public_in_b.unwrap(), random);
                if (!from_a.is_ok() || !from_b.is_ok()) {
                    fail("encapsulate failed on the other's public key");
                } else {
                    auto by_b = B::decapsulate(secret_in_b.unwrap(), ciphertext_span(from_a.unwrap().ciphertext));
                    auto by_a = A::decapsulate(secret_in_a.unwrap(), ciphertext_span(from_b.unwrap().ciphertext));
                    if (!by_b.is_ok() || !(by_b.unwrap() == from_a.unwrap().shared_secret) || !by_a.is_ok() ||
                        !(by_a.unwrap() == from_b.unwrap().shared_secret))
                        fail("one did not open the other's ciphertext");
                }
            }

            // A changed ciphertext: the same secret (implicit rejection is a function of the key) or the same error
            for (const std::size_t at : {std::size_t{0}, A::ciphertext_size / 2, A::ciphertext_size - 1}) {
                auto changed = x.unwrap().ciphertext;
                changed[at] ^= 0x01;
                if (!(open_with(A::decapsulate(a.unwrap().secret_key, ciphertext_span(changed))) ==
                      open_with(B::decapsulate(b.unwrap().secret_key, ciphertext_span(changed)))))
                    fail("the two answered a changed ciphertext differently");
            }
        }

        // Bytes that may not be a public key: every byte 0xff, every byte zero. The same verdict, the same error
        for (const std::uint8_t fill : {std::uint8_t{0xff}, std::uint8_t{0x00}}) {
            std::array<std::uint8_t, A::public_key_size> bytes{};
            for (auto& byte : bytes)
                byte = fill;
            auto in_a = A::parse_public_key(bytes);
            auto in_b = B::parse_public_key(bytes);
            if (in_a.is_ok() != in_b.is_ok() || (!in_a.is_ok() && in_a.unwrap_err() != in_b.unwrap_err()))
                fail("the two answered bytes that may not be a public key differently");
        }
    }
    return failures;
}

} // namespace snicholls::crypto

#endif /* snicholls_crypto_kem_kem_conformance_hpp */
