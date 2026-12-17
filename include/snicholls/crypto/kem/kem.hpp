//
//  kem.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief `kem_like`: what a key-encapsulation mechanism is to generic code, as a C++20 concept.
/// \ingroup kem
///
/// \overview
/// A key-encapsulation mechanism (KEM) has three operations: make a key pair; encapsulate to a public key, which
/// gives a ciphertext to send and a shared secret to keep; decapsulate a ciphertext with the secret key, which
/// gives the same shared secret. `kem_like<K>` holds for a type `K` that offers them as static members under fixed
/// names, with its sizes as constants, so a protocol (HPKE, a handshake) is written once for any mechanism:
///
/// | Member of `K` | What it is |
/// |---|---|
/// | `public_key_size`, `secret_key_size`, `ciphertext_size`, `shared_secret_size` | Lengths in bytes of the serialised keys, the ciphertext and the shared secret |
/// | `key_seed_size`, `encapsulation_seed_size` | Lengths of the seeds of the derandomised forms |
/// | `public_key_type`, `secret_key_type` | The keys, already checked: whatever the mechanism keeps |
/// | `ciphertext_type` | `std::array<std::uint8_t, ciphertext_size>` |
/// | `shared_secret_type` | `secret_bytes<shared_secret_size>` |
/// | `key_pair` | An aggregate with `public_key` and `secret_key` |
/// | `encapsulation` | An aggregate with `ciphertext` and `shared_secret` |
/// | `generate_key(random)` | A new key pair: `result<key_pair, errc>` |
/// | `derive_key_pair(seed)` | The key pair of `key_seed_size` secret bytes: `result<key_pair, errc>` |
/// | `encapsulate(public_key, random)` | `result<encapsulation, errc>` |
/// | `encapsulate_derand(public_key, seed)` | The same from `encapsulation_seed_size` secret bytes |
/// | `decapsulate(secret_key, ciphertext)` | `result<shared_secret_type, errc>`, the ciphertext as a span of `ciphertext_size` bytes |
/// | `parse_public_key(bytes)`, `public_key_bytes(key)` | A public key from and to its `public_key_size` bytes, with the mechanism's checks |
/// | `parse_secret_key(bytes)`, `secret_key_bytes(key)` | A secret key from and to its `secret_key_size` bytes |
///
/// Every function is `noexcept` and reports failure in the `result`. `random` is any snicholls-core
/// `random_source_like`. A mechanism with implicit rejection (ML-KEM, X-Wing) never fails to decapsulate a
/// ciphertext of the right length: it returns a key the sender does not have. One that can detect a bad
/// ciphertext (a Diffie-Hellman KEM given a point not on its curve) returns an error. Generic code handles both.
///
/// \relations
/// - Models: `mlkem::ml_kem_512`, `mlkem::ml_kem_768`, `mlkem::ml_kem_1024` (`mlkem/ml_kem.hpp`) and
///   `xwing::x_wing` (`kem/xwing.hpp`).
/// - `kem/kem_conformance.hpp`: `check_kem`, the kit that holds a model to the contract below, and
///   `check_same_kem`, which holds two implementations of one mechanism to the same bytes.
/// - `kem/kem_interface.hpp`: `kem_interface`, the pure virtual twin, for a mechanism or an implementation chosen
///   while the program runs, with adapters both ways.
/// - Group: \ref kem.
///
/// \impls
/// A concept and nothing else.
///
/// \contracts
/// What the concept cannot say, and `check_kem` checks:
/// - `decapsulate(sk, encapsulate(pk).ciphertext)` is `encapsulate(pk).shared_secret` for a key pair `(pk, sk)`.
/// - The derandomised forms are functions of their seeds: the same seed, the same key pair or encapsulation.
/// - `parse_public_key(public_key_bytes(pk))` is `pk`, and the same for the secret key; any other length is an error.
/// - A changed ciphertext, or another key pair's secret key, does not give the sender's shared secret.
/// - A failed random source gives `errc::random_failed` and nothing else.
///
/// And what a model promises without a test here: constant time in its secrets (each model's own Guarantees), no
/// allocation, and that the shared secret is uniformly random bytes, fit to be a key or the input of a KDF.
///
/// \errors
/// None of its own.
///
/// \examples
/// \snippet kem/kem_demo.cpp kem
///
/// \perf
/// None: a concept.
///
/// \testing
/// `tests/kem/kem_test.cpp`: the three ML-KEM types and X-Wing model it, and types that lack a member, a size or
/// `noexcept` do not. `demos/kem/kem_demo.cpp`.
///
/// \deps
/// `<array>`, `<concepts>`, `<span>`; `secret.hpp`, `error.hpp`; snicholls-core's `result` and
/// `concepts/random_source.hpp`.
///
/// \gotchas
/// - The seeds of the derandomised forms are secrets with the full weight of the key: they exist for test vectors
///   and for protocols that derive them (HPKE's DeriveKeyPair). Everything else calls the forms that take a random
///   source.
/// - RFC 9180's DeriveKeyPair takes input keying material of any length and each mechanism defines how it becomes
///   a seed; that step is the mechanism's (`xwing::hpke_derive_key_pair`), not this concept's.
/// - The concept has no authenticated mode (RFC 9180's AuthEncap): ML-KEM and X-Wing have none.
///
/// \status
/// Experimental (0.8).

#ifndef snicholls_crypto_kem_kem_hpp
#define snicholls_crypto_kem_kem_hpp

#include <snicholls/core/concepts/random_source.hpp>
#include <snicholls/core/result.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <system_error>

namespace snicholls::crypto {

namespace detail {

// A random source for the concept to name: never called
struct kem_archetype_random {
    std::errc fill(std::byte*, std::size_t) noexcept;
};

} // namespace detail

/// \brief A key-encapsulation mechanism as a type: sizes, key types and the operations as static members.
/// \ingroup kem
///
/// The table in the file's overview is the requirement; `check_kem` (`kem/kem_conformance.hpp`) checks what a
/// concept cannot.
/// \tparam K The mechanism.
template <class K>
concept kem_like =
    requires {
        typename K::public_key_type;
        typename K::secret_key_type;
        typename K::ciphertext_type;
        typename K::shared_secret_type;
        typename K::key_pair;
        typename K::encapsulation;
        { K::public_key_size } -> std::convertible_to<std::size_t>;
        { K::secret_key_size } -> std::convertible_to<std::size_t>;
        { K::ciphertext_size } -> std::convertible_to<std::size_t>;
        { K::shared_secret_size } -> std::convertible_to<std::size_t>;
        { K::key_seed_size } -> std::convertible_to<std::size_t>;
        { K::encapsulation_seed_size } -> std::convertible_to<std::size_t>;
    } &&
    std::same_as<typename K::ciphertext_type, std::array<std::uint8_t, K::ciphertext_size>> &&
    std::same_as<typename K::shared_secret_type, secret_bytes<K::shared_secret_size>> &&
    requires(const typename K::public_key_type& public_key, const typename K::secret_key_type& secret_key,
             typename K::key_pair& pair, typename K::encapsulation& made,
             std::span<const std::uint8_t, K::key_seed_size> key_seed,
             std::span<const std::uint8_t, K::encapsulation_seed_size> encapsulation_seed,
             std::span<const std::uint8_t, K::ciphertext_size> ciphertext, std::span<const std::uint8_t> bytes,
             detail::kem_archetype_random& random) {
        { pair.public_key } -> std::same_as<typename K::public_key_type&>;
        { pair.secret_key } -> std::same_as<typename K::secret_key_type&>;
        { made.ciphertext } -> std::same_as<typename K::ciphertext_type&>;
        { made.shared_secret } -> std::same_as<typename K::shared_secret_type&>;
        { K::generate_key(random) } noexcept -> std::same_as<result<typename K::key_pair, errc>>;
        { K::derive_key_pair(key_seed) } noexcept -> std::same_as<result<typename K::key_pair, errc>>;
        { K::encapsulate(public_key, random) } noexcept -> std::same_as<result<typename K::encapsulation, errc>>;
        { K::encapsulate_derand(public_key, encapsulation_seed) } noexcept -> std::same_as<result<typename K::encapsulation, errc>>;
        { K::decapsulate(secret_key, ciphertext) } noexcept -> std::same_as<result<typename K::shared_secret_type, errc>>;
        { K::parse_public_key(bytes) } noexcept -> std::same_as<result<typename K::public_key_type, errc>>;
        { K::public_key_bytes(public_key) } noexcept -> std::same_as<std::array<std::uint8_t, K::public_key_size>>;
        { K::parse_secret_key(bytes) } noexcept -> std::same_as<result<typename K::secret_key_type, errc>>;
        { K::secret_key_bytes(secret_key) } noexcept -> std::same_as<secret_bytes<K::secret_key_size>>;
    };

} // namespace snicholls::crypto

#endif /* snicholls_crypto_kem_kem_hpp */
