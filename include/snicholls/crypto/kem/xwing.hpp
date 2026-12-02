//
//  xwing.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief X-Wing (draft-connolly-cfrg-xwing-kem-11): the hybrid key-encapsulation mechanism of X25519 and
/// ML-KEM-768, in constant time.
/// \ingroup kem
///
/// \overview
/// A hybrid KEM: secure if SHA-3 is and either X25519 or ML-KEM-768 is, so a break of the newer lattice scheme,
/// or a quantum computer against the older curve, leaves the shared secret safe. As the draft of 23 September 2026
/// (revision 11) defines it:
///
/// | | bytes |
/// |---|---|
/// | decapsulation key (a seed) | 32 |
/// | encapsulation key: ML-KEM-768's, then X25519's | 1216 |
/// | ciphertext: ML-KEM-768's, then the ephemeral X25519 key | 1120 |
/// | shared secret | 32 |
///
/// - The decapsulation key is a 32-byte seed, expanded with SHAKE256 to 96 bytes: `d` and `z` of
///   ML-KEM-768.KeyGen_internal, then the X25519 secret.
/// - The shared secret is SHA3-256(ss_M || ss_X || ct_X || pk_X || label), the label being the six bytes
///   `5c2e2f2f5e5c`. The ML-KEM ciphertext and key are not hashed: ML-KEM's own construction binds them.
/// - `generate_key_derand`, `encapsulate_derand` and `decapsulate` are the draft's GenerateKeyPairDerand,
///   EncapsulateDerand and Decapsulate; `generate_key` and `encapsulate` draw the 32-byte key and the 64-byte seed
///   from a snicholls-core `random_source_like`.
/// - `expanded_decapsulation_key` keeps the expansion (section 5.5.1), for decapsulating more than once or with a
///   key just generated: it saves an ML-KEM key generation and an X25519 multiplication each time.
/// - `x_wing` is the mechanism as one type, a `kem_like` (`kem/kem.hpp`); `hpke_derive_key_pair` and `hpke_kem_id`
///   are section 5.6's DeriveKeyPair and the identifier the draft asks for in HPKE (RFC 9180).
///
/// \relations
/// - `mlkem/ml_kem.hpp` (ML-KEM-768) and `curve25519/x25519.hpp` (RFC 7748's function): the two components.
/// - SHA3-256 and SHAKE256 are snicholls-core's, through `detail/hashes.hpp`.
/// - `kem/kem.hpp`: the concept `x_wing` models. Group: \ref kem.
///
/// \impls
/// One: the draft's, with nothing cached unless `expanded_decapsulation_key` is used.
///
/// \contracts
/// **Guarantees.**
/// - **Constant time** in every secret: the seed and what it expands to, the encapsulation seed, both component
///   shared secrets and the result. ML-KEM-768 is constant time as `mlkem/ml_kem.hpp` states (with its two
///   deliberate reveals: the public matrix seed, and nothing else on this path); X25519 is the Montgomery ladder.
///   A ciphertext that is not an encapsulation to the key gives another shared secret by the same path: ML-KEM's
///   implicit rejection, and whatever X25519 gives.
/// - **Variable time; public data only**: `encapsulation_key::from_bytes` (ML-KEM's modulus check).
/// - Secrets are wiped: both decapsulation-key types only move or `clone()`, the shared secret is a
///   `secret_bytes<32>`, and intermediates are wiped before returning.
/// - Everything is `constexpr` and `noexcept`; no allocation. The largest objects on the stack are ML-KEM-768's:
///   under 20 kB.
/// - Thread safety: the functions have no state; a key may be read from several threads.
///
/// \errors
/// `errc::invalid_length`: a key or ciphertext of the wrong number of bytes. `errc::invalid_public_key`: an
/// encapsulation key whose ML-KEM part fails FIPS 203's modulus check. `errc::random_failed`: the random source
/// failed; nothing is returned. Decapsulating a ciphertext of the right length never fails.
///
/// \examples
/// \snippet kem/xwing_demo.cpp xwing
///
/// \perf
/// `benchmarks/kem/xwing_benchmark.cpp`, BENCHMARKS.md. An ML-KEM-768 operation and two X25519 multiplications
/// each way; decapsulation from the seed adds an ML-KEM key generation and a third multiplication.
///
/// \testing
/// `tests/kem/xwing_test.cpp`: the draft's three test vectors (appendix C: key generation, encapsulation and
/// decapsulation, `tests/fixtures/xwing/draft_11.txt`), the first computed by the compiler; the combiner and the
/// expansion against their definitions; input checks; the random-source forms; the `kem_like` conformance kit.
/// `demos/kem/xwing_demo.cpp`.
///
/// \deps
/// `mlkem/ml_kem.hpp`, `curve25519/x25519.hpp`, `detail/hashes.hpp`, `secret.hpp`, `error.hpp`; snicholls-core's
/// `result` and `concepts/random_source.hpp`.
///
/// \gotchas
/// - **This is an Internet-Draft**, revision 11; its appendix of test vectors is marked to be replaced, and the
///   HPKE and TLS code points are requested, not assigned. The construction has not changed since revision 06.
/// - An expanded decapsulation key is for this process only: the draft forbids sending one between
///   implementations (X-Wing's binding properties need the key to come from the seed). It has no bytes form here.
/// - X25519's all-zero output is not refused, as the draft has it: the peer's key is hashed into the result.
/// - X-Wing is not an authenticated KEM, and not an interactive key agreement.
///
/// \status
/// Experimental (0.8): follows a draft.

#ifndef snicholls_crypto_kem_xwing_hpp
#define snicholls_crypto_kem_xwing_hpp

#include <snicholls/core/concepts/random_source.hpp>
#include <snicholls/core/result.hpp>
#include <snicholls/crypto/constant_time.hpp>
#include <snicholls/crypto/curve25519/x25519.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/mlkem/ml_kem.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

/// \brief X-Wing, the hybrid KEM of X25519 and ML-KEM-768.
namespace snicholls::crypto::xwing {

/// \brief The length of an encapsulation key: ML-KEM-768's 1184 bytes, then X25519's 32.
/// \ingroup kem
inline constexpr std::size_t encapsulation_key_size = 1216;
/// \brief The length of a decapsulation key: a 32-byte seed.
/// \ingroup kem
inline constexpr std::size_t decapsulation_key_size = 32;
/// \brief The length of a ciphertext: ML-KEM-768's 1088 bytes, then the ephemeral X25519 key's 32.
/// \ingroup kem
inline constexpr std::size_t ciphertext_size = 1120;
/// \brief The length of the shared secret.
/// \ingroup kem
inline constexpr std::size_t shared_secret_size = 32;
/// \brief The length of the seed of `encapsulate_derand`: ML-KEM's `m`, then the ephemeral X25519 secret.
/// \ingroup kem
inline constexpr std::size_t encapsulation_seed_size = 64;
/// \brief The HPKE KEM identifier the draft requests (section 7): 25722. Requested, not yet assigned.
/// \ingroup kem
inline constexpr std::uint16_t hpke_kem_id = 0x647a;

/// \brief A ciphertext's bytes.
/// \ingroup kem
using ciphertext = std::array<std::uint8_t, ciphertext_size>;

namespace detail {

// XWingLabel (section 5.3): the six characters \./ /^\ of the draft's picture of the fighter
inline constexpr std::array<std::uint8_t, 6> label{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

// X25519_BASE
inline constexpr std::array<std::uint8_t, 32> base{9};

// Section 5.3, Combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
constexpr secret_bytes<32> combiner(std::span<const std::uint8_t, 32> ss_m, std::span<const std::uint8_t, 32> ss_x,
                                    std::span<const std::uint8_t, 32> ct_x, std::span<const std::uint8_t, 32> pk_x) noexcept
{
    crypto::detail::sha3_256 h;
    h.update(ss_m);
    h.update(ss_x);
    h.update(ct_x);
    h.update(pk_x);
    h.update(label);
    return secret_bytes<32>(h.finish());
}

} // namespace detail

/// \brief An X-Wing encapsulation key (the public key): a checked ML-KEM-768 encapsulation key and an X25519
/// public key.
/// \ingroup kem
class encapsulation_key {
public:
    /// \brief The number of bytes: 1216.
    static constexpr std::size_t size_bytes = encapsulation_key_size;
    /// \brief The key's bytes: the ML-KEM-768 key, then the X25519 key.
    using bytes_type = std::array<std::uint8_t, size_bytes>;

    /// \brief A key from its two parts. The ML-KEM part is checked by its type; any 32 bytes are an X25519 key.
    /// \param ml_kem The ML-KEM-768 encapsulation key.
    /// \param x25519 The X25519 public key.
    constexpr encapsulation_key(const mlkem::encapsulation_key<3>& ml_kem, const x25519::public_key& x25519) noexcept
        : ml_kem_(ml_kem), x25519_(x25519)
    {
    }

    /// \brief Reads an encapsulation key, with FIPS 203's check of its ML-KEM part. Variable time; public data only.
    /// \param bytes The key as it was published.
    /// \return The key; `errc::invalid_length` unless there are 1216 bytes; `errc::invalid_public_key` when the
    /// ML-KEM part has a coefficient at or above q.
    [[nodiscard]] static constexpr result<encapsulation_key, errc> from_bytes(std::span<const std::uint8_t> bytes) noexcept
    {
        if (bytes.size() != size_bytes)
            return err(errc::invalid_length);
        const auto ml_kem = mlkem::encapsulation_key<3>::from_bytes(bytes.first(mlkem::encapsulation_key_size<3>));
        if (!ml_kem.is_ok())
            return err(ml_kem.unwrap_err());
        x25519::public_key x{};
        for (std::size_t i = 0; i < 32; ++i)
            x.bytes[i] = bytes[mlkem::encapsulation_key_size<3> + i];
        return ok(encapsulation_key(ml_kem.unwrap(), x));
    }

    /// \brief The key's bytes, to publish.
    /// \return The 1216 bytes.
    [[nodiscard]] constexpr bytes_type bytes() const noexcept
    {
        bytes_type out{};
        const auto& m = ml_kem_.bytes();
        for (std::size_t i = 0; i < m.size(); ++i)
            out[i] = m[i];
        for (std::size_t i = 0; i < 32; ++i)
            out[m.size() + i] = x25519_.bytes[i];
        return out;
    }

    /// \brief The ML-KEM-768 part.
    /// \return A reference valid while this key lives.
    [[nodiscard]] constexpr const mlkem::encapsulation_key<3>& ml_kem() const noexcept { return ml_kem_; }

    /// \brief The X25519 part.
    /// \return A reference valid while this key lives.
    [[nodiscard]] constexpr const x25519::public_key& x25519() const noexcept { return x25519_; }

    /// \brief Equality of the bytes.
    /// \param a A key.
    /// \param b Another.
    /// \return Whether the keys agree.
    [[nodiscard]] friend constexpr bool operator==(const encapsulation_key& a, const encapsulation_key& b) noexcept = default;

private:
    mlkem::encapsulation_key<3> ml_kem_;
    x25519::public_key x25519_;
};

/// \brief An X-Wing decapsulation key (the private key): the 32-byte seed. Secret, wiped when it dies, moved or
/// `clone()`d but never copied.
/// \ingroup kem
class decapsulation_key {
public:
    /// \brief The number of bytes: 32.
    static constexpr std::size_t size_bytes = decapsulation_key_size;

    /// \brief A key from its seed. The bytes are copied; the caller wipes its own.
    /// \param seed 32 uniformly random bytes, secret.
    constexpr explicit decapsulation_key(std::span<const std::uint8_t, size_bytes> seed) noexcept : seed_(seed) {}

    /// \brief Reads a decapsulation key: the length is the only check there is.
    /// \param bytes The key.
    /// \return The key, or `errc::invalid_length` unless there are 32 bytes.
    [[nodiscard]] static constexpr result<decapsulation_key, errc> from_bytes(std::span<const std::uint8_t> bytes) noexcept
    {
        if (bytes.size() != size_bytes)
            return err(errc::invalid_length);
        return ok(decapsulation_key(bytes.first<size_bytes>()));
    }

    /// \brief An explicit second copy.
    /// \return A key with the same seed.
    [[nodiscard]] constexpr decapsulation_key clone() const noexcept { return decapsulation_key(seed_.reveal()); }

    /// \brief The seed, read-only: secret.
    /// \return A view valid while this key lives.
    [[nodiscard]] constexpr std::span<const std::uint8_t, size_bytes> reveal() const noexcept { return seed_.reveal(); }

    /// \brief Constant-time equality.
    /// \param a A key.
    /// \param b Another.
    /// \return Whether the seeds agree.
    [[nodiscard]] friend constexpr bool operator==(const decapsulation_key& a, const decapsulation_key& b) noexcept
    {
        return a.seed_ == b.seed_;
    }

private:
    secret_bytes<size_bytes> seed_;
};

/// \brief A decapsulation key with its expansion kept (the draft's section 5.5.1): the ML-KEM-768 decapsulation
/// key, the X25519 secret and the encapsulation key of a seed. Secret; for this process only, so it has no bytes
/// form: what is stored or sent is the seed.
/// \ingroup kem
class expanded_decapsulation_key {
public:
    /// \brief expandDecapsulationKey (section 5.2): SHAKE256 of the seed to 96 bytes, an ML-KEM-768 key
    /// generation and an X25519 multiplication. Constant time.
    /// \param key The decapsulation key.
    /// \return Its expansion.
    [[nodiscard]] static constexpr expanded_decapsulation_key expand(const decapsulation_key& key) noexcept
    {
        auto expanded = crypto::detail::shake256::hash<96>(key.reveal());
        const std::span<const std::uint8_t, 96> all(expanded);
        auto pair = mlkem::keygen_internal<3>(all.first<32>(), all.subspan<32, 32>());
        secret_bytes<32> x_secret(all.last<32>());
        const x25519::public_key x_public{x25519::scalar_mult(x_secret.reveal(), detail::base)};
        secure_wipe(expanded);
        return expanded_decapsulation_key(key.clone(), std::move(pair.dk), std::move(x_secret), encapsulation_key(pair.ek, x_public));
    }

    expanded_decapsulation_key(const expanded_decapsulation_key&) = delete;
    expanded_decapsulation_key& operator=(const expanded_decapsulation_key&) = delete;

    /// \brief Takes the key of `other`, which is wiped.
    constexpr expanded_decapsulation_key(expanded_decapsulation_key&&) noexcept = default;

    /// \brief Wipes this, takes the key of `other`, which is wiped.
    /// \return `*this`.
    constexpr expanded_decapsulation_key& operator=(expanded_decapsulation_key&&) noexcept = default;

    /// \brief Wipes the key.
    constexpr ~expanded_decapsulation_key() = default;

    /// \brief The seed this was expanded from: the key to store.
    /// \return A reference valid while this key lives.
    [[nodiscard]] constexpr const decapsulation_key& seed() const noexcept { return seed_; }

    /// \brief The encapsulation key of this key: public.
    /// \return A reference valid while this key lives.
    [[nodiscard]] constexpr const encapsulation_key& public_key() const noexcept { return public_; }

    /// \brief The ML-KEM-768 decapsulation key: secret, and never to leave this process.
    /// \return A reference valid while this key lives.
    [[nodiscard]] constexpr const mlkem::decapsulation_key<3>& ml_kem() const noexcept { return ml_kem_; }

    /// \brief The X25519 secret: secret.
    /// \return A reference valid while this key lives.
    [[nodiscard]] constexpr const secret_bytes<32>& x25519() const noexcept { return x25519_; }

private:
    constexpr expanded_decapsulation_key(decapsulation_key&& seed, mlkem::decapsulation_key<3>&& ml_kem, secret_bytes<32>&& x25519,
                                         const encapsulation_key& encapsulation) noexcept
        : seed_(std::move(seed)), ml_kem_(std::move(ml_kem)), x25519_(std::move(x25519)), public_(encapsulation)
    {
    }

    decapsulation_key seed_;
    mlkem::decapsulation_key<3> ml_kem_;
    secret_bytes<32> x25519_;
    encapsulation_key public_;
};

/// \brief A key pair: what key generation returns.
/// \ingroup kem
struct key_pair {
    encapsulation_key ek;   ///< The encapsulation key, to publish.
    decapsulation_key dk;   ///< The decapsulation key (the seed), to keep.
};

/// \brief What encapsulation returns: the ciphertext to send and the shared secret to keep.
/// \ingroup kem
struct encapsulation {
    ciphertext ct{};                                 ///< The ciphertext, for the holder of the decapsulation key.
    secret_bytes<shared_secret_size> shared_secret;  ///< The 32-byte shared secret.
};

/// \brief GenerateKeyPairDerand (section 5.2.1): the key pair of a 32-byte decapsulation key. Constant time.
/// \ingroup kem
/// \param seed The decapsulation key: 32 uniformly random bytes, secret.
/// \return The key pair.
[[nodiscard]] constexpr key_pair generate_key_derand(std::span<const std::uint8_t, decapsulation_key_size> seed) noexcept
{
    decapsulation_key dk(seed);
    const auto expanded = expanded_decapsulation_key::expand(dk);
    return {expanded.public_key(), std::move(dk)};
}

/// \brief GenerateKeyPair (section 5.2): a new key pair. Draws the 32-byte decapsulation key.
/// \ingroup kem
/// \tparam Random A `random_source_like`.
/// \param random The source of randomness: a cryptographically secure one.
/// \return The key pair, or `errc::random_failed`.
template <random_source_like Random>
[[nodiscard]] constexpr result<key_pair, errc> generate_key(Random& random) noexcept
{
    std::array<std::byte, decapsulation_key_size> drawn{};
    const bool failed = random_failed(random.fill(drawn.data(), drawn.size()));
    std::array<std::uint8_t, decapsulation_key_size> seed{};
    for (std::size_t i = 0; i < seed.size(); ++i)
        seed[i] = std::to_integer<std::uint8_t>(drawn[i]);
    secure_wipe(drawn);
    if (failed) {
        secure_wipe(seed);
        return err(errc::random_failed);
    }
    auto pair = generate_key_derand(seed);
    secure_wipe(seed);
    return ok(std::move(pair));
}

/// \brief EncapsulateDerand (section 5.4.1): a ciphertext and its shared secret from a 64-byte seed. Constant time
/// in the seed.
/// \ingroup kem
/// \param key The receiver's encapsulation key (checked when it was read).
/// \param seed ML-KEM's `m` (32 bytes), then the ephemeral X25519 secret (32 bytes): uniformly random, secret,
/// never used twice.
/// \return The ciphertext and the shared secret.
[[nodiscard]] constexpr encapsulation encapsulate_derand(const encapsulation_key& key,
                                                         std::span<const std::uint8_t, encapsulation_seed_size> seed) noexcept
{
    const auto ephemeral = seed.last<32>();
    const auto ct_x = x25519::scalar_mult(ephemeral, detail::base);
    auto ss_x = x25519::scalar_mult(ephemeral, key.x25519().bytes);
    auto inner = mlkem::encaps_internal(key.ml_kem(), seed.first<32>());
    encapsulation out;
    out.shared_secret = detail::combiner(inner.shared_secret.reveal(), ss_x, ct_x, key.x25519().bytes);
    for (std::size_t i = 0; i < inner.ct.size(); ++i)
        out.ct[i] = inner.ct[i];
    for (std::size_t i = 0; i < 32; ++i)
        out.ct[inner.ct.size() + i] = ct_x[i];
    secure_wipe(ss_x);
    return out;
}

/// \brief Encapsulate (section 5.4): a ciphertext for `key` and its shared secret. Draws the 64-byte seed.
/// \ingroup kem
/// \tparam Random A `random_source_like`.
/// \param key The receiver's encapsulation key.
/// \param random The source of randomness: a cryptographically secure one.
/// \return The ciphertext and the shared secret, or `errc::random_failed`.
template <random_source_like Random>
[[nodiscard]] constexpr result<encapsulation, errc> encapsulate(const encapsulation_key& key, Random& random) noexcept
{
    std::array<std::byte, encapsulation_seed_size> drawn{};
    const bool failed = random_failed(random.fill(drawn.data(), drawn.size()));
    std::array<std::uint8_t, encapsulation_seed_size> seed{};
    for (std::size_t i = 0; i < seed.size(); ++i)
        seed[i] = std::to_integer<std::uint8_t>(drawn[i]);
    secure_wipe(drawn);
    if (failed) {
        secure_wipe(seed);
        return err(errc::random_failed);
    }
    auto out = encapsulate_derand(key, seed);
    secure_wipe(seed);
    return ok(std::move(out));
}

namespace detail {

// Section 5.5, Decapsulate, after the expansion
constexpr secret_bytes<32> decapsulate(const expanded_decapsulation_key& key, std::span<const std::uint8_t, ciphertext_size> c) noexcept
{
    mlkem::ciphertext<3> ct_m{};
    for (std::size_t i = 0; i < ct_m.size(); ++i)
        ct_m[i] = c[i];
    const auto ct_x = c.last<32>();
    const auto ss_m = mlkem::decaps(key.ml_kem(), ct_m);
    auto ss_x = x25519::scalar_mult(key.x25519().reveal(), ct_x);
    auto out = combiner(ss_m.reveal(), ss_x, ct_x, key.public_key().x25519().bytes);
    secure_wipe(ss_x);
    return out;
}

} // namespace detail

/// \brief Decapsulate (section 5.5) with an expanded key: the shared secret of a ciphertext. Constant time.
/// \ingroup kem
/// \param key The expanded decapsulation key.
/// \param c The ciphertext.
/// \return The 32-byte shared secret: the sender's, or for any other ciphertext a key the sender does not have.
[[nodiscard]] constexpr secret_bytes<shared_secret_size> decapsulate(const expanded_decapsulation_key& key, const ciphertext& c) noexcept
{
    return detail::decapsulate(key, c);
}

/// \brief Decapsulate (section 5.5): expands the key, then as above. Constant time.
/// \ingroup kem
/// \param key The decapsulation key (the seed).
/// \param c The ciphertext.
/// \return The 32-byte shared secret: the sender's, or for any other ciphertext a key the sender does not have.
[[nodiscard]] constexpr secret_bytes<shared_secret_size> decapsulate(const decapsulation_key& key, const ciphertext& c) noexcept
{
    return detail::decapsulate(expanded_decapsulation_key::expand(key), c);
}

/// \brief Decapsulate on a ciphertext of any length, with an expanded key.
/// \ingroup kem
/// \param key The expanded decapsulation key.
/// \param c The ciphertext as it arrived.
/// \return The shared secret, or `errc::invalid_length` unless `c` has 1120 bytes.
[[nodiscard]] constexpr result<secret_bytes<shared_secret_size>, errc> decapsulate(const expanded_decapsulation_key& key,
                                                                                   std::span<const std::uint8_t> c) noexcept
{
    if (c.size() != ciphertext_size)
        return err(errc::invalid_length);
    return ok(detail::decapsulate(key, c.first<ciphertext_size>()));
}

/// \brief Decapsulate on a ciphertext of any length.
/// \ingroup kem
/// \param key The decapsulation key (the seed).
/// \param c The ciphertext as it arrived.
/// \return The shared secret, or `errc::invalid_length` unless `c` has 1120 bytes.
[[nodiscard]] constexpr result<secret_bytes<shared_secret_size>, errc> decapsulate(const decapsulation_key& key,
                                                                                   std::span<const std::uint8_t> c) noexcept
{
    if (c.size() != ciphertext_size)
        return err(errc::invalid_length);
    return ok(detail::decapsulate(expanded_decapsulation_key::expand(key), c.first<ciphertext_size>()));
}

/// \brief HPKE's DeriveKeyPair for X-Wing (section 5.6): the key pair of SHAKE256(ikm, 32 bytes). Constant time.
/// \ingroup kem
/// \param ikm The input keying material, of any length: secret.
/// \return The key pair.
[[nodiscard]] constexpr key_pair hpke_derive_key_pair(std::span<const std::uint8_t> ikm) noexcept
{
    auto seed = crypto::detail::shake256::hash<32>(ikm);
    auto pair = generate_key_derand(seed);
    secure_wipe(seed);
    return pair;
}

/// \brief X-Wing as a type: its sizes, its key types and its operations under the names every mechanism uses
/// (`kem/kem.hpp`, `kem_like`). The secret key is the 32-byte seed, and the seed of `derive_key_pair` is that key.
/// \ingroup kem
struct x_wing {
    static constexpr std::size_t public_key_size = encapsulation_key_size;                 ///< 1216.
    static constexpr std::size_t secret_key_size = decapsulation_key_size;                 ///< 32.
    static constexpr std::size_t ciphertext_size = xwing::ciphertext_size;                 ///< 1120.
    static constexpr std::size_t shared_secret_size = xwing::shared_secret_size;           ///< 32.
    static constexpr std::size_t key_seed_size = decapsulation_key_size;                   ///< 32: the key is its seed.
    static constexpr std::size_t encapsulation_seed_size = xwing::encapsulation_seed_size; ///< 64.

    using public_key_type = encapsulation_key;                     ///< The encapsulation key.
    using secret_key_type = decapsulation_key;                     ///< The decapsulation key: the seed.
    using ciphertext_type = xwing::ciphertext;                     ///< The ciphertext's bytes.
    using shared_secret_type = secret_bytes<shared_secret_size>;   ///< The shared secret.

    /// \brief A key pair under the names every mechanism uses.
    struct key_pair {
        public_key_type public_key;   ///< The key to publish.
        secret_key_type secret_key;   ///< The key to keep.
    };

    /// \brief A ciphertext and its shared secret under the names every mechanism uses.
    struct encapsulation {
        ciphertext_type ciphertext{};       ///< The ciphertext to send.
        shared_secret_type shared_secret;   ///< The shared secret to keep.
    };

    /// \brief The key pair of a seed: `generate_key_derand`. Constant time.
    /// \param seed The decapsulation key: 32 uniformly random bytes, secret.
    /// \return The key pair; never an error.
    [[nodiscard]] static constexpr result<key_pair, errc> derive_key_pair(std::span<const std::uint8_t, key_seed_size> seed) noexcept
    {
        auto pair = generate_key_derand(seed);
        return ok(key_pair{pair.ek, std::move(pair.dk)});
    }

    /// \brief A new key pair: `generate_key`.
    /// \tparam Random A `random_source_like`.
    /// \param random The source of randomness.
    /// \return The key pair, or `errc::random_failed`.
    template <random_source_like Random>
    [[nodiscard]] static constexpr result<key_pair, errc> generate_key(Random& random) noexcept
    {
        auto pair = xwing::generate_key(random);
        if (!pair.is_ok())
            return err(pair.unwrap_err());
        return ok(key_pair{pair.unwrap().ek, std::move(pair.unwrap().dk)});
    }

    /// \brief A ciphertext and its shared secret from a seed: `encapsulate_derand`. Constant time.
    /// \param key The receiver's encapsulation key.
    /// \param seed 64 uniformly random bytes, secret, never used twice.
    /// \return The ciphertext and the shared secret; never an error.
    [[nodiscard]] static constexpr result<encapsulation, errc> encapsulate_derand(
        const public_key_type& key, std::span<const std::uint8_t, encapsulation_seed_size> seed) noexcept
    {
        auto made = xwing::encapsulate_derand(key, seed);
        return ok(encapsulation{made.ct, std::move(made.shared_secret)});
    }

    /// \brief A ciphertext and its shared secret: `encapsulate`.
    /// \tparam Random A `random_source_like`.
    /// \param key The receiver's encapsulation key.
    /// \param random The source of randomness.
    /// \return The ciphertext and the shared secret, or `errc::random_failed`.
    template <random_source_like Random>
    [[nodiscard]] static constexpr result<encapsulation, errc> encapsulate(const public_key_type& key, Random& random) noexcept
    {
        auto made = xwing::encapsulate(key, random);
        if (!made.is_ok())
            return err(made.unwrap_err());
        return ok(encapsulation{made.unwrap().ct, std::move(made.unwrap().shared_secret)});
    }

    /// \brief The shared secret of a ciphertext: `decapsulate`. Constant time; never an error.
    /// \param key The decapsulation key.
    /// \param c The ciphertext.
    /// \return The shared secret.
    [[nodiscard]] static constexpr result<shared_secret_type, errc> decapsulate(const secret_key_type& key,
                                                                                std::span<const std::uint8_t, ciphertext_size> c) noexcept
    {
        return ok(detail::decapsulate(expanded_decapsulation_key::expand(key), c));
    }

    /// \brief Reads a public key, with its checks: `encapsulation_key::from_bytes`.
    /// \param bytes The key as it was published.
    /// \return The key, or `errc::invalid_length` / `errc::invalid_public_key`.
    [[nodiscard]] static constexpr result<public_key_type, errc> parse_public_key(std::span<const std::uint8_t> bytes) noexcept
    {
        return public_key_type::from_bytes(bytes);
    }

    /// \brief A public key's bytes, to publish.
    /// \param key The key.
    /// \return Its bytes.
    [[nodiscard]] static constexpr std::array<std::uint8_t, public_key_size> public_key_bytes(const public_key_type& key) noexcept
    {
        return key.bytes();
    }

    /// \brief Reads a secret key: `decapsulation_key::from_bytes`.
    /// \param bytes The 32-byte seed.
    /// \return The key, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<secret_key_type, errc> parse_secret_key(std::span<const std::uint8_t> bytes) noexcept
    {
        return secret_key_type::from_bytes(bytes);
    }

    /// \brief A secret key's bytes, to store: secret.
    /// \param key The key.
    /// \return The 32-byte seed.
    [[nodiscard]] static constexpr secret_bytes<secret_key_size> secret_key_bytes(const secret_key_type& key) noexcept
    {
        return secret_bytes<secret_key_size>(key.reveal());
    }
};

} // namespace snicholls::crypto::xwing

#endif /* snicholls_crypto_kem_xwing_hpp */
