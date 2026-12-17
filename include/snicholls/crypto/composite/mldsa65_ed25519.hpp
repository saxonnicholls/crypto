//
//  mldsa65_ed25519.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief Composite ML-DSA: ML-DSA-65 with Ed25519, `id-MLDSA65-Ed25519-SHA512` of RFC 10073.
/// \ingroup composite
///
/// \overview
/// A hybrid signature: one key pair that is an ML-DSA-65 key and an Ed25519 key, one signature that is a signature
/// of each, valid only when both verify. A forger has to break the lattice scheme and the elliptic curve; it is
/// what a system signs with while the post-quantum scheme is young.
///
/// This is `id-MLDSA65-Ed25519-SHA512` (OID 1.3.6.1.5.5.7.6.48) exactly as RFC 10073 (November 2026) defines it,
/// the published form of draft-ietf-lamps-pq-composite-sigs (its last draft was -19, April 2026):
///
/// - **Message representative**: M' = Prefix || Label || len(ctx) || ctx || PH(M), with Prefix the 32 bytes
///   "CompositeAlgorithmSignatures2025", Label "COMPSIG-MLDSA65-Ed25519-SHA512" (30 bytes), len(ctx) one byte, and
///   PH = SHA-512.
/// - **Signature**: ML-DSA-65.Sign(M', ctx = Label) (pure ML-DSA, FIPS 204 algorithm 2), then Ed25519.Sign(M')
///   (pure Ed25519, RFC 8032), concatenated: 3309 + 64 = 3373 bytes.
/// - **Public key**: the ML-DSA-65 public key, then the Ed25519 public key: 1952 + 32 = 1984 bytes.
/// - **Private key**: the ML-DSA seed, then the Ed25519 seed: 32 + 32 = 64 bytes.
///
/// `private_key::sign` signs (hedged, deterministic, or with `rnd` given), `verify` verifies. `sign_digest` and
/// `verify_digest` take SHA-512(M) computed elsewhere (RFC 10073, section 10.5), and `message_representative`
/// gives M' itself.
///
/// \relations
/// - `mldsa/ml_dsa.hpp`: the ML-DSA-65 component; `curve25519/ed25519.hpp`: the Ed25519 component.
/// - Group: \ref composite.
///
/// \impls
/// One: this one algorithm of RFC 10073's eighteen. The others pair ML-DSA with RSA, ECDSA and Ed448.
///
/// \contracts
/// - **Constant time in the private key**, as its two components are: `private_key::from_bytes`, `generate` and
///   the signing functions. What ML-DSA reveals on purpose it reveals here (`mldsa/ml_dsa.hpp`, Guarantees: the
///   number of signing attempts, each attempt's challenge seed, the rejections of `RejBoundedPoly` in key
///   expansion); Ed25519 reveals nothing. The message, the context and M' are public.
/// - **`verify`: variable time; public data only.** Both component signatures are always evaluated, whatever the
///   first one's result, and the verdict is their conjunction: an invalid signature costs what a valid one does,
///   and the error does not say which component failed.
/// - `constexpr`, `noexcept`, no allocation. A `private_key` holds the two seeds, the expanded ML-DSA-65 key
///   (4032 bytes) and the Ed25519 key pair, about 6 kB; signing needs at least
///   ML-DSA-65's stack (73 to 84 kB measured: `mldsa/ml_dsa.hpp`).
/// - Secrets are wiped with the key.
///
/// \errors
/// - `errc::invalid_length`: a context longer than 255 bytes; a key or a signature of the wrong length given to
///   `from_bytes`.
/// - `errc::invalid_signature`: either component does not verify, or the Ed25519 public key does not decode.
/// - `errc::random_failed`: the random source failed; nothing was made.
///
/// \examples
/// \snippet composite/mldsa65_ed25519_demo.cpp composite
///
/// \perf
/// See BENCHMARKS.md, `benchmarks/composite/mldsa65_ed25519_benchmark.cpp`: the sum of its two components.
///
/// \testing
/// `tests/composite/mldsa65_ed25519_test.cpp`: RFC 10073's test vector for this algorithm (appendix E: the public
/// key from the private key, both published signatures verified, the same private key signing), its appendix D
/// construction of M', and the cases where one component is valid and the other is not.
/// `tests/ct/secret_marking.cpp` runs key expansion and signing under Valgrind.
/// `demos/composite/mldsa65_ed25519_demo.cpp`.
///
/// \deps
/// `mldsa/ml_dsa.hpp`, `curve25519/ed25519.hpp`, `detail/hashes.hpp` (SHA-512, core's).
///
/// \gotchas
/// - **A component key is never used on its own, nor in another composite** (RFC 10073, section 3.1): generate
///   both afresh for each composite key, as `generate` does. The label and the ML-DSA context keep a component
///   signature from verifying outside the composite only so far.
/// - A composite signature is not strongly unforgeable merely because ML-DSA is: Ed25519 here refuses S >= L, so
///   the usual malleability is closed, but treat signatures as values to verify, not as identifiers.
/// - The Ed25519 component verifies by the cofactorless rule of `curve25519/ed25519.hpp`.
/// - This is the raw scheme. The X.509 wrapping (SubjectPublicKeyInfo, PKCS #8, the certificate) is the caller's;
///   `oid` is the algorithm's identifier for it.
///
/// \status
/// Experimental (0.8). RFC 10073.

#ifndef snicholls_crypto_composite_mldsa65_ed25519_hpp
#define snicholls_crypto_composite_mldsa65_ed25519_hpp

#include <snicholls/core/concepts/random_source.hpp>
#include <snicholls/core/result.hpp>
#include <snicholls/crypto/curve25519/ed25519.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/mldsa/ml_dsa.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

/// \brief Composite (hybrid) signatures: a post-quantum scheme with a traditional one.
namespace snicholls::crypto::composite {

/// \cond
namespace detail {

// "CompositeAlgorithmSignatures2025" (RFC 10073, section 2.2)
inline constexpr auto prefix = crypto::detail::literal_bytes("CompositeAlgorithmSignatures2025");
static_assert(prefix.size() == 32);

// The longest M': the prefix, a label, len(ctx), 255 bytes of context and a 64-byte digest
template <std::size_t LabelBytes>
struct representative {
    std::array<std::uint8_t, 32 + LabelBytes + 1 + 255 + 64> bytes{};
    std::size_t size = 0;

    [[nodiscard]] constexpr std::span<const std::uint8_t> view() const noexcept { return {bytes.data(), size}; }
};

// M' = Prefix || Label || len(ctx) || ctx || digest, for a context of at most 255 bytes
template <std::size_t LabelBytes>
[[nodiscard]] constexpr representative<LabelBytes> build_representative(const std::array<std::uint8_t, LabelBytes>& label,
                                                                        std::span<const std::uint8_t> context,
                                                                        std::span<const std::uint8_t, 64> digest) noexcept
{
    representative<LabelBytes> m;
    const auto put = [&m](std::span<const std::uint8_t> part) {
        for (const std::uint8_t b : part)
            m.bytes[m.size++] = b;
    };
    put(prefix);
    put(label);
    m.bytes[m.size++] = static_cast<std::uint8_t>(context.size());
    put(context);
    put(digest);
    return m;
}

} // namespace detail
/// \endcond

/// \brief `id-MLDSA65-Ed25519-SHA512`: ML-DSA-65 with Ed25519, pre-hashed with SHA-512 (RFC 10073).
namespace mldsa65_ed25519 {

/// \brief The signature label, also the ML-DSA context: "COMPSIG-MLDSA65-Ed25519-SHA512".
inline constexpr auto label = crypto::detail::literal_bytes("COMPSIG-MLDSA65-Ed25519-SHA512");

/// \brief The algorithm's object identifier, 1.3.6.1.5.5.7.6.48, in DER.
inline constexpr std::array<std::uint8_t, 10> oid{0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30};

inline constexpr std::size_t public_key_bytes = 1952 + 32;   ///< The ML-DSA-65 public key, then the Ed25519 public key.
inline constexpr std::size_t private_key_bytes = 32 + 32;    ///< The ML-DSA seed, then the Ed25519 seed.
inline constexpr std::size_t signature_bytes = 3309 + 64;    ///< The ML-DSA-65 signature, then the Ed25519 signature.
inline constexpr std::size_t max_context_bytes = 255;        ///< The longest context string.

/// \brief The message representative M': at most 382 bytes, `size` of them used.
using message_representative_bytes = detail::representative<30>;

/// \brief A composite public key: the ML-DSA-65 public key, then the Ed25519 public key.
/// \ingroup composite
struct public_key {
    std::array<std::uint8_t, public_key_bytes> bytes{};   ///< The encoding (RFC 10073, SerializePublicKey).

    /// \brief A public key from bytes of any length (variable time; public data only).
    /// \param encoded The encoding.
    /// \return The key, or `errc::invalid_length`. The Ed25519 part is decoded when a signature is verified.
    [[nodiscard]] static constexpr result<public_key, errc> from_bytes(std::span<const std::uint8_t> encoded) noexcept
    {
        if (encoded.size() != public_key_bytes)
            return err(errc::invalid_length);
        public_key key;
        for (std::size_t i = 0; i < encoded.size(); ++i)
            key.bytes[i] = encoded[i];
        return ok(key);
    }

    /// \brief The ML-DSA-65 component.
    /// \return The first 1952 bytes, as a key.
    [[nodiscard]] constexpr mldsa::public_key<mldsa::ml_dsa_65> mldsa_part() const noexcept
    {
        mldsa::public_key<mldsa::ml_dsa_65> key;
        for (std::size_t i = 0; i < key.bytes.size(); ++i)
            key.bytes[i] = bytes[i];
        return key;
    }

    /// \brief The Ed25519 component.
    /// \return The last 32 bytes, as a key.
    [[nodiscard]] constexpr crypto::ed25519::public_key ed25519_part() const noexcept
    {
        crypto::ed25519::public_key key;
        for (std::size_t i = 0; i < 32; ++i)
            key.bytes[i] = bytes[1952 + i];
        return key;
    }

    /// \brief Equality of the bytes.
    /// \param a A key.
    /// \param b Another.
    /// \return Whether the encodings agree.
    [[nodiscard]] friend constexpr bool operator==(const public_key& a, const public_key& b) noexcept = default;
};

/// \brief A composite signature: the ML-DSA-65 signature, then the Ed25519 signature.
/// \ingroup composite
struct signature {
    std::array<std::uint8_t, signature_bytes> bytes{};   ///< The encoding (RFC 10073, SerializeSignatureValue).

    /// \brief A signature from bytes of any length (variable time; public data only).
    /// \param encoded The encoding.
    /// \return The signature, or `errc::invalid_length`. Its contents are checked when it is verified.
    [[nodiscard]] static constexpr result<signature, errc> from_bytes(std::span<const std::uint8_t> encoded) noexcept
    {
        if (encoded.size() != signature_bytes)
            return err(errc::invalid_length);
        signature sig;
        for (std::size_t i = 0; i < encoded.size(); ++i)
            sig.bytes[i] = encoded[i];
        return ok(sig);
    }

    /// \brief Equality of the bytes.
    /// \param a A signature.
    /// \param b Another.
    /// \return Whether the bytes agree.
    [[nodiscard]] friend constexpr bool operator==(const signature& a, const signature& b) noexcept = default;
};

/// \brief M' = Prefix || Label || len(ctx) || ctx || SHA-512(M), from the digest (variable time; public data only).
/// \ingroup composite
/// \param digest SHA-512 of the message.
/// \param context The application's context string, at most 255 bytes.
/// \return M', or `errc::invalid_length` for a longer context.
[[nodiscard]] constexpr result<message_representative_bytes, errc> message_representative_of_digest(
    std::span<const std::uint8_t, 64> digest, std::span<const std::uint8_t> context) noexcept
{
    if (context.size() > max_context_bytes)
        return err(errc::invalid_length);
    return ok(detail::build_representative(label, context, digest));
}

/// \brief M' = Prefix || Label || len(ctx) || ctx || SHA-512(M) (variable time; public data only).
/// \ingroup composite
/// \param message The message.
/// \param context The application's context string, at most 255 bytes.
/// \return M', or `errc::invalid_length` for a longer context.
[[nodiscard]] constexpr result<message_representative_bytes, errc> message_representative(std::span<const std::uint8_t> message,
                                                                                         std::span<const std::uint8_t> context) noexcept
{
    return message_representative_of_digest(crypto::detail::sha512::hash(message), context);
}

/// \brief A composite private key: the two seeds, and the two component keys they expand to.
/// \ingroup composite
///
/// \contracts
/// Move-only; `clone()` copies on purpose. Everything is wiped when it dies. `constexpr` and `noexcept`.
class private_key {
public:
    /// \brief The private key of its two seeds. Constant time in them (see the file's Guarantees).
    /// \param mldsa_seed The ML-DSA-65 seed (FIPS 204's xi).
    /// \param ed25519_seed The Ed25519 seed (RFC 8032's private key).
    /// \return The key. The caller still owns, and should wipe, the two seeds.
    [[nodiscard]] static constexpr private_key from_seeds(std::span<const std::uint8_t, 32> mldsa_seed,
                                                          std::span<const std::uint8_t, 32> ed25519_seed) noexcept
    {
        return private_key(mldsa_seed, ed25519_seed);
    }

    /// \brief A private key from its 64-byte encoding (RFC 10073, SerializePrivateKey). Constant time in the bytes.
    /// \param encoded The ML-DSA seed, then the Ed25519 seed, of any length.
    /// \return The key, or `errc::invalid_length`. Every 64 bytes are a key.
    [[nodiscard]] static constexpr result<private_key, errc> from_bytes(std::span<const std::uint8_t> encoded) noexcept
    {
        if (encoded.size() != private_key_bytes)
            return err(errc::invalid_length);
        return ok(private_key(encoded.first<32>(), encoded.subspan<32, 32>()));
    }

    /// \brief A new private key: both seeds drawn from `random`, the ML-DSA seed first (RFC 10073, KeyGen).
    /// \tparam Random A `random_source_like`.
    /// \param random The source of the 64 bytes.
    /// \return The key, or `errc::random_failed`.
    template <random_source_like Random>
    [[nodiscard]] static constexpr result<private_key, errc> generate(Random& random) noexcept
    {
        std::array<std::byte, private_key_bytes> drawn{};
        if (random_failed(random.fill(drawn.data(), drawn.size()))) {
            secure_wipe(drawn);
            return err(errc::random_failed);
        }
        std::array<std::uint8_t, private_key_bytes> seeds{};
        for (std::size_t i = 0; i < seeds.size(); ++i)
            seeds[i] = std::to_integer<std::uint8_t>(drawn[i]);
        secure_wipe(drawn);
        const std::span<const std::uint8_t, private_key_bytes> view(seeds);
        private_key key(view.first<32>(), view.subspan<32, 32>());
        secure_wipe(seeds);
        return ok(std::move(key));
    }

    /// \brief The 64-byte encoding: the form to store. Handle with care.
    /// \return The ML-DSA seed, then the Ed25519 seed.
    [[nodiscard]] constexpr secret_bytes<private_key_bytes> bytes() const noexcept
    {
        std::array<std::uint8_t, private_key_bytes> out{};
        for (std::size_t i = 0; i < 32; ++i) {
            out[i] = mldsa_seed_.reveal()[i];
            out[32 + i] = ed25519_.seed().reveal()[i];
        }
        return secret_bytes<private_key_bytes>(std::move(out));
    }

    /// \brief The composite public key.
    /// \return The ML-DSA-65 public key, then the Ed25519 public key.
    [[nodiscard]] constexpr mldsa65_ed25519::public_key public_key() const noexcept
    {
        mldsa65_ed25519::public_key key;
        for (std::size_t i = 0; i < 1952; ++i)
            key.bytes[i] = mldsa_.public_key().bytes[i];
        for (std::size_t i = 0; i < 32; ++i)
            key.bytes[1952 + i] = ed25519_.public_key().bytes[i];
        return key;
    }

    /// \brief A copy, made on purpose.
    /// \return The same key.
    [[nodiscard]] constexpr private_key clone() const noexcept { return private_key(mldsa_seed_.reveal(), ed25519_.seed().reveal()); }

    /// \brief Composite-ML-DSA.Sign from SHA-512(M), with ML-DSA's randomness given (RFC 10073, sections 3.2 and
    /// 10.5). Constant time in the key and `rnd`; reveals ML-DSA's number of attempts.
    /// \param digest SHA-512 of the message.
    /// \param context The application's context string, at most 255 bytes.
    /// \param rnd 32 fresh random bytes for ML-DSA (hedged), or zeros (deterministic). Ed25519 takes none.
    /// \return The signature, or `errc::invalid_length` for a context longer than 255 bytes.
    [[nodiscard]] constexpr result<signature, errc> sign_digest(std::span<const std::uint8_t, 64> digest,
                                                                std::span<const std::uint8_t> context,
                                                                std::span<const std::uint8_t, 32> rnd) const noexcept
    {
        const auto m = message_representative_of_digest(digest, context);
        if (!m)
            return err(m.unwrap_err());
        // Both components sign M'; ML-DSA with the label as its context. Neither can fail here: the label is 30 bytes
        const auto first = mldsa::sign(mldsa_, m->view(), label, rnd);
        const auto second = ed25519_.sign(m->view());
        if (!first)
            return err(first.unwrap_err());
        signature sig;
        for (std::size_t i = 0; i < 3309; ++i)
            sig.bytes[i] = first->bytes[i];
        for (std::size_t i = 0; i < 64; ++i)
            sig.bytes[3309 + i] = second.bytes[i];
        return ok(sig);
    }

    /// \brief Composite-ML-DSA.Sign with ML-DSA's randomness given.
    /// \param message The message.
    /// \param context The application's context string, at most 255 bytes.
    /// \param rnd 32 fresh random bytes for ML-DSA (hedged), or zeros (deterministic).
    /// \return The signature, or `errc::invalid_length` for a context longer than 255 bytes.
    [[nodiscard]] constexpr result<signature, errc> sign(std::span<const std::uint8_t> message, std::span<const std::uint8_t> context,
                                                         std::span<const std::uint8_t, 32> rnd) const noexcept
    {
        return sign_digest(crypto::detail::sha512::hash(message), context, rnd);
    }

    /// \brief Composite-ML-DSA.Sign (RFC 10073, section 3.2), hedged: ML-DSA's `rnd` drawn from `random`.
    /// \tparam Random A `random_source_like`.
    /// \param message The message.
    /// \param context The application's context string, at most 255 bytes.
    /// \param random The source of the 32 bytes.
    /// \return The signature, `errc::invalid_length`, or `errc::random_failed`.
    template <random_source_like Random>
    [[nodiscard]] constexpr result<signature, errc> sign(std::span<const std::uint8_t> message, std::span<const std::uint8_t> context,
                                                         Random& random) const noexcept
    {
        if (context.size() > max_context_bytes)
            return err(errc::invalid_length);
        std::array<std::byte, 32> drawn{};
        if (random_failed(random.fill(drawn.data(), drawn.size()))) {
            secure_wipe(drawn);
            return err(errc::random_failed);
        }
        std::array<std::uint8_t, 32> rnd{};
        for (std::size_t i = 0; i < 32; ++i)
            rnd[i] = std::to_integer<std::uint8_t>(drawn[i]);
        secure_wipe(drawn);
        auto sig = sign(message, context, std::span<const std::uint8_t, 32>(rnd));
        secure_wipe(rnd);
        return sig;
    }

    /// \brief Composite-ML-DSA.Sign with ML-DSA's deterministic variant (`rnd` zero): the same signature each time.
    /// \param message The message.
    /// \param context The application's context string, at most 255 bytes.
    /// \return The signature, or `errc::invalid_length` for a context longer than 255 bytes.
    [[nodiscard]] constexpr result<signature, errc> sign_deterministic(std::span<const std::uint8_t> message,
                                                                       std::span<const std::uint8_t> context) const noexcept
    {
        const std::array<std::uint8_t, 32> zero{};
        return sign(message, context, std::span<const std::uint8_t, 32>(zero));
    }

private:
    constexpr private_key(std::span<const std::uint8_t, 32> mldsa_seed, std::span<const std::uint8_t, 32> ed25519_seed) noexcept
        : mldsa_seed_(mldsa_seed),
          mldsa_(mldsa::private_key<mldsa::ml_dsa_65>::from_seed(mldsa_seed)),
          ed25519_(crypto::ed25519::key_pair::from_seed(ed25519_seed))
    {
    }

    secret_bytes<32> mldsa_seed_;
    mldsa::private_key<mldsa::ml_dsa_65> mldsa_;
    crypto::ed25519::key_pair ed25519_;
};

/// \brief Composite-ML-DSA.Verify from SHA-512(M) (RFC 10073, sections 3.3 and 10.5) (variable time; public data
/// only). Both components are always evaluated.
/// \ingroup composite
/// \param key The signer's composite public key.
/// \param digest SHA-512 of the message.
/// \param context The context string the signer used.
/// \param sig The composite signature.
/// \return Success only when both component signatures verify; `errc::invalid_length` for a context longer than
/// 255 bytes; `errc::invalid_signature` otherwise, without saying which component failed.
[[nodiscard]] constexpr result<void, errc> verify_digest(const public_key& key, std::span<const std::uint8_t, 64> digest,
                                                         std::span<const std::uint8_t> context, const signature& sig) noexcept
{
    const auto m = message_representative_of_digest(digest, context);
    if (!m)
        return err(m.unwrap_err());
    mldsa::signature<mldsa::ml_dsa_65> first;
    for (std::size_t i = 0; i < first.bytes.size(); ++i)
        first.bytes[i] = sig.bytes[i];
    crypto::ed25519::signature second;
    for (std::size_t i = 0; i < 64; ++i)
        second.bytes[i] = sig.bytes[3309 + i];
    // Each on its own, then the conjunction: the second runs whatever the first said
    const bool lattice = mldsa::verify(key.mldsa_part(), m->view(), label, first).is_ok();
    const bool curve = crypto::ed25519::verify(key.ed25519_part(), m->view(), second).is_ok();
    if (!(lattice & curve))
        return err(errc::invalid_signature);
    return ok();
}

/// \brief Composite-ML-DSA.Verify (RFC 10073, section 3.3) (variable time; public data only). Both components
/// are always evaluated.
/// \ingroup composite
/// \param key The signer's composite public key.
/// \param message The message.
/// \param context The context string the signer used.
/// \param sig The composite signature.
/// \return Success only when both component signatures verify; `errc::invalid_length` for a context longer than
/// 255 bytes; `errc::invalid_signature` otherwise, without saying which component failed.
[[nodiscard]] constexpr result<void, errc> verify(const public_key& key, std::span<const std::uint8_t> message,
                                                  std::span<const std::uint8_t> context, const signature& sig) noexcept
{
    return verify_digest(key, crypto::detail::sha512::hash(message), context, sig);
}

} // namespace mldsa65_ed25519

} // namespace snicholls::crypto::composite

#endif /* snicholls_crypto_composite_mldsa65_ed25519_hpp */
