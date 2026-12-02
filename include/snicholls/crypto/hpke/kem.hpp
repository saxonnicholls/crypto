//
//  kem.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief HPKE's key encapsulation mechanisms (RFC 9180, sections 4 and 7.1): the concept a KEM models, and
/// DHKEM(X25519, HKDF-SHA256) and DHKEM(P-256, HKDF-SHA256).
/// \ingroup hpke
///
/// \overview
/// A KEM gives a sender and a recipient the same secret from the recipient's public key alone: `encap` makes the
/// secret and its encapsulation `enc`, which travels; `decap` recovers the secret from `enc` with the private key.
/// HPKE (`hpke/hpke.hpp`) takes its KEM as a template parameter, a type that models `kem_like`:
///
/// | A `kem_like` type K has | RFC 9180 | What it is |
/// |---|---|---|
/// | `K::kem_id` | `kem_id` | The 16-bit identifier (it is part of every derivation). |
/// | `K::n_secret` | Nsecret | Bytes of shared secret. |
/// | `K::n_enc` | Nenc | Bytes of encapsulation. |
/// | `K::n_pk`, `K::n_sk` | Npk, Nsk | Bytes of a serialised public and private key. |
/// | `K::n_seed` | | Bytes of randomness one `encap` uses (for a DHKEM, Nsk: the `ikmE` of the RFC's vectors). |
/// | `K::public_key`, `K::private_key` | | The KEM's own key types; a private key wipes itself and knows its public key. |
/// | `K::derive_key_pair(ikm)` | DeriveKeyPair | A private key from at least Nsk bytes of secret input. |
/// | `K::public_key_of(sk)` | pk(skX) | The public key of a private key. |
/// | `K::serialize_public_key(pk)`, `K::deserialize_public_key(bytes)` | SerializePublicKey, DeserializePublicKey | Npk bytes, validated on the way in. |
/// | `K::encap(pk, seed)` | Encap | `encapsulation<Nsecret, Nenc>`: the secret and `enc`. Deterministic in `seed`. |
/// | `K::decap(enc, sk)` | Decap | The secret. |
///
/// and `authenticated_kem_like`, for HPKE's Auth and AuthPSK modes, adds `K::auth_encap(pk, sender's sk, seed)` and
/// `K::auth_decap(enc, sk, sender's pk)`. Every member is static, `constexpr` and `noexcept`; what can fail returns
/// `result<..., errc>`. Sizes are compile-time constants and every value is a `std::array`, a `secret_bytes` or the
/// KEM's own fixed-size type, so nothing allocates whatever the sizes: a KEM with a 1,120-byte encapsulation and a
/// 1,216-byte public key (X-Wing, `kem_id` 0x647a) is `n_enc = 1120`, `n_pk = 1216`, `n_sk = 32`, `n_seed = 64`,
/// `n_secret = 32`, and since it has no `auth_encap` it models `kem_like` only: HPKE's Auth modes do not exist
/// for it, at compile time.
///
/// `encap` takes its randomness as an argument, so a KEM never asks for any: HPKE's functions draw `n_seed` bytes
/// from a `random_source_like` and pass them on, and the test vectors pass theirs.
///
/// The two KEMs here are `dhkem<Group>` over this library's X25519 and P-256:
///
/// | KEM | `kem_id` | Nsecret | Nenc | Npk | Nsk | Public key on the wire |
/// |---|---|---|---|---|---|---|
/// | `dhkem_x25519_hkdf_sha256` | 0x0020 | 32 | 32 | 32 | 32 | The u-coordinate (RFC 7748). |
/// | `dhkem_p256_hkdf_sha256` | 0x0010 | 32 | 65 | 65 | 32 | The uncompressed SEC 1 point, 0x04 x y. |
///
/// RFC 9180's rules, as implemented:
///
/// - **DeriveKeyPair** is section 7.1.3's, exactly. X25519: `LabeledExpand(dkp_prk, "sk", "", 32)`. P-256: the
///   rejection loop over `LabeledExpand(dkp_prk, "candidate", I2OSP(counter, 1), 32)` with the bitmask 0xff, until
///   the candidate is in 1 to n - 1; `errc::invalid_private_key` after 256 candidates (DeriveKeyPairError; each is
///   refused with probability 2^-32). The input is refused below Nsk bytes (`errc::invalid_length`): the RFC asks
///   for Nsk bytes of entropy, and less cannot hold it.
/// - **Public keys are validated** (section 7.1.4). P-256: 65 bytes, 0x04, both coordinates below p, the point on the
///   curve (it is then not the identity, which has no such encoding, and P-256's cofactor is 1); a compressed point is
///   refused, since the RFC's encoding is the uncompressed one. X25519: any 32 bytes are a public key (RFC 7748), and
///   the all-zero Diffie-Hellman result is refused with `errc::small_order`, in `encap` and in `decap`.
/// - **Private keys.** X25519: clamped when they are made and when they are read (section 7.1.2), so
///   `serialize_private_key` gives the clamped bytes; a clamped scalar is never zero modulo the group order. The RFC's
///   vectors print theirs unclamped: both forms are the same key. P-256: 32 bytes big-endian, 1 to n - 1.
///
/// \relations
/// - `hpke/hpke.hpp`: HPKE itself, over any `kem_like`.
/// - `curve25519/x25519.hpp`, `p256/ecdh.hpp`: the Diffie-Hellman functions; `detail/hashes.hpp` and core's
///   `hash/kdf.hpp`: HKDF.
/// - `jose/ecdh_es.hpp`: JOSE's ECDH-ES, the same two curves with the Concat KDF. The two do not interoperate: see
///   `hpke/hpke.hpp`.
/// - Group: \ref hpke.
///
/// \impls
/// One `dhkem<Group>` for both curves. LabeledExtract is HMAC (core's, the function HKDF-Extract is) over
/// `"HPKE-v1" || suite_id || label || ikm` fed in parts, so an input of any length needs no buffer; LabeledExpand is
/// core's `hkdf_expand` over the labelled info, built in a fixed buffer.
///
/// \contracts
/// - Constant time in private keys, the encapsulation seed, the Diffie-Hellman results and the shared secret.
///   Public keys and `enc` are public: decoding and validating them is variable time; public data only.
/// - Revealed on purpose (`ct::declassify`, in the functions this header calls): that X25519 gave the all-zero
///   result or that d Q on P-256 is the identity (both errors); a private key's validity; and, in P-256's
///   DeriveKeyPair, that a candidate was out of range. A refused candidate is thrown away and the next comes from
///   another counter, so the number of candidates tried says only that the ones before the last were not keys.
/// - Private keys, seeds' derived keys, Diffie-Hellman results, pseudorandom keys and the shared secret are in wiping
///   types; hash and HMAC states are wiped. `constexpr`, `noexcept`, no allocation.
///
/// \errors
/// `errc::invalid_length` (a key or `ikm` of the wrong size), `errc::invalid_public_key` (a P-256 point that is not
/// an uncompressed point on the curve), `errc::invalid_private_key` (a P-256 scalar of 0 or at least n),
/// `errc::small_order` (X25519's all-zero result).
///
/// \examples
/// \snippet hpke/kem_demo.cpp hpke_kem
///
/// \perf
/// `encap`: DeriveKeyPair's fixed-base multiplication and one Diffie-Hellman (two with a sender's key); `decap`: one
/// Diffie-Hellman (two with a sender's key). See BENCHMARKS.md, `benchmarks/hpke/kem_benchmark.cpp`.
///
/// \testing
/// `tests/hpke/kem_test.cpp`: every DHKEM value of RFC 9180's vectors for both KEMs (key pairs from `ikmE`, `ikmR`
/// and `ikmS`, `enc` and the shared secret, in the unauthenticated and the authenticated form;
/// `tests/fixtures/rfc9180_hpke.txt`), X25519's at compile time; invalid public keys, small-order points, wrong
/// lengths, wrong keys. The secret paths are in the Valgrind check (`tests/ct/secret_marking.cpp`).
/// `demos/hpke/kem_demo.cpp`.
///
/// \deps
/// `<array>`, `<concepts>`, `<cstdint>`, `<span>`, `<string_view>`; core's `result.hpp` and `hash/kdf.hpp`.
///
/// \gotchas
/// - The shared secret is input to HPKE's key schedule, not a key: use `hpke/hpke.hpp`, or put it through a KDF.
/// - A seed is used for one `encap` and never again: the same seed and recipient give the same `enc` and secret.
/// - `auth_encap` proves only that the sender held its private key to someone who holds the recipient's: the
///   recipient can forge such messages to itself (RFC 9180, section 9.1.1, key-compromise impersonation).
///
/// \status
/// Experimental (0.8).

#ifndef snicholls_crypto_hpke_kem_hpp
#define snicholls_crypto_hpke_kem_hpp

#include <snicholls/core/hash/kdf.hpp>
#include <snicholls/core/result.hpp>
#include <snicholls/crypto/constant_time.hpp>
#include <snicholls/crypto/curve25519/x25519.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/kem/xwing.hpp>
#include <snicholls/crypto/p256/ecdh.hpp>
#include <snicholls/crypto/p256/ecdsa.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

/// \brief HPKE, Hybrid Public Key Encryption (RFC 9180).
namespace snicholls::crypto::hpke {

/// \brief What `encap` gives: the shared secret, and the encapsulation that carries it to the recipient.
/// \ingroup hpke
/// \tparam Nsecret The shared secret's length in bytes.
/// \tparam Nenc The encapsulation's length in bytes.
template <std::size_t Nsecret, std::size_t Nenc>
struct encapsulation {
    secret_bytes<Nsecret> shared_secret;    ///< The shared secret (secret; wiped when it goes).
    std::array<std::uint8_t, Nenc> enc{};   ///< The encapsulation, sent to the recipient (public).
};

/// \brief A key encapsulation mechanism HPKE can use (RFC 9180, section 4): see the file description for each member.
/// \ingroup hpke
/// \tparam K The KEM: a type with static members only, never instantiated.
template <class K>
concept kem_like =
    requires {
        typename K::public_key;
        typename K::private_key;
        requires std::same_as<std::remove_cv_t<decltype(K::kem_id)>, std::uint16_t>;
        requires std::same_as<std::remove_cv_t<decltype(K::n_secret)>, std::size_t>;
        requires std::same_as<std::remove_cv_t<decltype(K::n_enc)>, std::size_t>;
        requires std::same_as<std::remove_cv_t<decltype(K::n_pk)>, std::size_t>;
        requires std::same_as<std::remove_cv_t<decltype(K::n_sk)>, std::size_t>;
        requires std::same_as<std::remove_cv_t<decltype(K::n_seed)>, std::size_t>;
        requires K::n_secret >= 1 && K::n_enc >= 1 && K::n_pk >= 1 && K::n_sk >= 1 && K::n_seed >= 1;
    } && std::movable<typename K::private_key> &&
    requires(const typename K::public_key& pk, const typename K::private_key& sk, std::span<const std::uint8_t> bytes,
             std::span<const std::uint8_t, K::n_seed> seed, std::span<const std::uint8_t, K::n_enc> enc) {
        { K::derive_key_pair(bytes) } noexcept -> std::same_as<result<typename K::private_key, errc>>;
        { K::public_key_of(sk) } noexcept -> std::same_as<typename K::public_key>;
        { K::serialize_public_key(pk) } noexcept -> std::same_as<std::array<std::uint8_t, K::n_pk>>;
        { K::deserialize_public_key(bytes) } noexcept -> std::same_as<result<typename K::public_key, errc>>;
        { K::encap(pk, seed) } noexcept -> std::same_as<result<encapsulation<K::n_secret, K::n_enc>, errc>>;
        { K::decap(enc, sk) } noexcept -> std::same_as<result<secret_bytes<K::n_secret>, errc>>;
    };

/// \brief A KEM whose encapsulation can also prove which private key sent it (RFC 9180's AuthEncap and AuthDecap):
/// what HPKE's Auth and AuthPSK modes need. A DHKEM is one; X-Wing and ML-KEM are not.
/// \ingroup hpke
/// \tparam K The KEM.
template <class K>
concept authenticated_kem_like =
    kem_like<K> && requires(const typename K::public_key& pk, const typename K::private_key& sk,
                            std::span<const std::uint8_t, K::n_seed> seed, std::span<const std::uint8_t, K::n_enc> enc) {
        { K::auth_encap(pk, sk, seed) } noexcept -> std::same_as<result<encapsulation<K::n_secret, K::n_enc>, errc>>;
        { K::auth_decap(enc, sk, pk) } noexcept -> std::same_as<result<secret_bytes<K::n_secret>, errc>>;
    };

/// \cond
namespace detail {

// The most labelled info LabeledExpand takes: a KEM context, a key schedule context, or an exporter context
inline constexpr std::size_t max_expand_info = 1024;

// The longest label RFC 9180 uses is "shared_secret"
inline constexpr std::size_t max_label = 16;

inline constexpr std::array<std::uint8_t, 7> version_label{'H', 'P', 'K', 'E', '-', 'v', '1'};

// suite_id of a KEM's own derivations: "KEM" || I2OSP(kem_id, 2)
constexpr std::array<std::uint8_t, 5> kem_suite_id(std::uint16_t kem_id) noexcept
{
    return {'K', 'E', 'M', static_cast<std::uint8_t>(kem_id >> 8), static_cast<std::uint8_t>(kem_id)};
}

// LabeledExtract (RFC 9180, section 4): HKDF-Extract(salt, "HPKE-v1" || suite_id || label || ikm || ikm_tail), which is
// HMAC keyed with the salt (core's hkdf_extract is that one call; here the message goes in by parts, so that a psk, an
// info or two Diffie-Hellman results of any length need no buffer). An empty salt is HashLen zero bytes (RFC 5869).
// Hash is detail::sha256 or detail::sha512; every state is wiped.
template <class Hash>
constexpr secret_bytes<Hash::digest_size> labeled_extract(std::span<const std::uint8_t> suite_id, std::span<const std::uint8_t> salt,
                                                          std::string_view label, std::span<const std::uint8_t> ikm,
                                                          std::span<const std::uint8_t> ikm_tail = {}) noexcept
{
    constexpr std::array<std::uint8_t, Hash::digest_size> zeros{};
    std::array<std::uint8_t, max_label> text{};
    for (std::size_t i = 0; i < label.size() && i < max_label; ++i)
        text[i] = static_cast<std::uint8_t>(label[i]);
    crypto::detail::hmac<Hash> m(salt.empty() ? std::span<const std::uint8_t>(zeros) : salt);
    m.update(version_label);
    m.update(suite_id);
    m.update(std::span<const std::uint8_t>(text).first(label.size() < max_label ? label.size() : max_label));
    m.update(ikm);
    m.update(ikm_tail);
    return secret_bytes<Hash::digest_size>(m.finish());
}

// core's hkdf_expand into bytes of this library's type, where a constant expression cannot cast: through an array
template <class CoreHash, std::size_t Capacity>
constexpr bool expand_by_copy(std::span<const std::uint8_t> prk, std::span<const std::uint8_t> info, std::span<std::uint8_t> out) noexcept
{
    std::array<std::byte, Capacity> b{};
    const bool done = snicholls::hkdf_expand<CoreHash>(prk, info, std::span<std::byte>(b.data(), out.size())).is_ok();
    for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<std::uint8_t>(b[i]);
    secure_wipe(b);
    return done;
}

// LabeledExpand (RFC 9180, section 4): core's HKDF-Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L),
// L = out.size(), over core's hash with its states wiped. False, with nothing written, when L is above 255 * HashLen or
// the info above max_expand_info; L = 0 writes nothing and is true. The labelled info is public.
template <class Hash>
constexpr bool labeled_expand(std::span<const std::uint8_t> suite_id, std::span<const std::uint8_t> prk, std::string_view label,
                              std::span<const std::uint8_t> info, std::span<std::uint8_t> out) noexcept
{
    using core_hash = crypto::detail::core_wiped<typename Hash::core_type>;
    constexpr std::size_t suite_max = 10;
    if (out.size() > 255 * Hash::digest_size || info.size() > max_expand_info || suite_id.size() > suite_max || label.size() > max_label)
        return false;
    if (out.empty())
        return true;
    std::array<std::uint8_t, 2 + version_label.size() + suite_max + max_label + max_expand_info> labeled{};
    std::size_t n = 0;
    labeled[n++] = static_cast<std::uint8_t>(out.size() >> 8);
    labeled[n++] = static_cast<std::uint8_t>(out.size());
    for (const std::uint8_t b : version_label)
        labeled[n++] = b;
    for (const std::uint8_t b : suite_id)
        labeled[n++] = b;
    for (const char c : label)
        labeled[n++] = static_cast<std::uint8_t>(c);
    for (const std::uint8_t b : info)
        labeled[n++] = b;
    const std::span<const std::uint8_t> labeled_info(labeled.data(), n);
    if (!std::is_constant_evaluated())
        return snicholls::hkdf_expand<core_hash>(prk, labeled_info, std::span<std::byte>(reinterpret_cast<std::byte*>(out.data()), out.size()))
            .is_ok();
    if (out.size() <= 64)
        return expand_by_copy<core_hash, 64>(prk, labeled_info, out);
    return expand_by_copy<core_hash, 255 * Hash::digest_size>(prk, labeled_info, out);
}

// LabeledExpand to L bytes, for the derivations whose sizes are fixed: they cannot fail
template <class Hash, std::size_t L>
constexpr secret_bytes<L> labeled_expand_fixed(std::span<const std::uint8_t> suite_id, std::span<const std::uint8_t> prk,
                                               std::string_view label, std::span<const std::uint8_t> info) noexcept
{
    static_assert(L >= 1 && L <= 255 * Hash::digest_size, "HKDF gives 1 to 255 * HashLen bytes");
    secret_bytes<L> out;
    const bool done = labeled_expand<Hash>(suite_id, prk, label, info, out.reveal_mutable());
    (void)done;   // L and the info are within the limits: every caller's info is a fixed-size context
    return out;
}

// X25519 as DHKEM's group (RFC 9180, section 7.1): a private key is its 32 bytes, clamped
struct x25519_group {
    static constexpr std::uint16_t kem_id = 0x0020;
    static constexpr std::size_t n_dh = 32;
    static constexpr std::size_t n_pk = 32;
    static constexpr std::size_t n_sk = 32;
    using hash = crypto::detail::sha256;
    using public_key = x25519::public_key;
    using scalar = secret_bytes<32>;

    static constexpr scalar clamped(const secret_bytes<32>& bytes) noexcept { return scalar(x25519::clamp(bytes.reveal())); }

    // DeriveKeyPair, section 7.1.3: no candidate is ever refused
    static constexpr result<scalar, errc> derive(std::span<const std::uint8_t> suite_id, std::span<const std::uint8_t> ikm) noexcept
    {
        const auto prk = labeled_extract<hash>(suite_id, {}, "dkp_prk", ikm);
        return ok(clamped(labeled_expand_fixed<hash, 32>(suite_id, prk.reveal(), "sk", {})));
    }

    static constexpr public_key public_of(const scalar& sk) noexcept { return x25519::public_key_from_secret(sk); }

    // The all-zero result (a small-order public key) is errc::small_order
    static constexpr result<secret_bytes<32>, errc> dh(const scalar& sk, const public_key& pk) noexcept
    {
        return x25519::shared_secret(sk, pk);
    }

    static constexpr std::array<std::uint8_t, 32> serialize(const public_key& pk) noexcept { return pk.bytes; }

    // Any 32 bytes (RFC 7748). Variable time; public data only
    static constexpr result<public_key, errc> deserialize(std::span<const std::uint8_t> bytes) noexcept
    {
        if (bytes.size() != n_pk)
            return err(errc::invalid_length);
        public_key pk;
        for (std::size_t i = 0; i < n_pk; ++i)
            pk.bytes[i] = bytes[i];
        return ok(pk);
    }

    static constexpr secret_bytes<32> serialize_scalar(const scalar& sk) noexcept { return sk.clone(); }

    static constexpr result<scalar, errc> deserialize_scalar(std::span<const std::uint8_t, 32> bytes) noexcept
    {
        return ok(scalar(x25519::clamp(bytes)));
    }

    static constexpr scalar clone(const scalar& sk) noexcept { return sk.clone(); }
};

// P-256 as DHKEM's group: a private key is 1 to n - 1, a public key an uncompressed point on the curve
struct p256_group {
    static constexpr std::uint16_t kem_id = 0x0010;
    static constexpr std::size_t n_dh = 32;
    static constexpr std::size_t n_pk = 65;
    static constexpr std::size_t n_sk = 32;
    using hash = crypto::detail::sha256;
    using public_key = p256::public_key;
    using scalar = p256::private_key;

    // DeriveKeyPair, section 7.1.3: candidates by counter until one is 1 to n - 1. P-256's bitmask is 0xff, so no bit
    // of a candidate is cleared. from_secret reveals (ct::declassify) whether the candidate is a key: one that is not
    // (probability 2^-32) is wiped and never used, and the next is derived from another counter, so the number of
    // candidates tried tells an observer nothing about the key that is returned
    static constexpr result<scalar, errc> derive(std::span<const std::uint8_t> suite_id, std::span<const std::uint8_t> ikm) noexcept
    {
        const auto prk = labeled_extract<hash>(suite_id, {}, "dkp_prk", ikm);
        for (unsigned counter = 0; counter < 256; ++counter) {
            const std::array<std::uint8_t, 1> info{static_cast<std::uint8_t>(counter)};
            auto key = p256::private_key::from_secret(labeled_expand_fixed<hash, 32>(suite_id, prk.reveal(), "candidate", info));
            if (key)
                return key;
        }
        return err(errc::invalid_private_key);   // DeriveKeyPairError: 256 refusals, probability 2^-8192
    }

    static constexpr public_key public_of(const scalar& sk) noexcept { return sk.public_key(); }

    // The x-coordinate of d Q; the point is checked to be on the curve again
    static constexpr result<secret_bytes<32>, errc> dh(const scalar& sk, const public_key& pk) noexcept
    {
        return p256::shared_secret(sk, pk);
    }

    static constexpr std::array<std::uint8_t, 65> serialize(const public_key& pk) noexcept { return pk.uncompressed(); }

    // The uncompressed form only; coordinates below p and on the curve. Variable time; public data only
    static constexpr result<public_key, errc> deserialize(std::span<const std::uint8_t> bytes) noexcept
    {
        if (bytes.size() != n_pk)
            return err(errc::invalid_length);
        if (bytes[0] != 0x04)
            return err(errc::invalid_public_key);
        return p256::public_key::parse(bytes);
    }

    static constexpr secret_bytes<32> serialize_scalar(const scalar& sk) noexcept { return secret_bytes<32>(sk.reveal()); }

    static constexpr result<scalar, errc> deserialize_scalar(std::span<const std::uint8_t, 32> bytes) noexcept
    {
        return p256::private_key::from_bytes(bytes);
    }

    static constexpr scalar clone(const scalar& sk) noexcept { return sk.clone(); }
};

} // namespace detail
/// \endcond

/// \brief DHKEM(Group, HKDF-SHA256) of RFC 9180, section 4.1: a KEM from a Diffie-Hellman group. Models
/// `authenticated_kem_like`. Use it through `dhkem_x25519_hkdf_sha256` and `dhkem_p256_hkdf_sha256`.
/// \ingroup hpke
/// \tparam Group The group (internal): X25519 or P-256.
///
/// \overview
/// See the file description. Every member is static.
///
/// \contracts
/// Constant time in private keys, seeds and shared secrets; public keys and `enc` are public data, read in variable
/// time. `constexpr`, `noexcept`, no allocation.
template <class Group>
struct dhkem {
    /// \brief The KEM's identifier: 0x0020 (X25519) or 0x0010 (P-256).
    static constexpr std::uint16_t kem_id = Group::kem_id;
    /// \brief Nsecret: bytes of shared secret.
    static constexpr std::size_t n_secret = 32;
    /// \brief Nenc: bytes of encapsulation (a serialised ephemeral public key).
    static constexpr std::size_t n_enc = Group::n_pk;
    /// \brief Npk: bytes of a serialised public key.
    static constexpr std::size_t n_pk = Group::n_pk;
    /// \brief Nsk: bytes of a serialised private key.
    static constexpr std::size_t n_sk = Group::n_sk;
    /// \brief Bytes of randomness one `encap` uses: the ephemeral key's `ikmE`.
    static constexpr std::size_t n_seed = Group::n_sk;

    /// \brief A public key, validated: `x25519::public_key` or `p256::public_key`.
    using public_key = typename Group::public_key;

    /// \brief What `encap` and `auth_encap` return.
    using encapsulation_type = encapsulation<n_secret, n_enc>;

    /// \brief A private key with its public key. Secret: wiped when it goes, copied only by `clone`.
    class private_key {
    public:
        /// \brief The public key, computed once when the private key was made.
        /// \return It.
        [[nodiscard]] constexpr const typename Group::public_key& public_part() const noexcept { return pk_; }

        /// \brief A copy, made on purpose.
        /// \return The same key.
        [[nodiscard]] constexpr private_key clone() const noexcept { return private_key(Group::clone(sk_), pk_); }

    private:
        friend struct dhkem;
        constexpr private_key(typename Group::scalar&& sk, const typename Group::public_key& pk) noexcept : sk_(std::move(sk)), pk_(pk) {}

        typename Group::scalar sk_;
        typename Group::public_key pk_;
    };

    /// \brief DeriveKeyPair (RFC 9180, section 7.1.3): a key pair from secret input. Constant time in `ikm`, but for
    /// P-256's refused candidates (see the file description).
    /// \param ikm At least `n_sk` bytes with `n_sk` bytes of entropy (secret).
    /// \return The private key, or `errc::invalid_length` for fewer than `n_sk` bytes, or (P-256, never in practice)
    /// `errc::invalid_private_key`.
    [[nodiscard]] static constexpr result<private_key, errc> derive_key_pair(std::span<const std::uint8_t> ikm) noexcept
    {
        if (ikm.size() < n_sk)
            return err(errc::invalid_length);
        const auto suite = detail::kem_suite_id(kem_id);
        auto sk = Group::derive(suite, ikm);
        if (!sk)
            return err(sk.unwrap_err());
        return ok(with_public(std::move(*sk)));
    }

    /// \brief The public key of a private key.
    /// \param sk The private key.
    /// \return Its public key.
    [[nodiscard]] static constexpr public_key public_key_of(const private_key& sk) noexcept { return sk.public_part(); }

    /// \brief SerializePublicKey: the u-coordinate (X25519) or the uncompressed point (P-256).
    /// \param pk The public key.
    /// \return `n_pk` bytes.
    [[nodiscard]] static constexpr std::array<std::uint8_t, n_pk> serialize_public_key(const public_key& pk) noexcept
    {
        return Group::serialize(pk);
    }

    /// \brief DeserializePublicKey, with the RFC's validation. Variable time; public data only.
    /// \param bytes `n_pk` bytes.
    /// \return The public key, or `errc::invalid_length` / `errc::invalid_public_key`.
    [[nodiscard]] static constexpr result<public_key, errc> deserialize_public_key(std::span<const std::uint8_t> bytes) noexcept
    {
        return Group::deserialize(bytes);
    }

    /// \brief SerializePrivateKey: the clamped scalar (X25519) or the 32 big-endian bytes (P-256).
    /// \param sk The private key.
    /// \return `n_sk` bytes (secret).
    [[nodiscard]] static constexpr secret_bytes<n_sk> serialize_private_key(const private_key& sk) noexcept
    {
        return Group::serialize_scalar(sk.sk_);
    }

    /// \brief DeserializePrivateKey. Constant time, but for the key's validity (P-256).
    /// \param bytes `n_sk` bytes (secret).
    /// \return The private key, or `errc::invalid_length`, or (P-256) `errc::invalid_private_key` for 0 or n and above.
    [[nodiscard]] static constexpr result<private_key, errc> deserialize_private_key(std::span<const std::uint8_t> bytes) noexcept
    {
        if (bytes.size() != n_sk)
            return err(errc::invalid_length);
        auto sk = Group::deserialize_scalar(bytes.template first<n_sk>());
        if (!sk)
            return err(sk.unwrap_err());
        return ok(with_public(std::move(*sk)));
    }

    /// \brief Encap: a shared secret for the holder of `pk_r`'s private key, and its encapsulation.
    /// \param pk_r The recipient's public key.
    /// \param seed `n_seed` random bytes, used once (secret): the ephemeral key is `derive_key_pair(seed)`.
    /// \return The secret and `enc`, or `errc::small_order` / `errc::invalid_public_key` for a key that gives no secret.
    [[nodiscard]] static constexpr result<encapsulation_type, errc> encap(const public_key& pk_r,
                                                                          std::span<const std::uint8_t, n_seed> seed) noexcept
    {
        return encap_with(pk_r, nullptr, seed);
    }

    /// \brief Decap: the shared secret of an encapsulation.
    /// \param enc The encapsulation (public; validated as a public key).
    /// \param sk_r The recipient's private key.
    /// \return The secret, or `errc::invalid_public_key` / `errc::small_order`.
    [[nodiscard]] static constexpr result<secret_bytes<n_secret>, errc> decap(std::span<const std::uint8_t, n_enc> enc,
                                                                              const private_key& sk_r) noexcept
    {
        return decap_with(enc, sk_r, nullptr);
    }

    /// \brief AuthEncap: as `encap`, with the sender's private key bound in, so that `auth_decap` succeeds only with
    /// the sender's public key.
    /// \param pk_r The recipient's public key.
    /// \param sk_s The sender's private key.
    /// \param seed `n_seed` random bytes, used once (secret).
    /// \return The secret and `enc`, or `errc::small_order` / `errc::invalid_public_key`.
    [[nodiscard]] static constexpr result<encapsulation_type, errc> auth_encap(const public_key& pk_r, const private_key& sk_s,
                                                                               std::span<const std::uint8_t, n_seed> seed) noexcept
    {
        return encap_with(pk_r, &sk_s, seed);
    }

    /// \brief AuthDecap: the shared secret of an encapsulation made by `auth_encap` with `pk_s`'s private key. With
    /// another sender's key the secret is a different one, and HPKE's first `open` then fails.
    /// \param enc The encapsulation (public; validated as a public key).
    /// \param sk_r The recipient's private key.
    /// \param pk_s The sender's public key.
    /// \return The secret, or `errc::invalid_public_key` / `errc::small_order`.
    [[nodiscard]] static constexpr result<secret_bytes<n_secret>, errc> auth_decap(std::span<const std::uint8_t, n_enc> enc,
                                                                                   const private_key& sk_r, const public_key& pk_s) noexcept
    {
        return decap_with(enc, sk_r, &pk_s);
    }

private:
    static constexpr private_key with_public(typename Group::scalar&& sk) noexcept
    {
        const public_key pk = Group::public_of(sk);
        return private_key(std::move(sk), pk);
    }

    // ExtractAndExpand over one Diffie-Hellman result or two, and the context enc || pkRm [|| pkSm]
    static constexpr secret_bytes<n_secret> extract_and_expand(const secret_bytes<Group::n_dh>& dh, const secret_bytes<Group::n_dh>* dh_sender,
                                                               std::span<const std::uint8_t> kem_context) noexcept
    {
        const auto suite = detail::kem_suite_id(kem_id);
        const auto prk = dh_sender != nullptr
                             ? detail::labeled_extract<typename Group::hash>(suite, {}, "eae_prk", dh.reveal(), dh_sender->reveal())
                             : detail::labeled_extract<typename Group::hash>(suite, {}, "eae_prk", dh.reveal());
        return detail::labeled_expand_fixed<typename Group::hash, n_secret>(suite, prk.reveal(), "shared_secret", kem_context);
    }

    // enc || pkRm [|| pkSm]; the number of bytes used is returned
    static constexpr std::size_t kem_context(std::array<std::uint8_t, 3 * n_pk>& out, std::span<const std::uint8_t, n_pk> enc,
                                             const public_key& pk_r, const public_key* pk_s) noexcept
    {
        const auto r = Group::serialize(pk_r);
        for (std::size_t i = 0; i < n_pk; ++i) {
            out[i] = enc[i];
            out[n_pk + i] = r[i];
        }
        if (pk_s == nullptr)
            return 2 * n_pk;
        const auto s = Group::serialize(*pk_s);
        for (std::size_t i = 0; i < n_pk; ++i)
            out[2 * n_pk + i] = s[i];
        return 3 * n_pk;
    }

    static constexpr result<encapsulation_type, errc> encap_with(const public_key& pk_r, const private_key* sk_s,
                                                                 std::span<const std::uint8_t, n_seed> seed) noexcept
    {
        static_assert(3 * n_pk <= detail::max_expand_info);
        const auto ephemeral = derive_key_pair(seed);
        if (!ephemeral)
            return err(ephemeral.unwrap_err());
        const auto dh = Group::dh(ephemeral->sk_, pk_r);
        if (!dh)
            return err(dh.unwrap_err());
        const std::array<std::uint8_t, n_enc> enc = Group::serialize(ephemeral->pk_);
        std::array<std::uint8_t, 3 * n_pk> context{};
        if (sk_s == nullptr) {
            const std::size_t n = kem_context(context, enc, pk_r, nullptr);
            return ok(encapsulation_type{extract_and_expand(*dh, nullptr, std::span<const std::uint8_t>(context.data(), n)), enc});
        }
        const auto dh_sender = Group::dh(sk_s->sk_, pk_r);
        if (!dh_sender)
            return err(dh_sender.unwrap_err());
        const std::size_t n = kem_context(context, enc, pk_r, &sk_s->pk_);
        return ok(encapsulation_type{extract_and_expand(*dh, &*dh_sender, std::span<const std::uint8_t>(context.data(), n)), enc});
    }

    static constexpr result<secret_bytes<n_secret>, errc> decap_with(std::span<const std::uint8_t, n_enc> enc, const private_key& sk_r,
                                                                     const public_key* pk_s) noexcept
    {
        const auto pk_e = Group::deserialize(enc);
        if (!pk_e)
            return err(pk_e.unwrap_err());
        const auto dh = Group::dh(sk_r.sk_, *pk_e);
        if (!dh)
            return err(dh.unwrap_err());
        std::array<std::uint8_t, 3 * n_pk> context{};
        const std::size_t n = kem_context(context, enc, sk_r.pk_, pk_s);
        if (pk_s == nullptr)
            return ok(extract_and_expand(*dh, nullptr, std::span<const std::uint8_t>(context.data(), n)));
        const auto dh_sender = Group::dh(sk_r.sk_, *pk_s);
        if (!dh_sender)
            return err(dh_sender.unwrap_err());
        return ok(extract_and_expand(*dh, &*dh_sender, std::span<const std::uint8_t>(context.data(), n)));
    }
};

/// \brief DHKEM(X25519, HKDF-SHA256), `kem_id` 0x0020. Keys and encapsulations are 32 bytes.
/// \ingroup hpke
using dhkem_x25519_hkdf_sha256 = dhkem<detail::x25519_group>;

/// \brief DHKEM(P-256, HKDF-SHA256), `kem_id` 0x0010. Public keys and encapsulations are 65 bytes (0x04 x y), private
/// keys 32.
/// \ingroup hpke
using dhkem_p256_hkdf_sha256 = dhkem<detail::p256_group>;

/// \brief X-Wing as HPKE's KEM (draft-connolly-cfrg-xwing-kem, section 5.6), `kem_id` 0x647a: the hybrid of X25519 and
/// ML-KEM-768 (`kem/xwing.hpp`), so a message sealed with it stays secret unless both are broken.
/// \ingroup hpke
///
/// A 1,216-byte public key, a 1,120-byte encapsulation, a 32-byte private key (X-Wing's seed) and 64 bytes of
/// randomness for one encapsulation. X-Wing does not authenticate a sender: this type models `kem_like` and not
/// `authenticated_kem_like`, so a suite over it has the Base and PSK modes only. Constant time in the private key,
/// the keying material and the encapsulation's seed; public keys and encapsulations are public.
///
/// The identifier is the one the draft requests; it is not yet assigned by IANA, and the draft may still change.
struct xwing_kem {
    static constexpr std::uint16_t kem_id = xwing::hpke_kem_id;                    ///< 0x647a.
    static constexpr std::size_t n_secret = xwing::shared_secret_size;             ///< 32.
    static constexpr std::size_t n_enc = xwing::ciphertext_size;                   ///< 1120.
    static constexpr std::size_t n_pk = xwing::encapsulation_key_size;             ///< 1216.
    static constexpr std::size_t n_sk = xwing::decapsulation_key_size;             ///< 32.
    static constexpr std::size_t n_seed = xwing::encapsulation_seed_size;          ///< 64.
    using public_key = xwing::encapsulation_key;                                   ///< X-Wing's encapsulation key.
    using private_key = xwing::expanded_decapsulation_key;                         ///< The seed, expanded once; wiped.
    using encapsulation_type = encapsulation<n_secret, n_enc>;                     ///< What `encap` returns.

    /// \brief DeriveKeyPair: the key of SHAKE256(ikm, 32 bytes). Constant time.
    /// \param ikm The input keying material, at least 32 bytes: secret.
    /// \return The private key, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<private_key, errc> derive_key_pair(std::span<const std::uint8_t> ikm) noexcept
    {
        if (ikm.size() < n_sk)
            return err(errc::invalid_length);
        const auto pair = xwing::hpke_derive_key_pair(ikm);
        return ok(private_key::expand(pair.dk));
    }

    /// \brief The public key of a private key.
    /// \param sk The private key.
    /// \return Its public key.
    [[nodiscard]] static constexpr public_key public_key_of(const private_key& sk) noexcept { return sk.public_key(); }

    /// \brief SerializePublicKey: the 1,216 bytes.
    /// \param pk The public key.
    /// \return Its bytes.
    [[nodiscard]] static constexpr std::array<std::uint8_t, n_pk> serialize_public_key(const public_key& pk) noexcept { return pk.bytes(); }

    /// \brief DeserializePublicKey, with ML-KEM's modulus check. Variable time; public data only.
    /// \param bytes 1,216 bytes.
    /// \return The key, `errc::invalid_length` or `errc::invalid_public_key`.
    [[nodiscard]] static constexpr result<public_key, errc> deserialize_public_key(std::span<const std::uint8_t> bytes) noexcept
    {
        return public_key::from_bytes(bytes);
    }

    /// \brief SerializePrivateKey: the 32-byte seed.
    /// \param sk The private key.
    /// \return The seed: secret.
    [[nodiscard]] static constexpr secret_bytes<n_sk> serialize_private_key(const private_key& sk) noexcept
    {
        return secret_bytes<n_sk>(sk.seed().reveal());
    }

    /// \brief DeserializePrivateKey: the key of a 32-byte seed. Constant time.
    /// \param bytes 32 bytes: secret.
    /// \return The private key, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<private_key, errc> deserialize_private_key(std::span<const std::uint8_t> bytes) noexcept
    {
        const auto seed = xwing::decapsulation_key::from_bytes(bytes);
        if (!seed)
            return err(seed.unwrap_err());
        return ok(private_key::expand(*seed));
    }

    /// \brief Encap, from 64 bytes of randomness. Constant time in the seed.
    /// \param pk_r The recipient's public key.
    /// \param seed 64 uniformly random bytes, used once: secret.
    /// \return The shared secret and the encapsulation.
    [[nodiscard]] static constexpr result<encapsulation_type, errc> encap(const public_key& pk_r,
                                                                         std::span<const std::uint8_t, n_seed> seed) noexcept
    {
        auto made = xwing::encapsulate_derand(pk_r, seed);
        return ok(encapsulation_type{std::move(made.shared_secret), made.ct});
    }

    /// \brief Decap. Constant time in the private key; a wrong encapsulation gives an unrelated secret, not an error.
    /// \param enc The encapsulation.
    /// \param sk_r The recipient's private key.
    /// \return The shared secret.
    [[nodiscard]] static constexpr result<secret_bytes<n_secret>, errc> decap(std::span<const std::uint8_t, n_enc> enc,
                                                                             const private_key& sk_r) noexcept
    {
        xwing::ciphertext c{};
        for (std::size_t i = 0; i < n_enc; ++i)
            c[i] = enc[i];
        return ok(xwing::decapsulate(sk_r, c));
    }
};

} // namespace snicholls::crypto::hpke

#endif /* snicholls_crypto_hpke_kem_hpp */
