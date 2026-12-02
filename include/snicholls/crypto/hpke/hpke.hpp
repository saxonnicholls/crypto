//
//  hpke.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief HPKE, Hybrid Public Key Encryption (RFC 9180): encryption to a public key, in the Base, PSK, Auth and
/// AuthPSK modes, over any KEM that models `kem_like`.
/// \ingroup hpke
///
/// \overview
/// The sender needs only the recipient's public key. A KEM (`hpke/kem.hpp`) gives both sides a shared secret and the
/// sender an encapsulation `enc` to send; the key schedule turns that secret, the application's `info` and, in some
/// modes, a pre-shared key into an AEAD key, a base nonce and an exporter secret; and the two contexts then seal and
/// open any number of messages in order, and export further secrets. A ciphersuite is three types:
///
/// | | Types | Identifier |
/// |---|---|---|
/// | KEM | `dhkem_x25519_hkdf_sha256`, `dhkem_p256_hkdf_sha256`, or any `kem_like` | 0x0020, 0x0010 |
/// | KDF | `hkdf_sha256`, `hkdf_sha512` | 0x0001, 0x0003 |
/// | AEAD | `aes128_gcm`, `aes256_gcm`, `chacha20_poly1305`, `export_only` | 0x0001, 0x0002, 0x0003, 0xFFFF |
///
/// and `suite<Kem, Kdf, Aead>` has the functions, all static. For each mode, with `s` the suite:
///
/// | Mode | Sender | Recipient | What the recipient knows of the sender |
/// |---|---|---|---|
/// | Base (0) | `s::setup_base_s(pk_r, info, random)` | `s::setup_base_r(enc, sk_r, info)` | Nothing. |
/// | PSK (1) | `s::setup_psk_s(pk_r, info, psk, psk_id, random)` | `s::setup_psk_r(enc, sk_r, info, psk, psk_id)` | It held the pre-shared key. |
/// | Auth (2) | `s::setup_auth_s(pk_r, info, sk_s, random)` | `s::setup_auth_r(enc, sk_r, info, pk_s)` | It held `pk_s`'s private key. |
/// | AuthPSK (3) | `s::setup_auth_psk_s(pk_r, info, psk, psk_id, sk_s, random)` | `s::setup_auth_psk_r(enc, sk_r, info, psk, psk_id, pk_s)` | Both. |
///
/// The sender's functions return `enc` and a `sender_context` (`seal`, `export_secret`); the recipient's return a
/// `recipient_context` (`open`, `export_secret`). `random` is a snicholls-core `random_source_like`, from which
/// `Kem::n_seed` bytes are drawn; each function also has a form that takes those bytes instead (the RFC's `ikmE`),
/// which is deterministic: for test vectors, and for callers that keep their own randomness. The Auth modes exist
/// only where the KEM models `authenticated_kem_like` (a DHKEM does, X-Wing does not).
///
/// A ciphertext is the AEAD's ciphertext and then its 16-byte tag: `plaintext.size() + 16` bytes. The single-shot
/// forms set up and seal or open one message: `s::seal_base(pk_r, info, aad, plaintext, ciphertext, random)` returns
/// `enc`, `s::open_base(enc, sk_r, info, aad, ciphertext, plaintext)` opens, and the same for `psk`, `auth` and
/// `auth_psk`.
///
/// RFC 9180's rules, as implemented:
///
/// - **VerifyPSKInputs.** A PSK mode needs a `psk` and a `psk_id`, both not empty: one without the other, or neither,
///   is `errc::invalid_psk`. So is a `psk` shorter than 32 bytes: the RFC requires 32 bytes of entropy, and fewer
///   bytes cannot hold them. Base and Auth take no PSK at all.
/// - **The sequence number** starts at 0 and goes up by one for each message sealed or opened; the nonce is the base
///   nonce XOR the number. It is kept in 64 bits: after message 2^64 - 2 the context refuses
///   (`errc::message_limit_reached`, the RFC's MessageLimitReachedError), long before the RFC's own limit of
///   2^96 - 1. A failed `open` does not advance it.
/// - **Export-only.** With `export_only` a context has no `seal` or `open` (they do not compile), only
///   `export_secret`.
/// - **Input validation** is the KEM's: see `hpke/kem.hpp`.
/// - **Lengths.** `info`, `psk`, `psk_id`, `aad` and the plaintext are of any length. An exporter context is at most
///   1,024 bytes (`max_exporter_context`), and an export at most 255 times the hash's length (8,160 bytes for
///   HKDF-SHA256, 16,320 for HKDF-SHA512): `errc::invalid_length` beyond either. The RFC recommends 64 bytes for an
///   exporter context, for interoperability with implementations that, like this one, do not allocate.
///
/// How it relates to JOSE's ECDH-ES (`jose/ecdh_es.hpp`): both are an ephemeral Diffie-Hellman with the recipient's
/// static key on X25519 or P-256, followed by a KDF. ECDH-ES stops there: it derives one key with the Concat KDF from
/// the shared secret and the header's `alg` or `enc`, `apu` and `apv`, the caller makes the ephemeral key and does the
/// encryption (`aead/aes256_gcm.hpp`, `aead/aes_key_wrap.hpp`), and neither public key is in the derivation. HPKE
/// binds `enc` and the recipient's key into the shared secret, hashes the suite's identifiers into every step, adds
/// the PSK and Auth modes, numbers its messages and exports secrets. The two give different keys from the same key
/// pairs and do not interoperate; a JWE that says `"alg": "ECDH-ES"` is opened with `jose::ecdh_es_*`, and HPKE in
/// JOSE is its own set of algorithms (the `HPKE-0` to `HPKE-6` of the JOSE working group's draft), which are this
/// header's suites.
///
/// \relations
/// - `hpke/kem.hpp`: `kem_like`, `authenticated_kem_like`, the two DHKEMs.
/// - `aead/aes128_gcm.hpp`, `aead/aes256_gcm.hpp`, `aead/chacha20_poly1305.hpp`: the AEADs; core's `hash/kdf.hpp`:
///   HKDF; core's `concepts/random_source.hpp`: `random_source_like`.
/// - `jose/ecdh_es.hpp`: see above.
/// - Group: \ref hpke.
///
/// \impls
/// One, generic in the three types. The key schedule is section 5.1's; the labelled HKDF functions are
/// `hpke/kem.hpp`'s (HMAC and `hkdf_expand` are core's).
///
/// \contracts
/// - Constant time in private keys, encapsulation seeds, the pre-shared key, the shared secret, the key, the base
///   nonce, the exporter secret, exported secrets and plaintexts. `open` is constant time up to its result: a
///   ciphertext that does not authenticate is refused after the whole tag is compared, the plaintext span is zeroed,
///   and the error says nothing more. Public and read in variable time: public keys, `enc`, `info`, `psk_id`,
///   `aad`, exporter contexts, the sequence number, every length.
/// - The shared secret, the key schedule's secret, the key, the base nonce and the exporter secret are in
///   `secret_bytes`, the per-message nonce is wiped, and a context is move-only and wipes itself. An exported secret
///   is written to the caller's span, or returned in `secret_bytes`.
/// - A context is one party's, used from one thread at a time; `seal` and `open` change the sequence number.
/// - `constexpr`, `noexcept`, no allocation. A context is `Nk + Nn + Nh + 24` bytes or so; a setup's largest object
///   on the stack is the labelled-info buffer of about 1.1 kB.
///
/// \errors
/// - Setup: the KEM's errors (`errc::invalid_public_key`, `errc::small_order`, `errc::invalid_private_key`,
///   `errc::invalid_length`), `errc::invalid_psk`, and `errc::random_failed` from the forms that draw randomness.
/// - `seal`: `errc::invalid_length` (the ciphertext span is not the plaintext's length plus 16, or the message is
///   longer than the AEAD allows), `errc::message_limit_reached`.
/// - `open`: `errc::authentication_failed` (the RFC's OpenError: the ciphertext, the `aad`, the sequence or any
///   input to the setup differs), `errc::invalid_length`, `errc::message_limit_reached`.
/// - `export_secret`: `errc::invalid_length`.
///
/// \examples
/// \snippet hpke/hpke_demo.cpp hpke
///
/// \perf
/// A setup is the KEM's `encap` or `decap` and about ten HMACs; a message is one AEAD call. See BENCHMARKS.md,
/// `benchmarks/hpke/hpke_benchmark.cpp`.
///
/// \testing
/// `tests/hpke/hpke_test.cpp`: all 64 of RFC 9180's test vectors whose suite is here (both DHKEMs, both KDFs, the four
/// AEADs, the four modes; `tests/fixtures/rfc9180_hpke.txt`): the key schedule's key, base nonce and exporter secret,
/// six encryptions each in both directions (sequences 0, 1, 2, 4, 255, 256) with their nonces, and every export; one
/// vector at compile time; the wrong key, a modified `enc`, ciphertext, `aad`, `info`, PSK and PSK id, a wrong
/// sender's key, VerifyPSKInputs, the message limit, out-of-order messages, lengths, a failing random source. The
/// secret paths are in the Valgrind check (`tests/ct/secret_marking.cpp`). `demos/hpke/hpke_demo.cpp`.
///
/// \deps
/// `<array>`, `<concepts>`, `<cstdint>`, `<span>`; core's `result.hpp`, `hash/kdf.hpp` and
/// `concepts/random_source.hpp`.
///
/// \gotchas
/// - HPKE does not say who the sender is in Base mode, and in Auth mode the recipient can forge messages from the
///   sender to itself (RFC 9180, section 9.1.1). It is not forward secret for the recipient: whoever later learns
///   `sk_r` reads every message sent to it.
/// - Messages must be opened in the order they were sealed, each exactly once: the nonce is the sequence number. A
///   transport that loses or reorders messages needs a context per message, or its own numbering over exported keys.
/// - `info`, `psk_id` and the mode are not sent by HPKE: both sides must already agree on them, as on the suite.
/// - A deterministic form's seed is used for one setup and never again: the same seed, key and inputs give the same
///   key and nonce, and two messages under those lose their confidentiality.
/// - Lengths are not hidden: a ciphertext is 16 bytes longer than its plaintext. Pad if the length matters.
///
/// \status
/// Experimental (0.8).

#ifndef snicholls_crypto_hpke_hpke_hpp
#define snicholls_crypto_hpke_hpke_hpp

#include <snicholls/core/concepts/random_source.hpp>
#include <snicholls/core/result.hpp>
#include <snicholls/crypto/aead/aes128_gcm.hpp>
#include <snicholls/crypto/aead/aes256_gcm.hpp>
#include <snicholls/crypto/aead/chacha20_poly1305.hpp>
#include <snicholls/crypto/constant_time.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/hpke/kem.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace snicholls::crypto::hpke {

/// \brief HKDF-SHA256 as HPKE's KDF, `kdf_id` 0x0001.
/// \ingroup hpke
struct hkdf_sha256 {
    /// \brief The KDF's identifier.
    static constexpr std::uint16_t kdf_id = 0x0001;
    /// \brief Nh: the hash's length in bytes.
    static constexpr std::size_t n_h = 32;
    /// \cond
    using hash = crypto::detail::sha256;
    /// \endcond
};

/// \brief HKDF-SHA512 as HPKE's KDF, `kdf_id` 0x0003.
/// \ingroup hpke
struct hkdf_sha512 {
    /// \brief The KDF's identifier.
    static constexpr std::uint16_t kdf_id = 0x0003;
    /// \brief Nh: the hash's length in bytes.
    static constexpr std::size_t n_h = 64;
    /// \cond
    using hash = crypto::detail::sha512;
    /// \endcond
};

/// \brief One of HPKE's KDFs: `hkdf_sha256` or `hkdf_sha512`. The hash is core's; a KDF is added in this header.
/// \ingroup hpke
/// \tparam D The KDF.
template <class D>
concept kdf_like = requires {
    typename D::hash;
    requires std::same_as<std::remove_cv_t<decltype(D::kdf_id)>, std::uint16_t>;
    requires std::same_as<std::remove_cv_t<decltype(D::n_h)>, std::size_t>;
    requires D::n_h == D::hash::digest_size;
};

/// \brief AES-128-GCM as HPKE's AEAD, `aead_id` 0x0001.
/// \ingroup hpke
struct aes128_gcm {
    /// \brief The AEAD's identifier.
    static constexpr std::uint16_t aead_id = 0x0001;
    /// \brief Nk: the key's length in bytes.
    static constexpr std::size_t n_k = 16;
    /// \brief Nn: the nonce's length in bytes.
    static constexpr std::size_t n_n = 12;
    /// \brief Nt: the tag's length in bytes.
    static constexpr std::size_t n_t = 16;

    /// \brief `aead::aes128_gcm_seal`.
    /// \param key The key.
    /// \param nonce The nonce.
    /// \param aad The associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext goes, as long as the message.
    /// \return The tag, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<aead::tag, errc> seal(std::span<const std::uint8_t, n_k> key, std::span<const std::uint8_t, n_n> nonce,
                                                                std::span<const std::uint8_t> aad, std::span<const std::uint8_t> plaintext,
                                                                std::span<std::uint8_t> ciphertext) noexcept
    {
        return aead::aes128_gcm_seal(key, nonce, aad, plaintext, ciphertext);
    }

    /// \brief `aead::aes128_gcm_open`.
    /// \param key The key.
    /// \param nonce The nonce.
    /// \param aad The associated data.
    /// \param ciphertext The ciphertext.
    /// \param tag The tag.
    /// \param plaintext Where the message goes, as long as the ciphertext.
    /// \return Success, `errc::authentication_failed` or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<void, errc> open(std::span<const std::uint8_t, n_k> key, std::span<const std::uint8_t, n_n> nonce,
                                                           std::span<const std::uint8_t> aad, std::span<const std::uint8_t> ciphertext,
                                                           std::span<const std::uint8_t, n_t> tag, std::span<std::uint8_t> plaintext) noexcept
    {
        return aead::aes128_gcm_open(key, nonce, aad, ciphertext, tag, plaintext);
    }
};

/// \brief AES-256-GCM as HPKE's AEAD, `aead_id` 0x0002.
/// \ingroup hpke
struct aes256_gcm {
    /// \brief The AEAD's identifier.
    static constexpr std::uint16_t aead_id = 0x0002;
    /// \brief Nk: the key's length in bytes.
    static constexpr std::size_t n_k = 32;
    /// \brief Nn: the nonce's length in bytes.
    static constexpr std::size_t n_n = 12;
    /// \brief Nt: the tag's length in bytes.
    static constexpr std::size_t n_t = 16;

    /// \brief `aead::aes256_gcm_seal`.
    /// \param key The key.
    /// \param nonce The nonce.
    /// \param aad The associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext goes, as long as the message.
    /// \return The tag, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<aead::tag, errc> seal(std::span<const std::uint8_t, n_k> key, std::span<const std::uint8_t, n_n> nonce,
                                                                std::span<const std::uint8_t> aad, std::span<const std::uint8_t> plaintext,
                                                                std::span<std::uint8_t> ciphertext) noexcept
    {
        return aead::aes256_gcm_seal(key, nonce, aad, plaintext, ciphertext);
    }

    /// \brief `aead::aes256_gcm_open`.
    /// \param key The key.
    /// \param nonce The nonce.
    /// \param aad The associated data.
    /// \param ciphertext The ciphertext.
    /// \param tag The tag.
    /// \param plaintext Where the message goes, as long as the ciphertext.
    /// \return Success, `errc::authentication_failed` or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<void, errc> open(std::span<const std::uint8_t, n_k> key, std::span<const std::uint8_t, n_n> nonce,
                                                           std::span<const std::uint8_t> aad, std::span<const std::uint8_t> ciphertext,
                                                           std::span<const std::uint8_t, n_t> tag, std::span<std::uint8_t> plaintext) noexcept
    {
        return aead::aes256_gcm_open(key, nonce, aad, ciphertext, tag, plaintext);
    }
};

/// \brief ChaCha20Poly1305 (RFC 8439) as HPKE's AEAD, `aead_id` 0x0003.
/// \ingroup hpke
struct chacha20_poly1305 {
    /// \brief The AEAD's identifier.
    static constexpr std::uint16_t aead_id = 0x0003;
    /// \brief Nk: the key's length in bytes.
    static constexpr std::size_t n_k = 32;
    /// \brief Nn: the nonce's length in bytes.
    static constexpr std::size_t n_n = 12;
    /// \brief Nt: the tag's length in bytes.
    static constexpr std::size_t n_t = 16;

    /// \brief `aead::chacha20_poly1305_seal`.
    /// \param key The key.
    /// \param nonce The nonce.
    /// \param aad The associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext goes, as long as the message.
    /// \return The tag, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<aead::tag, errc> seal(std::span<const std::uint8_t, n_k> key, std::span<const std::uint8_t, n_n> nonce,
                                                                std::span<const std::uint8_t> aad, std::span<const std::uint8_t> plaintext,
                                                                std::span<std::uint8_t> ciphertext) noexcept
    {
        return aead::chacha20_poly1305_seal(key, nonce, aad, plaintext, ciphertext);
    }

    /// \brief `aead::chacha20_poly1305_open`.
    /// \param key The key.
    /// \param nonce The nonce.
    /// \param aad The associated data.
    /// \param ciphertext The ciphertext.
    /// \param tag The tag.
    /// \param plaintext Where the message goes, as long as the ciphertext.
    /// \return Success, `errc::authentication_failed` or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<void, errc> open(std::span<const std::uint8_t, n_k> key, std::span<const std::uint8_t, n_n> nonce,
                                                           std::span<const std::uint8_t> aad, std::span<const std::uint8_t> ciphertext,
                                                           std::span<const std::uint8_t, n_t> tag, std::span<std::uint8_t> plaintext) noexcept
    {
        return aead::chacha20_poly1305_open(key, nonce, aad, ciphertext, tag, plaintext);
    }
};

/// \brief The export-only AEAD, `aead_id` 0xFFFF: a context that only exports secrets. It has no key and no nonce.
/// \ingroup hpke
struct export_only {
    /// \brief The AEAD's identifier.
    static constexpr std::uint16_t aead_id = 0xFFFF;
    /// \brief No key.
    static constexpr std::size_t n_k = 0;
    /// \brief No nonce.
    static constexpr std::size_t n_n = 0;
    /// \brief No tag.
    static constexpr std::size_t n_t = 0;
};

/// \brief One of HPKE's AEADs, `export_only` among them: an identifier and the sizes Nk, Nn and Nt.
/// \ingroup hpke
/// \tparam A The AEAD.
template <class A>
concept aead_like = requires {
    requires std::same_as<std::remove_cv_t<decltype(A::aead_id)>, std::uint16_t>;
    requires std::same_as<std::remove_cv_t<decltype(A::n_k)>, std::size_t>;
    requires std::same_as<std::remove_cv_t<decltype(A::n_n)>, std::size_t>;
    requires std::same_as<std::remove_cv_t<decltype(A::n_t)>, std::size_t>;
    requires A::n_n == 0 || A::n_n >= 8;
};

/// \brief An AEAD that encrypts: every `aead_like` but `export_only`. A context's `seal` and `open` need it.
/// \ingroup hpke
/// \tparam A The AEAD.
template <class A>
concept sealing_aead_like =
    aead_like<A> && A::n_k >= 1 && A::n_n >= 8 && A::n_t >= 1 &&
    requires(std::span<const std::uint8_t, A::n_k> key, std::span<const std::uint8_t, A::n_n> nonce, std::span<const std::uint8_t> in,
             std::span<const std::uint8_t, A::n_t> tag, std::span<std::uint8_t> out) {
        { A::seal(key, nonce, in, in, out) } noexcept -> std::same_as<result<std::array<std::uint8_t, A::n_t>, errc>>;
        { A::open(key, nonce, in, in, tag, out) } noexcept -> std::same_as<result<void, errc>>;
    };

/// \brief The longest exporter context `export_secret` takes, in bytes.
/// \ingroup hpke
inline constexpr std::size_t max_exporter_context = 1024;
static_assert(max_exporter_context == detail::max_expand_info);

/// \brief The last sequence number a context uses: after it, `seal` and `open` return `errc::message_limit_reached`.
/// \ingroup hpke
inline constexpr std::uint64_t max_sequence = 0xFFFF'FFFF'FFFF'FFFEull;

template <kem_like Kem, kdf_like Kdf, aead_like Aead>
struct suite;

/// \cond
namespace detail {

inline constexpr std::uint8_t mode_base = 0x00;
inline constexpr std::uint8_t mode_psk = 0x01;
inline constexpr std::uint8_t mode_auth = 0x02;
inline constexpr std::uint8_t mode_auth_psk = 0x03;

// suite_id of HPKE's own derivations: "HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)
constexpr std::array<std::uint8_t, 10> hpke_suite_id(std::uint16_t kem_id, std::uint16_t kdf_id, std::uint16_t aead_id) noexcept
{
    return {'H', 'P', 'K', 'E', static_cast<std::uint8_t>(kem_id >> 8), static_cast<std::uint8_t>(kem_id), static_cast<std::uint8_t>(kdf_id >> 8),
            static_cast<std::uint8_t>(kdf_id), static_cast<std::uint8_t>(aead_id >> 8), static_cast<std::uint8_t>(aead_id)};
}

// VerifyPSKInputs (section 5.1) for a mode that takes a PSK: both given, and the PSK long enough to hold 32 bytes of
// entropy. The modes without a PSK have no such arguments. The lengths are public
constexpr bool psk_inputs_ok(std::span<const std::uint8_t> psk, std::span<const std::uint8_t> psk_id) noexcept
{
    return psk.size() >= 32 && !psk_id.empty();
}

// What the key schedule gives (section 5.1): the AEAD's key and base nonce (empty for export-only), the exporter secret
template <kdf_like Kdf, aead_like Aead>
struct schedule {
    secret_bytes<Aead::n_k> key;
    secret_bytes<Aead::n_n> base_nonce;
    secret_bytes<Kdf::n_h> exporter_secret;
    std::array<std::uint8_t, 10> suite_id{};
};

// KeySchedule (section 5.1). The psk and its id are empty in the Base and Auth modes
template <kdf_like Kdf, aead_like Aead>
constexpr schedule<Kdf, Aead> key_schedule(std::uint16_t kem_id, std::uint8_t mode, std::span<const std::uint8_t> shared_secret,
                                           std::span<const std::uint8_t> info, std::span<const std::uint8_t> psk,
                                           std::span<const std::uint8_t> psk_id) noexcept
{
    using hash = typename Kdf::hash;
    constexpr std::size_t n_h = Kdf::n_h;
    static_assert(1 + 2 * n_h <= max_expand_info);
    schedule<Kdf, Aead> s;
    s.suite_id = hpke_suite_id(kem_id, Kdf::kdf_id, Aead::aead_id);
    const auto psk_id_hash = labeled_extract<hash>(s.suite_id, {}, "psk_id_hash", psk_id);
    const auto info_hash = labeled_extract<hash>(s.suite_id, {}, "info_hash", info);
    std::array<std::uint8_t, 1 + 2 * n_h> context{};   // public: the mode and two hashes of public values
    context[0] = mode;
    for (std::size_t i = 0; i < n_h; ++i) {
        context[1 + i] = psk_id_hash.reveal()[i];
        context[1 + n_h + i] = info_hash.reveal()[i];
    }
    const auto secret = labeled_extract<hash>(s.suite_id, shared_secret, "secret", psk);
    if constexpr (Aead::n_k != 0) {
        s.key = labeled_expand_fixed<hash, Aead::n_k>(s.suite_id, secret.reveal(), "key", context);
        s.base_nonce = labeled_expand_fixed<hash, Aead::n_n>(s.suite_id, secret.reveal(), "base_nonce", context);
    }
    s.exporter_secret = labeled_expand_fixed<hash, n_h>(s.suite_id, secret.reveal(), "exp", context);
    return s;
}

// A door for this library's tests, which specialise it to place a context at a chosen sequence number: nothing else
// may, since a sender's number must never go back
template <class Tag>
struct context_access;

} // namespace detail
/// \endcond

/// \brief What a sender's and a recipient's context share: the exporter and the sequence number. Not used by itself.
/// \ingroup hpke
/// \tparam Kdf The suite's KDF.
/// \tparam Aead The suite's AEAD.
///
/// \overview
/// See the file description. A context is move-only and wipes its key, base nonce and exporter secret when it goes.
///
/// \contracts
/// Constant time in the secrets it holds. One thread at a time. `constexpr`, `noexcept`, no allocation.
template <kdf_like Kdf, aead_like Aead>
class context {
public:
    /// \brief Context.Export (RFC 9180, section 5.3): a secret of `out.size()` bytes bound to this context and to
    /// `exporter_context`. Both sides get the same bytes; it does not change the context.
    /// \param exporter_context What the secret is for (public), at most `max_exporter_context` bytes.
    /// \param out Where the secret goes: 0 to `255 * Kdf::n_h` bytes.
    /// \return Success, or `errc::invalid_length` with nothing written.
    [[nodiscard]] constexpr result<void, errc> export_secret(std::span<const std::uint8_t> exporter_context,
                                                             std::span<std::uint8_t> out) const noexcept
    {
        if (exporter_context.size() > max_exporter_context ||
            !detail::labeled_expand<typename Kdf::hash>(state_.suite_id, state_.exporter_secret.reveal(), "sec", exporter_context, out))
            return err(errc::invalid_length);
        return ok();
    }

    /// \brief Context.Export to a fixed length, in a wiping buffer.
    /// \tparam L The secret's length in bytes, 1 to `255 * Kdf::n_h`.
    /// \param exporter_context What the secret is for (public), at most `max_exporter_context` bytes.
    /// \return The secret, or `errc::invalid_length`.
    template <std::size_t L>
    [[nodiscard]] constexpr result<secret_bytes<L>, errc> export_secret(std::span<const std::uint8_t> exporter_context) const noexcept
    {
        static_assert(L >= 1 && L <= 255 * Kdf::n_h, "an export is 1 to 255 * Nh bytes");
        secret_bytes<L> out;
        if (const auto r = export_secret(exporter_context, out.reveal_mutable()); !r)
            return err(r.unwrap_err());
        return ok(std::move(out));
    }

    /// \brief The sequence number of the next message. Public.
    /// \return 0 for a new context.
    [[nodiscard]] constexpr std::uint64_t sequence() const noexcept { return sequence_; }

protected:
    /// \cond
    constexpr explicit context(detail::schedule<Kdf, Aead>&& state) noexcept : state_(std::move(state)) {}

    // ComputeNonce (section 5.2): the base nonce XOR the sequence number, big-endian in the nonce's last eight bytes
    constexpr std::array<std::uint8_t, Aead::n_n> nonce() const noexcept
    {
        std::array<std::uint8_t, Aead::n_n> n{};
        const auto base = state_.base_nonce.reveal();
        for (std::size_t i = 0; i < Aead::n_n; ++i)
            n[i] = base[i];
        for (std::size_t i = 0; i < 8; ++i)
            n[Aead::n_n - 1 - i] = static_cast<std::uint8_t>(n[Aead::n_n - 1 - i] ^ static_cast<std::uint8_t>(sequence_ >> (8 * i)));
        return n;
    }

    detail::schedule<Kdf, Aead> state_;
    std::uint64_t sequence_ = 0;

    template <class Tag>
    friend struct detail::context_access;
    /// \endcond
};

/// \brief The sender's context (RFC 9180's ContextS): seals messages in order, and exports secrets.
/// \ingroup hpke
/// \tparam Kdf The suite's KDF.
/// \tparam Aead The suite's AEAD.
///
/// \overview
/// Made by a suite's `setup_*_s`. Move-only: a copy would seal two messages under one nonce.
///
/// \contracts
/// Constant time in the key, the nonce and the plaintext. One thread at a time. `constexpr`, `noexcept`, no allocation.
template <kdf_like Kdf, aead_like Aead>
class sender_context : public context<Kdf, Aead> {
public:
    /// \brief ContextS.Seal (RFC 9180, section 5.2): encrypts the next message. Not there for `export_only`.
    /// \param aad Associated data, authenticated and not encrypted (public; may be empty).
    /// \param plaintext The message (secret).
    /// \param ciphertext Where the ciphertext and its tag go: exactly `plaintext.size() + Aead::n_t` bytes. It may
    /// start where the plaintext starts.
    /// \return Success, or `errc::invalid_length` / `errc::message_limit_reached` with the sequence number unchanged.
    [[nodiscard]] constexpr result<void, errc> seal(std::span<const std::uint8_t> aad, std::span<const std::uint8_t> plaintext,
                                                    std::span<std::uint8_t> ciphertext) noexcept
        requires sealing_aead_like<Aead>
    {
        if (ciphertext.size() < Aead::n_t || ciphertext.size() - Aead::n_t != plaintext.size())
            return err(errc::invalid_length);
        if (this->sequence_ > max_sequence)
            return err(errc::message_limit_reached);
        auto nonce = this->nonce();
        const auto tag = Aead::seal(this->state_.key.reveal(), nonce, aad, plaintext, ciphertext.first(plaintext.size()));
        secure_wipe(nonce);
        if (!tag)
            return err(tag.unwrap_err());
        for (std::size_t i = 0; i < Aead::n_t; ++i)
            ciphertext[plaintext.size() + i] = (*tag)[i];
        ++this->sequence_;
        return ok();
    }

private:
    template <kem_like, kdf_like, aead_like>
    friend struct suite;
    constexpr explicit sender_context(detail::schedule<Kdf, Aead>&& state) noexcept : context<Kdf, Aead>(std::move(state)) {}
};

/// \brief The recipient's context (RFC 9180's ContextR): opens messages in the order they were sealed, and exports
/// secrets.
/// \ingroup hpke
/// \tparam Kdf The suite's KDF.
/// \tparam Aead The suite's AEAD.
///
/// \overview
/// Made by a suite's `setup_*_r`. Move-only.
///
/// \contracts
/// Constant time in the key, the nonce, the plaintext and the tag, up to the result. One thread at a time.
/// `constexpr`, `noexcept`, no allocation.
template <kdf_like Kdf, aead_like Aead>
class recipient_context : public context<Kdf, Aead> {
public:
    /// \brief ContextR.Open (RFC 9180, section 5.2): checks and decrypts the next message. Not there for
    /// `export_only`.
    /// \param aad The associated data the sender gave.
    /// \param ciphertext The ciphertext with its tag: at least `Aead::n_t` bytes.
    /// \param plaintext Where the message goes: exactly `ciphertext.size() - Aead::n_t` bytes. It may start where the
    /// ciphertext starts. Zeroed when the ciphertext does not authenticate.
    /// \return Success; or `errc::authentication_failed`, `errc::invalid_length` or `errc::message_limit_reached`,
    /// with the sequence number unchanged.
    [[nodiscard]] constexpr result<void, errc> open(std::span<const std::uint8_t> aad, std::span<const std::uint8_t> ciphertext,
                                                    std::span<std::uint8_t> plaintext) noexcept
        requires sealing_aead_like<Aead>
    {
        if (ciphertext.size() < Aead::n_t || ciphertext.size() - Aead::n_t != plaintext.size())
            return err(errc::invalid_length);
        if (this->sequence_ > max_sequence)
            return err(errc::message_limit_reached);
        auto nonce = this->nonce();
        const auto opened = Aead::open(this->state_.key.reveal(), nonce, aad, ciphertext.first(plaintext.size()),
                                       ciphertext.template last<Aead::n_t>(), plaintext);
        secure_wipe(nonce);
        if (!opened)
            return err(opened.unwrap_err());
        ++this->sequence_;
        return ok();
    }

private:
    template <kem_like, kdf_like, aead_like>
    friend struct suite;
    constexpr explicit recipient_context(detail::schedule<Kdf, Aead>&& state) noexcept : context<Kdf, Aead>(std::move(state)) {}
};

/// \brief An HPKE ciphersuite: the setup functions of the four modes and the single-shot forms. All static.
/// \ingroup hpke
/// \tparam Kem The KEM: `dhkem_x25519_hkdf_sha256`, `dhkem_p256_hkdf_sha256` or any `kem_like`.
/// \tparam Kdf The KDF: `hkdf_sha256` or `hkdf_sha512`.
/// \tparam Aead The AEAD: `aes128_gcm`, `aes256_gcm`, `chacha20_poly1305` or `export_only`.
///
/// \overview
/// See the file description. In every function `pk_r` and `sk_r` are the recipient's keys, `sk_s` and `pk_s` the
/// sender's, `info` is the application's context (public, any length, the same on both sides), `psk` the pre-shared
/// key (secret, at least 32 bytes) and `psk_id` its name (public, not empty). A function whose last parameter is
/// `seed` is deterministic in it; the same function with `random` draws the seed.
///
/// \contracts
/// Constant time in every secret; see the file description. `constexpr`, `noexcept`, no allocation.
template <kem_like Kem, kdf_like Kdf, aead_like Aead>
struct suite {
    /// \brief The KEM's public key type.
    using public_key = typename Kem::public_key;
    /// \brief The KEM's private key type.
    using private_key = typename Kem::private_key;
    /// \brief The encapsulated key, sent with the first ciphertext: `Kem::n_enc` bytes.
    using encapsulated_key = std::array<std::uint8_t, Kem::n_enc>;
    /// \brief The randomness of one setup: `Kem::n_seed` bytes (secret, used once).
    using seed_view = std::span<const std::uint8_t, Kem::n_seed>;
    /// \brief An encapsulated key as it arrives.
    using enc_view = std::span<const std::uint8_t, Kem::n_enc>;
    /// \brief Bytes of any length: an `info`, a PSK, an `aad`, a message.
    using bytes_view = std::span<const std::uint8_t>;
    /// \brief The sender's context of this suite.
    using sender = sender_context<Kdf, Aead>;
    /// \brief The recipient's context of this suite.
    using recipient = recipient_context<Kdf, Aead>;

    /// \brief What a sender's setup gives: the encapsulated key to send, and the context.
    struct sender_setup {
        encapsulated_key enc{};   ///< The encapsulated key (public), sent to the recipient.
        sender context;           ///< The context that seals and exports.
    };

    /// \brief The suite's identifier in every derivation: `"HPKE"`, then the three ids, each two bytes big-endian.
    /// \return The ten bytes.
    [[nodiscard]] static constexpr std::array<std::uint8_t, 10> suite_id() noexcept
    {
        return detail::hpke_suite_id(Kem::kem_id, Kdf::kdf_id, Aead::aead_id);
    }

    /// \name Base mode: encryption to a public key
    /// \{

    /// \brief SetupBaseS, deterministic in `seed`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param seed `Kem::n_seed` random bytes, used once.
    /// \return `enc` and the sender's context, or the KEM's error.
    [[nodiscard]] static constexpr result<sender_setup, errc> setup_base_s(const public_key& pk_r, bytes_view info, seed_view seed) noexcept
    {
        return setup_s(detail::mode_base, pk_r, info, {}, {}, nullptr, seed);
    }

    /// \brief SetupBaseS.
    /// \tparam Random A `random_source_like`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param random The source of the setup's randomness.
    /// \return `enc` and the sender's context, or the KEM's error or `errc::random_failed`.
    template <random_source_like Random>
    [[nodiscard]] static constexpr result<sender_setup, errc> setup_base_s(const public_key& pk_r, bytes_view info, Random& random) noexcept
    {
        return with_seed(random, [&](seed_view seed) { return setup_base_s(pk_r, info, seed); });
    }

    /// \brief SetupBaseR.
    /// \param enc The encapsulated key received.
    /// \param sk_r The recipient's private key.
    /// \param info The application's context.
    /// \return The recipient's context, or the KEM's error. A wrong key or `info` is found by the first `open`.
    [[nodiscard]] static constexpr result<recipient, errc> setup_base_r(enc_view enc, const private_key& sk_r, bytes_view info) noexcept
    {
        return setup_r(detail::mode_base, enc, sk_r, info, {}, {}, nullptr);
    }

    /// \brief Single-shot Seal in Base mode, deterministic in `seed`: a setup and one message.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param aad Associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext and tag go: `plaintext.size() + Aead::n_t` bytes.
    /// \param seed `Kem::n_seed` random bytes, used once.
    /// \return `enc`, or an error of the setup or of `seal`.
    [[nodiscard]] static constexpr result<encapsulated_key, errc> seal_base(const public_key& pk_r, bytes_view info, bytes_view aad,
                                                                            bytes_view plaintext, std::span<std::uint8_t> ciphertext,
                                                                            seed_view seed) noexcept
        requires sealing_aead_like<Aead>
    {
        return seal_one(setup_base_s(pk_r, info, seed), aad, plaintext, ciphertext);
    }

    /// \brief Single-shot Seal in Base mode.
    /// \tparam Random A `random_source_like`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param aad Associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext and tag go: `plaintext.size() + Aead::n_t` bytes.
    /// \param random The source of the setup's randomness.
    /// \return `enc`, or an error of the setup or of `seal`.
    template <random_source_like Random>
    [[nodiscard]] static constexpr result<encapsulated_key, errc> seal_base(const public_key& pk_r, bytes_view info, bytes_view aad,
                                                                            bytes_view plaintext, std::span<std::uint8_t> ciphertext,
                                                                            Random& random) noexcept
        requires sealing_aead_like<Aead>
    {
        return seal_one(setup_base_s(pk_r, info, random), aad, plaintext, ciphertext);
    }

    /// \brief Single-shot Open in Base mode.
    /// \param enc The encapsulated key received.
    /// \param sk_r The recipient's private key.
    /// \param info The application's context.
    /// \param aad The associated data the sender gave.
    /// \param ciphertext The ciphertext with its tag.
    /// \param plaintext Where the message goes: `ciphertext.size() - Aead::n_t` bytes.
    /// \return Success, or an error of the setup or of `open`.
    [[nodiscard]] static constexpr result<void, errc> open_base(enc_view enc, const private_key& sk_r, bytes_view info, bytes_view aad,
                                                                bytes_view ciphertext, std::span<std::uint8_t> plaintext) noexcept
        requires sealing_aead_like<Aead>
    {
        return open_one(setup_base_r(enc, sk_r, info), aad, ciphertext, plaintext);
    }

    /// \}
    /// \name PSK mode: the sender also holds a pre-shared key
    /// \{

    /// \brief SetupPSKS, deterministic in `seed`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param psk The pre-shared key, at least 32 bytes.
    /// \param psk_id The pre-shared key's name, not empty.
    /// \param seed `Kem::n_seed` random bytes, used once.
    /// \return `enc` and the sender's context, or `errc::invalid_psk` or the KEM's error.
    [[nodiscard]] static constexpr result<sender_setup, errc> setup_psk_s(const public_key& pk_r, bytes_view info, bytes_view psk,
                                                                          bytes_view psk_id, seed_view seed) noexcept
    {
        if (!detail::psk_inputs_ok(psk, psk_id))
            return err(errc::invalid_psk);
        return setup_s(detail::mode_psk, pk_r, info, psk, psk_id, nullptr, seed);
    }

    /// \brief SetupPSKS.
    /// \tparam Random A `random_source_like`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param psk The pre-shared key, at least 32 bytes.
    /// \param psk_id The pre-shared key's name, not empty.
    /// \param random The source of the setup's randomness.
    /// \return `enc` and the sender's context, or `errc::invalid_psk`, the KEM's error or `errc::random_failed`.
    template <random_source_like Random>
    [[nodiscard]] static constexpr result<sender_setup, errc> setup_psk_s(const public_key& pk_r, bytes_view info, bytes_view psk,
                                                                          bytes_view psk_id, Random& random) noexcept
    {
        return with_seed(random, [&](seed_view seed) { return setup_psk_s(pk_r, info, psk, psk_id, seed); });
    }

    /// \brief SetupPSKR.
    /// \param enc The encapsulated key received.
    /// \param sk_r The recipient's private key.
    /// \param info The application's context.
    /// \param psk The pre-shared key, at least 32 bytes.
    /// \param psk_id The pre-shared key's name, not empty.
    /// \return The recipient's context, or `errc::invalid_psk` or the KEM's error. A wrong PSK or id is found by the
    /// first `open`.
    [[nodiscard]] static constexpr result<recipient, errc> setup_psk_r(enc_view enc, const private_key& sk_r, bytes_view info, bytes_view psk,
                                                                       bytes_view psk_id) noexcept
    {
        if (!detail::psk_inputs_ok(psk, psk_id))
            return err(errc::invalid_psk);
        return setup_r(detail::mode_psk, enc, sk_r, info, psk, psk_id, nullptr);
    }

    /// \brief Single-shot Seal in PSK mode, deterministic in `seed`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param aad Associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext and tag go: `plaintext.size() + Aead::n_t` bytes.
    /// \param psk The pre-shared key, at least 32 bytes.
    /// \param psk_id The pre-shared key's name, not empty.
    /// \param seed `Kem::n_seed` random bytes, used once.
    /// \return `enc`, or an error of the setup or of `seal`.
    [[nodiscard]] static constexpr result<encapsulated_key, errc> seal_psk(const public_key& pk_r, bytes_view info, bytes_view aad,
                                                                           bytes_view plaintext, std::span<std::uint8_t> ciphertext,
                                                                           bytes_view psk, bytes_view psk_id, seed_view seed) noexcept
        requires sealing_aead_like<Aead>
    {
        return seal_one(setup_psk_s(pk_r, info, psk, psk_id, seed), aad, plaintext, ciphertext);
    }

    /// \brief Single-shot Seal in PSK mode.
    /// \tparam Random A `random_source_like`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param aad Associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext and tag go: `plaintext.size() + Aead::n_t` bytes.
    /// \param psk The pre-shared key, at least 32 bytes.
    /// \param psk_id The pre-shared key's name, not empty.
    /// \param random The source of the setup's randomness.
    /// \return `enc`, or an error of the setup or of `seal`.
    template <random_source_like Random>
    [[nodiscard]] static constexpr result<encapsulated_key, errc> seal_psk(const public_key& pk_r, bytes_view info, bytes_view aad,
                                                                           bytes_view plaintext, std::span<std::uint8_t> ciphertext,
                                                                           bytes_view psk, bytes_view psk_id, Random& random) noexcept
        requires sealing_aead_like<Aead>
    {
        return seal_one(setup_psk_s(pk_r, info, psk, psk_id, random), aad, plaintext, ciphertext);
    }

    /// \brief Single-shot Open in PSK mode.
    /// \param enc The encapsulated key received.
    /// \param sk_r The recipient's private key.
    /// \param info The application's context.
    /// \param aad The associated data the sender gave.
    /// \param ciphertext The ciphertext with its tag.
    /// \param plaintext Where the message goes: `ciphertext.size() - Aead::n_t` bytes.
    /// \param psk The pre-shared key, at least 32 bytes.
    /// \param psk_id The pre-shared key's name, not empty.
    /// \return Success, or an error of the setup or of `open`.
    [[nodiscard]] static constexpr result<void, errc> open_psk(enc_view enc, const private_key& sk_r, bytes_view info, bytes_view aad,
                                                               bytes_view ciphertext, std::span<std::uint8_t> plaintext, bytes_view psk,
                                                               bytes_view psk_id) noexcept
        requires sealing_aead_like<Aead>
    {
        return open_one(setup_psk_r(enc, sk_r, info, psk, psk_id), aad, ciphertext, plaintext);
    }

    /// \}
    /// \name Auth mode: the sender also holds a private key (a KEM that models authenticated_kem_like)
    /// \{

    /// \brief SetupAuthS, deterministic in `seed`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param sk_s The sender's private key.
    /// \param seed `Kem::n_seed` random bytes, used once.
    /// \return `enc` and the sender's context, or the KEM's error.
    [[nodiscard]] static constexpr result<sender_setup, errc> setup_auth_s(const public_key& pk_r, bytes_view info, const private_key& sk_s,
                                                                           seed_view seed) noexcept
        requires authenticated_kem_like<Kem>
    {
        return setup_s(detail::mode_auth, pk_r, info, {}, {}, &sk_s, seed);
    }

    /// \brief SetupAuthS.
    /// \tparam Random A `random_source_like`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param sk_s The sender's private key.
    /// \param random The source of the setup's randomness.
    /// \return `enc` and the sender's context, or the KEM's error or `errc::random_failed`.
    template <random_source_like Random>
    [[nodiscard]] static constexpr result<sender_setup, errc> setup_auth_s(const public_key& pk_r, bytes_view info, const private_key& sk_s,
                                                                           Random& random) noexcept
        requires authenticated_kem_like<Kem>
    {
        return with_seed(random, [&](seed_view seed) { return setup_auth_s(pk_r, info, sk_s, seed); });
    }

    /// \brief SetupAuthR.
    /// \param enc The encapsulated key received.
    /// \param sk_r The recipient's private key.
    /// \param info The application's context.
    /// \param pk_s The sender's public key.
    /// \return The recipient's context, or the KEM's error. Another sender's key is found by the first `open`.
    [[nodiscard]] static constexpr result<recipient, errc> setup_auth_r(enc_view enc, const private_key& sk_r, bytes_view info,
                                                                        const public_key& pk_s) noexcept
        requires authenticated_kem_like<Kem>
    {
        return setup_r(detail::mode_auth, enc, sk_r, info, {}, {}, &pk_s);
    }

    /// \brief Single-shot Seal in Auth mode, deterministic in `seed`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param aad Associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext and tag go: `plaintext.size() + Aead::n_t` bytes.
    /// \param sk_s The sender's private key.
    /// \param seed `Kem::n_seed` random bytes, used once.
    /// \return `enc`, or an error of the setup or of `seal`.
    [[nodiscard]] static constexpr result<encapsulated_key, errc> seal_auth(const public_key& pk_r, bytes_view info, bytes_view aad,
                                                                            bytes_view plaintext, std::span<std::uint8_t> ciphertext,
                                                                            const private_key& sk_s, seed_view seed) noexcept
        requires authenticated_kem_like<Kem> && sealing_aead_like<Aead>
    {
        return seal_one(setup_auth_s(pk_r, info, sk_s, seed), aad, plaintext, ciphertext);
    }

    /// \brief Single-shot Seal in Auth mode.
    /// \tparam Random A `random_source_like`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param aad Associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext and tag go: `plaintext.size() + Aead::n_t` bytes.
    /// \param sk_s The sender's private key.
    /// \param random The source of the setup's randomness.
    /// \return `enc`, or an error of the setup or of `seal`.
    template <random_source_like Random>
    [[nodiscard]] static constexpr result<encapsulated_key, errc> seal_auth(const public_key& pk_r, bytes_view info, bytes_view aad,
                                                                            bytes_view plaintext, std::span<std::uint8_t> ciphertext,
                                                                            const private_key& sk_s, Random& random) noexcept
        requires authenticated_kem_like<Kem> && sealing_aead_like<Aead>
    {
        return seal_one(setup_auth_s(pk_r, info, sk_s, random), aad, plaintext, ciphertext);
    }

    /// \brief Single-shot Open in Auth mode.
    /// \param enc The encapsulated key received.
    /// \param sk_r The recipient's private key.
    /// \param info The application's context.
    /// \param aad The associated data the sender gave.
    /// \param ciphertext The ciphertext with its tag.
    /// \param plaintext Where the message goes: `ciphertext.size() - Aead::n_t` bytes.
    /// \param pk_s The sender's public key.
    /// \return Success, or an error of the setup or of `open`.
    [[nodiscard]] static constexpr result<void, errc> open_auth(enc_view enc, const private_key& sk_r, bytes_view info, bytes_view aad,
                                                                bytes_view ciphertext, std::span<std::uint8_t> plaintext,
                                                                const public_key& pk_s) noexcept
        requires authenticated_kem_like<Kem> && sealing_aead_like<Aead>
    {
        return open_one(setup_auth_r(enc, sk_r, info, pk_s), aad, ciphertext, plaintext);
    }

    /// \}
    /// \name AuthPSK mode: the sender holds a private key and a pre-shared key
    /// \{

    /// \brief SetupAuthPSKS, deterministic in `seed`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param psk The pre-shared key, at least 32 bytes.
    /// \param psk_id The pre-shared key's name, not empty.
    /// \param sk_s The sender's private key.
    /// \param seed `Kem::n_seed` random bytes, used once.
    /// \return `enc` and the sender's context, or `errc::invalid_psk` or the KEM's error.
    [[nodiscard]] static constexpr result<sender_setup, errc> setup_auth_psk_s(const public_key& pk_r, bytes_view info, bytes_view psk,
                                                                               bytes_view psk_id, const private_key& sk_s,
                                                                               seed_view seed) noexcept
        requires authenticated_kem_like<Kem>
    {
        if (!detail::psk_inputs_ok(psk, psk_id))
            return err(errc::invalid_psk);
        return setup_s(detail::mode_auth_psk, pk_r, info, psk, psk_id, &sk_s, seed);
    }

    /// \brief SetupAuthPSKS.
    /// \tparam Random A `random_source_like`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param psk The pre-shared key, at least 32 bytes.
    /// \param psk_id The pre-shared key's name, not empty.
    /// \param sk_s The sender's private key.
    /// \param random The source of the setup's randomness.
    /// \return `enc` and the sender's context, or `errc::invalid_psk`, the KEM's error or `errc::random_failed`.
    template <random_source_like Random>
    [[nodiscard]] static constexpr result<sender_setup, errc> setup_auth_psk_s(const public_key& pk_r, bytes_view info, bytes_view psk,
                                                                               bytes_view psk_id, const private_key& sk_s,
                                                                               Random& random) noexcept
        requires authenticated_kem_like<Kem>
    {
        return with_seed(random, [&](seed_view seed) { return setup_auth_psk_s(pk_r, info, psk, psk_id, sk_s, seed); });
    }

    /// \brief SetupAuthPSKR.
    /// \param enc The encapsulated key received.
    /// \param sk_r The recipient's private key.
    /// \param info The application's context.
    /// \param psk The pre-shared key, at least 32 bytes.
    /// \param psk_id The pre-shared key's name, not empty.
    /// \param pk_s The sender's public key.
    /// \return The recipient's context, or `errc::invalid_psk` or the KEM's error.
    [[nodiscard]] static constexpr result<recipient, errc> setup_auth_psk_r(enc_view enc, const private_key& sk_r, bytes_view info,
                                                                            bytes_view psk, bytes_view psk_id, const public_key& pk_s) noexcept
        requires authenticated_kem_like<Kem>
    {
        if (!detail::psk_inputs_ok(psk, psk_id))
            return err(errc::invalid_psk);
        return setup_r(detail::mode_auth_psk, enc, sk_r, info, psk, psk_id, &pk_s);
    }

    /// \brief Single-shot Seal in AuthPSK mode, deterministic in `seed`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param aad Associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext and tag go: `plaintext.size() + Aead::n_t` bytes.
    /// \param psk The pre-shared key, at least 32 bytes.
    /// \param psk_id The pre-shared key's name, not empty.
    /// \param sk_s The sender's private key.
    /// \param seed `Kem::n_seed` random bytes, used once.
    /// \return `enc`, or an error of the setup or of `seal`.
    [[nodiscard]] static constexpr result<encapsulated_key, errc> seal_auth_psk(const public_key& pk_r, bytes_view info, bytes_view aad,
                                                                                bytes_view plaintext, std::span<std::uint8_t> ciphertext,
                                                                                bytes_view psk, bytes_view psk_id, const private_key& sk_s,
                                                                                seed_view seed) noexcept
        requires authenticated_kem_like<Kem> && sealing_aead_like<Aead>
    {
        return seal_one(setup_auth_psk_s(pk_r, info, psk, psk_id, sk_s, seed), aad, plaintext, ciphertext);
    }

    /// \brief Single-shot Seal in AuthPSK mode.
    /// \tparam Random A `random_source_like`.
    /// \param pk_r The recipient's public key.
    /// \param info The application's context.
    /// \param aad Associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext and tag go: `plaintext.size() + Aead::n_t` bytes.
    /// \param psk The pre-shared key, at least 32 bytes.
    /// \param psk_id The pre-shared key's name, not empty.
    /// \param sk_s The sender's private key.
    /// \param random The source of the setup's randomness.
    /// \return `enc`, or an error of the setup or of `seal`.
    template <random_source_like Random>
    [[nodiscard]] static constexpr result<encapsulated_key, errc> seal_auth_psk(const public_key& pk_r, bytes_view info, bytes_view aad,
                                                                                bytes_view plaintext, std::span<std::uint8_t> ciphertext,
                                                                                bytes_view psk, bytes_view psk_id, const private_key& sk_s,
                                                                                Random& random) noexcept
        requires authenticated_kem_like<Kem> && sealing_aead_like<Aead>
    {
        return seal_one(setup_auth_psk_s(pk_r, info, psk, psk_id, sk_s, random), aad, plaintext, ciphertext);
    }

    /// \brief Single-shot Open in AuthPSK mode.
    /// \param enc The encapsulated key received.
    /// \param sk_r The recipient's private key.
    /// \param info The application's context.
    /// \param aad The associated data the sender gave.
    /// \param ciphertext The ciphertext with its tag.
    /// \param plaintext Where the message goes: `ciphertext.size() - Aead::n_t` bytes.
    /// \param psk The pre-shared key, at least 32 bytes.
    /// \param psk_id The pre-shared key's name, not empty.
    /// \param pk_s The sender's public key.
    /// \return Success, or an error of the setup or of `open`.
    [[nodiscard]] static constexpr result<void, errc> open_auth_psk(enc_view enc, const private_key& sk_r, bytes_view info, bytes_view aad,
                                                                    bytes_view ciphertext, std::span<std::uint8_t> plaintext, bytes_view psk,
                                                                    bytes_view psk_id, const public_key& pk_s) noexcept
        requires authenticated_kem_like<Kem> && sealing_aead_like<Aead>
    {
        return open_one(setup_auth_psk_r(enc, sk_r, info, psk, psk_id, pk_s), aad, ciphertext, plaintext);
    }

    /// \}

private:
    // Encap or AuthEncap, then the key schedule
    static constexpr result<sender_setup, errc> setup_s(std::uint8_t mode, const public_key& pk_r, bytes_view info, bytes_view psk,
                                                        bytes_view psk_id, const private_key* sk_s, seed_view seed) noexcept
    {
        auto encapsulated = encapsulate(pk_r, sk_s, seed);
        if (!encapsulated)
            return err(encapsulated.unwrap_err());
        return ok(sender_setup{encapsulated->enc, sender(detail::key_schedule<Kdf, Aead>(
                                                      Kem::kem_id, mode, encapsulated->shared_secret.reveal(), info, psk, psk_id))});
    }

    static constexpr result<encapsulation<Kem::n_secret, Kem::n_enc>, errc> encapsulate(const public_key& pk_r, const private_key* sk_s,
                                                                                        seed_view seed) noexcept
    {
        if constexpr (authenticated_kem_like<Kem>) {
            if (sk_s != nullptr)
                return Kem::auth_encap(pk_r, *sk_s, seed);
        }
        (void)sk_s;
        return Kem::encap(pk_r, seed);
    }

    // Decap or AuthDecap, then the key schedule
    static constexpr result<recipient, errc> setup_r(std::uint8_t mode, enc_view enc, const private_key& sk_r, bytes_view info, bytes_view psk,
                                                     bytes_view psk_id, const public_key* pk_s) noexcept
    {
        const auto shared_secret = decapsulate(enc, sk_r, pk_s);
        if (!shared_secret)
            return err(shared_secret.unwrap_err());
        return ok(recipient(detail::key_schedule<Kdf, Aead>(Kem::kem_id, mode, shared_secret->reveal(), info, psk, psk_id)));
    }

    static constexpr result<secret_bytes<Kem::n_secret>, errc> decapsulate(enc_view enc, const private_key& sk_r,
                                                                           const public_key* pk_s) noexcept
    {
        if constexpr (authenticated_kem_like<Kem>) {
            if (pk_s != nullptr)
                return Kem::auth_decap(enc, sk_r, *pk_s);
        }
        (void)pk_s;
        return Kem::decap(enc, sk_r);
    }

    // Kem::n_seed bytes from the source, handed to a deterministic setup and wiped
    template <random_source_like Random, class Setup>
    static constexpr result<sender_setup, errc> with_seed(Random& random, Setup&& setup) noexcept
    {
        std::array<std::byte, Kem::n_seed> drawn{};
        const bool failed = random_failed(random.fill(drawn.data(), drawn.size()));
        std::array<std::uint8_t, Kem::n_seed> seed{};
        for (std::size_t i = 0; i < Kem::n_seed; ++i)
            seed[i] = std::to_integer<std::uint8_t>(drawn[i]);
        secure_wipe(drawn);
        if (failed) {
            secure_wipe(seed);
            return err(errc::random_failed);
        }
        auto made = setup(seed_view(seed));
        secure_wipe(seed);
        return made;
    }

    static constexpr result<encapsulated_key, errc> seal_one(result<sender_setup, errc>&& made, bytes_view aad, bytes_view plaintext,
                                                             std::span<std::uint8_t> ciphertext) noexcept
    {
        if (!made)
            return err(made.unwrap_err());
        if (const auto sealed = made->context.seal(aad, plaintext, ciphertext); !sealed)
            return err(sealed.unwrap_err());
        return ok(made->enc);
    }

    static constexpr result<void, errc> open_one(result<recipient, errc>&& made, bytes_view aad, bytes_view ciphertext,
                                                 std::span<std::uint8_t> plaintext) noexcept
    {
        if (!made)
            return err(made.unwrap_err());
        return made->open(aad, ciphertext, plaintext);
    }
};

} // namespace snicholls::crypto::hpke

#endif /* snicholls_crypto_hpke_hpke_hpp */
