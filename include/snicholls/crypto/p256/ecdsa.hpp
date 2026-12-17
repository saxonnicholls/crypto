//
//  ecdsa.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief ECDSA on P-256 with SHA-256 (JOSE's ES256): keys, RFC 6979 signing, verification, JOSE and DER forms.
/// \ingroup p256
///
/// \overview
/// - `private_key` (32 bytes, 1 to n - 1) and its `public_key` (SEC1 compressed or uncompressed).
/// - `private_key::from_pkcs8_der`: the key of an unencrypted PKCS#8 PrivateKeyInfo (RFC 5208, RFC 5915), which is
///   what a PEM "PRIVATE KEY" holds: OpenSSL's `pkcs8 -topk8 -nocrypt` and the `.p8` files Apple issues.
/// - `sign(key, hash)`: RFC 6979 deterministic nonces (HMAC-SHA256), the signature (r, s) as computed; s is not
///   reduced to the lower half, as ES256 and FIPS 186-5 do not require it.
/// - `verify(key, hash, signature)`: FIPS 186-5 / SEC 1 verification, either s accepted.
/// - `signature::from_jose` / `jose()`: JWS's 64-byte r || s; `from_der` / `der()`: strict DER.
///
/// The hash is the SHA-256 of the message, 32 bytes (for a JWS, of the ASCII `header.payload`); with P-256's 256-bit
/// order it is used whole, reduced modulo n.
///
/// \relations
/// - `p256/point.hpp`, `p256/scalar.hpp`; `secp256k1/rfc6979.hpp` (the nonce generator, for any 256-bit order);
///   `detail/ecdsa_der.hpp`; `detail/der.hpp` (the DER reader).
/// - Group: \ref p256.
///
/// \impls
/// One: k G and the private-key arithmetic in constant time (`point::mul`, Fermat's inverse); verification with
/// `point::mul_add_public` in variable time.
///
/// \contracts
/// - `private_key`, `public_key()` and `sign`: constant time in the private key and the nonce. Revealed on purpose
///   (`ct::declassify`): whether a key's bytes are in range, and the RFC 6979 retry on r or s of zero (probability
///   about 2^-256). The key is held in `secret_bytes<32>`; intermediates are wiped.
/// - `private_key::from_pkcs8_der`: constant time in the 32 bytes of the key; the structure around them (tags,
///   lengths, identifiers, the public key) is public and is read in variable time. Revealed on purpose: whether
///   the key is in range, and whether the public key written beside it is its own. The caller's buffer still holds
///   the key afterwards: the caller wipes it.
/// - `verify`, `public_key::parse`, `signature::from_der`: variable time; public data only.
/// - `constexpr`, `noexcept`, no allocation.
///
/// \errors
/// `errc::invalid_private_key` for a key of 0 or at least n, and for PKCS#8 that is not exactly an unencrypted
/// P-256 key; `errc::invalid_public_key` for a PKCS#8 public key that is not the private key's, and for an encoding that is not
/// SEC1 compressed or uncompressed of a point on the curve; `errc::invalid_signature` for r or s outside 1 to n - 1,
/// DER that is not DER, or a signature that does not verify.
///
/// \examples
/// \snippet p256/ecdsa_demo.cpp p256
/// \snippet p256/ecdsa_demo.cpp pkcs8
///
/// \perf
/// See BENCHMARKS.md, `benchmarks/p256/ecdsa_benchmark.cpp`.
///
/// \testing
/// `tests/p256/ecdsa_test.cpp`: RFC 6979 appendix A.2.5 (P-256, SHA-256, "sample" and "test", signatures byte for
/// byte), every Wycheproof `ecdsa_secp256r1_sha256` case in DER and P1363 form (`tests/fixtures/wycheproof/`), keys
/// and encodings at their edges, PKCS#8 as OpenSSL writes it and as Apple issues it with every refusal.
/// `tests/p256/ecdsa_oracles_test.cpp`: OpenSSL, Node's crypto and RustCrypto's p256.
/// `demos/p256/ecdsa_demo.cpp`. The secret paths are in the Valgrind check (`tests/ct/secret_marking.cpp`).
///
/// \deps
/// `<array>`, `<cstdint>`, `<span>`; core's `result.hpp` and SHA-256.
///
/// \gotchas
/// - Hash the message first: `sign` and `verify` take the 32-byte SHA-256. JOSE's signature is r || s, never DER.
/// - `from_pkcs8_der` takes DER, not PEM: PEM is base64 text around DER, and base64 is not this library's. Decode
///   it first, with a decoder that is constant time in the text (the text is the key), and wipe what it gave.
/// - An encrypted key (PEM "ENCRYPTED PRIVATE KEY") and a bare SEC1 key (PEM "EC PRIVATE KEY") are refused.
///
/// \status
/// Experimental (0.3).

#ifndef snicholls_crypto_p256_ecdsa_hpp
#define snicholls_crypto_p256_ecdsa_hpp

#include <snicholls/core/result.hpp>
#include <snicholls/crypto/constant_time.hpp>
#include <snicholls/crypto/detail/der.hpp>
#include <snicholls/crypto/detail/ecdsa_der.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/p256/point.hpp>
#include <snicholls/crypto/p256/scalar.hpp>
#include <snicholls/crypto/secp256k1/rfc6979.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>

namespace snicholls::crypto::p256 {

/// \brief A P-256 public key: a point on the curve, not the identity.
/// \ingroup p256
class public_key {
public:
    /// \brief A key from a point (which must be on the curve; `parse` checks).
    /// \param p The point.
    constexpr explicit public_key(const affine_point& p) noexcept : p_(p) {}

    /// \brief A SEC1 encoding, compressed (33 bytes) or uncompressed (65), checked. Variable time; public data only.
    /// \param bytes The encoding.
    /// \return The key, or `errc::invalid_public_key`.
    [[nodiscard]] static constexpr result<public_key, errc> parse(std::span<const std::uint8_t> bytes) noexcept
    {
        const auto p = affine_point::decode(bytes);
        if (!p)
            return err(errc::invalid_public_key);
        return ok(public_key(*p));
    }

    /// \brief The compressed SEC1 encoding.
    /// \return 33 bytes.
    [[nodiscard]] constexpr std::array<std::uint8_t, 33> compressed() const noexcept { return p_.compressed(); }

    /// \brief The uncompressed SEC1 encoding (as in a JWK, x and y after the 0x04).
    /// \return 65 bytes.
    [[nodiscard]] constexpr std::array<std::uint8_t, 65> uncompressed() const noexcept { return p_.uncompressed(); }

    /// \brief The point.
    /// \return The affine point.
    [[nodiscard]] constexpr const affine_point& point() const noexcept { return p_; }

    /// \brief Equality.
    /// \param a A key.
    /// \param b Another.
    /// \return Whether they are the same key.
    [[nodiscard]] friend constexpr bool operator==(const public_key& a, const public_key& b) noexcept = default;

private:
    affine_point p_;
};

/// \brief A P-256 private key: 32 bytes, 1 to n - 1, held in `secret_bytes<32>`.
/// \ingroup p256
class private_key {
public:
    /// \brief A key from 32 big-endian bytes (copied into wiped storage). Constant time in the bytes.
    /// \param bytes The key.
    /// \return The key, or `errc::invalid_private_key` for 0 or at least n.
    [[nodiscard]] static constexpr result<private_key, errc> from_bytes(std::span<const std::uint8_t, 32> bytes) noexcept
    {
        return from_secret(secret_bytes<32>(bytes));
    }

    /// \brief A key from secret bytes, taken over. Constant time in the bytes.
    /// \param bytes The key.
    /// \return The key, or `errc::invalid_private_key` for 0 or at least n.
    [[nodiscard]] static constexpr result<private_key, errc> from_secret(secret_bytes<32>&& bytes) noexcept
    {
        std::uint64_t below = 0;
        scalar d = scalar::from_bytes_ct(bytes.reveal(), below);
        const std::uint64_t valid = below & ~d.is_zero_mask();
        secure_wipe(d);
        if (!ct::declassify(valid))   // a key's validity is revealed on purpose
            return err(errc::invalid_private_key);
        return ok(private_key(std::move(bytes)));
    }

    /// \brief The key of an unencrypted PKCS#8 PrivateKeyInfo in DER (RFC 5208 with RFC 5915's ECPrivateKey): what a
    /// PEM "PRIVATE KEY" holds after base64. Constant time in the key's 32 bytes; the structure is public.
    ///
    /// Accepted, and nothing else: version 0; the algorithm id-ecPublicKey with the parameters prime256v1; an
    /// ECPrivateKey of version 1 with a private key of exactly 32 bytes, in range; then, each optional, the
    /// parameters prime256v1 again and the public key, uncompressed. A public key that is present must be the
    /// private key's. Refused: any other curve or algorithm, an encrypted key, PKCS#8 attributes or version 1
    /// (RFC 5958), lengths not in their shortest form, and anything after the last element.
    /// \param der The DER. It holds the key: the caller wipes it.
    /// \return The key; `errc::invalid_private_key` for any other structure or a key out of range;
    /// `errc::invalid_public_key` for a public key that is not this private key's.
    [[nodiscard]] static constexpr result<private_key, errc> from_pkcs8_der(std::span<const std::uint8_t> der) noexcept
    {
        constexpr std::uint8_t zero[] = {0x00}, one[] = {0x01};
        constexpr std::uint8_t ec_public_key[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};      // 1.2.840.10045.2.1
        constexpr std::uint8_t prime256v1[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};   // 1.2.840.10045.3.1.7
        using crypto::detail::der_is;
        using crypto::detail::der_reader;
        const auto refused = [] { return err(errc::invalid_private_key); };

        // PrivateKeyInfo ::= SEQUENCE { version INTEGER, privateKeyAlgorithm, privateKey OCTET STRING }
        der_reader outer(der);
        const auto info = outer.next(0x30);
        if (!info || !outer.done())
            return refused();
        der_reader in(*info);
        const auto version = in.next(0x02);
        const auto algorithm = version ? in.next(0x30) : std::nullopt;
        const auto wrapped = algorithm ? in.next(0x04) : std::nullopt;
        if (!wrapped || !in.done() || !der_is(*version, zero))
            return refused();
        der_reader alg(*algorithm);
        const auto id = alg.next(0x06);
        const auto curve = id ? alg.next(0x06) : std::nullopt;
        if (!curve || !alg.done() || !der_is(*id, ec_public_key) || !der_is(*curve, prime256v1))
            return refused();

        // ECPrivateKey ::= SEQUENCE { version INTEGER (1), privateKey OCTET STRING,
        //                             parameters [0] OPTIONAL, publicKey [1] BIT STRING OPTIONAL }
        der_reader wrap(*wrapped);
        const auto sequence = wrap.next(0x30);
        if (!sequence || !wrap.done())
            return refused();
        der_reader ec(*sequence);
        const auto ec_version = ec.next(0x02);
        const auto secret = ec_version ? ec.next(0x04) : std::nullopt;
        if (!secret || !der_is(*ec_version, one) || secret->size() != 32)
            return refused();
        if (ec.at(0xa0)) {
            const auto parameters = ec.next(0xa0);
            if (!parameters)
                return refused();
            der_reader named(*parameters);
            const auto again = named.next(0x06);
            if (!again || !named.done() || !der_is(*again, prime256v1))
                return refused();
        }
        std::optional<std::span<const std::uint8_t>> point;
        if (ec.at(0xa1)) {
            const auto tagged = ec.next(0xa1);
            if (!tagged)
                return refused();
            der_reader bits(*tagged);
            const auto string = bits.next(0x03);
            // no unused bits, then the uncompressed point: 0x04, x, y
            if (!string || !bits.done() || string->size() != 66 || (*string)[0] != 0x00 || (*string)[1] != 0x04)
                return refused();
            point = string->subspan(1);
        }
        if (!ec.done())
            return refused();

        auto key = from_bytes(secret->first<32>());
        if (!key.is_ok() || !point)
            return key;
        if (!p256::public_key::parse(*point).is_ok())
            return err(errc::invalid_public_key);
        // The key's own public key is public, and so is whether the file states it: revealed on purpose
        const std::array<std::uint8_t, 65> own = key.unwrap().public_key().uncompressed();
        if (!ct::declassify(ct::equal(own, *point)))
            return err(errc::invalid_public_key);
        return key;
    }

    /// \brief The public key, d G, in constant time.
    /// \return The key.
    [[nodiscard]] constexpr p256::public_key public_key() const noexcept
    {
        scalar d = to_scalar();
        std::uint64_t finite = 0;
        const affine_point p = point::mul_base(d).to_affine_ct(finite);
        secure_wipe(d);
        return p256::public_key(p);
    }

    /// \brief The key as a scalar (wipe it after use).
    /// \return d.
    [[nodiscard]] constexpr scalar to_scalar() const noexcept { return scalar::from_bytes_reduced(d_.reveal()); }

    /// \brief The key's bytes.
    /// \return 32 bytes.
    [[nodiscard]] constexpr std::span<const std::uint8_t, 32> reveal() const noexcept { return d_.reveal(); }

    /// \brief An explicit copy.
    /// \return The same key.
    [[nodiscard]] constexpr private_key clone() const noexcept { return private_key(d_.clone()); }

private:
    constexpr explicit private_key(secret_bytes<32>&& d) noexcept : d_(std::move(d)) {}

    secret_bytes<32> d_;
};

/// \brief An ECDSA signature: r and s, 32 bytes each, big-endian.
/// \ingroup p256
struct signature {
    std::array<std::uint8_t, 32> r{};   ///< r.
    std::array<std::uint8_t, 32> s{};   ///< s.

    /// \brief JOSE's form (RFC 7518 section 3.4): r || s, 64 bytes.
    /// \param rs The 64 bytes.
    /// \return The signature (range checks happen in `verify`).
    [[nodiscard]] static constexpr signature from_jose(std::span<const std::uint8_t, 64> rs) noexcept
    {
        signature sig;
        for (std::size_t i = 0; i < 32; ++i) {
            sig.r[i] = rs[i];
            sig.s[i] = rs[32 + i];
        }
        return sig;
    }

    /// \brief JOSE's form: r || s.
    /// \return 64 bytes.
    [[nodiscard]] constexpr std::array<std::uint8_t, 64> jose() const noexcept
    {
        std::array<std::uint8_t, 64> out{};
        for (std::size_t i = 0; i < 32; ++i) {
            out[i] = r[i];
            out[32 + i] = s[i];
        }
        return out;
    }

    /// \brief The DER form, SEQUENCE { r INTEGER, s INTEGER }.
    /// \return 8 to 72 bytes.
    [[nodiscard]] constexpr crypto::detail::der_signature der() const noexcept { return crypto::detail::ecdsa_der_encode(r, s); }

    /// \brief Strict DER (minimal, non-negative, at most 256 bits each, nothing trailing). Variable time; public data.
    /// \param der The DER.
    /// \return The signature, or `errc::invalid_signature`.
    [[nodiscard]] static constexpr result<signature, errc> from_der(std::span<const std::uint8_t> der) noexcept
    {
        const auto rs = crypto::detail::ecdsa_der_decode(der);
        if (!rs)
            return err(errc::invalid_signature);
        return ok(signature{rs->first, rs->second});
    }

    /// \brief Equality.
    /// \param a A signature.
    /// \param b Another.
    /// \return Whether r and s are equal.
    [[nodiscard]] friend constexpr bool operator==(const signature& a, const signature& b) noexcept = default;
};

/// \brief Signs a SHA-256 hash with RFC 6979 nonces, in constant time in the key and the nonce.
/// \ingroup p256
/// \param key The private key.
/// \param hash The SHA-256 of the message.
/// \return The signature, s as computed (not normalised).
[[nodiscard]] constexpr signature sign(const private_key& key, std::span<const std::uint8_t, 32> hash) noexcept
{
    const auto order = scalar::order_bytes();
    scalar d = key.to_scalar();
    scalar z = scalar::from_bytes_reduced(hash);
    secp256k1::rfc6979 nonces(key.reveal(), hash, order, {});
    for (;;) {
        const secret_bytes<32> kb = nonces.next();
        std::uint64_t below = 0;
        scalar k = scalar::from_bytes_ct(kb.reveal(), below);   // RFC 6979 gives 1 to n - 1: below is set
        std::uint64_t finite = 0;
        const affine_point big_r = point::mul_base(k).to_affine_ct(finite);
        std::uint64_t r_below = 0;
        const scalar r = scalar::from_bytes_ct(big_r.x.to_bytes(), r_below);   // r = x mod n
        scalar k_inverse = k.inverse();
        const scalar s = k_inverse * (z + r * d);
        secure_wipe(k);
        secure_wipe(k_inverse);
        // r or s of zero, with probability about 2^-256: the next RFC 6979 nonce. No `continue` (MSVC's C3615)
        if (!ct::declassify(r.is_zero_mask() | s.is_zero_mask())) {
            secure_wipe(d);
            secure_wipe(z);
            return {r.to_bytes(), s.to_bytes()};
        }
    }
}

/// \brief Verifies a signature over a SHA-256 hash (FIPS 186-5 section 6.4.2; either s). Variable time; public data
/// only.
/// \ingroup p256
/// \param key The signer's public key.
/// \param hash The SHA-256 of the message.
/// \param sig The signature.
/// \return Success, or `errc::invalid_signature`.
[[nodiscard]] constexpr result<void, errc> verify(const public_key& key, std::span<const std::uint8_t, 32> hash,
                                                  const signature& sig) noexcept
{
    const auto r = scalar::from_bytes(sig.r);
    const auto s = scalar::from_bytes(sig.s);
    if (!r || !s || r->is_zero() || s->is_zero())
        return err(errc::invalid_signature);
    const scalar w = s->inverse();
    const scalar z = scalar::from_bytes_reduced(hash);
    const point big_r = point::mul_add_public(z * w, *r * w, point(key.point()));
    const auto a = big_r.to_affine();
    if (!a)
        return err(errc::invalid_signature);
    std::uint64_t below = 0;
    if (!(scalar::from_bytes_ct(a->x.to_bytes(), below) == *r))
        return err(errc::invalid_signature);
    return ok();
}

} // namespace snicholls::crypto::p256

#endif /* snicholls_crypto_p256_ecdsa_hpp */
