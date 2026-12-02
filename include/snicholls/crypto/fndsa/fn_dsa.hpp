//
//  fn_dsa.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief FN-DSA (Falcon) signature verification: Falcon-512 and Falcon-1024, integers only. No signing.
/// \ingroup fndsa
///
/// \overview
/// Falcon is the lattice signature NIST selected in 2022 for its small signatures (666 bytes at level 1, against
/// ML-DSA's 2420); its standard is to be FIPS 206, "FN-DSA". This header verifies Falcon signatures. It does not
/// sign and does not make keys: both need Gaussian sampling over floating-point numbers, where constant time is
/// a matter of the processor and the compiler as much as of the source, and this library does not offer what it
/// cannot check. Verification needs none of it: integers modulo q = 12289.
///
/// **This is not a standard yet.** On 2026-12-03 NIST had published no FIPS 206, neither final nor draft (its
/// publication pages for FIPS 206 do not exist; its post-quantum project page, updated 2026-12-02, says the
/// standardisation of Falcon is under way). What is implemented is therefore the Falcon submission as NIST
/// selected it: **Falcon specification version 1.2 of 2020-10-01** (round 3; `falcon.pdf`,
/// https://falcon-sign.info), as its reference implementation computes it (`falcon-round3.zip` and the
/// `Falcon-impl-20211101` sources of the same site, whose verification, decoding and hashing files are the
/// same), and verified on the round-3 known-answer tests. NIST's status presentation on FIPS 206 (2025), as
/// reported on its pqc-forum list, describes changes from this version (separate pure and pre-hash forms; by the
/// participants' account also a hash that binds the public key): expect that a FIPS 206 signature will **not**
/// verify here, nor a signature of this version there. The names `fn_dsa_512` and `fn_dsa_1024` are the
/// parameter sets'; the bytes are Falcon 1.2's.
///
/// - `public_key<P>::from_bytes`: section 3.11.4, strict.
/// - `verify(key, message, signature, encoding)`: Algorithm 16 on a signature in the specification's encoding
///   (section 3.11.3): `signature_encoding::padded` (the normal form: 666 or 1280 bytes), `compressed` (the same
///   without padding, of variable length) or `fixed_width` (12 bits a coefficient: 809 or 1577 bytes).
/// - `open(key, signed_message)`: the NIST API's signed message (section 3.11.6): the message, when its
///   signature verifies.
/// - `hash_to_point`, `decode_compressed`, `decode_fixed_width`, `verify_point`: the steps, for the tests and for
///   protocols that frame signatures their own way.
///
/// Verification: the nonce and the message are hashed to a polynomial c modulo q (SHAKE256, rejection sampling
/// of 16-bit values); the signature's polynomial s2 is decoded; s1 = c - s2 h modulo x^n + 1 and q, by a number
/// theoretic transform; the signature holds when the squared norm of (s1, s2), coefficients taken between
/// -q/2 and q/2, is at most the parameter set's bound.
///
/// \relations
/// - SHAKE256 is snicholls-core's, through `detail/hashes.hpp`.
/// - Group: \ref fndsa.
///
/// \impls
/// One: 32-bit integer arithmetic, the transform's roots computed by the compiler. No floating point anywhere.
///
/// \contracts
/// - **Variable time; public data only.** A public key, a signature and a signed message are public; nothing
///   here is given a secret. (The specification's constant-time hashing variant, for messages that are
///   themselves secret, is not offered.)
/// - `constexpr` and `noexcept`; no allocation. A verification's working arrays are 4 n 16-bit and 32-bit
///   values: under 16 kB of stack for Falcon-1024.
/// - Complexity: one hash of the message and three transforms of n points.
///
/// \errors
/// `errc::invalid_length`: a public key, or a fixed-length signature, of the wrong length; a signed message too
/// short to hold its parts. `errc::invalid_public_key`: a wrong header byte or a coefficient of 12289 or more
/// (at these two degrees 14 n bits are whole bytes: there are no padding bits to check). `errc::invalid_signature`: everything else, without distinction: a header
/// byte that is not the encoding's for this parameter set, an encoding that is not canonical (see the gotchas),
/// or a norm above the bound.
///
/// \examples
/// \snippet fndsa/fn_dsa_demo.cpp fn_dsa
///
/// \perf
/// `benchmarks/fndsa/fn_dsa_benchmark.cpp`, BENCHMARKS.md. Tens of microseconds.
///
/// \testing
/// `tests/fndsa/fn_dsa_test.cpp`: the round-3 known-answer tests (`falcon512-KAT.rsp`, `falcon1024-KAT.rsp`;
/// the first 25 of each 100, `tests/fixtures/fndsa/`): every signed message opens to its message, and the same
/// signatures re-framed in the padded, compressed and fixed-width encodings verify; modified messages, nonces
/// and signatures are refused; each strict-decoding rule has a signature that breaks only it; the transform
/// against the schoolbook product; one known-answer verification by the compiler.
/// `demos/fndsa/fn_dsa_demo.cpp`.
///
/// \deps
/// `error.hpp`, `detail/hashes.hpp`; snicholls-core's `result`.
///
/// \gotchas
/// - **Experimental, and it will change when FIPS 206 is published.** See the overview: this is Falcon 1.2,
///   not FN-DSA as it will be standardised.
/// - Strict decoding, as the reference implementation's: one encoding for one signature. Refused: a "minus zero"
///   coefficient; a coefficient beyond 2047 in absolute value (the reference's limit, and the fixed-width
///   encoding's range; Algorithm 18 of the specification does not state it); non-zero bits after the last
///   coefficient; padding bytes that are not zero or a padded signature not of exactly the set's length; bytes
///   after an unpadded signature; -2048 in the fixed-width encoding; a header byte of another degree or encoding.
/// - A padded signature and the same signature unpadded are different byte strings that both verify, each under
///   its own `signature_encoding`: say which one the protocol uses, and do not treat signature bytes as unique
///   across encodings. Falcon is not claimed to be strongly unforgeable in this version.
/// - The NIST API's signed message carries the nonce before the message and the signature after it: `open`
///   returns a view into the caller's buffer.
/// - The message is hashed whole, after the 40-byte nonce: there is no pre-hash form and no context string here.
///
/// \status
/// Experimental; follows the Falcon specification version 1.2 (2020-10-01, the round-3 submission NIST selected)
/// and its reference implementation; no FIPS 206 draft was published on 2026-12-03; will change if the final
/// standard differs, as the reports of NIST's presentation indicate it will.

#ifndef snicholls_crypto_fndsa_fn_dsa_hpp
#define snicholls_crypto_fndsa_fn_dsa_hpp

#include <snicholls/core/result.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/error.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

/// \brief FN-DSA (Falcon) signature verification (Falcon specification 1.2).
namespace snicholls::crypto::fndsa {

/// \brief The modulus q.
inline constexpr std::uint32_t modulus = 12289;
/// \brief The length of a signature's nonce (the salt r) in bytes.
inline constexpr std::size_t nonce_bytes = 40;

/// \cond
namespace detail {

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
inline constexpr u32 q = modulus;

template <unsigned LogN, std::size_t SignatureBytes, u32 BetaSquared>
struct parameters {
    static constexpr unsigned logn = LogN;
    static constexpr std::size_t n = std::size_t{1} << LogN;
    static constexpr std::size_t public_key_bytes = 1 + (14 * n + 7) / 8;
    static constexpr std::size_t signature_bytes = SignatureBytes;                  // sbytelen: the padded encoding
    static constexpr std::size_t fixed_width_signature_bytes = 1 + nonce_bytes + (12 * n + 7) / 8;
    static constexpr u32 beta_squared = BetaSquared;                                // the bound on the squared norm
};

constexpr u32 power(u32 base, u32 exponent) noexcept
{
    u32 result = 1;
    for (; exponent != 0; exponent >>= 1) {
        if ((exponent & 1) != 0)
            result = result * base % q;
        base = base * base % q;
    }
    return result;
}

// The powers of a primitive 2n-th root of unity psi modulo q, in bit-reversed order: psi^n = -1, so the
// transform evaluates at the roots of x^n + 1. psi is the smallest such root (q - 1 = 2^12 * 3: one exists for
// every n up to 2048); which root is taken does not change a product
template <std::size_t N>
struct roots {
    std::array<u16, N> forward{}, inverse{};
    u32 inverse_n = 0;
};

template <unsigned LogN>
constexpr roots<std::size_t{1} << LogN> make_roots() noexcept
{
    constexpr std::size_t n = std::size_t{1} << LogN;
    u32 psi = 2;
    while (power(psi, static_cast<u32>(n)) != q - 1)
        ++psi;
    const u32 psi_inverse = power(psi, q - 2);
    roots<n> r{};
    for (std::size_t i = 0; i < n; ++i) {
        std::size_t reversed = 0;
        for (unsigned b = 0; b < LogN; ++b)
            reversed |= ((i >> b) & 1) << (LogN - 1 - b);
        r.forward[i] = static_cast<u16>(power(psi, static_cast<u32>(reversed)));
        r.inverse[i] = static_cast<u16>(power(psi_inverse, static_cast<u32>(reversed)));
    }
    r.inverse_n = power(static_cast<u32>(n), q - 2);
    return r;
}

template <unsigned LogN>
inline constexpr roots<std::size_t{1} << LogN> roots_of = make_roots<LogN>();

// a, coefficients below q, to its values at the roots of x^n + 1, and back
template <unsigned LogN>
constexpr void ntt(std::array<u16, std::size_t{1} << LogN>& a) noexcept
{
    constexpr std::size_t n = std::size_t{1} << LogN;
    const auto& zeta = roots_of<LogN>.forward;
    for (std::size_t length = n / 2, blocks = 1; length >= 1; length /= 2, blocks *= 2)
        for (std::size_t block = 0; block < blocks; ++block) {
            const u32 z = zeta[blocks + block];
            for (std::size_t j = block * 2 * length; j < block * 2 * length + length; ++j) {
                const u32 t = z * a[j + length] % q;
                a[j + length] = static_cast<u16>((a[j] + q - t) % q);
                a[j] = static_cast<u16>((a[j] + t) % q);
            }
        }
}

template <unsigned LogN>
constexpr void inverse_ntt(std::array<u16, std::size_t{1} << LogN>& a) noexcept
{
    constexpr std::size_t n = std::size_t{1} << LogN;
    const auto& zeta = roots_of<LogN>.inverse;
    for (std::size_t length = 1, blocks = n / 2; length < n; length *= 2, blocks /= 2)
        for (std::size_t block = 0; block < blocks; ++block) {
            const u32 z = zeta[blocks + block];
            for (std::size_t j = block * 2 * length; j < block * 2 * length + length; ++j) {
                const u32 t = a[j];
                a[j] = static_cast<u16>((t + a[j + length]) % q);
                a[j + length] = static_cast<u16>(z * ((t + q - a[j + length]) % q) % q);
            }
        }
    for (u16& x : a)
        x = static_cast<u16>(x * roots_of<LogN>.inverse_n % q);
}

} // namespace detail
/// \endcond

/// \brief Falcon-512: NIST security level 1. An 897-byte public key and a 666-byte signature.
/// \ingroup fndsa
struct fn_dsa_512 : detail::parameters<9, 666, 34034726> {
    /// \brief The parameter set's name in the specification.
    static constexpr std::string_view name = "Falcon-512";
};

/// \brief Falcon-1024: NIST security level 5. A 1793-byte public key and a 1280-byte signature.
/// \ingroup fndsa
struct fn_dsa_1024 : detail::parameters<10, 1280, 70265242> {
    /// \brief The parameter set's name in the specification.
    static constexpr std::string_view name = "Falcon-1024";
};

/// \brief A polynomial modulo q and x^n + 1: n coefficients from 0 to q - 1.
/// \ingroup fndsa
/// \tparam P The parameter set.
template <class P>
using point = std::array<std::uint16_t, P::n>;

/// \brief A signature's polynomial s2: n coefficients from -2047 to 2047.
/// \ingroup fndsa
/// \tparam P The parameter set.
template <class P>
using signature_polynomial = std::array<std::int16_t, P::n>;

/// \brief How a signature's bytes are laid out (specification 3.11.3). All start with a header byte and the nonce.
/// \ingroup fndsa
enum class signature_encoding {
    padded,       ///< Header 0011nnnn; compressed s2; zero bytes up to exactly the set's length (666 or 1280). The normal form.
    compressed,   ///< Header 0011nnnn; compressed s2 and nothing after it: a variable length.
    fixed_width,  ///< Header 0101nnnn; 12 bits a coefficient: 809 or 1577 bytes.
};

/// \brief A public key: the polynomial h. Public data.
/// \ingroup fndsa
/// \tparam P The parameter set: `fn_dsa_512` or `fn_dsa_1024`.
template <class P>
class public_key {
public:
    /// \brief The encoded key's length in bytes.
    static constexpr std::size_t size_bytes = P::public_key_bytes;

    /// \brief A key from its encoding (specification 3.11.4): the header byte 0000nnnn, then n coefficients of
    /// 14 bits, most significant bit first. Variable time; public data only.
    /// \param in The key as it was received.
    /// \return The key; `errc::invalid_length` for any other length than `size_bytes`; `errc::invalid_public_key`
    /// for another header byte or a coefficient of q or more.
    [[nodiscard]] static constexpr result<public_key, errc> from_bytes(std::span<const std::uint8_t> in) noexcept
    {
        if (in.size() != size_bytes)
            return err(errc::invalid_length);
        if (in[0] != P::logn)
            return err(errc::invalid_public_key);
        public_key key;
        std::uint32_t acc = 0;
        unsigned acc_bits = 0;
        std::size_t at = 1;
        for (std::size_t i = 0; i < P::n;) {
            acc = (acc << 8) | in[at++];
            acc_bits += 8;
            if (acc_bits >= 14) {
                acc_bits -= 14;
                const std::uint32_t w = (acc >> acc_bits) & 0x3fff;
                if (w >= modulus)
                    return err(errc::invalid_public_key);
                key.h_[i++] = static_cast<std::uint16_t>(w);
            }
        }
        if ((acc & ((std::uint32_t{1} << acc_bits) - 1)) != 0 || at != size_bytes)
            return err(errc::invalid_public_key);
        key.h_ntt_ = key.h_;
        detail::ntt<P::logn>(key.h_ntt_);
        return ok(key);
    }

    /// \brief The key's encoding.
    /// \return The bytes `from_bytes` reads.
    [[nodiscard]] constexpr std::array<std::uint8_t, size_bytes> to_bytes() const noexcept
    {
        std::array<std::uint8_t, size_bytes> out{};
        out[0] = static_cast<std::uint8_t>(P::logn);
        std::uint32_t acc = 0;
        unsigned acc_bits = 0;
        std::size_t at = 1;
        for (std::size_t i = 0; i < P::n; ++i) {
            acc = (acc << 14) | h_[i];
            acc_bits += 14;
            while (acc_bits >= 8) {
                acc_bits -= 8;
                out[at++] = static_cast<std::uint8_t>(acc >> acc_bits);
            }
        }
        if (acc_bits > 0)
            out[at] = static_cast<std::uint8_t>(acc << (8 - acc_bits));
        return out;
    }

    /// \brief The polynomial h.
    /// \return Its n coefficients, each below q.
    [[nodiscard]] constexpr const point<P>& h() const noexcept { return h_; }

    /// \brief h's values at the roots of x^n + 1, as verification multiplies by them.
    /// \return The transform of h.
    [[nodiscard]] constexpr const point<P>& h_transformed() const noexcept { return h_ntt_; }

    /// \brief Equality of the keys.
    /// \param a A key.
    /// \param b Another.
    /// \return Whether the polynomials agree.
    [[nodiscard]] friend constexpr bool operator==(const public_key& a, const public_key& b) noexcept { return a.h_ == b.h_; }

private:
    constexpr public_key() noexcept = default;

    point<P> h_{}, h_ntt_{};
};

/// \brief HashToPoint (Algorithm 3): the nonce and the message to a polynomial modulo q. Variable time; public
/// data only.
/// \ingroup fndsa
/// \tparam P The parameter set.
/// \param nonce The signature's 40-byte nonce r.
/// \param message The message.
/// \return c: SHAKE256(r || m) read as 16-bit big-endian values, those of 61445 = 5 q or more skipped, the rest
/// reduced modulo q.
template <class P>
[[nodiscard]] constexpr point<P> hash_to_point(std::span<const std::uint8_t, nonce_bytes> nonce, std::span<const std::uint8_t> message) noexcept
{
    crypto::detail::shake256 xof;
    xof.update(nonce);
    xof.update(message);
    point<P> c{};
    constexpr std::uint32_t limit = (65536 / modulus) * modulus;
    std::array<std::uint8_t, 64> block{};
    for (std::size_t i = 0; i < P::n;) {
        xof.squeeze(block);
        for (std::size_t j = 0; j < block.size() && i < P::n; j += 2) {
            const std::uint32_t t = (static_cast<std::uint32_t>(block[j]) << 8) | block[j + 1];
            if (t < limit)
                c[i++] = static_cast<std::uint16_t>(t % modulus);
        }
    }
    return c;
}

/// \brief Decompress (Algorithm 18), strictly: a compressed s2 from the bytes after the nonce. Variable time;
/// public data only.
/// \ingroup fndsa
/// \tparam P The parameter set.
/// \param in The bytes: the compressed coefficients, then nothing but zero bytes.
/// \param allow_padding Whether zero bytes may follow the byte holding the last coefficient (the padded
/// encoding) or none may (the compressed encoding, and the NIST API's).
/// \return s2, or `errc::invalid_signature`: the bytes end too early, a coefficient is "minus zero" or beyond
/// 2047 in absolute value, a bit after the last coefficient is set, or bytes follow that may not.
template <class P>
[[nodiscard]] constexpr result<signature_polynomial<P>, errc> decode_compressed(std::span<const std::uint8_t> in, bool allow_padding) noexcept
{
    signature_polynomial<P> s{};
    std::uint32_t acc = 0;
    unsigned acc_bits = 0;
    std::size_t at = 0;
    for (std::size_t i = 0; i < P::n; ++i) {
        if (at >= in.size())
            return err(errc::invalid_signature);
        acc = (acc << 8) | in[at++];   // the sign and the low seven bits
        const std::uint32_t b = acc >> acc_bits;
        const bool negative = (b & 128) != 0;
        std::uint32_t magnitude = b & 127;
        for (;;) {   // the high bits in unary: zeros, then a one
            if (acc_bits == 0) {
                if (at >= in.size())
                    return err(errc::invalid_signature);
                acc = (acc << 8) | in[at++];
                acc_bits = 8;
            }
            --acc_bits;
            if (((acc >> acc_bits) & 1) != 0)
                break;
            magnitude += 128;
            if (magnitude > 2047)
                return err(errc::invalid_signature);
        }
        if (negative && magnitude == 0)
            return err(errc::invalid_signature);
        s[i] = static_cast<std::int16_t>(negative ? -static_cast<std::int32_t>(magnitude) : static_cast<std::int32_t>(magnitude));
    }
    if ((acc & ((std::uint32_t{1} << acc_bits) - 1)) != 0)
        return err(errc::invalid_signature);
    if (!allow_padding && at != in.size())
        return err(errc::invalid_signature);
    for (; at < in.size(); ++at)
        if (in[at] != 0)
            return err(errc::invalid_signature);
    return ok(s);
}

/// \brief The fixed-width encoding of s2 (specification 3.11.3, encoding 10): 12 bits a coefficient, two's
/// complement, most significant bit first. Variable time; public data only.
/// \ingroup fndsa
/// \tparam P The parameter set.
/// \param in The bytes after the nonce: exactly 3 n / 2.
/// \return s2, or `errc::invalid_signature` for another length or the forbidden value -2048.
template <class P>
[[nodiscard]] constexpr result<signature_polynomial<P>, errc> decode_fixed_width(std::span<const std::uint8_t> in) noexcept
{
    if (in.size() != (12 * P::n + 7) / 8)
        return err(errc::invalid_signature);
    signature_polynomial<P> s{};
    for (std::size_t i = 0; i < P::n; i += 2) {   // two coefficients in three bytes
        const std::uint32_t a = (static_cast<std::uint32_t>(in[3 * i / 2]) << 4) | (in[3 * i / 2 + 1] >> 4);
        const std::uint32_t b = ((static_cast<std::uint32_t>(in[3 * i / 2 + 1]) & 15) << 8) | in[3 * i / 2 + 2];
        if (a == 0x800 || b == 0x800)
            return err(errc::invalid_signature);
        s[i] = static_cast<std::int16_t>(static_cast<std::int32_t>(a) - ((a & 0x800) != 0 ? 4096 : 0));
        s[i + 1] = static_cast<std::int16_t>(static_cast<std::int32_t>(b) - ((b & 0x800) != 0 ? 4096 : 0));
    }
    return ok(s);
}

/// \brief Algorithm 16's arithmetic: whether (c - s2 h, s2) is short enough. Variable time; public data only.
/// \ingroup fndsa
/// \tparam P The parameter set.
/// \param key The public key h.
/// \param c The hashed message, coefficients below q.
/// \param s2 The signature's polynomial.
/// \return Nothing when the squared norm of (s1, s2), s1 = c - s2 h with coefficients from -6144 to 6144, is at
/// most the set's bound; `errc::invalid_signature` otherwise.
template <class P>
[[nodiscard]] constexpr result<void, errc> verify_point(const public_key<P>& key, const point<P>& c, const signature_polynomial<P>& s2) noexcept
{
    point<P> t{};
    for (std::size_t i = 0; i < P::n; ++i)
        t[i] = static_cast<std::uint16_t>(s2[i] < 0 ? static_cast<std::int32_t>(modulus) + s2[i] : s2[i]);
    detail::ntt<P::logn>(t);
    const auto& h = key.h_transformed();
    for (std::size_t i = 0; i < P::n; ++i)
        t[i] = static_cast<std::uint16_t>(static_cast<std::uint32_t>(t[i]) * h[i] % modulus);
    detail::inverse_ntt<P::logn>(t);
    std::uint64_t norm = 0;
    for (std::size_t i = 0; i < P::n; ++i) {
        std::int64_t s1 = (static_cast<std::int64_t>(c[i]) + modulus - t[i]) % modulus;
        if (s1 > static_cast<std::int64_t>(modulus / 2))
            s1 -= modulus;
        norm += static_cast<std::uint64_t>(s1 * s1) + static_cast<std::uint64_t>(static_cast<std::int64_t>(s2[i]) * s2[i]);
    }
    if (norm > P::beta_squared)
        return err(errc::invalid_signature);
    return ok();
}

/// \brief Verify a signature in the specification's encoding (Algorithm 16; section 3.11.3). Variable time;
/// public data only.
/// \ingroup fndsa
/// \tparam P The parameter set, taken from the key.
/// \param key The signer's public key.
/// \param message The message that was signed.
/// \param signature The signature: the header byte, the 40-byte nonce, the encoded s2.
/// \param encoding The one layout accepted: `padded` unless the protocol says otherwise.
/// \return Nothing when the signature is the message's under the key; `errc::invalid_length` when a padded or
/// fixed-width signature is not of its exact length, or a compressed one is too short to hold a nonce;
/// `errc::invalid_signature` for everything else.
template <class P>
[[nodiscard]] constexpr result<void, errc> verify(const public_key<P>& key, std::span<const std::uint8_t> message,
                                                  std::span<const std::uint8_t> signature,
                                                  signature_encoding encoding = signature_encoding::padded) noexcept
{
    if ((encoding == signature_encoding::padded && signature.size() != P::signature_bytes) ||
        (encoding == signature_encoding::fixed_width && signature.size() != P::fixed_width_signature_bytes) ||
        signature.size() < 1 + nonce_bytes)
        return err(errc::invalid_length);
    const std::uint8_t header = static_cast<std::uint8_t>((encoding == signature_encoding::fixed_width ? 0x50 : 0x30) | P::logn);
    if (signature[0] != header)
        return err(errc::invalid_signature);
    const auto body = signature.subspan(1 + nonce_bytes);
    const auto s2 = encoding == signature_encoding::fixed_width ? decode_fixed_width<P>(body)
                                                                : decode_compressed<P>(body, encoding == signature_encoding::padded);
    if (!s2.is_ok())
        return err(errc::invalid_signature);
    return verify_point<P>(key, hash_to_point<P>(signature.subspan(1).template first<nonce_bytes>(), message), s2.unwrap());
}

/// \brief Open a signed message of the NIST API (specification 3.11.6): two bytes of signature length (big
/// endian), the 40-byte nonce, the message, then the signature: the header byte 0010nnnn and the compressed s2,
/// unpadded. Variable time; public data only.
/// \ingroup fndsa
/// \tparam P The parameter set, taken from the key.
/// \param key The signer's public key.
/// \param signed_message The whole package.
/// \return The message, a view into `signed_message`, when its signature verifies; `errc::invalid_length` when
/// the package is shorter than its own parts; `errc::invalid_signature` otherwise.
template <class P>
[[nodiscard]] constexpr result<std::span<const std::uint8_t>, errc> open(const public_key<P>& key, std::span<const std::uint8_t> signed_message) noexcept
{
    if (signed_message.size() < 2 + nonce_bytes)
        return err(errc::invalid_length);
    const std::size_t signature_length = (static_cast<std::size_t>(signed_message[0]) << 8) | signed_message[1];
    if (signature_length > signed_message.size() - 2 - nonce_bytes)
        return err(errc::invalid_length);
    const std::size_t message_length = signed_message.size() - 2 - nonce_bytes - signature_length;
    const auto nonce = signed_message.subspan(2).template first<nonce_bytes>();
    const auto message = signed_message.subspan(2 + nonce_bytes, message_length);
    const auto signature = signed_message.subspan(2 + nonce_bytes + message_length);
    if (signature.empty() || signature[0] != static_cast<std::uint8_t>(0x20 | P::logn))
        return err(errc::invalid_signature);
    const auto s2 = decode_compressed<P>(signature.subspan(1), false);
    if (!s2.is_ok())
        return err(errc::invalid_signature);
    const auto verdict = verify_point<P>(key, hash_to_point<P>(nonce, message), s2.unwrap());
    if (!verdict.is_ok())
        return err(errc::invalid_signature);
    return ok(message);
}

} // namespace snicholls::crypto::fndsa

#endif /* snicholls_crypto_fndsa_fn_dsa_hpp */
