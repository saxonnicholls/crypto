//
//  ml_kem.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief ML-KEM (FIPS 203, August 2024): the module-lattice key-encapsulation mechanism, ML-KEM-512, ML-KEM-768
/// and ML-KEM-1024, in constant time.
/// \ingroup mlkem
///
/// \overview
/// A key-encapsulation mechanism: the receiver makes a key pair and publishes the encapsulation key; a sender
/// encapsulates to it and gets a ciphertext and a 32-byte shared secret; the receiver decapsulates the ciphertext
/// with the decapsulation key and gets the same 32 bytes. The three parameter sets are one code, parameterised by
/// the module rank `K` (2, 3, 4):
///
/// | | `K` | encapsulation key | decapsulation key | ciphertext | shared secret |
/// |---|---|---|---|---|---|
/// | ML-KEM-512 | 2 | 800 | 1632 | 768 | 32 |
/// | ML-KEM-768 | 3 | 1184 | 2400 | 1088 | 32 |
/// | ML-KEM-1024 | 4 | 1568 | 3168 | 1568 | 32 |
///
/// - `keygen_internal<K>(d, z)`, `encaps_internal(ek, m)`, `decaps(dk, c)`: FIPS 203's ML-KEM.KeyGen_internal,
///   ML-KEM.Encaps_internal and ML-KEM.Decaps (algorithms 16, 17 and 21), deterministic.
/// - `generate_key<K>(random)` and `encapsulate(ek, random)`: ML-KEM.KeyGen and ML-KEM.Encaps (algorithms 19 and
///   20), drawing `d`, `z` and `m` from a snicholls-core `random_source_like`.
/// - `encapsulation_key<K>` and `decapsulation_key<K>`: keys that have passed FIPS 203's input checks. A key from
///   outside is read with `from_bytes`, which makes the checks of sections 7.2 and 7.3; there is no other way to
///   make one from bytes, so `encaps_internal` and `decaps` never see an unchecked key.
/// - `ml_kem<K>` (`ml_kem_512`, `ml_kem_768`, `ml_kem_1024`): the same operations as one type with fixed names and
///   sizes, the shape generic code takes a KEM in.
///
/// FIPS 203's input checks, as implemented:
///
/// - **Encapsulation key** (section 7.2): the length, then the modulus check: each 12-bit coefficient is decoded,
///   reduced and encoded again, and the key is refused (`errc::invalid_public_key`) unless the bytes come back.
/// - **Decapsulation key** (section 7.3): the length, then the hash check: SHA3-256 of the encapsulation key it
///   holds must be the hash it holds (`errc::invalid_private_key`).
/// - **Ciphertext** (section 7.3): the length, by its type, or `errc::invalid_length` from the overload that takes
///   any span. A ciphertext of the right length is never refused: a wrong one gives the implicit-rejection key.
///
/// \relations
/// - Hashes are snicholls-core's, through `detail/hashes.hpp`: H is SHA3-256, G is SHA3-512, J and the PRF are
///   SHAKE256, the matrix is expanded with SHAKE128.
/// - Randomness comes through snicholls-core's `random_source_like`; this library never asks the system itself.
/// - Group: \ref mlkem.
///
/// \impls
/// One. Coefficients are kept reduced in 16 bits; products are reduced by Barrett's method with a constant; the
/// number-theoretic transform is FIPS 203's algorithms 9 to 12 with the powers of 17 computed by the compiler. The
/// matrix A is never stored: each entry is sampled, used and dropped. Keys are kept as their FIPS 203 bytes and
/// decoded in each call.
///
/// \contracts
/// **Guarantees.**
/// - **Constant time** in every secret: `d`, `z`, `m`, the decapsulation key's secret polynomials and rejection
///   value, the noise, the decrypted message and the shared secret. No secret decides a branch, a loop bound or an
///   index. Compression and message encoding do not divide by q: the quotient is a multiplication by a constant and
///   a shift, corrected by masks (no KyberSlash). Decapsulation compares the ciphertext with its re-encryption
///   without an early exit and chooses between the key and the implicit-rejection key with a mask, never a branch.
/// - **Variable time; public data only**: the expansion of the matrix A from the public seed rho (rejection
///   sampling of SHAKE128 output), and the two `from_bytes` checks (a key's validity is public).
/// - What is revealed on purpose (`ct::declassify`): the seed rho, which key generation derives from `d` and
///   publishes in the encapsulation key; and the verdict of the decapsulation key's hash check.
/// - Secrets are wiped: the decapsulation key is a wiping type that only moves or `clone()`s, the shared secret is
///   a `secret_bytes<32>`, and every intermediate that depends on a secret is wiped before returning.
/// - Everything is `constexpr` and `noexcept`; no allocation. The largest objects on the stack are the keys and
///   ciphertext themselves and two or three vectors of K polynomials of 512 bytes: under 20 kB for ML-KEM-1024.
/// - Thread safety: the functions have no state; a key may be read from several threads.
///
/// \errors
/// `errc::invalid_length`: a key or ciphertext of the wrong number of bytes. `errc::invalid_public_key`: an
/// encapsulation key with a coefficient at or above q. `errc::invalid_private_key`: a decapsulation key whose hash
/// does not match its encapsulation key. `errc::random_failed`: the random source failed; nothing is returned.
///
/// \examples
/// \snippet mlkem/ml_kem_demo.cpp ml_kem
///
/// \perf
/// `benchmarks/mlkem/ml_kem_benchmark.cpp`, BENCHMARKS.md. Each operation is tens of microseconds; the time is
/// mostly Keccak.
///
/// \testing
/// `tests/mlkem/ml_kem_test.cpp`: NIST's ACVP vectors for ML-KEM keyGen and encapDecap (every group of the three
/// parameter sets: key generation, encapsulation, decapsulation, and the decapsulation-key and encapsulation-key
/// checks), Wycheproof's ML-KEM files, the accumulated vectors of the Go standard library's `crypto/mlkem` (100
/// and 10,000 random key pairs, encapsulations and rejected ciphertexts hashed into one value), one ACVP
/// encapsulation computed by the compiler, and the arithmetic's own identities. `demos/mlkem/ml_kem_demo.cpp`.
///
/// \deps
/// `constant_time.hpp`, `secret.hpp`, `error.hpp`, `detail/hashes.hpp`; snicholls-core's `result` and
/// `concepts/random_source.hpp`.
///
/// \gotchas
/// - `d`, `z` and `m` must be fresh, uniformly random and secret: they are the whole security of the key and of
///   the shared secret. `keygen_internal` and `encaps_internal` exist for test vectors and for protocols that
///   derive the seeds themselves (X-Wing); everything else calls `generate_key` and `encapsulate`.
/// - Decapsulation never fails on a ciphertext of the right length: a forged or damaged one gives a key the sender
///   does not have, and the protocol finds out when that key opens nothing.
/// - The decapsulation key here is FIPS 203's expanded form (2400 bytes for ML-KEM-768). A caller who wants to keep
///   64 bytes keeps `d` and `z` and calls `keygen_internal` again.
/// - The shared secret is uniformly random and may be used as a key, but ML-KEM does not bind it to the ciphertext
///   in every model: a protocol that needs that binding hashes the ciphertext in as well.
///
/// \status
/// Experimental (0.8).

#ifndef snicholls_crypto_mlkem_ml_kem_hpp
#define snicholls_crypto_mlkem_ml_kem_hpp

#include <snicholls/core/concepts/random_source.hpp>
#include <snicholls/core/result.hpp>
#include <snicholls/crypto/constant_time.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

/// \brief ML-KEM (FIPS 203).
namespace snicholls::crypto::mlkem {

/// \brief Whether `K` is the rank of a FIPS 203 parameter set: 2 (ML-KEM-512), 3 (ML-KEM-768) or 4 (ML-KEM-1024).
/// \ingroup mlkem
/// \tparam K The rank.
template <std::size_t K>
inline constexpr bool is_rank = K == 2 || K == 3 || K == 4;

/// \brief The length of a seed (`d`, `z`), of the encapsulation randomness `m` and of the shared secret: 32.
/// \ingroup mlkem
inline constexpr std::size_t seed_size = 32;

/// \brief The length of the shared secret: 32 bytes for every parameter set.
/// \ingroup mlkem
inline constexpr std::size_t shared_secret_size = 32;

/// \brief The length of an encapsulation key: 384 K + 32 bytes.
/// \ingroup mlkem
/// \tparam K The rank.
template <std::size_t K>
inline constexpr std::size_t encapsulation_key_size = 384 * K + 32;

/// \brief The length of a decapsulation key: 768 K + 96 bytes.
/// \ingroup mlkem
/// \tparam K The rank.
template <std::size_t K>
inline constexpr std::size_t decapsulation_key_size = 768 * K + 96;

/// \brief The length of a ciphertext: 32 (d_u K + d_v) bytes.
/// \ingroup mlkem
/// \tparam K The rank.
template <std::size_t K>
inline constexpr std::size_t ciphertext_size = 32 * ((K == 4 ? 11 : 10) * K + (K == 4 ? 5 : 4));

/// \brief A ciphertext's bytes.
/// \ingroup mlkem
/// \tparam K The rank.
template <std::size_t K>
using ciphertext = std::array<std::uint8_t, ciphertext_size<K>>;

namespace detail {

// The modulus, and a polynomial of Z_q[X] / (X^256 + 1) or its NTT form: 256 coefficients, each kept in [0, q)
inline constexpr std::uint32_t q = 3329;
using poly = std::array<std::uint16_t, 256>;
template <std::size_t K>
using poly_vector = std::array<poly, K>;

// FIPS 203's table 2
template <std::size_t K>
inline constexpr std::size_t eta1 = K == 2 ? 3 : 2;
inline constexpr std::size_t eta2 = 2;
template <std::size_t K>
inline constexpr std::size_t du = K == 4 ? 11 : 10;
template <std::size_t K>
inline constexpr std::size_t dv = K == 4 ? 5 : 4;

// x in [0, 2q) to [0, q): the subtraction's borrow becomes a mask
constexpr std::uint16_t reduce_once(std::uint32_t x) noexcept
{
    const std::uint32_t t = x - q;
    return static_cast<std::uint16_t>(t + ((std::uint32_t{0} - (t >> 31)) & q));
}

// x in [0, 2 q^2] to [0, q), by Barrett: floor(2^24 / q) = 5039, and the estimate of the quotient is short by at
// most one. No division: the operands are secret
constexpr std::uint16_t reduce(std::uint32_t x) noexcept
{
    const auto quotient = static_cast<std::uint32_t>((std::uint64_t{x} * 5039) >> 24);
    return reduce_once(x - quotient * q);
}

constexpr std::uint16_t add(std::uint16_t a, std::uint16_t b) noexcept { return reduce_once(std::uint32_t{a} + b); }
constexpr std::uint16_t subtract(std::uint16_t a, std::uint16_t b) noexcept { return reduce_once(std::uint32_t{a} + q - b); }
constexpr std::uint16_t multiply(std::uint16_t a, std::uint16_t b) noexcept { return reduce(std::uint32_t{a} * b); }

// The powers of 17, the primitive 256th root of unity mod q, for the tables below: public constants, computed by
// the compiler (the one use of % in this file)
inline constexpr std::array<std::uint16_t, 256> powers_of_17 = [] {
    std::array<std::uint16_t, 256> t{};
    std::uint32_t r = 1;
    for (auto& x : t) {
        x = static_cast<std::uint16_t>(r);
        r = r * 17 % q;
    }
    return t;
}();

constexpr unsigned bit_reverse_7(unsigned x) noexcept
{
    unsigned r = 0;
    for (unsigned i = 0; i < 7; ++i)
        r |= ((x >> i) & 1u) << (6 - i);
    return r;
}

// zeta^BitRev7(i), the NTT's roots (FIPS 203 appendix A, first table)
inline constexpr std::array<std::uint16_t, 128> zetas = [] {
    std::array<std::uint16_t, 128> t{};
    for (unsigned i = 0; i < 128; ++i)
        t[i] = powers_of_17[bit_reverse_7(i)];
    return t;
}();

// zeta^(2 BitRev7(i) + 1), the moduli X^2 - gamma of the base-case products (appendix A, second table)
inline constexpr std::array<std::uint16_t, 128> gammas = [] {
    std::array<std::uint16_t, 128> t{};
    for (unsigned i = 0; i < 128; ++i)
        t[i] = powers_of_17[2 * bit_reverse_7(i) + 1];
    return t;
}();

// Algorithm 9, NTT, in place
constexpr void ntt(poly& f) noexcept
{
    std::size_t i = 1;
    for (std::size_t len = 128; len >= 2; len /= 2) {
        for (std::size_t start = 0; start < 256; start += 2 * len) {
            const std::uint16_t zeta = zetas[i++];
            for (std::size_t j = start; j < start + len; ++j) {
                const std::uint16_t t = multiply(zeta, f[j + len]);
                f[j + len] = subtract(f[j], t);
                f[j] = add(f[j], t);
            }
        }
    }
}

// Algorithm 10, the inverse NTT, in place; 3303 is 128^-1 mod q
constexpr void inverse_ntt(poly& f) noexcept
{
    std::size_t i = 127;
    for (std::size_t len = 2; len <= 128; len *= 2) {
        for (std::size_t start = 0; start < 256; start += 2 * len) {
            const std::uint16_t zeta = zetas[i--];
            for (std::size_t j = start; j < start + len; ++j) {
                const std::uint16_t t = f[j];
                f[j] = add(t, f[j + len]);
                f[j + len] = multiply(zeta, subtract(f[j + len], t));
            }
        }
    }
    for (auto& c : f)
        c = multiply(c, 3303);
}

// Algorithms 11 and 12, MultiplyNTTs, added to an accumulator: acc += a * b in the NTT domain
constexpr void multiply_add(poly& acc, const poly& a, const poly& b) noexcept
{
    for (std::size_t i = 0; i < 128; ++i) {
        const std::uint32_t a0 = a[2 * i], a1 = a[2 * i + 1], b0 = b[2 * i], b1 = b[2 * i + 1];
        const std::uint16_t c0 = reduce(a0 * b0 + std::uint32_t{reduce(a1 * b1)} * gammas[i]);
        const std::uint16_t c1 = reduce(a0 * b1 + a1 * b0);
        acc[2 * i] = add(acc[2 * i], c0);
        acc[2 * i + 1] = add(acc[2 * i + 1], c1);
    }
}

constexpr void add_to(poly& acc, const poly& a) noexcept
{
    for (std::size_t i = 0; i < 256; ++i)
        acc[i] = add(acc[i], a[i]);
}

// Algorithm 7, SampleNTT: a uniform polynomial in the NTT domain from SHAKE128(rho || first || second), by
// rejection. Variable time; public data only: rho is the public seed of the matrix
constexpr poly sample_ntt(std::span<const std::uint8_t, 32> rho, std::uint8_t first, std::uint8_t second) noexcept
{
    crypto::detail::shake128 xof;
    xof.update(rho);
    const std::array<std::uint8_t, 2> indices{first, second};
    xof.update(indices);
    poly a{};
    std::array<std::uint8_t, 168> block{};   // one block of SHAKE128, a whole number of 3-byte draws
    for (std::size_t j = 0; j < 256;) {
        xof.squeeze(block);
        for (std::size_t at = 0; at < block.size() && j < 256; at += 3) {
            const std::uint32_t d1 = std::uint32_t{block[at]} | ((std::uint32_t{block[at + 1]} & 0x0f) << 8);
            const std::uint32_t d2 = (std::uint32_t{block[at + 1]} >> 4) | (std::uint32_t{block[at + 2]} << 4);
            if (d1 < q)
                a[j++] = static_cast<std::uint16_t>(d1);
            if (d2 < q && j < 256)
                a[j++] = static_cast<std::uint16_t>(d2);
        }
    }
    return a;
}

// Algorithm 8, SamplePolyCBD_eta, on PRF_eta(seed, nonce) = SHAKE256(seed || nonce, 64 eta bytes): a polynomial
// with small coefficients, each the difference of two sums of eta bits. Constant time: every bit is read by its
// position
template <std::size_t Eta>
constexpr poly sample_cbd(std::span<const std::uint8_t, 32> seed, std::uint8_t nonce) noexcept
{
    crypto::detail::shake256 prf;
    prf.update(seed);
    const std::array<std::uint8_t, 1> n{nonce};
    prf.update(n);
    std::array<std::uint8_t, 64 * Eta> b{};
    prf.squeeze(b);
    poly f{};
    for (std::size_t i = 0; i < 256; ++i) {
        std::uint32_t x = 0, y = 0;
        for (std::size_t j = 0; j < Eta; ++j) {
            const std::size_t bx = 2 * i * Eta + j, by = bx + Eta;
            x += (std::uint32_t{b[bx >> 3]} >> (bx & 7)) & 1u;
            y += (std::uint32_t{b[by >> 3]} >> (by & 7)) & 1u;
        }
        f[i] = reduce_once(x + q - y);
    }
    secure_wipe(b);
    return f;
}

// Compress_d (section 4.2.1): round(2^d x / q) mod 2^d. The quotient by Barrett, short by at most one, so the
// remainder is in [0, 2q) and rounds to 0, 1 or 2 more, by masks. No division by q: x is secret (KyberSlash)
template <std::size_t D>
constexpr std::uint16_t compress(std::uint16_t x) noexcept
{
    const std::uint32_t dividend = std::uint32_t{x} << D;
    auto quotient = static_cast<std::uint32_t>((std::uint64_t{dividend} * 5039) >> 24);
    const std::uint32_t remainder = dividend - quotient * q;
    quotient += ((q / 2 - remainder) >> 31) & 1u;       // remainder above q/2: round up
    quotient += ((q + q / 2 - remainder) >> 31) & 1u;   // remainder above q + q/2: and once more
    return static_cast<std::uint16_t>(quotient & ((std::uint32_t{1} << D) - 1));
}

// Decompress_d: round(q y / 2^d)
template <std::size_t D>
constexpr std::uint16_t decompress(std::uint16_t y) noexcept
{
    return static_cast<std::uint16_t>((std::uint32_t{y} * q + (std::uint32_t{1} << (D - 1))) >> D);
}

// Algorithm 5, ByteEncode_d, of coefficients below 2^d (below q for d = 12): 32 d bytes
template <std::size_t D>
constexpr void byte_encode(std::span<std::uint8_t, 32 * D> out, const poly& f) noexcept
{
    std::uint32_t acc = 0;
    std::size_t bits = 0, at = 0;
    for (std::size_t i = 0; i < 256; ++i) {
        acc |= std::uint32_t{f[i]} << bits;
        bits += D;
        while (bits >= 8) {
            out[at++] = static_cast<std::uint8_t>(acc);
            acc >>= 8;
            bits -= 8;
        }
    }
}

// Algorithm 6, ByteDecode_d; for d = 12 the coefficients are reduced mod q, as the algorithm says
template <std::size_t D>
constexpr poly byte_decode(std::span<const std::uint8_t, 32 * D> in) noexcept
{
    poly f{};
    std::uint32_t acc = 0;
    std::size_t bits = 0, at = 0;
    for (std::size_t i = 0; i < 256; ++i) {
        while (bits < D) {
            acc |= std::uint32_t{in[at++]} << bits;
            bits += 8;
        }
        const std::uint32_t c = acc & ((std::uint32_t{1} << D) - 1);
        f[i] = D == 12 ? reduce_once(c) : static_cast<std::uint16_t>(c);
        acc >>= D;
        bits -= D;
    }
    return f;
}

// ByteEncode_d(Compress_d(f)) and Decompress_d(ByteDecode_d(bytes))
template <std::size_t D>
constexpr void compress_encode(std::span<std::uint8_t, 32 * D> out, const poly& f) noexcept
{
    poly c{};
    for (std::size_t i = 0; i < 256; ++i)
        c[i] = compress<D>(f[i]);
    byte_encode<D>(out, c);
    secure_wipe(c);
}

template <std::size_t D>
constexpr poly decode_decompress(std::span<const std::uint8_t, 32 * D> in) noexcept
{
    poly f = byte_decode<D>(in);
    for (auto& c : f)
        c = decompress<D>(c);
    return f;
}

// out[i] += sum over j of A[i][j] * v[j] (of A[j][i] when transposed), with A[i][j] = SampleNTT(rho || j || i):
// the matrix is sampled an entry at a time and never stored
template <std::size_t K>
constexpr void matrix_multiply_add(poly_vector<K>& out, std::span<const std::uint8_t, 32> rho, const poly_vector<K>& v,
                                   bool transposed) noexcept
{
    for (std::size_t i = 0; i < K; ++i) {
        for (std::size_t j = 0; j < K; ++j) {
            const auto row = static_cast<std::uint8_t>(i), column = static_cast<std::uint8_t>(j);
            const poly a = transposed ? sample_ntt(rho, row, column) : sample_ntt(rho, column, row);
            multiply_add(out[i], a, v[j]);
        }
    }
}

// Algorithm 13, K-PKE.KeyGen: ek = ByteEncode12(t) || rho and dk = ByteEncode12(s), from the seed d
template <std::size_t K>
constexpr void k_pke_keygen(std::span<std::uint8_t, 384 * K + 32> ek, std::span<std::uint8_t, 384 * K> dk,
                            std::span<const std::uint8_t, 32> d) noexcept
{
    crypto::detail::sha3_512 g;
    g.update(d);
    const std::array<std::uint8_t, 1> rank{static_cast<std::uint8_t>(K)};
    g.update(rank);
    auto seeds = g.finish();
    // rho is published in the encapsulation key: revealed on purpose. sigma, the other half, stays secret
    std::array<std::uint8_t, 32> rho{}, sigma{};
    for (std::size_t i = 0; i < 32; ++i) {
        rho[i] = seeds[i];
        sigma[i] = seeds[32 + i];
    }
    rho = ct::declassify(rho);
    secure_wipe(seeds);

    poly_vector<K> s{}, t{};
    std::uint8_t nonce = 0;
    for (auto& p : s) {
        p = sample_cbd<eta1<K>>(sigma, nonce++);
        ntt(p);
    }
    for (auto& p : t) {   // t starts as the noise e, in the NTT domain
        p = sample_cbd<eta1<K>>(sigma, nonce++);
        ntt(p);
    }
    matrix_multiply_add<K>(t, rho, s, false);
    for (std::size_t i = 0; i < K; ++i) {
        byte_encode<12>(ek.subspan(384 * i).template first<384>(), t[i]);
        byte_encode<12>(dk.subspan(384 * i).template first<384>(), s[i]);
    }
    for (std::size_t i = 0; i < 32; ++i)
        ek[384 * K + i] = rho[i];
    secure_wipe(sigma);
    secure_wipe(s);
    secure_wipe(t);
}

// Algorithm 14, K-PKE.Encrypt, of the message m under ek with the randomness r. ek's coefficients are reduced as
// they are decoded, so a key that was not checked (the copy inside a decapsulation key) is still computed with
template <std::size_t K>
constexpr void k_pke_encrypt(std::span<std::uint8_t, ciphertext_size<K>> c, std::span<const std::uint8_t, 384 * K + 32> ek,
                             std::span<const std::uint8_t, 32> m, std::span<const std::uint8_t, 32> r) noexcept
{
    const auto rho = ek.template last<32>();
    poly_vector<K> y{}, u{};
    std::uint8_t nonce = 0;
    for (auto& p : y) {
        p = sample_cbd<eta1<K>>(r, nonce++);
        ntt(p);
    }
    matrix_multiply_add<K>(u, rho, y, true);
    poly v{};
    for (std::size_t i = 0; i < K; ++i) {
        inverse_ntt(u[i]);
        poly e1 = sample_cbd<eta2>(r, nonce++);
        add_to(u[i], e1);
        secure_wipe(e1);
        const poly t = byte_decode<12>(ek.subspan(384 * i).template first<384>());
        multiply_add(v, t, y[i]);
    }
    inverse_ntt(v);
    poly e2 = sample_cbd<eta2>(r, nonce);
    add_to(v, e2);
    poly mu = decode_decompress<1>(m);
    add_to(v, mu);
    for (std::size_t i = 0; i < K; ++i)
        compress_encode<du<K>>(c.subspan(32 * du<K> * i).template first<32 * du<K>>(), u[i]);
    compress_encode<dv<K>>(c.template last<32 * dv<K>>(), v);
    secure_wipe(y);
    secure_wipe(u);
    secure_wipe(v);
    secure_wipe(e2);
    secure_wipe(mu);
}

// Algorithm 15, K-PKE.Decrypt: the message of the ciphertext c under dk = ByteEncode12(s)
template <std::size_t K>
constexpr std::array<std::uint8_t, 32> k_pke_decrypt(std::span<const std::uint8_t, 384 * K> dk,
                                                     std::span<const std::uint8_t, ciphertext_size<K>> c) noexcept
{
    poly product{};
    for (std::size_t i = 0; i < K; ++i) {
        poly u = decode_decompress<du<K>>(c.subspan(32 * du<K> * i).template first<32 * du<K>>());
        ntt(u);
        poly s = byte_decode<12>(dk.subspan(384 * i).template first<384>());
        multiply_add(product, s, u);
        secure_wipe(s);
    }
    inverse_ntt(product);
    poly w = decode_decompress<dv<K>>(c.template last<32 * dv<K>>());
    for (std::size_t i = 0; i < 256; ++i)
        w[i] = subtract(w[i], product[i]);
    std::array<std::uint8_t, 32> m{};
    compress_encode<1>(std::span<std::uint8_t, 32>(m), w);
    secure_wipe(product);
    secure_wipe(w);
    return m;
}

struct key_access;

} // namespace detail

/// \brief An ML-KEM encapsulation key (the public key) that has passed FIPS 203's checks.
/// \ingroup mlkem
///
/// Made by key generation, or from bytes by `from_bytes`, which checks the length and the modulus (section 7.2).
/// There is no other way to make one, so encapsulation never runs on an unchecked key.
/// \tparam K The rank: 2, 3 or 4.
template <std::size_t K>
class encapsulation_key {
    static_assert(is_rank<K>, "ML-KEM's rank is 2, 3 or 4");

public:
    /// \brief The number of bytes: 384 K + 32.
    static constexpr std::size_t size_bytes = encapsulation_key_size<K>;
    /// \brief The key's bytes: ByteEncode12 of the vector t, then the 32-byte seed rho.
    using bytes_type = std::array<std::uint8_t, size_bytes>;

    /// \brief Reads an encapsulation key, with FIPS 203's checks. Variable time; public data only.
    /// \param bytes The key as it was published.
    /// \return The key; `errc::invalid_length` unless there are `size_bytes` bytes; `errc::invalid_public_key` when
    /// a coefficient is at or above q (the bytes do not survive decoding and encoding again).
    [[nodiscard]] static constexpr result<encapsulation_key, errc> from_bytes(std::span<const std::uint8_t> bytes) noexcept
    {
        if (bytes.size() != size_bytes)
            return err(errc::invalid_length);
        encapsulation_key key;
        for (std::size_t i = 0; i < size_bytes; ++i)
            key.bytes_[i] = bytes[i];
        std::array<std::uint8_t, 384> again{};
        for (std::size_t i = 0; i < K; ++i) {
            const auto encoded = std::span<const std::uint8_t, size_bytes>(key.bytes_).subspan(384 * i).template first<384>();
            detail::byte_encode<12>(again, detail::byte_decode<12>(encoded));
            for (std::size_t j = 0; j < 384; ++j) {
                if (again[j] != encoded[j])
                    return err(errc::invalid_public_key);
            }
        }
        return ok(key);
    }

    /// \brief The key's bytes, to publish.
    /// \return A reference valid while this key lives.
    [[nodiscard]] constexpr const bytes_type& bytes() const noexcept { return bytes_; }

    /// \brief Equality of the bytes.
    /// \param a A key.
    /// \param b Another.
    /// \return Whether the bytes agree.
    [[nodiscard]] friend constexpr bool operator==(const encapsulation_key& a, const encapsulation_key& b) noexcept = default;

private:
    friend struct detail::key_access;
    constexpr encapsulation_key() noexcept = default;

    bytes_type bytes_{};
};

/// \brief An ML-KEM decapsulation key (the private key) that has passed FIPS 203's checks: secret, wiped when it
/// dies, moved or `clone()`d but never copied.
/// \ingroup mlkem
///
/// FIPS 203's expanded form: ByteEncode12 of the secret vector s, the encapsulation key, its SHA3-256 hash, and the
/// implicit-rejection value z. Made by key generation, or from bytes by `from_bytes`, which checks the length and
/// the hash (section 7.3).
/// \tparam K The rank: 2, 3 or 4.
template <std::size_t K>
class decapsulation_key {
    static_assert(is_rank<K>, "ML-KEM's rank is 2, 3 or 4");

public:
    /// \brief The number of bytes: 768 K + 96.
    static constexpr std::size_t size_bytes = decapsulation_key_size<K>;

    /// \brief Reads a decapsulation key, with FIPS 203's checks. The bytes are copied; the caller wipes its own.
    /// \param bytes The key, FIPS 203's expanded form.
    /// \return The key; `errc::invalid_length` unless there are `size_bytes` bytes; `errc::invalid_private_key`
    /// when the hash it holds is not SHA3-256 of the encapsulation key it holds.
    [[nodiscard]] static constexpr result<decapsulation_key, errc> from_bytes(std::span<const std::uint8_t> bytes) noexcept
    {
        if (bytes.size() != size_bytes)
            return err(errc::invalid_length);
        decapsulation_key key;
        const auto own = key.bytes_.reveal_mutable();
        for (std::size_t i = 0; i < size_bytes; ++i)
            own[i] = bytes[i];
        const auto hash = crypto::detail::sha3_256::hash(key.encapsulation_key_bytes());
        if (!ct::declassify(ct::equal(hash, key.bytes_.reveal().template subspan<768 * K + 32, 32>())))
            return err(errc::invalid_private_key);
        return ok(std::move(key));
    }

    decapsulation_key(const decapsulation_key&) = delete;
    decapsulation_key& operator=(const decapsulation_key&) = delete;

    /// \brief Takes the key of `other`, which is wiped.
    constexpr decapsulation_key(decapsulation_key&&) noexcept = default;

    /// \brief Wipes this, takes the key of `other`, which is wiped.
    /// \return `*this`.
    constexpr decapsulation_key& operator=(decapsulation_key&&) noexcept = default;

    /// \brief Wipes the key.
    constexpr ~decapsulation_key() = default;

    /// \brief An explicit second copy.
    /// \return A key with the same bytes.
    [[nodiscard]] constexpr decapsulation_key clone() const noexcept
    {
        decapsulation_key copy;
        copy.bytes_ = bytes_.clone();
        return copy;
    }

    /// \brief The key's bytes, read-only: secret.
    /// \return A view valid while this key lives.
    [[nodiscard]] constexpr std::span<const std::uint8_t, size_bytes> reveal() const noexcept { return bytes_.reveal(); }

    /// \brief The bytes of the encapsulation key this key holds: public. For a key read by `from_bytes` they are
    /// what its hash covers, but have not had the modulus check: `mlkem::encapsulation_key<K>::from_bytes` makes it.
    /// \return A view valid while this key lives.
    [[nodiscard]] constexpr std::span<const std::uint8_t, encapsulation_key_size<K>> encapsulation_key_bytes() const noexcept
    {
        return bytes_.reveal().template subspan<384 * K, encapsulation_key_size<K>>();
    }

    /// \brief Constant-time equality.
    /// \param a A key.
    /// \param b Another.
    /// \return Whether the bytes agree.
    [[nodiscard]] friend constexpr bool operator==(const decapsulation_key& a, const decapsulation_key& b) noexcept
    {
        return a.bytes_ == b.bytes_;
    }

private:
    friend struct detail::key_access;
    constexpr decapsulation_key() noexcept = default;

    secret_bytes<size_bytes> bytes_;
};

/// \brief A key pair: what key generation returns.
/// \ingroup mlkem
/// \tparam K The rank: 2, 3 or 4.
template <std::size_t K>
struct key_pair {
    encapsulation_key<K> ek;   ///< The encapsulation key, to publish.
    decapsulation_key<K> dk;   ///< The decapsulation key, to keep.
};

/// \brief What encapsulation returns: the ciphertext to send and the shared secret to keep.
/// \ingroup mlkem
/// \tparam K The rank: 2, 3 or 4.
template <std::size_t K>
struct encapsulation {
    ciphertext<K> ct{};                              ///< The ciphertext, for the holder of the decapsulation key.
    secret_bytes<shared_secret_size> shared_secret;  ///< The 32-byte shared secret.
};

namespace detail {

// The one door to the keys' private constructors: key generation fills them, and nothing else
struct key_access {
    template <std::size_t K>
    static constexpr key_pair<K> generate(std::span<const std::uint8_t, 32> d, std::span<const std::uint8_t, 32> z) noexcept
    {
        key_pair<K> pair{encapsulation_key<K>{}, decapsulation_key<K>{}};
        const auto dk = pair.dk.bytes_.reveal_mutable();
        k_pke_keygen<K>(std::span<std::uint8_t, 384 * K + 32>(pair.ek.bytes_), dk.template first<384 * K>(), d);
        const auto h = crypto::detail::sha3_256::hash(pair.ek.bytes_);
        for (std::size_t i = 0; i < 384 * K + 32; ++i)
            dk[384 * K + i] = pair.ek.bytes_[i];
        for (std::size_t i = 0; i < 32; ++i) {
            dk[768 * K + 32 + i] = h[i];
            dk[768 * K + 64 + i] = z[i];
        }
        return pair;
    }
};

} // namespace detail

/// \brief ML-KEM.KeyGen_internal (FIPS 203, algorithm 16): the key pair of the seeds `d` and `z`. Constant time.
/// \ingroup mlkem
/// \tparam K The rank: 2 (ML-KEM-512), 3 (ML-KEM-768) or 4 (ML-KEM-1024).
/// \param d The seed of the key: 32 uniformly random bytes, secret.
/// \param z The implicit-rejection value: 32 uniformly random bytes, secret.
/// \return The key pair.
template <std::size_t K>
[[nodiscard]] constexpr key_pair<K> keygen_internal(std::span<const std::uint8_t, seed_size> d,
                                                    std::span<const std::uint8_t, seed_size> z) noexcept
{
    static_assert(is_rank<K>, "ML-KEM's rank is 2, 3 or 4");
    return detail::key_access::generate<K>(d, z);
}

/// \brief ML-KEM.Encaps_internal (FIPS 203, algorithm 17): a ciphertext and its shared secret, from the
/// randomness `m`. Constant time in `m`.
/// \ingroup mlkem
/// \tparam K The rank, from the key.
/// \param ek The receiver's encapsulation key (checked when it was read).
/// \param m The randomness: 32 uniformly random bytes, secret, never used twice.
/// \return The ciphertext and the shared secret.
template <std::size_t K>
[[nodiscard]] constexpr encapsulation<K> encaps_internal(const encapsulation_key<K>& ek,
                                                         std::span<const std::uint8_t, seed_size> m) noexcept
{
    const auto h = crypto::detail::sha3_256::hash(ek.bytes());
    crypto::detail::sha3_512 g;
    g.update(m);
    g.update(h);
    auto key_and_r = g.finish();   // (K, r) = G(m || H(ek))
    encapsulation<K> out;
    detail::k_pke_encrypt<K>(std::span<std::uint8_t, ciphertext_size<K>>(out.ct),
                             std::span<const std::uint8_t, encapsulation_key_size<K>>(ek.bytes()), m,
                             std::span<const std::uint8_t, 64>(key_and_r).template last<32>());
    const auto key = out.shared_secret.reveal_mutable();
    for (std::size_t i = 0; i < 32; ++i)
        key[i] = key_and_r[i];
    secure_wipe(key_and_r);
    return out;
}

namespace detail {

// Algorithm 18, ML-KEM.Decaps_internal
template <std::size_t K>
constexpr secret_bytes<shared_secret_size> decaps(const decapsulation_key<K>& dk,
                                                  std::span<const std::uint8_t, ciphertext_size<K>> c) noexcept
{
    const auto bytes = dk.reveal();
    const auto h = bytes.template subspan<768 * K + 32, 32>();
    const auto z = bytes.template subspan<768 * K + 64, 32>();

    auto m = k_pke_decrypt<K>(bytes.template first<384 * K>(), c);
    crypto::detail::sha3_512 g;
    g.update(m);
    g.update(h);
    auto key_and_r = g.finish();   // (K', r') = G(m' || h)

    crypto::detail::shake256 j;    // the implicit-rejection key J(z || c)
    j.update(z);
    j.update(c);
    auto rejection = j.squeeze<32>();

    ciphertext<K> again{};
    k_pke_encrypt<K>(std::span<std::uint8_t, ciphertext_size<K>>(again), dk.encapsulation_key_bytes(), m,
                             std::span<const std::uint8_t, 64>(key_and_r).template last<32>());
    std::uint64_t difference = 0;
    for (std::size_t i = 0; i < ciphertext_size<K>; ++i)
        difference |= static_cast<std::uint64_t>(c[i] ^ again[i]);
    const std::uint64_t same = ct::mask_is_zero(difference);

    secret_bytes<shared_secret_size> out;
    const auto key = out.reveal_mutable();
    for (std::size_t i = 0; i < 32; ++i)
        key[i] = ct::select<std::uint8_t>(same, key_and_r[i], rejection[i]);
    secure_wipe(m);
    secure_wipe(key_and_r);
    secure_wipe(rejection);
    secure_wipe(again);
    return out;
}

} // namespace detail

/// \brief ML-KEM.Decaps (FIPS 203, algorithms 18 and 21): the shared secret of a ciphertext. Constant time: a
/// ciphertext that is not an encapsulation to this key gives the implicit-rejection key, chosen by a mask.
/// \ingroup mlkem
/// \tparam K The rank, from the key.
/// \param dk The decapsulation key (checked when it was read).
/// \param c The ciphertext.
/// \return The 32-byte shared secret: the sender's, or for any other ciphertext a key only this side can compute.
template <std::size_t K>
[[nodiscard]] constexpr secret_bytes<shared_secret_size> decaps(const decapsulation_key<K>& dk, const ciphertext<K>& c) noexcept
{
    return detail::decaps<K>(dk, c);
}

/// \brief ML-KEM.Decaps on a ciphertext of any length: FIPS 203's ciphertext type check, then `decaps`.
/// \ingroup mlkem
/// \tparam K The rank, from the key.
/// \param dk The decapsulation key.
/// \param c The ciphertext as it arrived.
/// \return The shared secret, or `errc::invalid_length` unless `c` has `ciphertext_size<K>` bytes.
template <std::size_t K>
[[nodiscard]] constexpr result<secret_bytes<shared_secret_size>, errc> decaps(const decapsulation_key<K>& dk,
                                                                              std::span<const std::uint8_t> c) noexcept
{
    if (c.size() != ciphertext_size<K>)
        return err(errc::invalid_length);
    return ok(detail::decaps<K>(dk, c.template first<ciphertext_size<K>>()));
}

/// \brief ML-KEM.KeyGen (FIPS 203, algorithm 19): a new key pair. Draws `d`, then `z`, 32 bytes each.
/// \ingroup mlkem
/// \tparam K The rank: 2 (ML-KEM-512), 3 (ML-KEM-768) or 4 (ML-KEM-1024).
/// \tparam Random A `random_source_like`.
/// \param random The source of randomness: a cryptographically secure one.
/// \return The key pair, or `errc::random_failed`.
template <std::size_t K, random_source_like Random>
[[nodiscard]] constexpr result<key_pair<K>, errc> generate_key(Random& random) noexcept
{
    static_assert(is_rank<K>, "ML-KEM's rank is 2, 3 or 4");
    std::array<std::byte, 2 * seed_size> drawn{};
    const bool failed = random_failed(random.fill(drawn.data(), seed_size)) ||
                        random_failed(random.fill(drawn.data() + seed_size, seed_size));
    std::array<std::uint8_t, seed_size> d{}, z{};
    for (std::size_t i = 0; i < seed_size; ++i) {
        d[i] = std::to_integer<std::uint8_t>(drawn[i]);
        z[i] = std::to_integer<std::uint8_t>(drawn[seed_size + i]);
    }
    secure_wipe(drawn);
    if (failed) {
        secure_wipe(d);
        secure_wipe(z);
        return err(errc::random_failed);
    }
    auto pair = keygen_internal<K>(d, z);
    secure_wipe(d);
    secure_wipe(z);
    return ok(std::move(pair));
}

/// \brief ML-KEM.Encaps (FIPS 203, algorithm 20): a ciphertext for `ek` and its shared secret. Draws `m`, 32 bytes.
/// \ingroup mlkem
/// \tparam K The rank, from the key.
/// \tparam Random A `random_source_like`.
/// \param ek The receiver's encapsulation key.
/// \param random The source of randomness: a cryptographically secure one.
/// \return The ciphertext and the shared secret, or `errc::random_failed`.
template <std::size_t K, random_source_like Random>
[[nodiscard]] constexpr result<encapsulation<K>, errc> encapsulate(const encapsulation_key<K>& ek, Random& random) noexcept
{
    std::array<std::byte, seed_size> drawn{};
    const bool failed = random_failed(random.fill(drawn.data(), seed_size));
    std::array<std::uint8_t, seed_size> m{};
    for (std::size_t i = 0; i < seed_size; ++i)
        m[i] = std::to_integer<std::uint8_t>(drawn[i]);
    secure_wipe(drawn);
    if (failed) {
        secure_wipe(m);
        return err(errc::random_failed);
    }
    auto out = encaps_internal(ek, m);
    secure_wipe(m);
    return ok(std::move(out));
}

/// \brief One ML-KEM parameter set as a type: its sizes, its key types and its operations under fixed names, the
/// shape generic code takes a key-encapsulation mechanism in (`kem/kem.hpp`, `kem_like`).
/// \ingroup mlkem
///
/// The seed of `derive_key_pair` is `d || z`, the 64 bytes FIPS 203 allows a decapsulation key to be kept as; the
/// seed of `encapsulate_derand` is `m`.
/// \tparam K The rank: 2, 3 or 4.
template <std::size_t K>
struct ml_kem {
    static_assert(is_rank<K>, "ML-KEM's rank is 2, 3 or 4");

    static constexpr std::size_t public_key_size = encapsulation_key_size<K>;     ///< Bytes of an encapsulation key.
    static constexpr std::size_t secret_key_size = decapsulation_key_size<K>;     ///< Bytes of a decapsulation key.
    static constexpr std::size_t ciphertext_size = mlkem::ciphertext_size<K>;     ///< Bytes of a ciphertext.
    static constexpr std::size_t shared_secret_size = mlkem::shared_secret_size;  ///< Bytes of the shared secret: 32.
    static constexpr std::size_t key_seed_size = 2 * seed_size;                   ///< Bytes of `d || z`: 64.
    static constexpr std::size_t encapsulation_seed_size = seed_size;             ///< Bytes of `m`: 32.

    using public_key_type = encapsulation_key<K>;                  ///< The encapsulation key.
    using secret_key_type = decapsulation_key<K>;                  ///< The decapsulation key.
    using ciphertext_type = mlkem::ciphertext<K>;                  ///< The ciphertext's bytes.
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

    /// \brief The key pair of a seed: `keygen_internal` on `d || z`. Constant time.
    /// \param seed `d`, then `z`: 64 uniformly random bytes, secret.
    /// \return The key pair; never an error.
    [[nodiscard]] static constexpr result<key_pair, errc> derive_key_pair(std::span<const std::uint8_t, key_seed_size> seed) noexcept
    {
        auto pair = keygen_internal<K>(seed.template first<seed_size>(), seed.template last<seed_size>());
        return ok(key_pair{pair.ek, std::move(pair.dk)});
    }

    /// \brief A new key pair: `generate_key`.
    /// \tparam Random A `random_source_like`.
    /// \param random The source of randomness.
    /// \return The key pair, or `errc::random_failed`.
    template <random_source_like Random>
    [[nodiscard]] static constexpr result<key_pair, errc> generate_key(Random& random) noexcept
    {
        auto pair = mlkem::generate_key<K>(random);
        if (!pair.is_ok())
            return err(pair.unwrap_err());
        return ok(key_pair{pair.unwrap().ek, std::move(pair.unwrap().dk)});
    }

    /// \brief A ciphertext and its shared secret from given randomness: `encaps_internal`. Constant time.
    /// \param key The receiver's encapsulation key.
    /// \param seed `m`: 32 uniformly random bytes, secret, never used twice.
    /// \return The ciphertext and the shared secret; never an error.
    [[nodiscard]] static constexpr result<encapsulation, errc> encapsulate_derand(
        const public_key_type& key, std::span<const std::uint8_t, encapsulation_seed_size> seed) noexcept
    {
        auto made = encaps_internal(key, seed);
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
        auto made = mlkem::encapsulate(key, random);
        if (!made.is_ok())
            return err(made.unwrap_err());
        return ok(encapsulation{made.unwrap().ct, std::move(made.unwrap().shared_secret)});
    }

    /// \brief The shared secret of a ciphertext: `decaps`. Constant time; never an error (implicit rejection).
    /// \param key The decapsulation key.
    /// \param c The ciphertext.
    /// \return The shared secret.
    [[nodiscard]] static constexpr result<shared_secret_type, errc> decapsulate(const secret_key_type& key,
                                                                           std::span<const std::uint8_t, ciphertext_size> c) noexcept
    {
        return ok(detail::decaps<K>(key, c));
    }

    /// \brief Reads a public key, with FIPS 203's checks: `encapsulation_key<K>::from_bytes`.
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

    /// \brief Reads a secret key, with FIPS 203's checks: `decapsulation_key<K>::from_bytes`.
    /// \param bytes The key, FIPS 203's expanded form.
    /// \return The key, or `errc::invalid_length` / `errc::invalid_private_key`.
    [[nodiscard]] static constexpr result<secret_key_type, errc> parse_secret_key(std::span<const std::uint8_t> bytes) noexcept
    {
        return secret_key_type::from_bytes(bytes);
    }

    /// \brief A secret key's bytes, to store: secret.
    /// \param key The key.
    /// \return Its bytes, FIPS 203's expanded form.
    [[nodiscard]] static constexpr secret_bytes<secret_key_size> secret_key_bytes(const secret_key_type& key) noexcept
    {
        return secret_bytes<secret_key_size>(key.reveal());
    }
};

/// \brief ML-KEM-512 (security category 1).
/// \ingroup mlkem
using ml_kem_512 = ml_kem<2>;
/// \brief ML-KEM-768 (security category 3): the usual choice.
/// \ingroup mlkem
using ml_kem_768 = ml_kem<3>;
/// \brief ML-KEM-1024 (security category 5).
/// \ingroup mlkem
using ml_kem_1024 = ml_kem<4>;

} // namespace snicholls::crypto::mlkem

#endif /* snicholls_crypto_mlkem_ml_kem_hpp */
