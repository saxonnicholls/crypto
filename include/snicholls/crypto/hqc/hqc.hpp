//
//  hqc.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief HQC-KEM (Hamming Quasi-Cyclic): a code-based key encapsulation mechanism, HQC-1, HQC-3 and HQC-5.
/// \ingroup hqc
///
/// \overview
/// A key encapsulation mechanism whose security rests on decoding random quasi-cyclic codes, not on lattices: the
/// hedge for key exchange should the lattice schemes (ML-KEM) fall. One side makes a key pair and publishes the
/// encapsulation key; the other encapsulates to it, getting a ciphertext to send and a 32-byte shared secret; the
/// first side decapsulates the ciphertext to the same secret.
///
/// **This is not a standard yet.** NIST selected HQC in March 2025 and announced a future FIPS (the HQC team's
/// repository calls it FIPS 207); on 2026-12-03 no draft of it had been published. What is implemented is the HQC
/// team's own specification, **version 5.1 of 2026-11-09** (`hqc_specifications_v5.1.pdf`, https://pqc-hqc.org),
/// as its reference implementation release **v5.1.0** (https://gitlab.com/pqc-hqc/hqc) computes it, byte for byte
/// on that release's known-answer tests. Every constant here was taken from those two sources or is computed from
/// their definitions and checked against them: nothing is from an earlier round's submission, with which version
/// 5.1 does not interoperate (new weights, a new field polynomial for the Reed-Solomon code, a 32-byte
/// decapsulation key, new hashing).
///
/// - `hqc_1`, `hqc_3`, `hqc_5`: the parameter sets, for NIST security levels 1, 3 and 5 (the sets earlier
///   documents called HQC-128, HQC-192 and HQC-256). `hqc_3` is the default: it pairs with ML-KEM-768.
/// - `generate_key_pair<P>(seed)`: HQC-KEM.Keygen from its 32-byte seed; `generate_key_pair<P>(random)` draws it.
/// - `encapsulate(ek, m, salt)`: HQC-KEM.Encaps from its message and salt; `encapsulate(ek, random)` draws them.
/// - `decapsulate(dk, ciphertext)`: HQC-KEM.Decaps. It never fails: a ciphertext that is not what encapsulation
///   under this key would have made gives a key derived from a secret part of the decapsulation key and the
///   ciphertext (implicit rejection), in the same time as a good one.
/// - `encapsulation_key<P>`, `ciphertext<P>`: the public byte strings, with `from_bytes` for a span of any length;
///   `decapsulation_key<P>`: the 32-byte seed, secret; `encapsulation_key_of(dk)` gives its public half again.
///
/// The scheme, in the specification's names. Vectors are polynomials over GF(2) modulo X^n - 1. The key pair is
/// a random h, sparse secret x and y of weight w, and s = x + h y. Encryption of m draws sparse r1, r2 and e and
/// sends u = r1 + h r2 and v = C.encode(m) + truncate(s r2 + e); decryption decodes v - truncate(u y), which is
/// the code word plus the sparse-times-sparse error x r2 - r1 y + e. C is a shortened Reed-Solomon code over
/// GF(2^8) concatenated with a duplicated Reed-Muller code RM(1, 7). The KEM is the salted Fujisaki-Okamoto
/// transform with implicit rejection over that encryption: encryption's randomness is hashed from the message,
/// and decapsulation encrypts again and compares.
///
/// \relations
/// - Hashes are snicholls-core's (SHA3-256, SHA3-512, SHAKE256), through `detail/hashes.hpp`.
/// - GF(2^8) is the field of AES since version 5.1, so its multiplication is `detail/aes.hpp`'s.
/// - Randomness comes through snicholls-core's `random_source_like`; this library never asks the system itself.
/// - Group: \ref hqc.
///
/// \impls
/// One, portable: 64-bit words, no intrinsics and no assembly.
/// - Multiplication modulo X^n - 1 is dense Karatsuba down to a schoolbook product that adds one operand under a
///   mask for every bit of the other: the sparsity of the secret operand is never used.
/// - Fixed-weight vectors: the specification's SampleFixedWeightVect$ (rejection, uniform) at key generation and
///   SampleFixedWeightVect (no rejection) at encryption; the support is written into the vector by a scan of
///   every word for every position.
/// - Reed-Solomon decoding: syndromes, Berlekamp-Massey with a fixed number of steps and masked updates, a root
///   search over the message positions and Forney's values with one batched inversion; field multiplication by
///   shifts and masks and inversion by a fixed power, with no table indexed by data.
/// - Reed-Muller decoding: a Hadamard transform and a masked search for the peak.
///
/// \contracts
/// - **Constant time** in every secret: the seeds, x, y, r1, r2, e, the message m, the randomness theta, sigma,
///   the shared secret, and in decapsulation the ciphertext's relation to the key (whether it is accepted, and
///   everything the decoder computes from it). No branch, loop bound or index depends on them; nothing is divided
///   by or reduced modulo a secret (the one reduction, modulo n, is Barrett's with the specification's constant).
///   The ciphertext's and the encapsulation key's bytes are public.
/// - **Revealed on purpose** (`ct::declassify`), one item: at key generation, for each 3-byte candidate position
///   SampleFixedWeightVect$ draws, whether it was taken or thrown away (too large, or a repeat). That is the
///   rejection loop the specification defines: its count is visible in the time of any implementation, the
///   candidates' values are not, and it happens only at key generation and at decapsulation's re-derivation of the
///   key, where it is the same every time for one key. Encryption's sampler does not reject.
/// - The limit of the claim: a shift by a secret amount (placing a support's bit in its word) is one instruction
///   whose time does not depend on the amount on the processors this library is tested on; the reference
///   implementation does the same.
/// - The decapsulation key and shared secrets are `secret_bytes`; every intermediate holding a secret is wiped.
/// - `constexpr` and `noexcept` throughout; no allocation. **Stack**: the largest frame is the multiplication's,
///   6 n / 64 words of product and scratch (27 kB for HQC-3, 44 kB for HQC-5), under frames holding up to eight
///   vectors of n bits; decapsulation's deepest point is about 85 kB for HQC-3 and 130 kB for HQC-5.
/// - Complexity: key generation is one multiplication modulo X^n - 1, encapsulation two, decapsulation four (it
///   derives the key pair again from the seed: the specification's compressed decapsulation key).
///
/// \errors
/// `errc::invalid_length`: `from_bytes` given the wrong number of bytes. `errc::invalid_public_key`: an
/// encapsulation key whose last byte has bits set above bit n - 1 (`from_bytes` and `encapsulate`).
/// `errc::random_failed`: the random source failed; nothing is returned. `decapsulate` has no error.
///
/// \examples
/// \snippet hqc/hqc_demo.cpp hqc
///
/// \perf
/// `benchmarks/hqc/hqc_benchmark.cpp`, BENCHMARKS.md. Milliseconds, not microseconds: the price of a dense
/// constant-time multiplication without carry-less multiply instructions.
///
/// \testing
/// `tests/hqc/hqc_test.cpp`: all 100 known-answer tests of each parameter set from the reference release v5.1.0
/// (`kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp`), reproduced from each test's seed through the NIST AES-256 counter
/// DRBG the reference's generator uses (written in the test only): the encapsulation key and the ciphertext by
/// their SHA-256, the decapsulation key and the shared secret in full (`tests/fixtures/hqc/`); the reference's
/// Reed-Solomon vectors (`kats/rs/`): code words, syndromes, locator polynomials, error positions and decoded
/// messages, to the code's capacity and beyond it; modified ciphertexts giving the rejection key; wrong lengths
/// and non-canonical keys; the code's tables against the specification's printed ones; the field, both codes and
/// the multiplication at compile time. `demos/hqc/hqc_demo.cpp`. The secret-marking check
/// (`tests/ct/secret_marking.cpp`) runs key generation, encapsulation and decapsulation, of a good and of a
/// modified ciphertext, with every secret undefined for Valgrind.
///
/// \deps
/// `constant_time.hpp`, `secret.hpp`, `error.hpp`, `detail/hashes.hpp`, `detail/aes.hpp` (the field
/// multiplication); snicholls-core's `result` and `concepts/random_source.hpp`.
///
/// \gotchas
/// - **Experimental, and it will change if the standard differs.** A key or ciphertext made here is one of
///   specification 5.1, not of any earlier version nor, necessarily, of the FIPS to come. Do not store HQC
///   ciphertexts or keys that must be read after the standard is published without recording this version.
/// - Used as a hedge, HQC is combined with another exchange (ML-KEM, X25519): hash both shared secrets and both
///   transcripts together; this header does not combine.
/// - The decapsulation key is the 32-byte seed; the working key is derived from it at every decapsulation, which
///   is why decapsulation costs four multiplications. The specification allows caching the expanded key; this
///   implementation does not (the expanded key is 2 n bits of secret that would have to be kept).
/// - Stricter than the reference implementation in one place: it reads the unused bits of an encapsulation key's
///   last byte as part of the key, and this library refuses a key that has any set (rule: non-canonical input is
///   rejected). A ciphertext with such bits is not refused, by either: it decapsulates to the rejection key.
/// - The key sizes are kilobytes (HQC-3: 4514-byte key, 8978-byte ciphertext). Mind the stack on small targets.
/// - The same seed gives unrelated keys for different parameter sets (the seed is hashed with the set's k).
///
/// \status
/// Experimental; follows the HQC specification version 5.1 (2026-11-09) and its reference implementation v5.1.0
/// (2026-10-26); will change if the final standard differs.

#ifndef snicholls_crypto_hqc_hqc_hpp
#define snicholls_crypto_hqc_hqc_hpp

#include <snicholls/core/concepts/random_source.hpp>
#include <snicholls/core/result.hpp>
#include <snicholls/crypto/constant_time.hpp>
#include <snicholls/crypto/detail/aes.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

/// \brief HQC-KEM, the code-based key encapsulation mechanism (specification version 5.1).
namespace snicholls::crypto::hqc {

/// \brief The length of every seed in bytes (the specification's |seed|).
inline constexpr std::size_t seed_bytes = 32;
/// \brief The length of the salt in bytes (|salt|).
inline constexpr std::size_t salt_bytes = 16;
/// \brief The length of the shared secret in bytes (|K|).
inline constexpr std::size_t shared_secret_bytes = 32;

/// \cond
namespace detail {

// A parameter set and everything computed from it (specification 5.1, tables 4, 6, 7, 8 and 9)
template <std::size_t N, std::size_t N1, std::size_t N2, std::size_t K, std::size_t Omega, std::size_t OmegaR, std::size_t OmegaE>
struct parameters {
    static constexpr std::size_t n = N;                // the length of the vectors, a prime
    static constexpr std::size_t n1 = N1;              // the Reed-Solomon code's length in bytes
    static constexpr std::size_t n2 = N2;              // the duplicated Reed-Muller code's length in bits
    static constexpr std::size_t k = K;                // the message's length in bytes
    static constexpr std::size_t omega = Omega;        // the weight of x and of y
    static constexpr std::size_t omega_r = OmegaR;     // the weight of r1 and of r2
    static constexpr std::size_t omega_e = OmegaE;     // the weight of e
    static constexpr std::size_t delta = (N1 - K) / 2; // the Reed-Solomon code's capacity in byte errors
    static constexpr std::size_t multiplicity = N2 / 128;
    static constexpr std::size_t words = (N + 63) / 64;
    static constexpr std::size_t vector_bytes = (N + 7) / 8;
    static constexpr std::size_t code_bits = N1 * N2;
    static constexpr std::size_t code_bytes = code_bits / 8;
    static constexpr std::size_t code_words = code_bits / 64;
    static constexpr std::size_t max_weight = OmegaR > Omega ? (OmegaR > OmegaE ? OmegaR : OmegaE) : (Omega > OmegaE ? Omega : OmegaE);
    static constexpr std::uint32_t barrett_mu = static_cast<std::uint32_t>((std::uint64_t{1} << 32) / N);
    static constexpr std::uint32_t rejection_threshold = static_cast<std::uint32_t>(((std::uint32_t{1} << 24) / N) * N);
    static constexpr std::size_t encapsulation_key_bytes = seed_bytes + vector_bytes;
    static constexpr std::size_t ciphertext_bytes = vector_bytes + code_bytes + salt_bytes;
    static_assert(N2 % 128 == 0 && code_bits % 64 == 0 && code_bits < N && N % 64 != 0 && N < (std::size_t{1} << 24));
    static_assert((N1 - K) % 2 == 0 && N1 < 256 && K < N1 && K <= 255);
};

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

template <class P>
using vec = std::array<u64, P::words>;
template <class P>
using code_vec = std::array<u64, P::code_words>;
template <class P>
using support_of = std::array<u32, P::max_weight>;
using xof = crypto::detail::shake256;

// The domain separators of the hash functions G, H, I and J (specification table 2)
inline constexpr u8 g_domain = 0, h_domain = 1, i_domain = 2, j_domain = 3;

// Bytes to words and back, least significant byte first; missing bytes read as zero
constexpr void load_words(std::span<u64> w, std::span<const u8> b) noexcept
{
    for (u64& x : w)
        x = 0;
    for (std::size_t i = 0; i < b.size(); ++i)
        w[i / 8] |= static_cast<u64>(b[i]) << (8 * (i % 8));
}

constexpr void store_words(std::span<u8> b, std::span<const u64> w) noexcept
{
    for (std::size_t i = 0; i < b.size(); ++i)
        b[i] = static_cast<u8>(w[i / 8] >> (8 * (i % 8)));
}

// All ones where a == b, by arithmetic alone
constexpr u64 equal_mask(u64 a, u64 b) noexcept
{
    const u64 d = a ^ b;
    return ((d | (u64{0} - d)) >> 63) - 1;
}

// ---------------------------------------------------------------------------------------------------------------
// Vectors: sampling (specification 3.3)
// ---------------------------------------------------------------------------------------------------------------

// x mod n for x below 2^24, by Barrett's reduction with mu = floor(2^32 / n): no division
template <class P>
constexpr u32 reduce_mod_n(u32 x) noexcept
{
    const u64 q = (static_cast<u64>(x) * P::barrett_mu) >> 32;
    u32 r = x - static_cast<u32>(q * P::n);
    const u32 below = (r - static_cast<u32>(P::n)) >> 31;   // 1 when r < n
    r -= static_cast<u32>(P::n) & (below - 1);
    return r;
}

// SampleSupport1: `weight` distinct positions, uniform, by rejection. Three bytes a candidate; one above the
// threshold or already taken is thrown away, and that it was thrown away is all that is revealed
template <class P>
constexpr void sample_support_uniform(xof& ctx, support_of<P>& support, std::size_t weight) noexcept
{
    std::array<u8, 3> bytes{};
    for (std::size_t i = 0; i < weight;) {
        ctx.squeeze(bytes);
        u32 candidate = static_cast<u32>(bytes[0]) | (static_cast<u32>(bytes[1]) << 8) | (static_cast<u32>(bytes[2]) << 16);
        u32 accept = (candidate - P::rejection_threshold) >> 31;   // candidate < threshold; both are below 2^31
        candidate = reduce_mod_n<P>(candidate);
        u64 found = 0;
        for (std::size_t j = 0; j < i; ++j)
            found |= equal_mask(support[j], candidate);
        accept &= static_cast<u32>(~found & 1);
        support[i] = candidate;
        i += ct::declassify(accept);
    }
    secure_wipe(bytes);
}

// SampleSupport2: `weight` distinct positions without rejection (slightly biased; specification 6.2.3). Position i
// is drawn from [i, n), and one that a later position also drew is replaced by i
template <class P>
constexpr void sample_support_biased(xof& ctx, support_of<P>& support, std::size_t weight) noexcept
{
    std::array<u8, 4 * P::max_weight> bytes{};
    ctx.squeeze(std::span<u8>(bytes.data(), 4 * weight));
    for (std::size_t i = 0; i < weight; ++i) {
        const u64 r = static_cast<u64>(bytes[4 * i]) | (static_cast<u64>(bytes[4 * i + 1]) << 8) |
                      (static_cast<u64>(bytes[4 * i + 2]) << 16) | (static_cast<u64>(bytes[4 * i + 3]) << 24);
        support[i] = static_cast<u32>(i + ((r * (P::n - i)) >> 32));
    }
    for (std::size_t i = weight - 1; i-- > 0;) {
        u64 found = 0;
        for (std::size_t j = i + 1; j < weight; ++j)
            found |= equal_mask(support[j], support[i]);
        const u32 mask = static_cast<u32>(found);
        support[i] = (mask & static_cast<u32>(i)) | (~mask & support[i]);
    }
    secure_wipe(bytes);
}

// ComputeVectorFromSupport: every word is visited for every position, so no index depends on a position. The shift
// count passes the barrier so that the shift stays a scalar one: Clang otherwise makes it a vector shift (psllq),
// whose count Valgrind's memcheck wants defined, and the secret-marking check would report a position
template <class P>
constexpr void vector_from_support(vec<P>& v, const support_of<P>& support, std::size_t weight) noexcept
{
    std::array<u64, P::max_weight> word{}, bit{};
    for (std::size_t j = 0; j < weight; ++j) {
        word[j] = support[j] >> 6;
        bit[j] = u64{1} << ct::value_barrier(static_cast<u64>(support[j] & 63));
    }
    for (std::size_t i = 0; i < P::words; ++i) {
        u64 value = 0;
        for (std::size_t j = 0; j < weight; ++j)
            value |= bit[j] & equal_mask(i, word[j]);
        v[i] = value;
    }
    secure_wipe(word);
    secure_wipe(bit);
}

// SampleFixedWeightVect$ (key generation) and SampleFixedWeightVect (encryption)
template <class P>
constexpr void sample_fixed_weight_uniform(xof& ctx, vec<P>& v, std::size_t weight) noexcept
{
    support_of<P> support{};
    sample_support_uniform<P>(ctx, support, weight);
    vector_from_support<P>(v, support, weight);
    secure_wipe(support);
}

template <class P>
constexpr void sample_fixed_weight_biased(xof& ctx, vec<P>& v, std::size_t weight) noexcept
{
    support_of<P> support{};
    sample_support_biased<P>(ctx, support, weight);
    vector_from_support<P>(v, support, weight);
    secure_wipe(support);
}

// SampleVect: a uniform vector of n bits (public: h)
template <class P>
constexpr void sample_vector(xof& ctx, vec<P>& v) noexcept
{
    std::array<u8, P::vector_bytes> bytes{};
    ctx.squeeze(bytes);
    load_words(v, bytes);
    v[P::words - 1] &= (u64{1} << (P::n % 64)) - 1;
}

// ---------------------------------------------------------------------------------------------------------------
// Vectors: multiplication modulo X^n - 1 (specification 3.4), dense and constant time in both operands
// ---------------------------------------------------------------------------------------------------------------

// Operands of this many words or fewer are multiplied by the schoolbook method
inline constexpr std::size_t karatsuba_threshold = 8;

// r[0, 2n) = a[0, n) b[0, n) over GF(2): b is added, shifted, under a mask for every bit of a
constexpr void multiply_schoolbook(u64* r, const u64* a, const u64* b, std::size_t n) noexcept
{
    for (std::size_t i = 0; i < 2 * n; ++i)
        r[i] = 0;
    for (std::size_t i = 0; i < n; ++i) {
        const u64 ai = a[i];
        const u64 first = ct::mask_from_bit(ai & 1);
        for (std::size_t j = 0; j < n; ++j)
            r[i + j] ^= b[j] & first;
        for (unsigned shift = 1; shift < 64; ++shift) {
            const u64 mask = ct::mask_from_bit((ai >> shift) & 1);
            for (std::size_t j = 0; j < n; ++j) {
                const u64 t = b[j] & mask;
                r[i + j] ^= t << shift;
                r[i + j + 1] ^= t >> (64 - shift);
            }
        }
    }
}

// r[0, 2n) = a[0, n) b[0, n) over GF(2). scratch holds 4 (n + 16) words; it and r are overwritten
constexpr void multiply_karatsuba(u64* r, const u64* a, const u64* b, std::size_t n, u64* scratch) noexcept
{
    if (n <= karatsuba_threshold) {
        multiply_schoolbook(r, a, b, n);
        return;
    }
    const std::size_t low = n / 2, high = n - low;   // high is low or low + 1
    u64* const middle = scratch;                     // (a_low + a_high)(b_low + b_high): 2 high words
    u64* const sum_a = middle + 2 * high;            // high words
    u64* const sum_b = sum_a + high;                 // high words
    u64* const deeper = sum_b + high;
    multiply_karatsuba(r, a, b, low, deeper);                             // r[0, 2 low) = a_low b_low
    multiply_karatsuba(r + 2 * low, a + low, b + low, high, deeper);      // r[2 low, 2n) = a_high b_high
    for (std::size_t i = 0; i < high; ++i) {
        sum_a[i] = a[low + i] ^ (i < low ? a[i] : 0);
        sum_b[i] = b[low + i] ^ (i < low ? b[i] : 0);
    }
    multiply_karatsuba(middle, sum_a, sum_b, high, deeper);
    for (std::size_t i = 0; i < 2 * high; ++i)
        middle[i] ^= (i < 2 * low ? r[i] : 0) ^ r[2 * low + i];
    for (std::size_t i = 0; i < 2 * high; ++i)
        r[low + i] ^= middle[i];
}

// o = a b mod X^n - 1. Either operand may be secret
template <class P>
constexpr void multiply(vec<P>& o, const vec<P>& a, const vec<P>& b) noexcept
{
    constexpr std::size_t w = P::words, tail = P::n % 64;
    std::array<u64, 2 * w> product{};
    std::array<u64, 4 * (w + 16)> scratch{};
    multiply_karatsuba(product.data(), a.data(), b.data(), w, scratch.data());
    for (std::size_t i = 0; i < w; ++i)   // X^n = 1: the bits from n up fold onto the bits from 0
        o[i] = product[i] ^ (product[i + w - 1] >> tail) ^ (product[i + w] << (64 - tail));
    o[w - 1] &= (u64{1} << tail) - 1;
    secure_wipe(product);
    secure_wipe(scratch);
}

// ---------------------------------------------------------------------------------------------------------------
// GF(2^8) modulo x^8 + x^4 + x^3 + x + 1, primitive element 3 (specification 3.5.1)
// ---------------------------------------------------------------------------------------------------------------

using crypto::detail::gf256_mul;

// a^254: 1 / a, and 0 for 0. A fixed chain
constexpr u8 gf256_inverse(u8 a) noexcept
{
    const u8 a2 = gf256_mul(a, a), a3 = gf256_mul(a2, a), a6 = gf256_mul(a3, a3), a12 = gf256_mul(a6, a6);
    const u8 a15 = gf256_mul(a12, a3), a30 = gf256_mul(a15, a15), a60 = gf256_mul(a30, a30);
    const u8 a120 = gf256_mul(a60, a60), a126 = gf256_mul(a120, a6), a127 = gf256_mul(a126, a);
    return gf256_mul(a127, a127);
}

// 1 where x is zero, 0 elsewhere; and all ones where x is not zero
constexpr u8 is_zero_bit(u8 x) noexcept { return static_cast<u8>(ct::mask_is_zero(x) & 1); }
constexpr u8 nonzero_mask(u8 x) noexcept { return static_cast<u8>(~ct::mask_is_zero(x)); }

// The powers of the primitive element: alpha^0 to alpha^254
constexpr std::array<u8, 255> make_powers() noexcept
{
    std::array<u8, 255> p{};
    u8 x = 1;
    for (std::size_t i = 0; i < 255; ++i) {
        p[i] = x;
        x = gf256_mul(x, 3);
    }
    return p;
}
inline constexpr std::array<u8, 255> alpha_powers = make_powers();

// ---------------------------------------------------------------------------------------------------------------
// The shortened Reed-Solomon code [n1, k] over GF(2^8) (specification 3.5.2). Public tables, indexed by position
// ---------------------------------------------------------------------------------------------------------------

template <class P>
struct reed_solomon_tables {
    // g(x) = (x + alpha)(x + alpha^2) ... (x + alpha^(2 delta)), lowest coefficient first
    std::array<u8, 2 * P::delta + 1> generator{};
    // alpha^((i + 1) j) for syndrome i and position j from 1
    std::array<std::array<u8, P::n1 - 1>, 2 * P::delta> syndrome{};
    // beta^1 to beta^delta, beta = alpha^-(n1 - k + i), for message position i
    std::array<std::array<u8, P::delta>, P::k> evaluation{};
};

template <class P>
constexpr reed_solomon_tables<P> make_reed_solomon_tables() noexcept
{
    reed_solomon_tables<P> t{};
    t.generator[0] = 1;
    for (std::size_t i = 1, degree = 0; i <= 2 * P::delta; ++i) {
        for (std::size_t j = degree; j > 0; --j)
            t.generator[j] = static_cast<u8>(gf256_mul(t.generator[j], alpha_powers[i]) ^ t.generator[j - 1]);
        t.generator[0] = gf256_mul(t.generator[0], alpha_powers[i]);
        t.generator[++degree] = 1;
    }
    for (std::size_t i = 0; i < 2 * P::delta; ++i)
        for (std::size_t j = 1; j < P::n1; ++j)
            t.syndrome[i][j - 1] = alpha_powers[((i + 1) * j) % 255];
    for (std::size_t i = 0; i < P::k; ++i) {
        const std::size_t exponent = (255 - (P::n1 - P::k + i) % 255) % 255;
        for (std::size_t j = 1; j <= P::delta; ++j)
            t.evaluation[i][j - 1] = alpha_powers[(exponent * j) % 255];
    }
    return t;
}

template <class P>
inline constexpr reed_solomon_tables<P> reed_solomon = make_reed_solomon_tables<P>();

// Systematic encoding: the message is the last k bytes, the remainder modulo g the first n1 - k
template <class P>
constexpr void reed_solomon_encode(std::array<u8, P::n1>& codeword, std::span<const u8, P::k> message) noexcept
{
    constexpr std::size_t parity = P::n1 - P::k;
    const auto& g = reed_solomon<P>.generator;
    for (u8& c : codeword)
        c = 0;
    for (std::size_t i = 0; i < P::k; ++i) {
        const u8 gate = static_cast<u8>(message[P::k - 1 - i] ^ codeword[parity - 1]);
        for (std::size_t j = parity - 1; j > 0; --j)
            codeword[j] = static_cast<u8>(codeword[j - 1] ^ gf256_mul(gate, g[j]));
        codeword[0] = gf256_mul(gate, g[0]);
    }
    for (std::size_t i = 0; i < P::k; ++i)
        codeword[parity + i] = message[i];
}

// What the decoder computes on its way, kept for the tests that compare each stage with the reference's vectors
template <class P>
struct reed_solomon_trace {
    std::array<u8, 2 * P::delta> syndromes{};
    std::array<u8, P::delta + 1> sigma{};
    std::array<u8, P::k> error_positions{};
};

template <class P>
constexpr void compute_syndromes(std::array<u8, 2 * P::delta>& syndromes, const std::array<u8, P::n1>& codeword) noexcept
{
    for (std::size_t i = 0; i < 2 * P::delta; ++i) {
        u8 s = codeword[0];
        for (std::size_t j = 1; j < P::n1; ++j)
            s ^= gf256_mul(codeword[j], reed_solomon<P>.syndrome[i][j - 1]);
        syndromes[i] = s;
    }
}

// Berlekamp-Massey, 2 delta steps whatever the syndromes: the error locator sigma, sigma[0] = 1
template <class P>
constexpr void compute_error_locator(std::array<u8, P::delta + 1>& sigma, const std::array<u8, 2 * P::delta>& syndromes) noexcept
{
    constexpr std::size_t delta = P::delta;
    std::array<u8, delta + 1> sigma_mu{}, x_sigma_rho{};
    u16 deg_sigma = 0, deg_sigma_mu = 0, deg_sigma_rho = 0, rho = 0xffff;
    u8 d_rho = 1, d_mu = syndromes[0];
    x_sigma_rho[1] = 1;
    for (u8& s : sigma)
        s = 0;
    sigma[0] = 1;
    for (std::size_t mu = 0; mu < 2 * delta; ++mu) {
        const u16 d_nonzero = static_cast<u16>(u16{0} - static_cast<u16>(static_cast<u16>(u16{0} - d_mu) >> 15));
        sigma_mu = sigma;
        deg_sigma_mu = deg_sigma;
        const u8 ratio = gf256_mul(d_mu, gf256_inverse(d_rho));
        for (std::size_t i = 1; i <= mu + 1 && i <= delta; ++i)
            sigma[i] ^= gf256_mul(ratio, x_sigma_rho[i]);
        const u16 deg_x_sigma_rho = static_cast<u16>(static_cast<u16>(static_cast<u16>(mu) - rho) + deg_sigma_rho);
        const u16 would_grow = static_cast<u16>(u16{0} - static_cast<u16>(static_cast<u16>(deg_sigma_mu - deg_x_sigma_rho) >> 15));
        const u16 promote = static_cast<u16>(ct::value_barrier(static_cast<u64>(d_nonzero & would_grow)));
        const u8 promote8 = static_cast<u8>(promote);
        deg_sigma = static_cast<u16>(deg_sigma ^ (promote & (deg_x_sigma_rho ^ deg_sigma)));
        for (std::size_t i = delta; i > 0; --i)
            x_sigma_rho[i] = static_cast<u8>((promote8 & sigma_mu[i - 1]) | (~promote8 & x_sigma_rho[i - 1]));
        deg_sigma_rho = static_cast<u16>(deg_sigma_rho ^ (promote & (deg_sigma_mu ^ deg_sigma_rho)));
        rho = static_cast<u16>(rho ^ (promote & (static_cast<u16>(mu) ^ rho)));
        d_rho = static_cast<u8>(d_rho ^ (promote8 & (d_mu ^ d_rho)));
        if (mu + 1 < 2 * delta) {
            d_mu = syndromes[mu + 1];
            for (std::size_t i = 1; i <= mu + 1 && i <= delta; ++i)
                d_mu ^= gf256_mul(sigma[i], syndromes[mu + 1 - i]);
        }
    }
    secure_wipe(sigma_mu);
    secure_wipe(x_sigma_rho);
}

// poly[0] + poly[1] beta + ... + poly[delta] beta^delta, from beta's powers
template <class P>
constexpr u8 evaluate(const std::array<u8, P::delta + 1>& poly, const std::array<u8, P::delta>& powers) noexcept
{
    u8 out = poly[0];
    for (std::size_t j = 1; j <= P::delta; ++j)
        out ^= gf256_mul(poly[j], powers[j - 1]);
    return out;
}

// The message of a received word with up to delta byte errors. Only the message positions are searched and
// corrected; with more errors the result is some k bytes, in the same time
template <class P>
constexpr void reed_solomon_decode(std::span<u8, P::k> message, const std::array<u8, P::n1>& codeword,
                                   reed_solomon_trace<P>* trace = nullptr) noexcept
{
    constexpr std::size_t delta = P::delta, k = P::k;
    std::array<u8, 2 * delta> syndromes{};
    std::array<u8, delta + 1> sigma{}, z{}, sigma_odd{};
    std::array<u8, k> error_positions{}, numerator{}, denominator{}, prefix{}, inverse{};
    compute_syndromes<P>(syndromes, codeword);
    compute_error_locator<P>(sigma, syndromes);
    for (std::size_t i = 0; i < k; ++i)   // the roots of sigma among the message positions
        error_positions[i] = is_zero_bit(evaluate<P>(sigma, reed_solomon<P>.evaluation[i]));
    z[0] = 1;   // z(x) = 1 + sum (S_i + sigma_1 S_(i-1) + ... + sigma_i) x^(i+1)
    for (std::size_t i = 0; i < delta; ++i) {
        u8 c = syndromes[i];
        for (std::size_t j = 0; j < i; ++j)
            c ^= gf256_mul(sigma[j + 1], syndromes[i - 1 - j]);
        z[i + 1] = static_cast<u8>(c ^ sigma[i + 1]);
    }
    for (std::size_t i = 1; i <= delta; i += 2)   // x sigma'(x): the odd terms
        sigma_odd[i] = sigma[i];
    for (std::size_t i = 0; i < k; ++i) {
        numerator[i] = evaluate<P>(z, reed_solomon<P>.evaluation[i]);
        denominator[i] = evaluate<P>(sigma_odd, reed_solomon<P>.evaluation[i]);
    }
    u8 product = 1;   // every denominator inverted with one inversion; a zero stands as 1
    for (std::size_t i = 0; i < k; ++i) {
        prefix[i] = product;
        product = gf256_mul(product, static_cast<u8>(denominator[i] | is_zero_bit(denominator[i])));
    }
    const u8 inverse_of_all = gf256_inverse(product);
    u8 suffix = 1;
    for (std::size_t i = k; i-- > 0;) {
        inverse[i] = gf256_mul(gf256_mul(prefix[i], suffix), inverse_of_all);
        suffix = gf256_mul(suffix, static_cast<u8>(denominator[i] | is_zero_bit(denominator[i])));
    }
    for (std::size_t i = 0; i < k; ++i) {
        const u8 valid = static_cast<u8>(nonzero_mask(error_positions[i]) & nonzero_mask(denominator[i]));
        const u8 value = gf256_mul(numerator[i], inverse[i]);
        message[i] = static_cast<u8>(codeword[i + (P::n1 - k)] ^ (valid & value));
    }
    if (trace != nullptr) {
        trace->syndromes = syndromes;
        trace->sigma = sigma;
        trace->error_positions = error_positions;
    }
    secure_wipe(syndromes);
    secure_wipe(sigma);
    secure_wipe(z);
    secure_wipe(sigma_odd);
    secure_wipe(error_positions);
    secure_wipe(numerator);
    secure_wipe(denominator);
    secure_wipe(prefix);
    secure_wipe(inverse);
}

// ---------------------------------------------------------------------------------------------------------------
// The duplicated Reed-Muller code: RM(1, 7), each 128-bit code word repeated (specification 3.5.3)
// ---------------------------------------------------------------------------------------------------------------

// One byte to its 128-bit code word, as four 32-bit words. The generator matrix's rows, for the message's bits
// 7, 6, 5, 4, 3, 2, 1, 0: all ones; ffffffff ffffffff 00000000 00000000; ffffffff 00000000 ffffffff 00000000;
// ffff0000 (four times); ff00ff00; 0f0f0f0f; 33333333; 55555555
constexpr std::array<u32, 4> reed_muller_encode_byte(u8 message) noexcept
{
    const auto bit_mask = [message](unsigned bit) { return static_cast<u32>(u32{0} - ((static_cast<u32>(message) >> bit) & 1)); };
    u32 first = bit_mask(7);
    first ^= bit_mask(0) & 0x55555555u;
    first ^= bit_mask(1) & 0x33333333u;
    first ^= bit_mask(2) & 0x0f0f0f0fu;
    first ^= bit_mask(3) & 0xff00ff00u;
    first ^= bit_mask(4) & 0xffff0000u;
    std::array<u32, 4> word{};
    word[0] = first;
    first ^= bit_mask(5);
    word[1] = first;
    first ^= bit_mask(6);
    word[3] = first;
    first ^= bit_mask(5);
    word[2] = first;
    return word;
}

template <class P>
constexpr void reed_muller_encode(code_vec<P>& codeword, const std::array<u8, P::n1>& message) noexcept
{
    for (std::size_t i = 0; i < P::n1; ++i) {
        const auto word = reed_muller_encode_byte(message[i]);
        const u64 low = static_cast<u64>(word[0]) | (static_cast<u64>(word[1]) << 32);
        const u64 high = static_cast<u64>(word[2]) | (static_cast<u64>(word[3]) << 32);
        for (std::size_t copy = 0; copy < P::multiplicity; ++copy) {
            codeword[2 * (i * P::multiplicity + copy)] = low;
            codeword[2 * (i * P::multiplicity + copy) + 1] = high;
        }
    }
}

// Each byte from its repeated code words: the copies are summed bit by bit, the sums go through a Hadamard
// transform, and the largest absolute value names the byte's low seven bits, its sign the eighth. On a tie the
// first is taken, as the reference takes it
template <class P>
constexpr void reed_muller_decode(std::array<u8, P::n1>& message, const code_vec<P>& codeword) noexcept
{
    using i32 = std::int32_t;
    std::array<i32, 128> a{}, b{};
    for (std::size_t i = 0; i < P::n1; ++i) {
        for (i32& x : a)
            x = 0;
        for (std::size_t copy = 0; copy < P::multiplicity; ++copy) {
            const std::size_t at = 2 * (i * P::multiplicity + copy);
            for (std::size_t part = 0; part < 4; ++part) {
                const u32 word = static_cast<u32>(codeword[at + part / 2] >> (32 * (part % 2)));
                for (std::size_t bit = 0; bit < 32; ++bit)
                    a[part * 32 + bit] += static_cast<i32>((word >> (bit ^ 7)) & 1);
            }
        }
        for (int pass = 0; pass < 7; ++pass) {   // seven passes: the result is back in a after an odd count, so
            for (std::size_t j = 0; j < 64; ++j) {   // one more copy below
                b[j] = a[2 * j] + a[2 * j + 1];
                b[j + 64] = a[2 * j] - a[2 * j + 1];
            }
            a = b;
        }
        a[0] -= static_cast<i32>(64 * P::multiplicity);   // the sums were of 0 and 1, not of -1 and +1
        u32 peak_abs = 0, peak_positive = 0, peak_position = 0;
        for (u32 j = 0; j < 128; ++j) {
            const u32 t = static_cast<u32>(a[j]);
            const u32 negative = u32{0} - (t >> 31);                  // all ones when t < 0
            const u32 absolute = (t ^ negative) - negative;
            const u32 larger = u32{0} - ((peak_abs - absolute) >> 31);   // all ones when absolute > peak_abs
            peak_positive = (larger & ~negative) | (~larger & peak_positive);   // a larger absolute value is not zero
            peak_position = (larger & j) | (~larger & peak_position);
            peak_abs = (larger & absolute) | (~larger & peak_abs);
        }
        message[i] = static_cast<u8>(peak_position | (128 & peak_positive));
    }
    secure_wipe(a);
    secure_wipe(b);
}

// The concatenated code C: Reed-Solomon, then Reed-Muller
template <class P>
constexpr void code_encode(code_vec<P>& codeword, std::span<const u8, P::k> message) noexcept
{
    std::array<u8, P::n1> outer{};
    reed_solomon_encode<P>(outer, message);
    reed_muller_encode<P>(codeword, outer);
    secure_wipe(outer);
}

template <class P>
constexpr void code_decode(std::span<u8, P::k> message, const code_vec<P>& codeword) noexcept
{
    std::array<u8, P::n1> outer{};
    reed_muller_decode<P>(outer, codeword);
    reed_solomon_decode<P>(message, outer);
    secure_wipe(outer);
}

// ---------------------------------------------------------------------------------------------------------------
// The hash functions (specification 3.2) and HQC-PKE (3.6)
// ---------------------------------------------------------------------------------------------------------------

// H(ek) = SHA3-256(ek || 1)
template <class P>
constexpr std::array<u8, 32> hash_h(std::span<const u8, P::encapsulation_key_bytes> ek) noexcept
{
    crypto::detail::sha3_256 h;
    h.update(ek);
    h.update(std::span<const u8>(&h_domain, 1));
    return h.finish();
}

// (K, theta) = G(H(ek) || m || salt) = SHA3-512(... || 0)
template <class P>
constexpr std::array<u8, 64> hash_g(std::span<const u8, 32> h_ek, std::span<const u8, P::k> m, std::span<const u8, salt_bytes> salt) noexcept
{
    crypto::detail::sha3_512 g;
    g.update(h_ek);
    g.update(m);
    g.update(salt);
    g.update(std::span<const u8>(&g_domain, 1));
    return g.finish();
}

// (seed_dk, seed_ek) = I(seed_pke) = SHA3-512(seed || 2)
constexpr std::array<u8, 64> hash_i(std::span<const u8, seed_bytes> seed) noexcept
{
    crypto::detail::sha3_512 i;
    i.update(seed);
    i.update(std::span<const u8>(&i_domain, 1));
    return i.finish();
}

// The rejection key: J(H(ek) || sigma || c) = SHA3-256(... || 3)
template <class P>
constexpr std::array<u8, 32> hash_j(std::span<const u8, 32> h_ek, std::span<const u8, P::k> sigma,
                                    std::span<const u8, P::ciphertext_bytes> c) noexcept
{
    crypto::detail::sha3_256 j;
    j.update(h_ek);
    j.update(sigma);
    j.update(c);
    j.update(std::span<const u8>(&j_domain, 1));
    return j.finish();
}

// HQC-PKE.Keygen: ek = (seed_ek, s = x + h y), and y for the caller that decrypts (wiped by it)
template <class P>
constexpr void pke_keygen(std::array<u8, P::encapsulation_key_bytes>& ek, vec<P>* y_out, std::span<const u8, seed_bytes> seed_pke) noexcept
{
    auto seeds = hash_i(seed_pke);   // seed_dk, then seed_ek
    vec<P> x{}, y{}, h{}, s{};
    {
        xof ctx;
        ctx.update(std::span<const u8>(seeds.data(), seed_bytes));
        sample_fixed_weight_uniform<P>(ctx, y, P::omega);
        sample_fixed_weight_uniform<P>(ctx, x, P::omega);
    }
    {
        xof ctx;
        ctx.update(std::span<const u8>(seeds.data() + seed_bytes, seed_bytes));
        sample_vector<P>(ctx, h);
    }
    multiply<P>(s, y, h);
    for (std::size_t i = 0; i < P::words; ++i)
        s[i] ^= x[i];
    for (std::size_t i = 0; i < seed_bytes; ++i)
        ek[i] = seeds[seed_bytes + i];
    store_words(std::span<u8>(ek.data() + seed_bytes, P::vector_bytes), s);
    if (y_out != nullptr)
        *y_out = y;
    secure_wipe(seeds);
    secure_wipe(x);
    secure_wipe(y);
}

// HQC-PKE.Encrypt: u = r1 + h r2, v = C.encode(m) + truncate(s r2 + e), the randomness expanded from theta
template <class P>
constexpr void pke_encrypt(vec<P>& u, code_vec<P>& v, std::span<const u8, P::encapsulation_key_bytes> ek,
                           std::span<const u8, P::k> m, std::span<const u8, seed_bytes> theta) noexcept
{
    vec<P> h{}, s{}, r1{}, r2{}, e{}, t{};
    {
        xof ctx;
        ctx.update(ek.template first<seed_bytes>());
        sample_vector<P>(ctx, h);
    }
    load_words(s, ek.subspan(seed_bytes));
    {
        xof ctx;
        ctx.update(theta);
        sample_fixed_weight_biased<P>(ctx, r2, P::omega_r);
        sample_fixed_weight_biased<P>(ctx, e, P::omega_e);
        sample_fixed_weight_biased<P>(ctx, r1, P::omega_r);
    }
    multiply<P>(u, r2, h);
    for (std::size_t i = 0; i < P::words; ++i)
        u[i] ^= r1[i];
    code_encode<P>(v, m);
    multiply<P>(t, r2, s);
    for (std::size_t i = 0; i < P::code_words; ++i)   // the code's length is whole words: truncation drops the rest
        v[i] ^= t[i] ^ e[i];
    secure_wipe(r1);
    secure_wipe(r2);
    secure_wipe(e);
    secure_wipe(t);
}

// HQC-PKE.Decrypt: m = C.decode(v - truncate(u y))
template <class P>
constexpr void pke_decrypt(std::span<u8, P::k> m, const vec<P>& y, const vec<P>& u, const code_vec<P>& v) noexcept
{
    vec<P> t{};
    code_vec<P> noisy{};
    multiply<P>(t, y, u);
    for (std::size_t i = 0; i < P::code_words; ++i)
        noisy[i] = v[i] ^ t[i];
    code_decode<P>(m, noisy);
    secure_wipe(t);
    secure_wipe(noisy);
}

// seed_pke, and sigma when asked for, from the KEM seed: SHAKE256(seed || k), k as one byte
template <class P>
constexpr void expand_kem_seed(std::array<u8, seed_bytes>& seed_pke, std::array<u8, P::k>* sigma, std::span<const u8, seed_bytes> seed_kem) noexcept
{
    const u8 separator = static_cast<u8>(P::k);
    xof ctx;
    ctx.update(seed_kem);
    ctx.update(std::span<const u8>(&separator, 1));
    ctx.squeeze(seed_pke);
    if (sigma != nullptr)
        ctx.squeeze(*sigma);
}

// Whether the bits of the last byte above bit n - 1 are clear
template <class P>
constexpr bool canonical_vector(std::span<const u8, P::vector_bytes> bytes) noexcept
{
    return (bytes[P::vector_bytes - 1] >> (P::n % 8)) == 0;
}

} // namespace detail
/// \endcond

/// \brief HQC-1: NIST security level 1. A 2241-byte encapsulation key and a 4433-byte ciphertext.
/// \ingroup hqc
struct hqc_1 : detail::parameters<17669, 46, 384, 16, 67, 76, 76> {
    /// \brief The parameter set's name in the specification.
    static constexpr std::string_view name = "HQC-1";
};

/// \brief HQC-3: NIST security level 3, the default. A 4514-byte encapsulation key and an 8978-byte ciphertext.
/// \ingroup hqc
struct hqc_3 : detail::parameters<35851, 56, 640, 24, 101, 114, 114> {
    /// \brief The parameter set's name in the specification.
    static constexpr std::string_view name = "HQC-3";
};

/// \brief HQC-5: NIST security level 5. A 7237-byte encapsulation key and a 14421-byte ciphertext.
/// \ingroup hqc
struct hqc_5 : detail::parameters<57637, 90, 640, 32, 132, 150, 150> {
    /// \brief The parameter set's name in the specification.
    static constexpr std::string_view name = "HQC-5";
};

/// \brief An encapsulation key (public): seed_ek, 32 bytes, then s, n bits least significant first.
/// \ingroup hqc
/// \tparam P The parameter set: `hqc_1`, `hqc_3` or `hqc_5`.
template <class P = hqc_3>
struct encapsulation_key {
    /// \brief The key's length in bytes.
    static constexpr std::size_t size_bytes = P::encapsulation_key_bytes;

    std::array<std::uint8_t, size_bytes> bytes{};   ///< The key as it is sent.

    /// \brief Whether the key is in canonical form: no bit set above bit n - 1 of s. Variable time; public data only.
    /// \return `true` for a key `encapsulate` accepts.
    [[nodiscard]] constexpr bool is_canonical() const noexcept
    {
        return detail::canonical_vector<P>(std::span<const std::uint8_t, size_bytes>(bytes).template last<P::vector_bytes>());
    }

    /// \brief A key from bytes of any length. Variable time; public data only.
    /// \param in The key as it was received.
    /// \return The key; `errc::invalid_length` for any other length than `size_bytes`; `errc::invalid_public_key`
    /// for a key that is not canonical.
    [[nodiscard]] static constexpr result<encapsulation_key, errc> from_bytes(std::span<const std::uint8_t> in) noexcept
    {
        if (in.size() != size_bytes)
            return err(errc::invalid_length);
        encapsulation_key key;
        for (std::size_t i = 0; i < size_bytes; ++i)
            key.bytes[i] = in[i];
        if (!key.is_canonical())
            return err(errc::invalid_public_key);
        return ok(key);
    }

    /// \brief Equality of the bytes.
    /// \param a A key.
    /// \param b Another.
    /// \return Whether the bytes agree.
    [[nodiscard]] friend constexpr bool operator==(const encapsulation_key& a, const encapsulation_key& b) noexcept = default;
};

/// \brief A ciphertext (public): u, n bits; v, n1 n2 bits; the salt, 16 bytes.
/// \ingroup hqc
/// \tparam P The parameter set.
template <class P = hqc_3>
struct ciphertext {
    /// \brief The ciphertext's length in bytes.
    static constexpr std::size_t size_bytes = P::ciphertext_bytes;

    std::array<std::uint8_t, size_bytes> bytes{};   ///< The ciphertext as it is sent.

    /// \brief A ciphertext from bytes of any length. Variable time; public data only.
    /// \param in The ciphertext as it was received.
    /// \return The ciphertext, or `errc::invalid_length` for any other length than `size_bytes`. Nothing else is
    /// checked here: what is wrong with a ciphertext of the right length is decapsulation's to hide.
    [[nodiscard]] static constexpr result<ciphertext, errc> from_bytes(std::span<const std::uint8_t> in) noexcept
    {
        if (in.size() != size_bytes)
            return err(errc::invalid_length);
        ciphertext c;
        for (std::size_t i = 0; i < size_bytes; ++i)
            c.bytes[i] = in[i];
        return ok(c);
    }

    /// \brief Equality of the bytes.
    /// \param a A ciphertext.
    /// \param b Another.
    /// \return Whether the bytes agree.
    [[nodiscard]] friend constexpr bool operator==(const ciphertext& a, const ciphertext& b) noexcept = default;
};

/// \brief A decapsulation key: the 32-byte seed the key pair is derived from (the specification's compressed
/// form, its default). Secret: wiped when it goes; copied only by `clone`.
/// \ingroup hqc
/// \tparam P The parameter set. The same seed is a different key for each set.
template <class P = hqc_3>
class decapsulation_key {
public:
    /// \brief The key's length in bytes.
    static constexpr std::size_t size_bytes = seed_bytes;

    /// \brief The all-zero seed: a place to move a key into, not a key to use.
    constexpr decapsulation_key() noexcept = default;

    /// \brief A key from its seed.
    /// \param seed The 32 bytes (secret), given up with `std::move`.
    constexpr explicit decapsulation_key(secret_bytes<seed_bytes>&& seed) noexcept : seed_(std::move(seed)) {}

    /// \brief A key from bytes of any length. The length is public; the bytes are only copied.
    /// \param in The key as it was stored (secret).
    /// \return The key, or `errc::invalid_length` for any other length than 32.
    [[nodiscard]] static constexpr result<decapsulation_key, errc> from_bytes(std::span<const std::uint8_t> in) noexcept
    {
        if (in.size() != size_bytes)
            return err(errc::invalid_length);
        return ok(decapsulation_key(secret_bytes<seed_bytes>(in.first<seed_bytes>())));
    }

    /// \brief The seed, which is the key as it is stored. Secret.
    /// \return It.
    [[nodiscard]] constexpr const secret_bytes<seed_bytes>& seed() const noexcept { return seed_; }

    /// \brief A copy, made on purpose.
    /// \return The same key.
    [[nodiscard]] constexpr decapsulation_key clone() const noexcept { return decapsulation_key(seed_.clone()); }

private:
    secret_bytes<seed_bytes> seed_;
};

/// \brief A key pair.
/// \ingroup hqc
/// \tparam P The parameter set.
template <class P = hqc_3>
struct key_pair {
    encapsulation_key<P> ek;   ///< The encapsulation key: the public half, to publish.
    decapsulation_key<P> dk;   ///< The decapsulation key: the secret half.
};

/// \brief What encapsulation gives: the ciphertext to send and the secret shared with the key's holder.
/// \ingroup hqc
/// \tparam P The parameter set.
template <class P = hqc_3>
struct encapsulation {
    hqc::ciphertext<P> ciphertext;                      ///< To send.
    secret_bytes<shared_secret_bytes> shared_secret;    ///< The 32-byte shared secret K.
};

/// \brief The encapsulation key of a decapsulation key. Constant time in the key, but for what the file's
/// contracts say key generation's sampler reveals.
/// \ingroup hqc
/// \tparam P The parameter set.
/// \param dk The decapsulation key.
/// \return Its public half, the same as key generation gave.
template <class P>
[[nodiscard]] constexpr encapsulation_key<P> encapsulation_key_of(const decapsulation_key<P>& dk) noexcept
{
    std::array<std::uint8_t, seed_bytes> seed_pke{};
    detail::expand_kem_seed<P>(seed_pke, nullptr, dk.seed().reveal());
    encapsulation_key<P> ek;
    detail::pke_keygen<P>(ek.bytes, nullptr, seed_pke);
    secure_wipe(seed_pke);
    return ek;
}

/// \brief HQC-KEM.Keygen from its randomness (the reference's keygen_internal): the key pair of a 32-byte seed.
/// Constant time in the seed, but for what the file's contracts say the sampler reveals.
/// \ingroup hqc
/// \tparam P The parameter set (`hqc_3` unless stated).
/// \param seed The seed seed_KEM: 32 bytes from a cryptographically secure source, secret, never used again.
/// \return The key pair; its decapsulation key is the seed.
template <class P = hqc_3>
[[nodiscard]] constexpr key_pair<P> generate_key_pair(const secret_bytes<seed_bytes>& seed) noexcept
{
    key_pair<P> pair;
    pair.dk = decapsulation_key<P>(seed.clone());
    pair.ek = encapsulation_key_of(pair.dk);
    return pair;
}

/// \brief HQC-KEM.Keygen: a new key pair, its seed drawn from a random source.
/// \ingroup hqc
/// \tparam P The parameter set (`hqc_3` unless stated).
/// \tparam Random A `random_source_like`.
/// \param random The source: 32 bytes are drawn in one call.
/// \return The key pair, or `errc::random_failed`.
template <class P = hqc_3, random_source_like Random>
[[nodiscard]] constexpr result<key_pair<P>, errc> generate_key_pair(Random& random) noexcept
{
    std::array<std::byte, seed_bytes> drawn{};
    if (random_failed(random.fill(drawn.data(), drawn.size()))) {
        secure_wipe(drawn);
        return err(errc::random_failed);
    }
    std::array<std::uint8_t, seed_bytes> seed{};
    for (std::size_t i = 0; i < seed_bytes; ++i)
        seed[i] = std::to_integer<std::uint8_t>(drawn[i]);
    secure_wipe(drawn);
    const secret_bytes<seed_bytes> secret(std::move(seed));
    return ok(generate_key_pair<P>(secret));
}

/// \brief HQC-KEM.Encaps from its randomness (the reference's encaps_internal). Constant time in the message
/// and the shared secret; the key and the salt are public.
/// \ingroup hqc
/// \tparam P The parameter set, taken from the key.
/// \param ek The recipient's encapsulation key.
/// \param m The message: `P::k` bytes from a cryptographically secure source, secret, never used again.
/// \param salt 16 random bytes; they are sent in the ciphertext.
/// \return The ciphertext and the shared secret, or `errc::invalid_public_key` for a key that is not canonical.
template <class P>
[[nodiscard]] constexpr result<encapsulation<P>, errc> encapsulate(const encapsulation_key<P>& ek, const secret_bytes<P::k>& m,
                                                                   std::span<const std::uint8_t, salt_bytes> salt) noexcept
{
    if (!ek.is_canonical())
        return err(errc::invalid_public_key);
    auto h_ek = detail::hash_h<P>(ek.bytes);
    auto k_theta = detail::hash_g<P>(h_ek, m.reveal(), salt);   // K, then theta
    detail::vec<P> u{};
    detail::code_vec<P> v{};
    detail::pke_encrypt<P>(u, v, ek.bytes, m.reveal(), std::span<const std::uint8_t, 64>(k_theta).template last<seed_bytes>());
    encapsulation<P> out;
    const std::span<std::uint8_t, P::ciphertext_bytes> c(out.ciphertext.bytes);
    detail::store_words(c.template first<P::vector_bytes>(), u);
    detail::store_words(c.subspan(P::vector_bytes, P::code_bytes), v);
    for (std::size_t i = 0; i < salt_bytes; ++i)
        c[P::vector_bytes + P::code_bytes + i] = salt[i];
    out.shared_secret = secret_bytes<shared_secret_bytes>(std::span<const std::uint8_t, 64>(k_theta).template first<shared_secret_bytes>());
    secure_wipe(k_theta);
    secure_wipe(h_ek);
    return ok(std::move(out));
}

/// \brief HQC-KEM.Encaps: a shared secret and its ciphertext for a key, the randomness drawn from a source.
/// \ingroup hqc
/// \tparam P The parameter set, taken from the key.
/// \tparam Random A `random_source_like`.
/// \param ek The recipient's encapsulation key.
/// \param random The source: `P::k` bytes for the message, then 16 for the salt, in two calls.
/// \return The ciphertext and the shared secret; `errc::invalid_public_key` for a key that is not canonical
/// (nothing is drawn); `errc::random_failed`.
template <class P, random_source_like Random>
[[nodiscard]] constexpr result<encapsulation<P>, errc> encapsulate(const encapsulation_key<P>& ek, Random& random) noexcept
{
    if (!ek.is_canonical())
        return err(errc::invalid_public_key);
    std::array<std::byte, P::k> drawn_m{};
    std::array<std::byte, salt_bytes> drawn_salt{};
    if (random_failed(random.fill(drawn_m.data(), drawn_m.size())) || random_failed(random.fill(drawn_salt.data(), drawn_salt.size()))) {
        secure_wipe(drawn_m);
        return err(errc::random_failed);
    }
    std::array<std::uint8_t, P::k> m{};
    std::array<std::uint8_t, salt_bytes> salt{};
    for (std::size_t i = 0; i < P::k; ++i)
        m[i] = std::to_integer<std::uint8_t>(drawn_m[i]);
    for (std::size_t i = 0; i < salt_bytes; ++i)
        salt[i] = std::to_integer<std::uint8_t>(drawn_salt[i]);
    secure_wipe(drawn_m);
    const secret_bytes<P::k> secret(std::move(m));
    return encapsulate(ek, secret, std::span<const std::uint8_t, salt_bytes>(salt));
}

/// \brief HQC-KEM.Decaps: the shared secret of a ciphertext. Constant time in the key and in whether the
/// ciphertext is accepted; the ciphertext's bytes are public.
/// \ingroup hqc
/// \tparam P The parameter set, taken from the key.
/// \param dk The decapsulation key.
/// \param c The ciphertext received.
/// \return The 32-byte shared secret: the sender's, when the ciphertext is what encapsulation under this key
/// made; otherwise the rejection key, J(H(ek) || sigma || c), which nobody without the decapsulation key can
/// tell from one. There is no error to report and none is reported.
template <class P>
[[nodiscard]] constexpr secret_bytes<shared_secret_bytes> decapsulate(const decapsulation_key<P>& dk, const ciphertext<P>& c) noexcept
{
    using detail::u8;
    std::array<u8, seed_bytes> seed_pke{};
    std::array<u8, P::k> sigma{}, m{};
    detail::expand_kem_seed<P>(seed_pke, &sigma, dk.seed().reveal());
    std::array<u8, P::encapsulation_key_bytes> ek{};
    detail::vec<P> y{}, u{}, u_again{};
    detail::code_vec<P> v{}, v_again{};
    detail::pke_keygen<P>(ek, &y, seed_pke);

    const std::span<const u8, P::ciphertext_bytes> bytes(c.bytes);
    detail::load_words(u, bytes.template first<P::vector_bytes>());
    detail::load_words(v, bytes.subspan(P::vector_bytes, P::code_bytes));
    const auto salt = bytes.template last<salt_bytes>();
    detail::pke_decrypt<P>(m, y, u, v);

    auto h_ek = detail::hash_h<P>(ek);
    auto k_theta = detail::hash_g<P>(h_ek, m, salt);
    detail::pke_encrypt<P>(u_again, v_again, ek, m, std::span<const u8, 64>(k_theta).template last<seed_bytes>());
    auto k_bar = detail::hash_j<P>(h_ek, sigma, bytes);

    std::uint64_t difference = 0;   // the salt is taken from the ciphertext, so it cannot differ
    for (std::size_t i = 0; i < P::words; ++i)
        difference |= u[i] ^ u_again[i];
    for (std::size_t i = 0; i < P::code_words; ++i)
        difference |= v[i] ^ v_again[i];
    const std::uint64_t accepted = ct::mask_is_zero(difference);
    std::array<u8, shared_secret_bytes> key{};
    for (std::size_t i = 0; i < shared_secret_bytes; ++i)
        key[i] = ct::select(accepted, k_theta[i], k_bar[i]);
    secret_bytes<shared_secret_bytes> out(std::move(key));

    secure_wipe(seed_pke);
    secure_wipe(sigma);
    secure_wipe(m);
    secure_wipe(y);
    secure_wipe(u_again);
    secure_wipe(v_again);
    secure_wipe(h_ek);
    secure_wipe(k_theta);
    secure_wipe(k_bar);
    return out;
}

} // namespace snicholls::crypto::hqc

#endif /* snicholls_crypto_hqc_hqc_hpp */
