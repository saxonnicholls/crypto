//
//  ml_dsa.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief ML-DSA (FIPS 204, August 2024): the module-lattice signature, at ML-DSA-44, ML-DSA-65 and ML-DSA-87.
/// \ingroup mldsa
///
/// \overview
/// The post-quantum signature NIST standardised from CRYSTALS-Dilithium. One body of code serves the three
/// parameter sets, chosen by a type: `ml_dsa_44`, `ml_dsa_65`, `ml_dsa_87`.
///
/// The standard's own layers are all here, each under its name:
///
/// - **Internal** (FIPS 204 section 6): `keygen_internal(xi)`, `sign_internal(sk, M', rnd)`,
///   `verify_internal(pk, M', sigma)`. They take the seed and the randomness as arguments and never draw any.
/// - **External mu**: `sign_mu` and `verify_mu` take the 64-byte message representative mu = H(tr || M') in place
///   of the message, for a signer that never sees the message (a hardware module) and for the composite schemes;
///   `message_representative`, `hash_message_representative` and `prehashed_message_representative` compute it.
/// - **Pure ML-DSA** (algorithms 2 and 3): `sign(sk, message, context, ...)` and `verify(pk, message, context,
///   signature)`, with the context string of at most 255 bytes and the domain separator 0.
/// - **HashML-DSA** (algorithms 4 and 5): `hash_sign` and `hash_verify`, with domain separator 1 and the pre-hash
///   function's object identifier, for each of the twelve functions FIPS 204 names (`pre_hash`).
///
/// Signing is **hedged** when it is given 32 fresh random bytes (`rnd`, or a `random_source_like` that supplies
/// them) and **deterministic** when `rnd` is zero (`sign_deterministic`, `hash_sign_deterministic`). Hedged is
/// the standard's default: it keeps a fault or a glitch from producing two signatures of one message.
///
/// **The private key at rest is the 32-byte seed.** `private_key::from_seed(xi)` expands it to the working key
/// (FIPS 204's 2560, 4032 or 4896 bytes) when it is needed; that is the form the standard and the IETF's
/// profiles now recommend storing. `private_key::from_bytes` reads the expanded encoding for interchange with
/// implementations that keep it, and checks it (see Errors).
///
/// \relations
/// - `detail/hashes.hpp`: SHAKE128, SHAKE256 and the pre-hash functions, all snicholls-core's.
/// - `composite/mldsa65_ed25519.hpp`: ML-DSA-65 with Ed25519, built on `sign` and `verify` here.
/// - Randomness comes through snicholls-core's `random_source_like`; this library never asks the system itself.
/// - Group: \ref mldsa.
///
/// \impls
/// One, parameterised. Coefficients are kept reduced, in [0, q), as `std::uint32_t`; multiplication is Montgomery's
/// (R = 2^32) and the number-theoretic transform is FIPS 204's algorithms 41 and 42.
///
/// \contracts
/// - **Constant time in the private key**: key generation, expansion of a seed, and signing. No branch, loop
///   bound, memory index, division or `%` depends on xi, rho', K, s1, s2, t0, rnd, the mask y, or anything derived
///   from them. Reductions are Montgomery's and a masked conditional subtraction; `Decompose`, `Power2Round` and the
///   hints are multiplications and shifts by constants.
/// - **What signing reveals on purpose**, each through `ct::declassify`:
///   1. *How many attempts the rejection loop took.* One verdict an attempt, the OR of the standard's four
///      conditions (the norms of z, r0 and c t0, and the number of hints), computed over every coefficient with no
///      early exit: neither which condition failed nor where is revealed. The attempt count is a function of the
///      message, the key and `rnd` whose distribution FIPS 204's analysis (and Dilithium's) shows to be the same
///      for every key.
///   2. *The challenge seed c-tilde of every attempt*, the rejected ones too, because `SampleInBall` is rejection
///      sampling and runs on it. c-tilde is a hash of mu and w1, and the reference implementation treats it the
///      same way; z and the low bits of a rejected attempt are never revealed.
///   3. *The hint of the accepted attempt*, which is part of the signature.
/// - **What key generation and seed expansion reveal on purpose**: for each half-byte of the SHAKE256 stream that
///   `RejBoundedPoly` reads, whether it was rejected (one in sixteen for eta = 2, seven in sixteen for eta = 4).
///   The rejected half-bytes are discarded and the accepted ones, which become the coefficients of s1 and s2, stay
///   secret; this is the reference implementation's behaviour and the one the literature analyses. As a result
///   the running time of key generation varies with the seed by the number of rejections.
/// - `private_key::from_bytes` reveals whether the key is valid, and nothing else.
/// - rho, the seed of the matrix, is public (it opens the public key) although it is hashed out of the secret
///   seed and stored in the private key: each secret path declassifies it where it takes it up.
/// - **Variable time; public data only**: `ExpandA` (the matrix from the public seed rho, in every operation),
///   `verify`, `verify_internal`, `verify_mu`, `hash_verify`, the three message-representative functions (their
///   inputs are a public key, a message and a context), and `public_key::from_bytes` / `signature::from_bytes`.
/// - Everything is `constexpr` and `noexcept`. No allocation: keys and signatures are `std::array`, the message is
///   hashed as a stream. A `private_key` is its 2560, 4032 or 4896 bytes plus the public key.
/// - **Stack**, for ML-DSA-44, ML-DSA-65 and ML-DSA-87 in turn. Signing, which keeps the k x l matrix and its working
///   vectors there: 49 to 57 kB, 73 to 84 kB and 113 to 128 kB. Key generation, which expands the matrix an entry at
///   a time: 25 to 26 kB, 33 to 35 kB and 42 to 43 kB. Verification, which does the same: 11 to 14 kB, 12 to 14 kB
///   and 15 to 17 kB. A kB is 1000 bytes. These are the bytes touched below the calling thread's first frame, the
///   returned key pair or signature included, on x86-64 with Clang 17, 18 and 23 and GCC 13 and 15 at -O1 to -O3
///   (GCC at -O3 uses the most). They are observations, not a bound: measure on your own target, and leave a margin.
/// - Secrets are wiped: the private key lives in `secret_bytes`, and every intermediate (s1, s2, t0, y, w, the
///   hash states) is wiped before a function returns.
/// - Not thread-safe as objects (value types); every function is re-entrant.
///
/// \errors
/// - `errc::invalid_length`: a context longer than 255 bytes; a key or a signature of the wrong length given to
///   `from_bytes`; a digest whose length is not the pre-hash function's.
/// - `errc::invalid_private_key`: an expanded private key with a coefficient of s1 or s2 outside [-eta, eta], or
///   whose t0 or tr is not what its rho, s1 and s2 give (FIPS 204 leaves an imported key unchecked; this library
///   recomputes t = A s1 + s2 and compares).
/// - `errc::invalid_signature`: every reason a signature does not verify (a hint that is not strictly increasing,
///   more hints than omega, a non-zero byte in the hint padding, z at or beyond gamma1 - beta, a wrong c-tilde),
///   without saying which.
/// - `errc::random_failed`: the random source failed; nothing was made.
///
/// A public key cannot be malformed beyond its length: t1 is ten bits a coefficient and every ten-bit value is
/// in range, so every byte string of the right length decodes.
///
/// \examples
/// \snippet mldsa/ml_dsa_demo.cpp ml_dsa
///
/// \perf
/// See BENCHMARKS.md, `benchmarks/mldsa/ml_dsa_benchmark.cpp` (key generation, signing, verification, for the
/// three parameter sets). The arithmetic is scalar, and every coefficient is reduced at every step (with a barrier
/// against the compiler at each masked subtraction): simple to check, and slower than a vectorised implementation.
///
/// \testing
/// `tests/mldsa/ml_dsa_test.cpp`: NIST's ACVP vectors for key generation (all 75), signature generation and
/// verification (a stated subset: internal, external-mu, pure and pre-hash interfaces, deterministic and hedged,
/// all twelve pre-hash functions), Wycheproof's ML-DSA files (signing from a seed and from an expanded key,
/// verification, with its boundary and malformed cases), and this library's own edge cases. A key generation and
/// a verification are also checked by the compiler. `tests/ct/secret_marking.cpp` runs key generation, key import
/// and signing under Valgrind with the secrets marked. `demos/mldsa/ml_dsa_demo.cpp`.
///
/// \deps
/// `constant_time.hpp`, `secret.hpp`, `error.hpp`, `detail/hashes.hpp`; snicholls-core's `result`,
/// `concepts/random_source.hpp` and hashes.
///
/// \gotchas
/// - **Pure and pre-hash signatures are different schemes.** A signature made by `sign` does not verify with
///   `hash_verify`, nor the reverse, by design (the domain separator). Use one for a given key.
/// - `sign_internal`, `sign_mu` and their verifiers do no domain separation: they are for testing and for building
///   the external functions and the composites. An application calls `sign` and `verify`.
/// - A mu is bound to one public key (it starts from tr = H(pk)): compute it with the key that will verify.
/// - Deterministic signing gives up the protection hedging adds against faults. Use it for reproducible tests and
///   where no randomness exists.
/// - The rejection loop has no bound: the chance that it runs long falls geometrically (the mean is about four
///   to five attempts), and FIPS 204 allows either choice.
/// - Private keys in the expanded encoding from another implementation are accepted only when consistent; a key
///   whose tr was computed for another public key is refused rather than used.
///
/// \status
/// Experimental (0.8). FIPS 204 final (13 August 2024).

#ifndef snicholls_crypto_mldsa_ml_dsa_hpp
#define snicholls_crypto_mldsa_ml_dsa_hpp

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

/// \brief ML-DSA signatures (FIPS 204).
namespace snicholls::crypto::mldsa {

/// \cond
namespace detail {

inline constexpr std::uint32_t q = 8380417;   // 2^23 - 2^13 + 1
inline constexpr unsigned d = 13;             // bits dropped from t
inline constexpr std::size_t n = 256;

// A polynomial of Z_q[X] / (X^256 + 1): every coefficient reduced, in [0, q). A value the standard writes as
// negative (a coefficient of s1, of y, of t0) is held as its residue; magnitude() gives its absolute value back
using poly = std::array<std::uint32_t, n>;
template <std::size_t N>
using vec = std::array<poly, N>;

// --- the constants, computed here from q and the root of unity 1753 (public: ordinary arithmetic) ---

[[nodiscard]] constexpr std::uint32_t pow_mod(std::uint64_t base, std::uint32_t exponent) noexcept
{
    std::uint64_t result = 1;
    for (base %= q; exponent != 0; exponent >>= 1) {
        if ((exponent & 1) != 0)
            result = result * base % q;
        base = base * base % q;
    }
    return static_cast<std::uint32_t>(result);
}

inline constexpr std::uint32_t q_negative_inverse = 4236238847u;                                   // -q^-1 mod 2^32
inline constexpr std::uint32_t r_mod_q = static_cast<std::uint32_t>((std::uint64_t{1} << 32) % q);   // R = 2^32
// 256^-1 R^2: the scaling of the inverse transform, with the R that one Montgomery product of its input lost
inline constexpr std::uint32_t inverse_n_r2 =
    static_cast<std::uint32_t>(std::uint64_t{pow_mod(256, q - 2)} * r_mod_q % q * r_mod_q % q);
static_assert(static_cast<std::uint32_t>(q * q_negative_inverse) == 0xffffffffu);
static_assert(r_mod_q == 4193792 && inverse_n_r2 == 41978);

// zeta^brv(k) R mod q for k = 1 to 255 (FIPS 204, appendix B), with zeta = 1753
[[nodiscard]] constexpr std::array<std::uint32_t, n> make_zetas() noexcept
{
    std::array<std::uint32_t, n> z{};
    for (std::uint32_t k = 0; k < n; ++k) {
        std::uint32_t reversed = 0;
        for (unsigned bit = 0; bit < 8; ++bit)
            reversed |= ((k >> bit) & 1u) << (7 - bit);
        z[k] = static_cast<std::uint32_t>(std::uint64_t{pow_mod(1753, reversed)} * r_mod_q % q);
    }
    return z;
}
inline constexpr std::array<std::uint32_t, n> zetas = make_zetas();
static_assert(zetas[1] == 25847 && zetas[2] == 5771523 && zetas[3] == 7861508 && zetas[4] == 237124);
static_assert(zetas[255] == 1976782);

// --- arithmetic modulo q, constant time ---

// x for x < q, x - q for q <= x < 2q
[[nodiscard]] constexpr std::uint32_t reduce_once(std::uint32_t x) noexcept
{
    const std::uint32_t lowered = x - q;
    const std::uint32_t borrow = ct::value_barrier(static_cast<std::uint32_t>(0u - (lowered >> 31)));   // ones when x < q
    return lowered + (borrow & q);
}

[[nodiscard]] constexpr std::uint32_t add(std::uint32_t a, std::uint32_t b) noexcept { return reduce_once(a + b); }
[[nodiscard]] constexpr std::uint32_t sub(std::uint32_t a, std::uint32_t b) noexcept { return reduce_once(a + q - b); }

// a b / R mod q, for a, b < q (Montgomery's reduction of a product below q 2^32)
[[nodiscard]] constexpr std::uint32_t mul(std::uint32_t a, std::uint32_t b) noexcept
{
    const std::uint64_t x = std::uint64_t{a} * b;
    const std::uint32_t m = static_cast<std::uint32_t>(x) * q_negative_inverse;
    return reduce_once(static_cast<std::uint32_t>((x + std::uint64_t{m} * q) >> 32));
}

// |x| of the centred representative: x for x <= (q - 1) / 2, q - x above
[[nodiscard]] constexpr std::uint32_t magnitude(std::uint32_t x) noexcept
{
    const std::uint32_t upper = ct::value_barrier(static_cast<std::uint32_t>(0u - (((q - 1) / 2 - x) >> 31)));   // ones when x > (q - 1) / 2
    return x ^ (upper & (x ^ (q - x)));
}

// 1 when |x| >= bound, 0 otherwise; bound is public and at most 2^22
[[nodiscard]] constexpr std::uint32_t exceeds(std::uint32_t x, std::uint32_t bound) noexcept
{
    return (bound - 1 - magnitude(x)) >> 31;
}

// The transform (FIPS 204, algorithm 41): in place, every coefficient reduced throughout
constexpr void ntt(poly& w) noexcept
{
    std::size_t m = 0;
    for (std::size_t len = n / 2; len >= 1; len >>= 1)
        for (std::size_t start = 0; start < n; start += 2 * len) {
            const std::uint32_t zeta = zetas[++m];
            for (std::size_t j = start; j < start + len; ++j) {
                const std::uint32_t t = mul(zeta, w[j + len]);
                w[j + len] = sub(w[j], t);
                w[j] = add(w[j], t);
            }
        }
}

// The inverse transform (algorithm 42) of a pointwise product made with mul(): the result is the product of the
// two polynomials, the 1 / R that mul() left cancelled by the scaling
constexpr void inverse_ntt_of_product(poly& w) noexcept
{
    std::size_t m = n;
    for (std::size_t len = 1; len < n; len <<= 1)
        for (std::size_t start = 0; start < n; start += 2 * len) {
            const std::uint32_t zeta = q - zetas[--m];
            for (std::size_t j = start; j < start + len; ++j) {
                const std::uint32_t t = w[j];
                w[j] = add(t, w[j + len]);
                w[j + len] = mul(zeta, sub(t, w[j + len]));
            }
        }
    for (std::uint32_t& c : w)
        c = mul(c, inverse_n_r2);
}

// --- rounding (FIPS 204, section 7.4), on r in [0, q), by multiplications and shifts with constants ---

// Power2Round: r = r1 2^13 + r0 with r0 in (-2^12, 2^12]
struct rounded {
    std::uint32_t high;
    std::uint32_t low;   // the residue of r0
};
[[nodiscard]] constexpr rounded power2round(std::uint32_t r) noexcept
{
    const std::uint32_t high = (r + (1u << (d - 1)) - 1) >> d;
    return {high, sub(r, high << d)};
}

// HighBits: r1 of r = r1 (2 gamma2) + r0, with r1 = 0 where r - r0 = q - 1. The two values of gamma2 the standard
// uses each have their own multiplier (the reference implementation's), so no division is made
template <std::uint32_t Gamma2>
[[nodiscard]] constexpr std::uint32_t high_bits(std::uint32_t r) noexcept
{
    static_assert(Gamma2 == (q - 1) / 88 || Gamma2 == (q - 1) / 32);
    std::uint32_t r1 = (r + 127) >> 7;
    if constexpr (Gamma2 == (q - 1) / 32) {
        r1 = (r1 * 1025 + (1u << 21)) >> 22;
        r1 &= 15;
    } else {
        r1 = (r1 * 11275 + (1u << 23)) >> 24;
        r1 &= ~(0u - ((43 - r1) >> 31));   // 44 becomes 0
    }
    return r1;
}

// Decompose: (r1, the residue of r0), r0 in (-gamma2, gamma2]
template <std::uint32_t Gamma2>
[[nodiscard]] constexpr rounded decompose(std::uint32_t r) noexcept
{
    const std::uint32_t high = high_bits<Gamma2>(r);
    return {high, sub(r, high * 2 * Gamma2)};
}

// UseHint (algorithm 40). Variable time; public data only
template <std::uint32_t Gamma2>
[[nodiscard]] constexpr std::uint32_t use_hint(std::uint8_t hint, std::uint32_t r) noexcept
{
    const rounded parts = decompose<Gamma2>(r);
    if (hint == 0)
        return parts.high;
    const std::uint32_t top = (q - 1) / (2 * Gamma2) - 1;                       // 15 or 43
    const bool positive = parts.low != 0 && parts.low <= (q - 1) / 2;         // r0 > 0
    if (positive)
        return parts.high == top ? 0 : parts.high + 1;
    return parts.high == 0 ? top : parts.high - 1;
}

// --- bit packing (FIPS 204, section 7.1): `bits` bits a coefficient, least significant first ---

constexpr void pack(const poly& p, unsigned bits, std::span<std::uint8_t> out) noexcept
{
    std::uint64_t pending = 0;
    unsigned held = 0;
    std::size_t at = 0;
    for (const std::uint32_t c : p) {
        pending |= std::uint64_t{c} << held;
        for (held += bits; held >= 8; held -= 8) {
            out[at++] = static_cast<std::uint8_t>(pending);
            pending >>= 8;
        }
    }
}

// BitPack of a centred polynomial: each coefficient as bound - c
constexpr void pack_centred(const poly& p, std::uint32_t bound, unsigned bits, std::span<std::uint8_t> out) noexcept
{
    poly shifted{};
    for (std::size_t i = 0; i < n; ++i)
        shifted[i] = sub(bound, p[i]);
    pack(shifted, bits, out);
    secure_wipe(shifted);
}

constexpr void unpack(std::span<const std::uint8_t> in, unsigned bits, poly& p) noexcept
{
    std::uint64_t pending = 0;
    unsigned held = 0;
    std::size_t at = 0;
    const std::uint64_t mask = (std::uint64_t{1} << bits) - 1;
    for (std::uint32_t& c : p) {
        for (; held < bits; held += 8)
            pending |= std::uint64_t{in[at++]} << held;
        c = static_cast<std::uint32_t>(pending & mask);
        pending >>= bits;
        held -= bits;
    }
}

// BitUnpack of a centred polynomial: bound - v for each `bits`-bit v. Returns 1 if a v was above `limit`, 0 if not
constexpr std::uint32_t unpack_centred(std::span<const std::uint8_t> in, std::uint32_t bound, unsigned bits, std::uint32_t limit,
                                       poly& p) noexcept
{
    unpack(in, bits, p);
    std::uint32_t out_of_range = 0;
    for (std::uint32_t& c : p) {
        out_of_range |= (limit - c) >> 31;
        c = sub(bound, c);
    }
    return out_of_range;
}

// --- sampling (FIPS 204, section 7.3) ---

// RejNTTPoly (algorithm 30): an entry of the matrix, from the public seed. Variable time; public data only
constexpr void rej_ntt_poly(std::span<const std::uint8_t, 32> rho, std::uint8_t column, std::uint8_t row, poly& a) noexcept
{
    crypto::detail::shake128 g;
    g.update(rho);
    const std::array<std::uint8_t, 2> index{column, row};
    g.update(index);
    std::array<std::uint8_t, 168> block{};   // a whole number of three-byte candidates
    for (std::size_t have = 0; have < n;) {
        g.squeeze(block);
        for (std::size_t i = 0; i < block.size() && have < n; i += 3) {
            const std::uint32_t candidate = std::uint32_t{block[i]} | (std::uint32_t{block[i + 1]} << 8) |
                                            (std::uint32_t{block[i + 2]} & 0x7fu) << 16;
            if (candidate < q)
                a[have++] = candidate;
        }
    }
}

// RejBoundedPoly (algorithm 31): a polynomial of s1 or s2, coefficients in [-eta, eta], from the secret seed.
// Each half-byte of the stream is a candidate; whether it is rejected is declassified (the file's Guarantees),
// and nothing else about it: an accepted one is turned into its coefficient without a branch or a division
template <unsigned Eta>
constexpr void rej_bounded_poly(std::span<const std::uint8_t, 64> rho_prime, std::uint16_t index, poly& a) noexcept
{
    static_assert(Eta == 2 || Eta == 4);
    crypto::detail::shake256 h;
    h.update(rho_prime);
    const std::array<std::uint8_t, 2> index_bytes{static_cast<std::uint8_t>(index), static_cast<std::uint8_t>(index >> 8)};
    h.update(index_bytes);
    std::array<std::uint8_t, 136> block{};
    for (std::size_t have = 0; have < n;) {
        h.squeeze(block);
        for (std::size_t i = 0; i < 2 * block.size() && have < n; ++i) {
            const std::uint32_t half = (std::uint32_t{block[i / 2]} >> (4 * (i & 1))) & 15u;   // low half first
            std::uint32_t rejected = 0, coefficient = 0;
            if constexpr (Eta == 2) {
                rejected = (14 - half) >> 31;                             // 15
                coefficient = sub(2, half - ((205 * half) >> 10) * 5);   // 2 - (half mod 5)
            } else {
                rejected = (8 - half) >> 31;                             // 9 to 15
                coefficient = sub(4, half);                              // 4 - half
            }
            if (ct::declassify(rejected) == 0)
                a[have++] = coefficient;
        }
    }
    secure_wipe(block);
}

// One polynomial of ExpandMask (algorithm 34): coefficients in (-gamma1, gamma1], from rho'' and a counter
template <unsigned Gamma1Bits>
constexpr void expand_mask_poly(std::span<const std::uint8_t, 64> rho_second, std::uint16_t counter, poly& y) noexcept
{
    crypto::detail::shake256 h;
    h.update(rho_second);
    const std::array<std::uint8_t, 2> counter_bytes{static_cast<std::uint8_t>(counter), static_cast<std::uint8_t>(counter >> 8)};
    h.update(counter_bytes);
    std::array<std::uint8_t, 32 * (Gamma1Bits + 1)> v{};
    h.squeeze(v);
    (void)unpack_centred(v, 1u << Gamma1Bits, Gamma1Bits + 1, 0xffffffffu >> 1, y);
    secure_wipe(v);
}

// SampleInBall (algorithm 29): tau coefficients of +1 or -1, the rest 0, from the challenge seed.
// Variable time: the seed is public (in a signature), or declassified (in signing: the file's Guarantees)
constexpr void sample_in_ball(std::span<const std::uint8_t> c_tilde, std::size_t tau, poly& c) noexcept
{
    crypto::detail::shake256 h;
    h.update(c_tilde);
    std::array<std::uint8_t, 136> block{};
    h.squeeze(block);
    std::uint64_t signs = 0;
    for (std::size_t i = 0; i < 8; ++i)
        signs |= std::uint64_t{block[i]} << (8 * i);
    std::size_t at = 8;
    c = poly{};
    for (std::size_t i = n - tau; i < n; ++i) {
        std::size_t j = 0;
        do {
            if (at == block.size()) {
                h.squeeze(block);
                at = 0;
            }
            j = block[at++];
        } while (j > i);
        c[i] = c[j];
        c[j] = (signs & 1) != 0 ? q - 1 : 1;
        signs >>= 1;
    }
}

// --- the hint (FIPS 204, algorithms 20 and 21) ---

template <std::size_t K>
using hints = std::array<std::array<std::uint8_t, n>, K>;

// HintBitPack: the positions of the ones of each polynomial, then where each polynomial's positions end.
// The hint is public by now, and holds at most omega ones
template <std::size_t K>
constexpr void hint_pack(const hints<K>& h, std::size_t omega, std::span<std::uint8_t> out) noexcept
{
    for (std::uint8_t& b : out)
        b = 0;
    std::size_t index = 0;
    for (std::size_t i = 0; i < K; ++i) {
        for (std::size_t j = 0; j < n; ++j)
            if (h[i][j] != 0 && index < omega)
                out[index++] = static_cast<std::uint8_t>(j);
        out[omega + i] = static_cast<std::uint8_t>(index);
    }
}

// HintBitUnpack, strictly: positions strictly increasing within a polynomial, the ends non-decreasing and at most
// omega, and every unused byte zero. Variable time; public data only
template <std::size_t K>
[[nodiscard]] constexpr bool hint_unpack(std::span<const std::uint8_t> in, std::size_t omega, hints<K>& h) noexcept
{
    h = hints<K>{};
    std::size_t index = 0;
    for (std::size_t i = 0; i < K; ++i) {
        const std::size_t end = in[omega + i];
        if (end < index || end > omega)
            return false;
        const std::size_t first = index;
        for (; index < end; ++index) {
            if (index > first && in[index - 1] >= in[index])
                return false;
            h[i][in[index]] = 1;
        }
    }
    for (; index < omega; ++index)
        if (in[index] != 0)
            return false;
    return true;
}

// --- the sizes of a parameter set ---

template <class P>
struct sizes {
    static constexpr unsigned eta_bits = P::eta == 2 ? 3 : 4;
    static constexpr unsigned z_bits = P::gamma1_bits + 1;
    static constexpr unsigned w1_bits = P::gamma2 == (q - 1) / 88 ? 6 : 4;
    static constexpr std::uint32_t gamma1 = 1u << P::gamma1_bits;
    static constexpr std::size_t s_bytes = 32 * eta_bits;       // a polynomial of s1 or s2
    static constexpr std::size_t t0_bytes = 32 * d;
    static constexpr std::size_t t1_bytes = 32 * 10;
    static constexpr std::size_t z_bytes = 32 * z_bits;
    static constexpr std::size_t w1_bytes = 32 * w1_bits;
    static constexpr std::size_t public_key = 32 + P::k * t1_bytes;
    static constexpr std::size_t private_key = 32 + 32 + 64 + (P::k + P::l) * s_bytes + P::k * t0_bytes;
    static constexpr std::size_t signature = P::challenge_bytes + P::l * z_bytes + P::omega + P::k;
};

// One row of A times a transformed vector, an entry of the matrix at a time. Variable time in rho only
template <std::size_t L>
constexpr void row_times(std::span<const std::uint8_t, 32> rho, std::size_t row, const vec<L>& v_hat, poly& out) noexcept
{
    out = poly{};
    poly a{};
    for (std::size_t j = 0; j < L; ++j) {
        rej_ntt_poly(rho, static_cast<std::uint8_t>(j), static_cast<std::uint8_t>(row), a);
        for (std::size_t x = 0; x < n; ++x)
            out[x] = add(out[x], mul(a[x], v_hat[j][x]));
    }
}

// rho, the seed of the matrix: the first 32 bytes of a private key and of its public key. It comes out of the hash
// of the secret seed beside rho' and K, and is published: declassified here, once, where a secret path takes it up
[[nodiscard]] constexpr std::array<std::uint8_t, 32> public_seed(std::span<const std::uint8_t, 32> rho) noexcept
{
    std::array<std::uint8_t, 32> out{};
    for (std::size_t i = 0; i < 32; ++i)
        out[i] = rho[i];
    return ct::declassify(out);
}

// tr = H(pk, 64)
[[nodiscard]] constexpr std::array<std::uint8_t, 64> public_key_hash(std::span<const std::uint8_t> pk) noexcept
{
    return crypto::detail::shake256::hash<64>(pk);
}

// t = A s1 + s2 from rho and the two secret vectors (s1 already transformed): t1 packed into the public key after
// rho, and t0 packed, when asked for, into `t0_out`. Constant time in s1 and s2
template <class P>
constexpr void compute_t(std::span<const std::uint8_t, 32> rho, const vec<P::l>& s1_hat, const vec<P::k>& s2,
                         std::span<std::uint8_t, sizes<P>::public_key> pk, std::span<std::uint8_t> t0_out) noexcept
{
    using S = sizes<P>;
    for (std::size_t i = 0; i < 32; ++i)
        pk[i] = rho[i];
    poly t{}, high{}, low{};
    for (std::size_t i = 0; i < P::k; ++i) {
        row_times<P::l>(rho, i, s1_hat, t);
        inverse_ntt_of_product(t);
        for (std::size_t x = 0; x < n; ++x) {
            const rounded parts = power2round(add(t[x], s2[i][x]));
            high[x] = parts.high;
            low[x] = parts.low;
        }
        pack(high, 10, pk.subspan(32 + i * S::t1_bytes, S::t1_bytes));
        if (!t0_out.empty())
            pack_centred(low, 1u << (d - 1), d, t0_out.subspan(i * S::t0_bytes, S::t0_bytes));
    }
    secure_wipe(t);
    secure_wipe(high);
    secure_wipe(low);
}

// ML-DSA.KeyGen_internal (algorithm 6): the public key and the expanded private key of a seed
template <class P>
constexpr void keygen(std::span<const std::uint8_t, 32> xi, std::span<std::uint8_t, sizes<P>::public_key> pk,
                      std::span<std::uint8_t, sizes<P>::private_key> sk) noexcept
{
    using S = sizes<P>;
    std::array<std::uint8_t, 128> seeds{};   // rho, rho', K
    {
        crypto::detail::shake256 h;
        h.update(xi);
        const std::array<std::uint8_t, 2> dimensions{static_cast<std::uint8_t>(P::k), static_cast<std::uint8_t>(P::l)};
        h.update(dimensions);
        h.squeeze(seeds);
    }
    const std::span<const std::uint8_t, 128> view(seeds);
    const auto rho = public_seed(view.template first<32>());
    const auto rho_prime = view.template subspan<32, 64>();

    vec<P::l> s1{};
    vec<P::k> s2{};
    std::size_t at = 128;
    for (std::size_t i = 0; i < P::l; ++i, at += S::s_bytes) {
        rej_bounded_poly<P::eta>(rho_prime, static_cast<std::uint16_t>(i), s1[i]);
        pack_centred(s1[i], P::eta, S::eta_bits, sk.subspan(at, S::s_bytes));
        ntt(s1[i]);
    }
    for (std::size_t i = 0; i < P::k; ++i, at += S::s_bytes) {
        rej_bounded_poly<P::eta>(rho_prime, static_cast<std::uint16_t>(P::l + i), s2[i]);
        pack_centred(s2[i], P::eta, S::eta_bits, sk.subspan(at, S::s_bytes));
    }
    compute_t<P>(rho, s1, s2, pk, sk.subspan(at));
    const auto tr = public_key_hash(pk);
    for (std::size_t i = 0; i < 32; ++i) {
        sk[i] = rho[i];
        sk[32 + i] = seeds[96 + i];
    }
    for (std::size_t i = 0; i < 64; ++i)
        sk[64 + i] = tr[i];
    secure_wipe(seeds);
    secure_wipe(s1);
    secure_wipe(s2);
}

// Whether an expanded private key is one key generation could have made: s1 and s2 in range, and t0 and tr the
// ones rho, s1 and s2 give. Writes the public key. Constant time in the key; the verdict is the caller's to reveal
template <class P>
[[nodiscard]] constexpr std::uint32_t check_private_key(std::span<const std::uint8_t, sizes<P>::private_key> sk,
                                                        std::span<std::uint8_t, sizes<P>::public_key> pk) noexcept
{
    using S = sizes<P>;
    vec<P::l> s1{};
    vec<P::k> s2{};
    std::uint32_t wrong = 0;
    std::size_t at = 128;
    for (std::size_t i = 0; i < P::l; ++i, at += S::s_bytes) {
        wrong |= unpack_centred(sk.subspan(at, S::s_bytes), P::eta, S::eta_bits, 2 * P::eta, s1[i]);
        ntt(s1[i]);
    }
    for (std::size_t i = 0; i < P::k; ++i, at += S::s_bytes)
        wrong |= unpack_centred(sk.subspan(at, S::s_bytes), P::eta, S::eta_bits, 2 * P::eta, s2[i]);
    std::array<std::uint8_t, P::k * S::t0_bytes> t0{};
    compute_t<P>(public_seed(sk.template first<32>()), s1, s2, pk, t0);
    const auto tr = public_key_hash(pk);
    std::uint32_t difference = 0;
    for (std::size_t i = 0; i < t0.size(); ++i)
        difference |= static_cast<std::uint32_t>(t0[i] ^ sk[at + i]);
    for (std::size_t i = 0; i < 64; ++i)
        difference |= static_cast<std::uint32_t>(tr[i] ^ sk[64 + i]);
    wrong |= (difference | (0u - difference)) >> 31;
    secure_wipe(s1);
    secure_wipe(s2);
    secure_wipe(t0);
    return wrong;
}

// ML-DSA.Sign_internal (algorithm 7) from mu on: mu = H(tr || M') is the caller's
template <class P>
constexpr void sign(std::span<const std::uint8_t, sizes<P>::private_key> sk, std::span<const std::uint8_t, 64> mu,
                    std::span<const std::uint8_t, 32> rnd, std::span<std::uint8_t, sizes<P>::signature> out) noexcept
{
    using S = sizes<P>;
    constexpr std::size_t K = P::k, L = P::l;
    const auto rho = public_seed(sk.template first<32>());

    // The key: s1, s2 and t0, transformed once
    vec<L> s1{};
    vec<K> s2{}, t0{};
    std::size_t at = 128;
    for (std::size_t i = 0; i < L; ++i, at += S::s_bytes) {
        (void)unpack_centred(sk.subspan(at, S::s_bytes), P::eta, S::eta_bits, 2 * P::eta, s1[i]);
        ntt(s1[i]);
    }
    for (std::size_t i = 0; i < K; ++i, at += S::s_bytes) {
        (void)unpack_centred(sk.subspan(at, S::s_bytes), P::eta, S::eta_bits, 2 * P::eta, s2[i]);
        ntt(s2[i]);
    }
    for (std::size_t i = 0; i < K; ++i, at += S::t0_bytes) {
        (void)unpack_centred(sk.subspan(at, S::t0_bytes), 1u << (d - 1), d, 0xffffffffu >> 1, t0[i]);
        ntt(t0[i]);
    }

    // rho'' = H(K || rnd || mu, 64): the seed of every mask
    std::array<std::uint8_t, 64> rho_second{};
    {
        crypto::detail::shake256 h;
        h.update(sk.template subspan<32, 32>());
        h.update(rnd);
        h.update(mu);
        h.squeeze(rho_second);
    }

    // The matrix, kept for the whole loop. Variable time; public data only
    std::array<vec<L>, K> a{};
    for (std::size_t i = 0; i < K; ++i)
        for (std::size_t j = 0; j < L; ++j)
            rej_ntt_poly(rho, static_cast<std::uint8_t>(j), static_cast<std::uint8_t>(i), a[i][j]);

    vec<L> y{};   // the mask, then z = y + c s1
    vec<K> w{};
    hints<K> hint{};
    std::array<std::uint8_t, P::challenge_bytes> c_tilde{};
    std::array<std::uint8_t, S::w1_bytes> packed{};
    poly c{}, t{}, u{};
    for (std::uint16_t kappa = 0;; kappa = static_cast<std::uint16_t>(kappa + L)) {
        // w = A y
        w = vec<K>{};
        for (std::size_t j = 0; j < L; ++j) {
            expand_mask_poly<P::gamma1_bits>(rho_second, static_cast<std::uint16_t>(kappa + j), y[j]);
            t = y[j];
            ntt(t);
            for (std::size_t i = 0; i < K; ++i)
                for (std::size_t x = 0; x < n; ++x)
                    w[i][x] = add(w[i][x], mul(a[i][j][x], t[x]));
        }
        // c-tilde = H(mu || w1Encode(HighBits(w)))
        {
            crypto::detail::shake256 h;
            h.update(mu);
            for (std::size_t i = 0; i < K; ++i) {
                inverse_ntt_of_product(w[i]);
                for (std::size_t x = 0; x < n; ++x)
                    t[x] = high_bits<P::gamma2>(w[i][x]);
                pack(t, S::w1_bits, packed);
                h.update(packed);
            }
            h.squeeze(c_tilde);
        }
        // Revealed on purpose: the challenge seed of this attempt, kept or not. SampleInBall is rejection sampling
        // on it, as in the reference implementation; z and the low bits of a rejected attempt stay secret
        c_tilde = ct::declassify(c_tilde);
        sample_in_ball(c_tilde, P::tau, c);
        ntt(c);

        std::uint32_t rejected = 0, ones = 0;
        // z = y + c s1, and its norm
        for (std::size_t j = 0; j < L; ++j) {
            for (std::size_t x = 0; x < n; ++x)
                t[x] = mul(c[x], s1[j][x]);
            inverse_ntt_of_product(t);
            for (std::size_t x = 0; x < n; ++x) {
                y[j][x] = add(y[j][x], t[x]);
                rejected |= exceeds(y[j][x], S::gamma1 - P::beta);
            }
        }
        // r = w - c s2: the norm of its low bits; c t0: its norm; the hint, where adding c t0 changes the high bits
        for (std::size_t i = 0; i < K; ++i) {
            for (std::size_t x = 0; x < n; ++x) {
                t[x] = mul(c[x], s2[i][x]);
                u[x] = mul(c[x], t0[i][x]);
            }
            inverse_ntt_of_product(t);
            inverse_ntt_of_product(u);
            for (std::size_t x = 0; x < n; ++x) {
                const std::uint32_t r = sub(w[i][x], t[x]);
                const rounded parts = decompose<P::gamma2>(r);
                rejected |= exceeds(parts.low, P::gamma2 - P::beta);
                rejected |= exceeds(u[x], P::gamma2);
                const std::uint32_t changed = high_bits<P::gamma2>(add(r, u[x])) ^ parts.high;
                const std::uint32_t bit = (changed | (0u - changed)) >> 31;
                hint[i][x] = static_cast<std::uint8_t>(bit);
                ones += bit;
            }
        }
        rejected |= (static_cast<std::uint32_t>(P::omega) - ones) >> 31;   // more than omega hints
        // Revealed on purpose: whether this attempt is kept, and so how many attempts were made. One verdict for the
        // standard's four conditions, over every coefficient: not which condition, and not where
        if (ct::declassify(rejected) == 0)
            break;
    }

    // sigEncode (algorithm 26). The hint is part of the signature: public from here
    hint = ct::declassify(hint);
    for (std::size_t i = 0; i < P::challenge_bytes; ++i)
        out[i] = c_tilde[i];
    for (std::size_t j = 0; j < L; ++j)
        pack_centred(y[j], S::gamma1, S::z_bits, out.subspan(P::challenge_bytes + j * S::z_bytes, S::z_bytes));
    hint_pack<K>(hint, P::omega, out.subspan(P::challenge_bytes + L * S::z_bytes));

    secure_wipe(s1);
    secure_wipe(s2);
    secure_wipe(t0);
    secure_wipe(rho_second);
    secure_wipe(y);
    secure_wipe(w);
    secure_wipe(hint);
    secure_wipe(packed);
    secure_wipe(t);
    secure_wipe(u);
}

// ML-DSA.Verify_internal (algorithm 8) from mu on. Variable time; public data only
template <class P>
[[nodiscard]] constexpr bool verify(std::span<const std::uint8_t, sizes<P>::public_key> pk, std::span<const std::uint8_t, 64> mu,
                                    std::span<const std::uint8_t, sizes<P>::signature> sig) noexcept
{
    using S = sizes<P>;
    constexpr std::size_t K = P::k, L = P::l;
    const auto rho = pk.template first<32>();
    const auto c_tilde = sig.first(P::challenge_bytes);

    // sigDecode (algorithm 27), and the norm of z
    vec<L> z{};
    for (std::size_t j = 0; j < L; ++j) {
        (void)unpack_centred(sig.subspan(P::challenge_bytes + j * S::z_bytes, S::z_bytes), S::gamma1, S::z_bits, 0xffffffffu >> 1, z[j]);
        for (const std::uint32_t coefficient : z[j])
            if (exceeds(coefficient, S::gamma1 - P::beta) != 0)
                return false;
        ntt(z[j]);
    }
    hints<K> hint{};
    if (!hint_unpack<K>(sig.subspan(P::challenge_bytes + L * S::z_bytes), P::omega, hint))
        return false;

    poly c{}, w{}, t1{};
    sample_in_ball(c_tilde, P::tau, c);
    ntt(c);

    // w' = A z - c t1 2^d, a row at a time; c-tilde' = H(mu || w1Encode(UseHint(h, w')))
    crypto::detail::shake256 h;
    h.update(mu);
    std::array<std::uint8_t, S::w1_bytes> packed{};
    for (std::size_t i = 0; i < K; ++i) {
        row_times<L>(rho, i, z, w);
        unpack(pk.subspan(32 + i * S::t1_bytes, S::t1_bytes), 10, t1);
        for (std::uint32_t& coefficient : t1)
            coefficient <<= d;   // at most 1023 * 2^13 = q - 1
        ntt(t1);
        for (std::size_t x = 0; x < n; ++x)
            w[x] = sub(w[x], mul(c[x], t1[x]));
        inverse_ntt_of_product(w);
        for (std::size_t x = 0; x < n; ++x)
            w[x] = use_hint<P::gamma2>(hint[i][x], w[x]);
        pack(w, S::w1_bits, packed);
        h.update(packed);
    }
    std::array<std::uint8_t, P::challenge_bytes> expected{};
    h.squeeze(expected);
    bool same = true;
    for (std::size_t i = 0; i < P::challenge_bytes; ++i)
        same = same && expected[i] == c_tilde[i];
    return same;
}

// The pre-hash functions: the last byte of each one's object identifier, 2.16.840.1.101.3.4.2.x, and its digest
inline constexpr std::array<std::uint8_t, 10> hash_oid_prefix{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02};

template <class Hash>
constexpr std::size_t digest_into(std::span<const std::uint8_t> message, std::array<std::uint8_t, 64>& out) noexcept
{
    const auto digest = crypto::detail::wiped_hash<Hash>::hash(message);
    for (std::size_t i = 0; i < digest.size(); ++i)
        out[i] = digest[i];
    return digest.size();
}

// mu = H(tr || M'), M' given in pieces
constexpr std::array<std::uint8_t, 64> mu_of(std::span<const std::uint8_t, 64> tr, std::span<const std::uint8_t> a,
                                             std::span<const std::uint8_t> b, std::span<const std::uint8_t> c,
                                             std::span<const std::uint8_t> e) noexcept
{
    crypto::detail::shake256 h;
    h.update(tr);
    h.update(a);
    h.update(b);
    h.update(c);
    h.update(e);
    return h.squeeze<64>();
}

} // namespace detail
/// \endcond

/// \brief ML-DSA-44: security category 2. Public key 1312 bytes, private key 2560, signature 2420.
/// \ingroup mldsa
struct ml_dsa_44 {
    static constexpr std::size_t k = 4;                              ///< Rows of A.
    static constexpr std::size_t l = 4;                              ///< Columns of A.
    static constexpr unsigned eta = 2;                               ///< The bound of the private key's coefficients.
    static constexpr std::size_t tau = 39;                           ///< Non-zero coefficients of the challenge.
    static constexpr std::uint32_t beta = 78;                        ///< tau * eta.
    static constexpr unsigned gamma1_bits = 17;                      ///< gamma1 = 2^17.
    static constexpr std::uint32_t gamma2 = (detail::q - 1) / 88;    ///< The low-order rounding range.
    static constexpr std::size_t omega = 80;                         ///< The most ones a hint may hold.
    static constexpr std::size_t challenge_bytes = 32;               ///< lambda / 4: the length of c-tilde.
    static constexpr std::size_t public_key_bytes = 1312;            ///< The encoded public key.
    static constexpr std::size_t private_key_bytes = 2560;           ///< The expanded private key.
    static constexpr std::size_t signature_bytes = 2420;             ///< The signature.
};

/// \brief ML-DSA-65: security category 3. Public key 1952 bytes, private key 4032, signature 3309.
/// \ingroup mldsa
struct ml_dsa_65 {
    static constexpr std::size_t k = 6;                              ///< Rows of A.
    static constexpr std::size_t l = 5;                              ///< Columns of A.
    static constexpr unsigned eta = 4;                               ///< The bound of the private key's coefficients.
    static constexpr std::size_t tau = 49;                           ///< Non-zero coefficients of the challenge.
    static constexpr std::uint32_t beta = 196;                       ///< tau * eta.
    static constexpr unsigned gamma1_bits = 19;                      ///< gamma1 = 2^19.
    static constexpr std::uint32_t gamma2 = (detail::q - 1) / 32;    ///< The low-order rounding range.
    static constexpr std::size_t omega = 55;                         ///< The most ones a hint may hold.
    static constexpr std::size_t challenge_bytes = 48;               ///< lambda / 4: the length of c-tilde.
    static constexpr std::size_t public_key_bytes = 1952;            ///< The encoded public key.
    static constexpr std::size_t private_key_bytes = 4032;           ///< The expanded private key.
    static constexpr std::size_t signature_bytes = 3309;             ///< The signature.
};

/// \brief ML-DSA-87: security category 5. Public key 2592 bytes, private key 4896, signature 4627.
/// \ingroup mldsa
struct ml_dsa_87 {
    static constexpr std::size_t k = 8;                              ///< Rows of A.
    static constexpr std::size_t l = 7;                              ///< Columns of A.
    static constexpr unsigned eta = 2;                               ///< The bound of the private key's coefficients.
    static constexpr std::size_t tau = 60;                           ///< Non-zero coefficients of the challenge.
    static constexpr std::uint32_t beta = 120;                       ///< tau * eta.
    static constexpr unsigned gamma1_bits = 19;                      ///< gamma1 = 2^19.
    static constexpr std::uint32_t gamma2 = (detail::q - 1) / 32;    ///< The low-order rounding range.
    static constexpr std::size_t omega = 75;                         ///< The most ones a hint may hold.
    static constexpr std::size_t challenge_bytes = 64;               ///< lambda / 4: the length of c-tilde.
    static constexpr std::size_t public_key_bytes = 2592;            ///< The encoded public key.
    static constexpr std::size_t private_key_bytes = 4896;           ///< The expanded private key.
    static constexpr std::size_t signature_bytes = 4627;             ///< The signature.
};

/// \cond
namespace detail {
template <class P>
inline constexpr bool sizes_agree = sizes<P>::public_key == P::public_key_bytes && sizes<P>::private_key == P::private_key_bytes &&
                                    sizes<P>::signature == P::signature_bytes && P::beta == P::tau * P::eta;
static_assert(sizes_agree<ml_dsa_44> && sizes_agree<ml_dsa_65> && sizes_agree<ml_dsa_87>);
} // namespace detail
/// \endcond

/// \brief The longest context string, in bytes.
inline constexpr std::size_t max_context_bytes = 255;

/// \brief The message representative mu = H(tr || M'): 64 bytes.
using mu_bytes = std::array<std::uint8_t, 64>;

/// \brief An ML-DSA public key: rho, then t1 at ten bits a coefficient (FIPS 204, pkEncode).
/// \ingroup mldsa
/// \tparam P The parameter set: `ml_dsa_44`, `ml_dsa_65` or `ml_dsa_87`.
template <class P>
struct public_key {
    std::array<std::uint8_t, P::public_key_bytes> bytes{};   ///< The encoding.

    /// \brief A public key from bytes of any length (variable time; public data only).
    /// \param encoded The encoding.
    /// \return The key, or `errc::invalid_length`. Every encoding of the right length is a key.
    [[nodiscard]] static constexpr result<public_key, errc> from_bytes(std::span<const std::uint8_t> encoded) noexcept
    {
        if (encoded.size() != P::public_key_bytes)
            return err(errc::invalid_length);
        public_key key;
        for (std::size_t i = 0; i < encoded.size(); ++i)
            key.bytes[i] = encoded[i];
        return ok(key);
    }

    /// \brief Equality of the bytes.
    /// \param a A key.
    /// \param b Another.
    /// \return Whether the encodings agree.
    [[nodiscard]] friend constexpr bool operator==(const public_key& a, const public_key& b) noexcept = default;
};

/// \brief An ML-DSA signature: c-tilde, z and the hint (FIPS 204, sigEncode).
/// \ingroup mldsa
/// \tparam P The parameter set.
template <class P>
struct signature {
    std::array<std::uint8_t, P::signature_bytes> bytes{};   ///< The encoding.

    /// \brief A signature from bytes of any length (variable time; public data only).
    /// \param encoded The encoding.
    /// \return The signature, or `errc::invalid_length`. Its contents are checked when it is verified.
    [[nodiscard]] static constexpr result<signature, errc> from_bytes(std::span<const std::uint8_t> encoded) noexcept
    {
        if (encoded.size() != P::signature_bytes)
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

/// \brief An ML-DSA private key in its working form: FIPS 204's expanded encoding, and the public key.
/// \ingroup mldsa
/// \tparam P The parameter set.
///
/// \overview
/// Made from the 32-byte seed (`from_seed`, the form to store) or read from the expanded encoding (`from_bytes`).
///
/// \contracts
/// Move-only; `clone()` copies on purpose. The key is wiped when it dies. `constexpr` and `noexcept`.
template <class P>
class private_key {
public:
    /// \brief The private key of a seed: ML-DSA.KeyGen_internal (FIPS 204, algorithm 6). Constant time in the seed,
    /// apart from the rejections of `RejBoundedPoly` (the file's Guarantees).
    /// \param xi The 32-byte seed; the caller still owns and should wipe it.
    /// \return The key.
    [[nodiscard]] static constexpr private_key from_seed(std::span<const std::uint8_t, 32> xi) noexcept
    {
        private_key key;
        detail::keygen<P>(xi, key.public_.bytes, key.bytes_.reveal_mutable());
        return key;
    }

    /// \brief A private key from its expanded encoding (FIPS 204, skEncode), checked. Constant time in the key;
    /// whether it is valid is revealed.
    /// \param encoded rho, K, tr, s1, s2 and t0, of any length.
    /// \return The key; `errc::invalid_length`; or `errc::invalid_private_key` for a coefficient of s1 or s2 out
    /// of range, or a t0 or tr that rho, s1 and s2 do not give.
    [[nodiscard]] static constexpr result<private_key, errc> from_bytes(std::span<const std::uint8_t> encoded) noexcept
    {
        if (encoded.size() != P::private_key_bytes)
            return err(errc::invalid_length);
        private_key key;
        const auto bytes = key.bytes_.reveal_mutable();
        for (std::size_t i = 0; i < encoded.size(); ++i)
            bytes[i] = encoded[i];
        // Revealed on purpose: whether the key is valid
        if (ct::declassify(detail::check_private_key<P>(key.bytes_.reveal(), key.public_.bytes)) != 0)
            return err(errc::invalid_private_key);
        return ok(std::move(key));
    }

    /// \brief The public key.
    /// \return It.
    [[nodiscard]] constexpr const mldsa::public_key<P>& public_key() const noexcept { return public_; }

    /// \brief The expanded encoding (FIPS 204, skEncode), for interchange; handle with care. Store the seed instead.
    /// \return The bytes.
    [[nodiscard]] constexpr const secret_bytes<P::private_key_bytes>& bytes() const noexcept { return bytes_; }

    /// \brief A copy, made on purpose.
    /// \return The same key.
    [[nodiscard]] constexpr private_key clone() const noexcept
    {
        private_key copy;
        copy.bytes_ = bytes_.clone();
        copy.public_ = public_;
        return copy;
    }

// MSVC refuses a private constructor (C2248) when `from_seed` is evaluated in a constant expression that began
// outside the class, so there, and only there, the empty key's constructor is reachable. It is not part of the
// interface: an empty key holds zeros and is never returned
#if defined(_MSC_VER) && !defined(__clang__)
public:
#else
private:
#endif
    /// \cond
    constexpr private_key() noexcept = default;
    /// \endcond

private:
    secret_bytes<P::private_key_bytes> bytes_;
    mldsa::public_key<P> public_;
};

/// \brief A generated key: the seed to store, the private key to sign with, and the public key.
/// \ingroup mldsa
/// \tparam P The parameter set.
template <class P>
struct key_pair {
    secret_bytes<32> seed;                ///< xi: the private key at rest.
    mldsa::private_key<P> private_key;    ///< The working private key.
    mldsa::public_key<P> public_key;      ///< The public key.
};

/// \brief ML-DSA.KeyGen_internal (FIPS 204, algorithm 6): the key pair of a seed.
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param xi The 32-byte seed, from an approved random bit generator.
/// \return The key pair; its `seed` is a copy of `xi`.
template <class P>
[[nodiscard]] constexpr key_pair<P> keygen_internal(std::span<const std::uint8_t, 32> xi) noexcept
{
    auto key = private_key<P>::from_seed(xi);
    const auto pub = key.public_key();
    return key_pair<P>{secret_bytes<32>(xi), std::move(key), pub};
}

/// \brief ML-DSA.KeyGen (FIPS 204, algorithm 1): a new key pair, its seed drawn from `random`.
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \tparam Random A `random_source_like`.
/// \param random The source of the 32-byte seed.
/// \return The key pair, or `errc::random_failed`.
template <class P, random_source_like Random>
[[nodiscard]] constexpr result<key_pair<P>, errc> keygen(Random& random) noexcept
{
    std::array<std::byte, 32> drawn{};
    if (random_failed(random.fill(drawn.data(), drawn.size()))) {
        secure_wipe(drawn);
        return err(errc::random_failed);
    }
    std::array<std::uint8_t, 32> xi{};
    for (std::size_t i = 0; i < 32; ++i)
        xi[i] = std::to_integer<std::uint8_t>(drawn[i]);
    secure_wipe(drawn);
    auto pair = keygen_internal<P>(xi);
    secure_wipe(xi);
    return ok(std::move(pair));
}

/// \brief The pre-hash functions of HashML-DSA: FIPS 204's twelve. A value is the last byte of the function's
/// object identifier, 2.16.840.1.101.3.4.2.x.
/// \ingroup mldsa
enum class pre_hash : std::uint8_t {
    sha256 = 1,       ///< SHA-256.
    sha384 = 2,       ///< SHA-384.
    sha512 = 3,       ///< SHA-512.
    sha224 = 4,       ///< SHA-224.
    sha512_224 = 5,   ///< SHA-512/224.
    sha512_256 = 6,   ///< SHA-512/256.
    sha3_224 = 7,     ///< SHA3-224.
    sha3_256 = 8,     ///< SHA3-256.
    sha3_384 = 9,     ///< SHA3-384.
    sha3_512 = 10,    ///< SHA3-512.
    shake128 = 11,    ///< SHAKE128, 256 bits of output.
    shake256 = 12,    ///< SHAKE256, 512 bits of output.
};

/// \brief The length of a pre-hash function's digest, as HashML-DSA signs it.
/// \ingroup mldsa
/// \param function The function.
/// \return The length in bytes; 0 for a value outside the enumeration.
[[nodiscard]] constexpr std::size_t digest_bytes(pre_hash function) noexcept
{
    switch (function) {
    case pre_hash::sha224:
    case pre_hash::sha512_224:
    case pre_hash::sha3_224: return 28;
    case pre_hash::sha256:
    case pre_hash::sha512_256:
    case pre_hash::sha3_256:
    case pre_hash::shake128: return 32;
    case pre_hash::sha384:
    case pre_hash::sha3_384: return 48;
    case pre_hash::sha512:
    case pre_hash::sha3_512:
    case pre_hash::shake256: return 64;
    }
    return 0;
}

/// \brief mu for pure ML-DSA: H(tr || 0 || |ctx| || ctx || M) (variable time; public data only).
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The public key the signature will verify under.
/// \param message The message.
/// \param context The context string, at most 255 bytes.
/// \return mu, or `errc::invalid_length` for a longer context.
template <class P>
[[nodiscard]] constexpr result<mu_bytes, errc> message_representative(const public_key<P>& key, std::span<const std::uint8_t> message,
                                                                      std::span<const std::uint8_t> context) noexcept
{
    if (context.size() > max_context_bytes)
        return err(errc::invalid_length);
    const auto tr = detail::public_key_hash(key.bytes);
    const std::array<std::uint8_t, 2> prefix{0, static_cast<std::uint8_t>(context.size())};
    return ok(detail::mu_of(tr, prefix, context, {}, message));
}

/// \brief mu for HashML-DSA from a digest already computed: H(tr || 1 || |ctx| || ctx || OID || digest)
/// (variable time; public data only).
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The public key the signature will verify under.
/// \param function The pre-hash function that made the digest.
/// \param digest The digest of the message: `digest_bytes(function)` bytes.
/// \param context The context string, at most 255 bytes.
/// \return mu, or `errc::invalid_length` for a longer context, a digest of another length, or an unknown function.
template <class P>
[[nodiscard]] constexpr result<mu_bytes, errc> prehashed_message_representative(const public_key<P>& key, pre_hash function,
                                                                                std::span<const std::uint8_t> digest,
                                                                                std::span<const std::uint8_t> context) noexcept
{
    if (context.size() > max_context_bytes || digest.empty() || digest.size() != digest_bytes(function))
        return err(errc::invalid_length);
    const auto tr = detail::public_key_hash(key.bytes);
    const std::array<std::uint8_t, 2> prefix{1, static_cast<std::uint8_t>(context.size())};
    std::array<std::uint8_t, 11> oid{};
    for (std::size_t i = 0; i < 10; ++i)
        oid[i] = detail::hash_oid_prefix[i];
    oid[10] = static_cast<std::uint8_t>(function);
    return ok(detail::mu_of(tr, prefix, context, oid, digest));
}

/// \brief mu for HashML-DSA: the message hashed with `function`, then as `prehashed_message_representative`
/// (variable time; public data only).
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The public key the signature will verify under.
/// \param function The pre-hash function.
/// \param message The message.
/// \param context The context string, at most 255 bytes.
/// \return mu, or `errc::invalid_length` for a longer context or an unknown function.
template <class P>
[[nodiscard]] constexpr result<mu_bytes, errc> hash_message_representative(const public_key<P>& key, pre_hash function,
                                                                           std::span<const std::uint8_t> message,
                                                                           std::span<const std::uint8_t> context) noexcept
{
    std::array<std::uint8_t, 64> digest{};
    std::size_t size = 0;
    switch (function) {
    case pre_hash::sha256: size = detail::digest_into<snicholls::sha256>(message, digest); break;
    case pre_hash::sha384: size = detail::digest_into<snicholls::sha384>(message, digest); break;
    case pre_hash::sha512: size = detail::digest_into<snicholls::sha512>(message, digest); break;
    case pre_hash::sha224: size = detail::digest_into<snicholls::sha224>(message, digest); break;
    case pre_hash::sha512_224: size = detail::digest_into<snicholls::sha512_224>(message, digest); break;
    case pre_hash::sha512_256: size = detail::digest_into<snicholls::sha512_256>(message, digest); break;
    case pre_hash::sha3_224: size = detail::digest_into<snicholls::sha3_224>(message, digest); break;
    case pre_hash::sha3_256: size = detail::digest_into<snicholls::sha3_256>(message, digest); break;
    case pre_hash::sha3_384: size = detail::digest_into<snicholls::sha3_384>(message, digest); break;
    case pre_hash::sha3_512: size = detail::digest_into<snicholls::sha3_512>(message, digest); break;
    case pre_hash::shake128: {
        const auto out = crypto::detail::shake128::hash<32>(message);
        for (std::size_t i = 0; i < 32; ++i)
            digest[i] = out[i];
        size = 32;
        break;
    }
    case pre_hash::shake256: {
        const auto out = crypto::detail::shake256::hash<64>(message);
        for (std::size_t i = 0; i < 64; ++i)
            digest[i] = out[i];
        size = 64;
        break;
    }
    }
    return prehashed_message_representative(key, function, std::span<const std::uint8_t>(digest.data(), size), context);
}

/// \brief Sign a message representative (external mu): ML-DSA.Sign_internal from mu on. Constant time in the key
/// and `rnd`; reveals the number of attempts (the file's Guarantees).
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The private key.
/// \param mu The 64-byte message representative, computed for this key's public key.
/// \param rnd 32 random bytes for hedged signing, or zeros for deterministic signing.
/// \return The signature.
template <class P>
[[nodiscard]] constexpr signature<P> sign_mu(const private_key<P>& key, std::span<const std::uint8_t, 64> mu,
                                             std::span<const std::uint8_t, 32> rnd) noexcept
{
    signature<P> sig;
    detail::sign<P>(key.bytes().reveal(), mu, rnd, sig.bytes);
    return sig;
}

/// \brief Sign a message representative, hedged with randomness from `random`.
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \tparam Random A `random_source_like`.
/// \param key The private key.
/// \param mu The 64-byte message representative.
/// \param random The source of the 32 bytes `rnd`.
/// \return The signature, or `errc::random_failed`.
template <class P, random_source_like Random>
[[nodiscard]] constexpr result<signature<P>, errc> sign_mu(const private_key<P>& key, std::span<const std::uint8_t, 64> mu,
                                                           Random& random) noexcept
{
    std::array<std::byte, 32> drawn{};
    if (random_failed(random.fill(drawn.data(), drawn.size()))) {
        secure_wipe(drawn);
        return err(errc::random_failed);
    }
    std::array<std::uint8_t, 32> rnd{};
    for (std::size_t i = 0; i < 32; ++i)
        rnd[i] = std::to_integer<std::uint8_t>(drawn[i]);
    secure_wipe(drawn);
    auto sig = sign_mu(key, mu, std::span<const std::uint8_t, 32>(rnd));
    secure_wipe(rnd);
    return ok(sig);
}

/// \brief Verify a signature of a message representative (external mu): ML-DSA.Verify_internal from mu on
/// (variable time; public data only).
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The public key.
/// \param mu The 64-byte message representative, computed for `key`.
/// \param sig The signature.
/// \return Success, or `errc::invalid_signature`.
template <class P>
[[nodiscard]] constexpr result<void, errc> verify_mu(const public_key<P>& key, std::span<const std::uint8_t, 64> mu,
                                                     const signature<P>& sig) noexcept
{
    if (!detail::verify<P>(key.bytes, mu, sig.bytes))
        return err(errc::invalid_signature);
    return ok();
}

/// \brief ML-DSA.Sign_internal (FIPS 204, algorithm 7): a signature of the formatted message M'. No domain
/// separation is added. Constant time in the key and `rnd`; reveals the number of attempts.
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The private key.
/// \param m_prime The formatted message M'.
/// \param rnd 32 random bytes, or zeros for the deterministic variant.
/// \return The signature.
template <class P>
[[nodiscard]] constexpr signature<P> sign_internal(const private_key<P>& key, std::span<const std::uint8_t> m_prime,
                                                   std::span<const std::uint8_t, 32> rnd) noexcept
{
    const auto tr = key.bytes().reveal().template subspan<64, 64>();   // H(pk): public
    const auto mu = detail::mu_of(tr, m_prime, {}, {}, {});
    return sign_mu(key, mu, rnd);
}

/// \brief ML-DSA.Verify_internal (FIPS 204, algorithm 8) (variable time; public data only).
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The public key.
/// \param m_prime The formatted message M'.
/// \param sig The signature.
/// \return Success, or `errc::invalid_signature`.
template <class P>
[[nodiscard]] constexpr result<void, errc> verify_internal(const public_key<P>& key, std::span<const std::uint8_t> m_prime,
                                                           const signature<P>& sig) noexcept
{
    const auto tr = detail::public_key_hash(key.bytes);
    return verify_mu(key, detail::mu_of(tr, m_prime, {}, {}, {}), sig);
}

/// \brief ML-DSA.Sign (FIPS 204, algorithm 2) with the randomness given: pure ML-DSA. Constant time in the key
/// and `rnd`; reveals the number of attempts.
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The private key.
/// \param message The message.
/// \param context The context string, at most 255 bytes (empty by default in the standard).
/// \param rnd 32 fresh random bytes (hedged), or zeros (deterministic).
/// \return The signature, or `errc::invalid_length` for a context longer than 255 bytes.
template <class P>
[[nodiscard]] constexpr result<signature<P>, errc> sign(const private_key<P>& key, std::span<const std::uint8_t> message,
                                                        std::span<const std::uint8_t> context,
                                                        std::span<const std::uint8_t, 32> rnd) noexcept
{
    const auto mu = message_representative(key.public_key(), message, context);
    if (!mu)
        return err(mu.unwrap_err());
    return ok(sign_mu(key, *mu, rnd));
}

/// \brief ML-DSA.Sign (FIPS 204, algorithm 2), hedged: pure ML-DSA with `rnd` drawn from `random`.
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \tparam Random A `random_source_like`.
/// \param key The private key.
/// \param message The message.
/// \param context The context string, at most 255 bytes.
/// \param random The source of the 32 bytes `rnd`.
/// \return The signature, `errc::invalid_length` for a context longer than 255 bytes, or `errc::random_failed`.
template <class P, random_source_like Random>
[[nodiscard]] constexpr result<signature<P>, errc> sign(const private_key<P>& key, std::span<const std::uint8_t> message,
                                                        std::span<const std::uint8_t> context, Random& random) noexcept
{
    const auto mu = message_representative(key.public_key(), message, context);
    if (!mu)
        return err(mu.unwrap_err());
    return sign_mu(key, *mu, random);
}

/// \brief ML-DSA.Sign, deterministic variant: pure ML-DSA with `rnd` zero.
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The private key.
/// \param message The message.
/// \param context The context string, at most 255 bytes.
/// \return The signature, or `errc::invalid_length` for a context longer than 255 bytes.
template <class P>
[[nodiscard]] constexpr result<signature<P>, errc> sign_deterministic(const private_key<P>& key, std::span<const std::uint8_t> message,
                                                                      std::span<const std::uint8_t> context) noexcept
{
    const std::array<std::uint8_t, 32> zero{};
    return sign(key, message, context, std::span<const std::uint8_t, 32>(zero));
}

/// \brief ML-DSA.Verify (FIPS 204, algorithm 3): pure ML-DSA (variable time; public data only).
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The signer's public key.
/// \param message The message.
/// \param context The context string the signer used.
/// \param sig The signature.
/// \return Success, `errc::invalid_length` for a context longer than 255 bytes, or `errc::invalid_signature`.
template <class P>
[[nodiscard]] constexpr result<void, errc> verify(const public_key<P>& key, std::span<const std::uint8_t> message,
                                                  std::span<const std::uint8_t> context, const signature<P>& sig) noexcept
{
    const auto mu = message_representative(key, message, context);
    if (!mu)
        return err(mu.unwrap_err());
    return verify_mu(key, *mu, sig);
}

/// \brief HashML-DSA.Sign (FIPS 204, algorithm 4) with the randomness given: the message is hashed with
/// `function` first. Constant time in the key and `rnd`; reveals the number of attempts.
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The private key.
/// \param function The pre-hash function.
/// \param message The message.
/// \param context The context string, at most 255 bytes.
/// \param rnd 32 fresh random bytes (hedged), or zeros (deterministic).
/// \return The signature, or `errc::invalid_length` for a context longer than 255 bytes or an unknown function.
template <class P>
[[nodiscard]] constexpr result<signature<P>, errc> hash_sign(const private_key<P>& key, pre_hash function,
                                                             std::span<const std::uint8_t> message,
                                                             std::span<const std::uint8_t> context,
                                                             std::span<const std::uint8_t, 32> rnd) noexcept
{
    const auto mu = hash_message_representative(key.public_key(), function, message, context);
    if (!mu)
        return err(mu.unwrap_err());
    return ok(sign_mu(key, *mu, rnd));
}

/// \brief HashML-DSA.Sign (FIPS 204, algorithm 4), hedged: `rnd` drawn from `random`.
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \tparam Random A `random_source_like`.
/// \param key The private key.
/// \param function The pre-hash function.
/// \param message The message.
/// \param context The context string, at most 255 bytes.
/// \param random The source of the 32 bytes `rnd`.
/// \return The signature, `errc::invalid_length`, or `errc::random_failed`.
template <class P, random_source_like Random>
[[nodiscard]] constexpr result<signature<P>, errc> hash_sign(const private_key<P>& key, pre_hash function,
                                                             std::span<const std::uint8_t> message,
                                                             std::span<const std::uint8_t> context, Random& random) noexcept
{
    const auto mu = hash_message_representative(key.public_key(), function, message, context);
    if (!mu)
        return err(mu.unwrap_err());
    return sign_mu(key, *mu, random);
}

/// \brief HashML-DSA.Sign, deterministic variant: `rnd` zero.
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The private key.
/// \param function The pre-hash function.
/// \param message The message.
/// \param context The context string, at most 255 bytes.
/// \return The signature, or `errc::invalid_length`.
template <class P>
[[nodiscard]] constexpr result<signature<P>, errc> hash_sign_deterministic(const private_key<P>& key, pre_hash function,
                                                                           std::span<const std::uint8_t> message,
                                                                           std::span<const std::uint8_t> context) noexcept
{
    const std::array<std::uint8_t, 32> zero{};
    return hash_sign(key, function, message, context, std::span<const std::uint8_t, 32>(zero));
}

/// \brief HashML-DSA.Verify (FIPS 204, algorithm 5) (variable time; public data only).
/// \ingroup mldsa
/// \tparam P The parameter set.
/// \param key The signer's public key.
/// \param function The pre-hash function the signer used.
/// \param message The message.
/// \param context The context string the signer used.
/// \param sig The signature.
/// \return Success, `errc::invalid_length` for a context longer than 255 bytes or an unknown function, or
/// `errc::invalid_signature`.
template <class P>
[[nodiscard]] constexpr result<void, errc> hash_verify(const public_key<P>& key, pre_hash function,
                                                       std::span<const std::uint8_t> message,
                                                       std::span<const std::uint8_t> context, const signature<P>& sig) noexcept
{
    const auto mu = hash_message_representative(key, function, message, context);
    if (!mu)
        return err(mu.unwrap_err());
    return verify_mu(key, *mu, sig);
}

} // namespace snicholls::crypto::mldsa

#endif /* snicholls_crypto_mldsa_ml_dsa_hpp */
