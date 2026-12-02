//
//  slh_dsa.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief SLH-DSA (FIPS 205): the stateless hash-based signature, all twelve parameter sets, signing and verifying.
/// \ingroup slhdsa
///
/// \overview
/// SLH-DSA (SPHINCS+ as standardised in FIPS 205, August 2024) is a signature whose security rests on nothing but
/// its hash function: no lattice, no elliptic curve, no number theory. It is this library's hedge against a break
/// of the lattice schemes. The price is size and time: a signature is 7,856 to 49,856 bytes, and signing with a
/// small (`s`) set is hundreds of thousands to millions of hash calls. Keys are tiny (a public key is 32 to 64
/// bytes) and there is no state to keep between signatures, unlike LMS and XMSS.
///
/// One implementation, parameterised by `parameter_set`; the twelve sets of FIPS 205, Table 2 are its
/// instantiations:
///
/// | Set | Security category | Public key | Signature |
/// |---|---|---|---|
/// | `sha2_128s`, `shake_128s` | 1 | 32 | 7,856 |
/// | `sha2_128f`, `shake_128f` | 1 | 32 | 17,088 |
/// | `sha2_192s`, `shake_192s` | 3 | 48 | 16,224 |
/// | `sha2_192f`, `shake_192f` | 3 | 48 | 35,664 |
/// | `sha2_256s`, `shake_256s` | 5 | 64 | 29,792 |
/// | `sha2_256f`, `shake_256f` | 5 | 64 | 49,856 |
///
/// The functions, with FIPS 205's names:
///
/// - Keys: `keygen_internal<P>(sk_seed, sk_prf, pk_seed)` (`slh_keygen_internal`, Algorithm 18) from three seeds of
///   n bytes; `generate_key<P>(random)` (`slh_keygen`, Algorithm 21) drawing them from a `random_source_like`.
///   A `private_key<P>` is the standard's 4n bytes and holds its public key; `public_key<P>` is the 2n bytes.
/// - The internal interface, for the test vectors and for protocols that build their own message encoding:
///   `sign_internal(message, sk, addrnd, out)`, `sign_internal(message, sk, out)` (the deterministic variant: the
///   standard's `addrnd` omitted) and `verify_internal(message, signature, pk)` (Algorithms 19 and 20).
/// - The pure interface with a context string of up to 255 bytes (`slh_sign`, `slh_verify`, Algorithms 22 and 24):
///   `sign(sk, message, context, random, out)` is hedged, the standard's default; `sign(sk, message, context,
///   addrnd, out)` is hedged with randomness the caller supplies; `sign_deterministic(sk, message, context, out)`
///   uses none; `verify(pk, message, signature, context)`.
/// - HashSLH-DSA, the pre-hash interface (`hash_slh_sign`, `hash_slh_verify`, Algorithms 23 and 25): `sign_hash`,
///   `sign_hash_deterministic` and `verify_hash` take the digest of the message and a `prehash` naming the function
///   that made it, so a message of any size is hashed once, in a stream, by the caller with core's hashes.
///
/// A signature is written into the caller's buffer (`std::span<std::uint8_t, P::signature_size>`; `signature<P>` is
/// the array of that size), never returned by value: 49,856 bytes do not belong in a return slot.
///
/// \relations
/// - Hashes are snicholls-core's, through `detail/hashes.hpp`: SHA-256, SHA-512, HMAC and SHAKE256. MGF1 is built
///   here from the hash, as FIPS 205, section 11.2 specifies. Nothing in this file is a hash.
/// - Randomness comes through snicholls-core's `random_source_like`; this library never asks the system itself.
/// - `lms/lms.hpp`: the stateful hash-based signatures (verification only).
/// - Group: \ref slhdsa.
///
/// \impls
/// One. The tree hash is a single pass over the leaves that keeps one node per height and takes the authentication
/// path as it goes, instead of FIPS 205's one recursive `xmss_node` call per path node (the same values at about
/// half the hash calls). The SHA-2 sets keep the hash state after its first block (PK.seed and its padding), so F,
/// H, T and PRF cost one compression less each.
///
/// \contracts
/// - **Guarantees: constant time in SK.seed and SK.prf.** They, and everything derived from them that the
///   signature does not publish (the WOTS+ chain values below the published ones, the FORS secret values not
///   revealed, the tree nodes under them), are only ever hash input, and core's hashes have no data-dependent branch
///   or index. Nothing secret decides a branch, a loop bound or an index.
/// - **What is public and does branch and index**, stated: the message digest and the tree and leaf indices and
///   FORS indices taken from it (functions of the randomizer R, the public key and the message: anyone holding the
///   signature computes them), the FORS public key and every XMSS root (the verifier computes them from the
///   signature), and so the WOTS+ chain lengths, which are digits of those. The values computed from secrets and
///   then published are marked with `ct::declassify` where they become public: R, the FORS public key, each XMSS
///   root (PK.root among them), and the finished signature before it is checked.
/// - `verify`, `verify_hash`, `verify_internal`, `public_key::from_bytes`: variable time; public data only.
/// - A private key is kept in `secret_bytes`; intermediates derived from it are wiped. A signature that fails its
///   own check is wiped before the error is returned.
/// - No allocation. Stack use is a few kilobytes whatever the set: the largest buffers are one WOTS+ public key
///   before compression (`len * n`, at most 2,144 bytes) and the FORS roots (`k * n`, at most 1,120 bytes), beside
///   the hash states. The signature itself is the caller's: `signature<P>` is 7,856 to 49,856 bytes, so a caller
///   on a small stack gives it static or heap storage.
/// - Everything is `constexpr` and `noexcept`, and the building blocks (the address, `base_2b`, WOTS+ chains, the
///   hash functions of each set) are checked in constant expressions by the tests. **A whole signature at compile
///   time is not practical**: the smallest (`sha2_128f`) is over a hundred thousand hash calls, which a compiler's
///   constant evaluator takes minutes over, so no `static_assert` signs.
/// - Complexity (hash calls, roughly): key generation `2^h' * len * 16`; signing `d` times that plus
///   `k * 2^(a + 1)`; verification about `d * len * 8 + k * a`. An `s` set signs in the order of a second, an `f`
///   set in tens of milliseconds; see BENCHMARKS.md.
///
/// \errors
/// - `errc::invalid_length`: a private or public key of the wrong length, a context string over 255 bytes, a
///   pre-hash digest that is not the length of its hash function.
/// - `errc::invalid_signature`: a signature of the wrong length, or one that does not verify (one value for every
///   reason).
/// - `errc::random_failed`: the random source failed; nothing was made.
/// - `errc::signing_fault`: the fresh signature did not verify under the key's own public key (a fault during
///   signing, or a private key whose four parts do not belong together); the output is wiped.
///
/// \examples
/// \snippet slhdsa/slh_dsa_demo.cpp slh_dsa
///
/// \perf
/// See BENCHMARKS.md, `benchmarks/slhdsa/slh_dsa_benchmark.cpp` (key generation, signing and verification for an
/// `s` and an `f` set of each hash family).
///
/// \testing
/// `tests/slhdsa/slh_dsa_test.cpp`: NIST ACVP's SLH-DSA key generation, signature generation and signature
/// verification vectors for all twelve sets (a stated subset, `tests/fixtures/slhdsa/`), every pre-hash function,
/// signatures with every part modified, wrong lengths, contexts, a failing random source; the building blocks at
/// compile time. `demos/slhdsa/slh_dsa_demo.cpp`. The secret paths run in `tests/ct/secret_marking.cpp`.
///
/// \deps
/// `detail/hashes.hpp` (core's SHA-2, HMAC and SHAKE), `constant_time.hpp`, `secret.hpp`, `error.hpp`; core's
/// `result` and `concepts/random_source.hpp`.
///
/// \gotchas
/// - **Signing is slow by design**, and the `s` sets most of all: budget a second, not a millisecond.
/// - **Faults.** A fault during signing can make a WOTS+ key sign two different values, from which a forger
///   builds signatures (the grafting-tree attacks on SPHINCS+). Every signing function here verifies its
///   signature before releasing it (`errc::signing_fault`), which catches the faults that leave an invalid
///   signature and not those that leave a valid one over a wrong node; hedged signing makes the attack harder, not
///   impossible. Where an attacker can glitch the device, sign twice and compare, or sign in hardware made for it.
/// - `private_key::from_bytes` checks the length only. A key whose PK.root is not the root of its SK.seed gives
///   `errc::signing_fault` at the first signature; recomputing the root at load would cost a key generation.
/// - The pre-hash functions sign a digest: its collision resistance bounds the signature's. FIPS 205, section
///   10.2.2 expects a function at least as strong as the parameter set (SHA-256 and SHAKE128 for category 1 only);
///   every function is accepted here, the choice is the caller's. A pure signature and a pre-hash signature of the
///   same message are different signatures and do not verify as each other.
/// - **Everything is `constexpr`, so a compiler may take it at its word.** A `constexpr` or static `const` key or
///   signature whose seeds are all constants is one the compiler evaluates itself: minutes of build time for a
///   key generation, far longer for a signature. Make keys and signatures at run time.
/// - A signature limit: each key is meant for at most 2^64 signatures (FIPS 205, section 1).
///
/// \status
/// Experimental (0.8).

#ifndef snicholls_crypto_slhdsa_slh_dsa_hpp
#define snicholls_crypto_slhdsa_slh_dsa_hpp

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
#include <type_traits>
#include <utility>

/// \brief SLH-DSA, the stateless hash-based digital signature standard (FIPS 205).
namespace snicholls::crypto::slhdsa {

/// \brief The hash functions a parameter set is built on (FIPS 205, section 11).
/// \ingroup slhdsa
enum class hash_family : std::uint8_t {
    sha2,    ///< SHA-256 and, above category 1, SHA-512; HMAC and MGF1 over them (section 11.2).
    shake,   ///< SHAKE256 for everything (section 11.1).
};

/// \brief An SLH-DSA parameter set (FIPS 205, Table 2). The twelve standard sets are the aliases below.
/// \ingroup slhdsa
/// \tparam Family The hash family.
/// \tparam N The security parameter in bytes: 16, 24 or 32.
/// \tparam H The height of the hypertree.
/// \tparam D Its number of layers.
/// \tparam HPrime The height of each XMSS tree, `H / D`.
/// \tparam A The height of each FORS tree.
/// \tparam K The number of FORS trees.
template <hash_family Family, std::size_t N, unsigned H, unsigned D, unsigned HPrime, unsigned A, unsigned K>
struct parameter_set {
    static_assert(N == 16 || N == 24 || N == 32, "n is 16, 24 or 32 bytes");
    static_assert(HPrime * D == H && HPrime >= 1 && HPrime <= 16 && H - HPrime <= 64, "h = h' * d, as FIPS 205's sets");
    static_assert(A >= 1 && A <= 16 && K >= 1, "FORS trees as FIPS 205's sets");

    static constexpr hash_family family = Family;   ///< The hash family.
    static constexpr std::size_t n = N;             ///< The security parameter, in bytes.
    static constexpr unsigned h = H;                ///< The hypertree's height.
    static constexpr unsigned d = D;                ///< The hypertree's layers.
    static constexpr unsigned h_prime = HPrime;     ///< An XMSS tree's height.
    static constexpr unsigned a = A;                ///< A FORS tree's height.
    static constexpr unsigned k = K;                ///< The number of FORS trees.
    static constexpr unsigned w = 16;               ///< The Winternitz parameter (lg w = 4 in every set).
    static constexpr std::size_t len = 2 * N + 3;   ///< WOTS+ chains: 2n message digits and 3 checksum digits.
    /// \brief The message digest's length in bytes (m).
    static constexpr std::size_t m = (K * A + 7) / 8 + (H - HPrime + 7) / 8 + (HPrime + 7) / 8;
    static constexpr std::size_t public_key_size = 2 * N;    ///< PK.seed and PK.root.
    static constexpr std::size_t private_key_size = 4 * N;   ///< SK.seed, SK.prf, PK.seed and PK.root.
    /// \brief The signature's length: R, the FORS signature, the hypertree signature.
    static constexpr std::size_t signature_size = (1 + K * (1 + A) + H + D * len) * N;
};

using sha2_128s = parameter_set<hash_family::sha2, 16, 63, 7, 9, 12, 14>;     ///< SLH-DSA-SHA2-128s.
using sha2_128f = parameter_set<hash_family::sha2, 16, 66, 22, 3, 6, 33>;     ///< SLH-DSA-SHA2-128f.
using sha2_192s = parameter_set<hash_family::sha2, 24, 63, 7, 9, 14, 17>;     ///< SLH-DSA-SHA2-192s.
using sha2_192f = parameter_set<hash_family::sha2, 24, 66, 22, 3, 8, 33>;     ///< SLH-DSA-SHA2-192f.
using sha2_256s = parameter_set<hash_family::sha2, 32, 64, 8, 8, 14, 22>;     ///< SLH-DSA-SHA2-256s.
using sha2_256f = parameter_set<hash_family::sha2, 32, 68, 17, 4, 9, 35>;     ///< SLH-DSA-SHA2-256f.
using shake_128s = parameter_set<hash_family::shake, 16, 63, 7, 9, 12, 14>;   ///< SLH-DSA-SHAKE-128s.
using shake_128f = parameter_set<hash_family::shake, 16, 66, 22, 3, 6, 33>;   ///< SLH-DSA-SHAKE-128f.
using shake_192s = parameter_set<hash_family::shake, 24, 63, 7, 9, 14, 17>;   ///< SLH-DSA-SHAKE-192s.
using shake_192f = parameter_set<hash_family::shake, 24, 66, 22, 3, 8, 33>;   ///< SLH-DSA-SHAKE-192f.
using shake_256s = parameter_set<hash_family::shake, 32, 64, 8, 8, 14, 22>;   ///< SLH-DSA-SHAKE-256s.
using shake_256f = parameter_set<hash_family::shake, 32, 68, 17, 4, 9, 35>;   ///< SLH-DSA-SHAKE-256f.

static_assert(sha2_128s::signature_size == 7856 && sha2_128s::m == 30);
static_assert(sha2_128f::signature_size == 17088 && sha2_128f::m == 34);
static_assert(sha2_192s::signature_size == 16224 && sha2_192s::m == 39);
static_assert(sha2_192f::signature_size == 35664 && sha2_192f::m == 42);
static_assert(sha2_256s::signature_size == 29792 && sha2_256s::m == 47);
static_assert(sha2_256f::signature_size == 49856 && sha2_256f::m == 49);

/// \brief A signature's bytes for the parameter set `P`: 7,856 to 49,856 of them. Give it static or heap storage
/// where the stack is small.
/// \ingroup slhdsa
/// \tparam P The parameter set.
template <class P>
using signature = std::array<std::uint8_t, P::signature_size>;

/// \brief The hash function a message was hashed with for HashSLH-DSA (FIPS 205, section 10.2.2).
/// \ingroup slhdsa
enum class prehash : std::uint8_t {
    sha2_224,       ///< SHA-224: a 28-byte digest.
    sha2_256,       ///< SHA-256: 32 bytes.
    sha2_384,       ///< SHA-384: 48 bytes.
    sha2_512,       ///< SHA-512: 64 bytes.
    sha2_512_224,   ///< SHA-512/224: 28 bytes.
    sha2_512_256,   ///< SHA-512/256: 32 bytes.
    sha3_224,       ///< SHA3-224: 28 bytes.
    sha3_256,       ///< SHA3-256: 32 bytes.
    sha3_384,       ///< SHA3-384: 48 bytes.
    sha3_512,       ///< SHA3-512: 64 bytes.
    shake128,       ///< SHAKE128 with 256 bits of output: 32 bytes.
    shake256,       ///< SHAKE256 with 512 bits of output: 64 bytes.
};

/// \brief The length of the digest a pre-hash function gives HashSLH-DSA.
/// \ingroup slhdsa
/// \param ph The function.
/// \return Its digest's length in bytes; 0 for a value outside the enumeration.
[[nodiscard]] constexpr std::size_t prehash_digest_size(prehash ph) noexcept
{
    switch (ph) {
    case prehash::sha2_224:
    case prehash::sha2_512_224:
    case prehash::sha3_224: return 28;
    case prehash::sha2_256:
    case prehash::sha2_512_256:
    case prehash::sha3_256:
    case prehash::shake128: return 32;
    case prehash::sha2_384:
    case prehash::sha3_384: return 48;
    case prehash::sha2_512:
    case prehash::sha3_512:
    case prehash::shake256: return 64;
    }
    return 0;
}

/// \cond
// Kept out of line: each of these holds a compression function or a permutation, and a signature calls them from
// dozens of places in each of twelve parameter sets. Inlined everywhere they cost build time and code size and
// gain nothing: a call is nothing beside a hash
#if !defined(SNICHOLLS_CRYPTO_DETAIL_NOINLINE)
#if defined(__GNUC__) || defined(__clang__)
#define SNICHOLLS_CRYPTO_DETAIL_NOINLINE [[gnu::noinline]]
#elif defined(_MSC_VER)
#define SNICHOLLS_CRYPTO_DETAIL_NOINLINE [[msvc::noinline]]
#else
#define SNICHOLLS_CRYPTO_DETAIL_NOINLINE
#endif
#endif

namespace detail {

namespace hashes = snicholls::crypto::detail;

// The message as FIPS 205's M or M': its parts in order, hashed in a stream, never joined
using message_parts = std::span<const std::span<const std::uint8_t>>;

constexpr void copy_bytes(std::span<std::uint8_t> to, std::span<const std::uint8_t> from) noexcept
{
    for (std::size_t i = 0; i < to.size(); ++i)
        to[i] = from[i];
}

// A value computed from the private key that the signature or the public key publishes: public from here on
constexpr void publish(std::span<std::uint8_t> bytes) noexcept
{
    for (std::uint8_t& b : bytes)
        b = ct::declassify(b);
}

// The last byte of the DER object identifier 2.16.840.1.101.3.4.2.x of a pre-hash function (FIPS 205, 10.2.2)
constexpr std::uint8_t prehash_oid(prehash ph) noexcept
{
    switch (ph) {
    case prehash::sha2_256: return 1;
    case prehash::sha2_384: return 2;
    case prehash::sha2_512: return 3;
    case prehash::sha2_224: return 4;
    case prehash::sha2_512_224: return 5;
    case prehash::sha2_512_256: return 6;
    case prehash::sha3_224: return 7;
    case prehash::sha3_256: return 8;
    case prehash::sha3_384: return 9;
    case prehash::sha3_512: return 10;
    case prehash::shake128: return 11;
    case prehash::shake256: return 12;
    }
    return 0;
}

// FIPS 205, section 4.2: the 32-byte address. Layer (4), tree (12), type (4), then three words whose meaning
// depends on the type: the key pair, the chain or tree height, the hash or tree index
struct address {
    static constexpr std::uint32_t wots_hash = 0, wots_pk = 1, tree = 2, fors_tree = 3, fors_roots = 4, wots_prf = 5,
                                   fors_prf = 6;

    std::array<std::uint8_t, 32> bytes{};

    constexpr void put32(std::size_t at, std::uint32_t v) noexcept
    {
        for (std::size_t i = 0; i < 4; ++i)
            bytes[at + i] = static_cast<std::uint8_t>(v >> (24 - 8 * i));
    }
    constexpr void set_layer(std::uint32_t layer) noexcept { put32(0, layer); }
    constexpr void set_tree(std::uint64_t t) noexcept
    {
        put32(4, 0);
        put32(8, static_cast<std::uint32_t>(t >> 32));
        put32(12, static_cast<std::uint32_t>(t));
    }
    constexpr void set_type_and_clear(std::uint32_t type) noexcept
    {
        put32(16, type);
        put32(20, 0);
        put32(24, 0);
        put32(28, 0);
    }
    constexpr void set_key_pair(std::uint32_t i) noexcept { put32(20, i); }
    [[nodiscard]] constexpr std::uint32_t key_pair() const noexcept
    {
        return (std::uint32_t{bytes[20]} << 24) | (std::uint32_t{bytes[21]} << 16) | (std::uint32_t{bytes[22]} << 8) | bytes[23];
    }
    constexpr void set_chain(std::uint32_t i) noexcept { put32(24, i); }
    constexpr void set_tree_height(std::uint32_t z) noexcept { put32(24, z); }
    constexpr void set_hash(std::uint32_t i) noexcept { put32(28, i); }
    constexpr void set_tree_index(std::uint32_t i) noexcept { put32(28, i); }

    // The compressed address of the SHA-2 sets (section 11.2): one byte of layer, eight of tree, one of type, the rest
    [[nodiscard]] constexpr std::array<std::uint8_t, 22> compressed() const noexcept
    {
        std::array<std::uint8_t, 22> c{};
        c[0] = bytes[3];
        for (std::size_t i = 0; i < 8; ++i)
            c[1 + i] = bytes[8 + i];
        c[9] = bytes[19];
        for (std::size_t i = 0; i < 12; ++i)
            c[10 + i] = bytes[20 + i];
        return c;
    }
};

// FIPS 205, Algorithm 4: out.size() integers of b bits each from the bytes of x, most significant bits first
constexpr void base_2b(std::span<const std::uint8_t> x, unsigned b, std::span<std::uint32_t> out) noexcept
{
    std::size_t in = 0;
    unsigned bits = 0;
    std::uint32_t total = 0;
    for (std::uint32_t& o : out) {
        while (bits < b) {
            total = (total << 8) | x[in++];
            bits += 8;
        }
        bits -= b;
        o = (total >> bits) & ((std::uint32_t{1} << b) - 1);
        total &= (std::uint32_t{1} << bits) - 1;
    }
}

// The hash functions of the SHAKE sets (FIPS 205, section 11.1). The state after PK.seed is kept and copied
template <std::size_t N>
class shake_hasher {
public:
    constexpr explicit shake_hasher(std::span<const std::uint8_t, N> pk_seed) noexcept
    {
        copy_bytes(pk_seed_, pk_seed);
        seeded_.update(pk_seed);
    }

    constexpr void prf(const address& adrs, std::span<const std::uint8_t, N> sk_seed, std::span<std::uint8_t, N> out) const noexcept
    {
        thash(adrs, sk_seed, {}, out);
    }
    // out may be in
    constexpr void f(const address& adrs, std::span<const std::uint8_t, N> in, std::span<std::uint8_t, N> out) const noexcept
    {
        thash(adrs, in, {}, out);
    }
    constexpr void h(const address& adrs, std::span<const std::uint8_t, N> left, std::span<const std::uint8_t, N> right,
                     std::span<std::uint8_t, N> out) const noexcept
    {
        thash(adrs, left, right, out);
    }
    constexpr void t(const address& adrs, std::span<const std::uint8_t> in, std::span<std::uint8_t, N> out) const noexcept
    {
        thash(adrs, in, {}, out);
    }
    SNICHOLLS_CRYPTO_DETAIL_NOINLINE constexpr void prf_msg(std::span<const std::uint8_t, N> sk_prf, std::span<const std::uint8_t, N> opt_rand, message_parts message,
                           std::span<std::uint8_t, N> out) const noexcept
    {
        hashes::shake256 x;
        x.update(sk_prf);
        x.update(opt_rand);
        for (const auto part : message)
            x.update(part);
        x.squeeze(out);
    }
    SNICHOLLS_CRYPTO_DETAIL_NOINLINE constexpr void h_msg(std::span<const std::uint8_t, N> r, std::span<const std::uint8_t, N> pk_root, message_parts message,
                         std::span<std::uint8_t> out) const noexcept
    {
        hashes::shake256 x;
        x.update(r);
        x.update(pk_seed_);
        x.update(pk_root);
        for (const auto part : message)
            x.update(part);
        x.squeeze(out);
    }

private:
    SNICHOLLS_CRYPTO_DETAIL_NOINLINE constexpr void thash(const address& adrs, std::span<const std::uint8_t> a, std::span<const std::uint8_t> b,
                         std::span<std::uint8_t, N> out) const noexcept
    {
        hashes::shake256 x = seeded_;
        x.update(adrs.bytes);
        x.update(a);
        x.update(b);
        x.squeeze(out);
    }

    std::array<std::uint8_t, N> pk_seed_{};
    hashes::shake256 seeded_{};
};

// The hash functions of the SHA-2 sets (FIPS 205, section 11.2): SHA-256 for F and PRF, and for the rest SHA-256
// in category 1 and SHA-512 above it. The states after the first block, PK.seed and zeros, are kept and copied
template <std::size_t N>
class sha2_hasher {
    using narrow = hashes::sha256;
    using wide = std::conditional_t<N == 16, hashes::sha256, hashes::sha512>;

public:
    constexpr explicit sha2_hasher(std::span<const std::uint8_t, N> pk_seed) noexcept
    {
        copy_bytes(pk_seed_, pk_seed);
        constexpr std::array<std::uint8_t, 128> zeros{};
        narrow_.update(pk_seed);
        narrow_.update(std::span<const std::uint8_t>(zeros.data(), narrow::block_size - N));
        wide_.update(pk_seed);
        wide_.update(std::span<const std::uint8_t>(zeros.data(), wide::block_size - N));
    }

    constexpr void prf(const address& adrs, std::span<const std::uint8_t, N> sk_seed, std::span<std::uint8_t, N> out) const noexcept
    {
        thash<narrow>(narrow_, adrs, sk_seed, {}, out);
    }
    // out may be in
    constexpr void f(const address& adrs, std::span<const std::uint8_t, N> in, std::span<std::uint8_t, N> out) const noexcept
    {
        thash<narrow>(narrow_, adrs, in, {}, out);
    }
    constexpr void h(const address& adrs, std::span<const std::uint8_t, N> left, std::span<const std::uint8_t, N> right,
                     std::span<std::uint8_t, N> out) const noexcept
    {
        thash<wide>(wide_, adrs, left, right, out);
    }
    constexpr void t(const address& adrs, std::span<const std::uint8_t> in, std::span<std::uint8_t, N> out) const noexcept
    {
        thash<wide>(wide_, adrs, in, {}, out);
    }
    SNICHOLLS_CRYPTO_DETAIL_NOINLINE constexpr void prf_msg(std::span<const std::uint8_t, N> sk_prf, std::span<const std::uint8_t, N> opt_rand, message_parts message,
                           std::span<std::uint8_t, N> out) const noexcept
    {
        hashes::hmac<wide> mac(sk_prf);
        mac.update(opt_rand);
        for (const auto part : message)
            mac.update(part);
        auto digest = mac.finish();
        copy_bytes(out, digest);
        secure_wipe(digest);
    }
    // MGF1 (RFC 8017, B.2.1) over R, PK.seed and the hash of R, PK.seed, PK.root and the message
    SNICHOLLS_CRYPTO_DETAIL_NOINLINE constexpr void h_msg(std::span<const std::uint8_t, N> r, std::span<const std::uint8_t, N> pk_root, message_parts message,
                         std::span<std::uint8_t> out) const noexcept
    {
        wide inner;
        inner.update(r);
        inner.update(pk_seed_);
        inner.update(pk_root);
        for (const auto part : message)
            inner.update(part);
        const auto seed_tail = inner.finish();
        std::uint32_t counter = 0;
        for (std::size_t done = 0; done < out.size(); ++counter) {
            const std::array<std::uint8_t, 4> c{static_cast<std::uint8_t>(counter >> 24), static_cast<std::uint8_t>(counter >> 16),
                                                static_cast<std::uint8_t>(counter >> 8), static_cast<std::uint8_t>(counter)};
            wide block;
            block.update(r);
            block.update(pk_seed_);
            block.update(seed_tail);
            block.update(c);
            const auto mask = block.finish();
            for (std::size_t i = 0; i < mask.size() && done < out.size(); ++i)
                out[done++] = mask[i];
        }
    }

private:
    template <class Hash>
    SNICHOLLS_CRYPTO_DETAIL_NOINLINE static constexpr void thash(const Hash& seeded, const address& adrs, std::span<const std::uint8_t> a, std::span<const std::uint8_t> b,
                                std::span<std::uint8_t, N> out) noexcept
    {
        Hash x = seeded;
        x.update(adrs.compressed());
        x.update(a);
        x.update(b);
        auto digest = x.finish();
        copy_bytes(out, digest);
        secure_wipe(digest);
    }

    std::array<std::uint8_t, N> pk_seed_{};
    narrow narrow_{};
    wide wide_{};
};

template <class P>
using hasher = std::conditional_t<P::family == hash_family::sha2, sha2_hasher<P::n>, shake_hasher<P::n>>;

// The n bytes at index i of a buffer of n-byte values
template <std::size_t N>
constexpr std::span<std::uint8_t, N> slot(std::span<std::uint8_t> buffer, std::size_t i) noexcept
{
    return std::span<std::uint8_t, N>(buffer.data() + i * N, N);
}
template <std::size_t N>
constexpr std::span<const std::uint8_t, N> cslot(std::span<const std::uint8_t> buffer, std::size_t i) noexcept
{
    return std::span<const std::uint8_t, N>(buffer.data() + i * N, N);
}

// FIPS 205, Algorithm 5: steps applications of F to x, in place, from position start of the chain adrs names.
// start and steps are public: digits of a value the signature publishes
template <class P>
constexpr void chain(const hasher<P>& hs, address& adrs, std::span<std::uint8_t, P::n> x, std::uint32_t start, std::uint32_t steps) noexcept
{
    for (std::uint32_t j = start; j < start + steps; ++j) {
        adrs.set_hash(j);
        hs.f(adrs, x, x);
    }
}

// The len base-16 digits WOTS+ signs for an n-byte value: its 2n nibbles, then the three of the checksum
// (Algorithm 7, lines 1 to 9). The value is public
template <class P>
constexpr std::array<std::uint8_t, P::len> wots_digits(std::span<const std::uint8_t, P::n> value) noexcept
{
    std::array<std::uint8_t, P::len> digits{};
    std::uint32_t checksum = 0;
    for (std::size_t i = 0; i < P::n; ++i) {
        digits[2 * i] = static_cast<std::uint8_t>(value[i] >> 4);
        digits[2 * i + 1] = static_cast<std::uint8_t>(value[i] & 15);
        checksum += 30u - digits[2 * i] - digits[2 * i + 1];
    }
    digits[2 * P::n] = static_cast<std::uint8_t>((checksum >> 8) & 15);
    digits[2 * P::n + 1] = static_cast<std::uint8_t>((checksum >> 4) & 15);
    digits[2 * P::n + 2] = static_cast<std::uint8_t>(checksum & 15);
    return digits;
}

// The address of the secret values of the WOTS+ key pair adrs names
constexpr address wots_prf_address(const address& adrs) noexcept
{
    address sk_adrs = adrs;
    sk_adrs.set_type_and_clear(address::wots_prf);
    sk_adrs.set_key_pair(adrs.key_pair());
    return sk_adrs;
}

// T_len over the chain ends: the compressed WOTS+ public key
template <class P>
constexpr void wots_compress(const hasher<P>& hs, const address& adrs, std::span<const std::uint8_t> ends, std::span<std::uint8_t, P::n> pk) noexcept
{
    address pk_adrs = adrs;
    pk_adrs.set_type_and_clear(address::wots_pk);
    pk_adrs.set_key_pair(adrs.key_pair());
    hs.t(pk_adrs, ends, pk);
}

// FIPS 205, Algorithm 6: the WOTS+ public key of the key pair adrs names. Each chain runs in its slot of the
// buffer from the secret value to the public end, so nothing secret is left behind
template <class P>
constexpr void wots_pk_gen(const hasher<P>& hs, std::span<const std::uint8_t, P::n> sk_seed, address adrs, std::span<std::uint8_t, P::n> pk) noexcept
{
    std::array<std::uint8_t, P::len * P::n> ends{};
    address sk_adrs = wots_prf_address(adrs);
    for (std::uint32_t i = 0; i < P::len; ++i) {
        const auto x = slot<P::n>(ends, i);
        sk_adrs.set_chain(i);
        hs.prf(sk_adrs, sk_seed, x);
        adrs.set_chain(i);
        chain<P>(hs, adrs, x, 0, P::w - 1);
    }
    wots_compress<P>(hs, adrs, ends, pk);
}

// FIPS 205, Algorithm 7: the WOTS+ signature of a public n-byte value, len * n bytes written to sig
template <class P>
constexpr void wots_sign(const hasher<P>& hs, std::span<const std::uint8_t, P::n> value, std::span<const std::uint8_t, P::n> sk_seed,
                         address adrs, std::span<std::uint8_t> sig) noexcept
{
    const auto digits = wots_digits<P>(value);
    address sk_adrs = wots_prf_address(adrs);
    for (std::uint32_t i = 0; i < P::len; ++i) {
        const auto x = slot<P::n>(sig, i);
        sk_adrs.set_chain(i);
        hs.prf(sk_adrs, sk_seed, x);
        adrs.set_chain(i);
        chain<P>(hs, adrs, x, 0, digits[i]);
    }
}

// FIPS 205, Algorithm 8: the WOTS+ public key a signature of value implies. Variable time; public data only
template <class P>
constexpr void wots_pk_from_sig(const hasher<P>& hs, std::span<const std::uint8_t> sig, std::span<const std::uint8_t, P::n> value,
                                address adrs, std::span<std::uint8_t, P::n> pk) noexcept
{
    const auto digits = wots_digits<P>(value);
    std::array<std::uint8_t, P::len * P::n> ends{};
    for (std::uint32_t i = 0; i < P::len; ++i) {
        const auto x = slot<P::n>(ends, i);
        copy_bytes(x, cslot<P::n>(sig, i));
        adrs.set_chain(i);
        chain<P>(hs, adrs, x, digits[i], P::w - 1 - digits[i]);
    }
    wots_compress<P>(hs, adrs, ends, pk);
}

// The root of a tree of 2^height leaves and, when auth is not empty, the authentication path of leaf leaf_index
// (height * n bytes): what Algorithms 9, 10, 15 and 16 compute, in one pass over the leaves with one pending node
// kept for each height. Leaf i of the tree is leaf(first + i, out); its nodes are H under tree_adrs with their
// height and index, the index counted across the trees at that height as first is (first is a multiple of 2^height).
// The tree's shape and leaf_index are public; the leaves' secrets are hash input only
template <class P, class Leaf>
constexpr void tree_hash(const hasher<P>& hs, address tree_adrs, unsigned height, std::uint32_t first, std::uint32_t leaf_index,
                         std::span<std::uint8_t> auth, std::span<std::uint8_t, P::n> root, Leaf&& leaf) noexcept
{
    constexpr std::size_t n = P::n;
    std::array<std::array<std::uint8_t, n>, 17> pending{};   // pending[z]: a left node at height z awaiting its right
    std::array<std::uint8_t, n> node{};
    for (std::uint32_t i = 0; i < (std::uint32_t{1} << height); ++i) {
        leaf(first + i, std::span<std::uint8_t, n>(node));
        if (!auth.empty() && (leaf_index ^ 1) == i)
            copy_bytes(slot<n>(auth, 0), node);
        unsigned z = 0;
        for (std::uint32_t index = i; (index & 1) != 0;) {   // a right node: join it with the pending left one
            index >>= 1;
            ++z;
            tree_adrs.set_tree_height(z);
            tree_adrs.set_tree_index((first >> z) + index);
            hs.h(tree_adrs, pending[z - 1], node, node);
            if (!auth.empty() && z < height && ((leaf_index >> z) ^ 1) == index)
                copy_bytes(slot<n>(auth, z), node);
        }
        pending[z] = node;
    }
    copy_bytes(root, pending[height]);
    secure_wipe(pending);
    secure_wipe(node);
}

// The root of the XMSS tree adrs names (its layer and tree), with the WOTS+ signature of value by leaf leaf_index
// and that leaf's authentication path written to sig when it is not empty (Algorithms 9 and 10)
template <class P>
constexpr void xmss_sign(const hasher<P>& hs, std::span<const std::uint8_t, P::n> value, std::span<const std::uint8_t, P::n> sk_seed,
                         std::uint32_t leaf_index, address adrs, std::span<std::uint8_t> sig, std::span<std::uint8_t, P::n> root) noexcept
{
    std::span<std::uint8_t> auth;
    if (!sig.empty()) {
        address leaf_adrs = adrs;
        leaf_adrs.set_type_and_clear(address::wots_hash);
        leaf_adrs.set_key_pair(leaf_index);
        wots_sign<P>(hs, value, sk_seed, leaf_adrs, sig.first(P::len * P::n));
        auth = sig.subspan(P::len * P::n);
    }
    address tree_adrs = adrs;
    tree_adrs.set_type_and_clear(address::tree);
    tree_hash<P>(hs, tree_adrs, P::h_prime, 0, leaf_index, auth, root, [&](std::uint32_t i, std::span<std::uint8_t, P::n> out) {
        address leaf_adrs = adrs;
        leaf_adrs.set_type_and_clear(address::wots_hash);
        leaf_adrs.set_key_pair(i);
        wots_pk_gen<P>(hs, sk_seed, leaf_adrs, out);
    });
}

// A node from its child and the child's sibling on an authentication path, one level up (Algorithms 11 and 17).
// adrs has the child's tree index; it leaves with the parent's. Variable time; public data only
template <class P>
constexpr void climb(const hasher<P>& hs, address& adrs, std::uint32_t& index, unsigned parent_height, std::span<const std::uint8_t, P::n> sibling,
                     std::span<std::uint8_t, P::n> node) noexcept
{
    const bool right = (index & 1) != 0;
    index >>= 1;
    adrs.set_tree_height(parent_height);
    adrs.set_tree_index(index);
    if (right)
        hs.h(adrs, sibling, node, node);
    else
        hs.h(adrs, node, sibling, node);
}

// FIPS 205, Algorithm 11: the XMSS root a signature of value by leaf leaf_index implies. Variable time
template <class P>
constexpr void xmss_pk_from_sig(const hasher<P>& hs, std::uint32_t leaf_index, std::span<const std::uint8_t> sig,
                                std::span<const std::uint8_t, P::n> value, address adrs, std::span<std::uint8_t, P::n> root) noexcept
{
    adrs.set_type_and_clear(address::wots_hash);
    adrs.set_key_pair(leaf_index);
    wots_pk_from_sig<P>(hs, sig.first(P::len * P::n), value, adrs, root);
    const auto auth = sig.subspan(P::len * P::n);
    adrs.set_type_and_clear(address::tree);
    std::uint32_t index = leaf_index;
    for (unsigned z = 0; z < P::h_prime; ++z)
        climb<P>(hs, adrs, index, z + 1, cslot<P::n>(auth, z), root);
}

// The tree and leaf the digest chooses, one layer up (Algorithms 12 and 13)
template <class P>
constexpr void next_layer(std::uint64_t& tree_index, std::uint32_t& leaf_index) noexcept
{
    leaf_index = static_cast<std::uint32_t>(tree_index & ((std::uint64_t{1} << P::h_prime) - 1));
    tree_index >>= P::h_prime;
}

// FIPS 205, Algorithm 12: the hypertree signature of the FORS public key, and the root it reaches (PK.root for a
// consistent key). Each layer's root is published as it is made: the verifier computes it from the signature
template <class P>
constexpr void ht_sign(const hasher<P>& hs, std::span<const std::uint8_t, P::n> pk_fors, std::span<const std::uint8_t, P::n> sk_seed,
                       std::uint64_t tree_index, std::uint32_t leaf_index, std::span<std::uint8_t> sig, std::span<std::uint8_t, P::n> top) noexcept
{
    constexpr std::size_t layer_size = (P::len + P::h_prime) * P::n;
    std::array<std::uint8_t, P::n> value{}, root{};
    copy_bytes(value, pk_fors);
    for (std::uint32_t layer = 0; layer < P::d; ++layer) {
        if (layer != 0)
            next_layer<P>(tree_index, leaf_index);
        address adrs;
        adrs.set_layer(layer);
        adrs.set_tree(tree_index);
        xmss_sign<P>(hs, value, sk_seed, leaf_index, adrs, sig.subspan(layer * layer_size, layer_size), root);
        publish(root);
        value = root;
    }
    copy_bytes(top, root);
}

// FIPS 205, Algorithm 13: whether the hypertree signature of the FORS public key reaches pk_root. Variable time
template <class P>
constexpr bool ht_verify(const hasher<P>& hs, std::span<const std::uint8_t, P::n> pk_fors, std::span<const std::uint8_t> sig,
                         std::uint64_t tree_index, std::uint32_t leaf_index, std::span<const std::uint8_t, P::n> pk_root) noexcept
{
    constexpr std::size_t layer_size = (P::len + P::h_prime) * P::n;
    std::array<std::uint8_t, P::n> value{}, root{};
    copy_bytes(value, pk_fors);
    for (std::uint32_t layer = 0; layer < P::d; ++layer) {
        if (layer != 0)
            next_layer<P>(tree_index, leaf_index);
        address adrs;
        adrs.set_layer(layer);
        adrs.set_tree(tree_index);
        xmss_pk_from_sig<P>(hs, leaf_index, sig.subspan(layer * layer_size, layer_size), value, adrs, root);
        value = root;
    }
    bool same = true;
    for (std::size_t i = 0; i < P::n; ++i)
        same = same && root[i] == pk_root[i];
    return same;
}

// T_k over the FORS roots: the FORS public key of the key pair adrs names
template <class P>
constexpr void fors_compress(const hasher<P>& hs, const address& adrs, std::span<const std::uint8_t> roots, std::span<std::uint8_t, P::n> pk) noexcept
{
    address pk_adrs = adrs;
    pk_adrs.set_type_and_clear(address::fors_roots);
    pk_adrs.set_key_pair(adrs.key_pair());
    hs.t(pk_adrs, roots, pk);
}

// FIPS 205, Algorithms 14 to 16, and the public key Algorithm 17 would compute from the result: the FORS
// signature of the digest's indices, k * (1 + a) * n bytes, and the FORS public key. adrs is the FORS address of
// the key pair. The indices are public; the secret values not chosen are hash input only
template <class P>
constexpr void fors_sign(const hasher<P>& hs, std::span<const std::uint32_t, P::k> indices, std::span<const std::uint8_t, P::n> sk_seed,
                         const address& adrs, std::span<std::uint8_t> sig, std::span<std::uint8_t, P::n> pk) noexcept
{
    constexpr std::size_t n = P::n;
    std::array<std::uint8_t, P::k * n> roots{};
    std::array<std::uint8_t, n> secret{};
    address sk_adrs = adrs;
    sk_adrs.set_type_and_clear(address::fors_prf);
    sk_adrs.set_key_pair(adrs.key_pair());
    for (std::uint32_t i = 0; i < P::k; ++i) {
        const auto tree_sig = sig.subspan(i * (1 + P::a) * n, (1 + P::a) * n);
        const std::uint32_t first = i << P::a;
        sk_adrs.set_tree_index(first + indices[i]);
        hs.prf(sk_adrs, sk_seed, slot<n>(tree_sig, 0));   // the one secret value this signature reveals
        tree_hash<P>(hs, adrs, P::a, first, indices[i], tree_sig.subspan(n), slot<n>(roots, i),
                     [&](std::uint32_t index, std::span<std::uint8_t, n> out) {
                         sk_adrs.set_tree_index(index);
                         hs.prf(sk_adrs, sk_seed, secret);
                         address leaf_adrs = adrs;
                         leaf_adrs.set_tree_height(0);
                         leaf_adrs.set_tree_index(index);
                         hs.f(leaf_adrs, secret, out);
                     });
    }
    secure_wipe(secret);
    fors_compress<P>(hs, adrs, roots, pk);
}

// FIPS 205, Algorithm 17: the FORS public key a signature implies. Variable time; public data only
template <class P>
constexpr void fors_pk_from_sig(const hasher<P>& hs, std::span<const std::uint8_t> sig, std::span<const std::uint32_t, P::k> indices,
                                address adrs, std::span<std::uint8_t, P::n> pk) noexcept
{
    constexpr std::size_t n = P::n;
    std::array<std::uint8_t, P::k * n> roots{};
    for (std::uint32_t i = 0; i < P::k; ++i) {
        const auto tree_sig = sig.subspan(i * (1 + P::a) * n, (1 + P::a) * n);
        const auto node = slot<n>(roots, i);
        std::uint32_t index = (i << P::a) + indices[i];
        adrs.set_tree_height(0);
        adrs.set_tree_index(index);
        hs.f(adrs, cslot<n>(tree_sig, 0), node);
        for (unsigned z = 0; z < P::a; ++z)
            climb<P>(hs, adrs, index, z + 1, cslot<n>(tree_sig, 1 + z), node);
    }
    fors_compress<P>(hs, adrs, roots, pk);
}

// What the message digest chooses (Algorithm 19, lines 6 to 10): the FORS indices, the tree and its leaf
template <class P>
struct digest_choice {
    std::array<std::uint32_t, P::k> indices{};
    std::uint64_t tree_index = 0;
    std::uint32_t leaf_index = 0;
};

template <class P>
constexpr digest_choice<P> split_digest(std::span<const std::uint8_t, P::m> digest) noexcept
{
    constexpr std::size_t md_size = (P::k * P::a + 7) / 8, tree_size = (P::h - P::h_prime + 7) / 8, leaf_size = (P::h_prime + 7) / 8;
    constexpr unsigned tree_bits = P::h - P::h_prime;
    digest_choice<P> c;
    base_2b(digest.first(md_size), P::a, c.indices);
    for (std::size_t i = 0; i < tree_size; ++i)
        c.tree_index = (c.tree_index << 8) | digest[md_size + i];
    if constexpr (tree_bits < 64)
        c.tree_index &= (std::uint64_t{1} << tree_bits) - 1;
    for (std::size_t i = 0; i < leaf_size; ++i)
        c.leaf_index = (c.leaf_index << 8) | digest[md_size + tree_size + i];
    c.leaf_index &= (std::uint32_t{1} << P::h_prime) - 1;
    return c;
}

// The FORS address of the key pair the digest chose
template <class P>
constexpr address fors_address(const digest_choice<P>& c) noexcept
{
    address adrs;
    adrs.set_tree(c.tree_index);
    adrs.set_type_and_clear(address::fors_tree);
    adrs.set_key_pair(c.leaf_index);
    return adrs;
}

// FIPS 205, Algorithm 18: PK.root, the root of the top XMSS tree
template <class P>
constexpr void top_root(std::span<const std::uint8_t, P::n> sk_seed, std::span<const std::uint8_t, P::n> pk_seed,
                        std::span<std::uint8_t, P::n> root) noexcept
{
    const hasher<P> hs(pk_seed);
    address adrs;
    adrs.set_layer(P::d - 1);
    xmss_sign<P>(hs, std::span<const std::uint8_t, P::n>(root), sk_seed, 0, adrs, {}, root);
    publish(root);
}

// FIPS 205, Algorithm 20, over the parts of M. Variable time; public data only
template <class P>
constexpr bool verify_parts(message_parts message, std::span<const std::uint8_t, P::signature_size> sig,
                            std::span<const std::uint8_t, 2 * P::n> pk) noexcept
{
    constexpr std::size_t n = P::n, fors_size = P::k * (1 + P::a) * n;
    const auto pk_seed = pk.template first<n>();
    const auto pk_root = pk.template last<n>();
    const hasher<P> hs(pk_seed);
    std::array<std::uint8_t, P::m> digest{};
    hs.h_msg(sig.template first<n>(), pk_root, message, digest);
    const auto choice = split_digest<P>(digest);
    std::array<std::uint8_t, n> pk_fors{};
    fors_pk_from_sig<P>(hs, sig.subspan(n, fors_size), choice.indices, fors_address<P>(choice), pk_fors);
    return ht_verify<P>(hs, pk_fors, sig.subspan(n + fors_size), choice.tree_index, choice.leaf_index, pk_root);
}

// FIPS 205, Algorithm 19, over the parts of M, and then Algorithm 20 on the result: false, with the signature
// wiped, when the signature made does not verify. sk is SK.seed, SK.prf, PK.seed, PK.root
template <class P>
constexpr bool sign_parts(message_parts message, std::span<const std::uint8_t, 4 * P::n> sk, std::span<const std::uint8_t, P::n> opt_rand,
                          std::span<std::uint8_t, P::signature_size> sig) noexcept
{
    constexpr std::size_t n = P::n, fors_size = P::k * (1 + P::a) * n;
    const auto sk_seed = sk.template subspan<0, n>();
    const auto sk_prf = sk.template subspan<n, n>();
    const auto pk_seed = sk.template subspan<2 * n, n>();
    const auto pk_root = sk.template subspan<3 * n, n>();
    const hasher<P> hs(pk_seed);

    const auto r = sig.template first<n>();
    hs.prf_msg(sk_prf, opt_rand, message, r);
    publish(r);   // the randomizer: the signature's first n bytes
    std::array<std::uint8_t, P::m> digest{};
    hs.h_msg(r, pk_root, message, digest);
    const auto choice = split_digest<P>(digest);

    std::array<std::uint8_t, n> pk_fors{}, top{};
    fors_sign<P>(hs, choice.indices, sk_seed, fors_address<P>(choice), sig.subspan(n, fors_size), pk_fors);
    publish(pk_fors);   // the verifier computes it from the signature
    ht_sign<P>(hs, pk_fors, sk_seed, choice.tree_index, choice.leaf_index, sig.subspan(n + fors_size), top);
    publish(sig);       // every byte of it is what the signer hands out

    const bool good = verify_parts<P>(message, sig, sk.template subspan<2 * n, 2 * n>());
    if (!good)
        secure_wipe(sig.data(), sig.size());
    return good;
}

// The head of M' (Algorithms 22 to 25): the domain separator, the context's length, and for a pre-hash the DER
// object identifier of its function
struct message_head {
    std::array<std::uint8_t, 2> domain{};
    std::array<std::uint8_t, 11> oid{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x00};
};

} // namespace detail
/// \endcond

/// \brief An SLH-DSA public key: PK.seed and PK.root, 2n bytes.
/// \ingroup slhdsa
/// \tparam P The parameter set.
template <class P>
struct public_key {
    std::array<std::uint8_t, P::public_key_size> bytes{};   ///< PK.seed, then PK.root.

    /// \brief A public key from its encoding. Variable time; public data only.
    /// \param encoded Exactly `P::public_key_size` bytes; every such string is a public key.
    /// \return The key, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<public_key, errc> from_bytes(std::span<const std::uint8_t> encoded) noexcept
    {
        if (encoded.size() != P::public_key_size)
            return err(errc::invalid_length);
        public_key key;
        detail::copy_bytes(key.bytes, encoded);
        return ok(key);
    }

    /// \brief Equality of the bytes.
    /// \param a A key.
    /// \param b Another.
    /// \return Whether the bytes agree.
    [[nodiscard]] friend constexpr bool operator==(const public_key& a, const public_key& b) noexcept = default;
};

/// \brief An SLH-DSA private key: SK.seed, SK.prf, PK.seed and PK.root, 4n bytes, wiped when it dies.
/// \ingroup slhdsa
/// \tparam P The parameter set.
///
/// \contracts
/// Not copyable; `clone()` makes the explicit copy. SK.seed and SK.prf are secret; the second half is the public
/// key.
template <class P>
class private_key {
public:
    /// \brief A private key from the standard's encoding. Only the length is checked: see the file's gotchas.
    /// \param encoded Exactly `P::private_key_size` bytes: SK.seed, SK.prf, PK.seed, PK.root.
    /// \return The key, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<private_key, errc> from_bytes(std::span<const std::uint8_t> encoded) noexcept
    {
        if (encoded.size() != P::private_key_size)
            return err(errc::invalid_length);
        private_key key;
        detail::copy_bytes(key.bytes_.reveal_mutable(), encoded);
        return ok(std::move(key));
    }

    /// \brief The standard's encoding: SK.seed, SK.prf, PK.seed, PK.root.
    /// \return The key material, valid while this key lives.
    [[nodiscard]] constexpr const secret_bytes<P::private_key_size>& bytes() const noexcept { return bytes_; }

    /// \brief The public key: the second half of the private key.
    /// \return PK.seed and PK.root.
    [[nodiscard]] constexpr slhdsa::public_key<P> public_key() const noexcept
    {
        slhdsa::public_key<P> pk;
        detail::copy_bytes(pk.bytes, bytes_.reveal().template last<P::public_key_size>());
        return pk;
    }

    /// \brief An explicit second copy.
    /// \return A key with the same bytes.
    [[nodiscard]] constexpr private_key clone() const noexcept
    {
        private_key key;
        key.bytes_ = bytes_.clone();
        return key;
    }

private:
    constexpr private_key() noexcept = default;

    template <class Q>
    friend constexpr private_key<Q> keygen_internal(std::span<const std::uint8_t, Q::n> sk_seed, std::span<const std::uint8_t, Q::n> sk_prf,
                                                    std::span<const std::uint8_t, Q::n> pk_seed) noexcept;

    secret_bytes<P::private_key_size> bytes_;
};

/// \brief `slh_keygen_internal` (FIPS 205, Algorithm 18): the key pair of three seeds. Constant time in `sk_seed`
/// and `sk_prf`.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \param sk_seed SK.seed, n bytes (secret): every WOTS+ and FORS secret value is derived from it.
/// \param sk_prf SK.prf, n bytes (secret): the key of the randomizer.
/// \param pk_seed PK.seed, n bytes (public).
/// \return The private key, which holds the public key.
template <class P>
[[nodiscard]] constexpr private_key<P> keygen_internal(std::span<const std::uint8_t, P::n> sk_seed, std::span<const std::uint8_t, P::n> sk_prf,
                                                       std::span<const std::uint8_t, P::n> pk_seed) noexcept
{
    constexpr std::size_t n = P::n;
    private_key<P> key;
    const std::span<std::uint8_t, 4 * n> bytes = key.bytes_.reveal_mutable();
    detail::copy_bytes(bytes.template subspan<0, n>(), sk_seed);
    detail::copy_bytes(bytes.template subspan<n, n>(), sk_prf);
    detail::copy_bytes(bytes.template subspan<2 * n, n>(), pk_seed);
    detail::top_root<P>(sk_seed, pk_seed, bytes.template subspan<3 * n, n>());
    return key;
}

/// \brief `slh_keygen` (FIPS 205, Algorithm 21): a new key pair from 3n random bytes.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \tparam Random A `random_source_like`.
/// \param random The source of randomness: SK.seed, SK.prf and PK.seed are drawn in that order, n bytes each. It
/// must be an approved generator of at least the parameter set's strength.
/// \return The private key, or `errc::random_failed`.
template <class P, random_source_like Random>
[[nodiscard]] constexpr result<private_key<P>, errc> generate_key(Random& random) noexcept
{
    constexpr std::size_t n = P::n;
    std::array<std::byte, 3 * n> drawn{};
    std::array<std::uint8_t, 3 * n> seeds{};
    const bool failed = random_failed(random.fill(drawn.data(), drawn.size()));
    for (std::size_t i = 0; i < seeds.size(); ++i)
        seeds[i] = std::to_integer<std::uint8_t>(drawn[i]);
    secure_wipe(drawn);
    if (failed) {
        secure_wipe(seeds);
        return err(errc::random_failed);
    }
    const std::span<const std::uint8_t, 3 * n> s(seeds);
    auto key = keygen_internal<P>(s.template subspan<0, n>(), s.template subspan<n, n>(), s.template subspan<2 * n, n>());
    secure_wipe(seeds);
    return ok(std::move(key));
}

/// \brief `slh_sign_internal` (FIPS 205, Algorithm 19), hedged: signs the bytes as they are, with no context and
/// no domain separation. Constant time in the private key.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \param message The message M (public).
/// \param sk The private key.
/// \param addrnd n bytes of additional randomness (the standard's `addrnd`); they need not be secret.
/// \param out Where the signature is written.
/// \return Nothing, or `errc::signing_fault` (the output is wiped).
template <class P>
[[nodiscard]] constexpr result<void, errc> sign_internal(std::span<const std::uint8_t> message, const private_key<P>& sk,
                                                         std::span<const std::uint8_t, P::n> addrnd,
                                                         std::span<std::uint8_t, P::signature_size> out) noexcept
{
    const std::array<std::span<const std::uint8_t>, 1> parts{message};
    if (!detail::sign_parts<P>(parts, sk.bytes().reveal(), addrnd, out))
        return err(errc::signing_fault);
    return ok();
}

/// \brief `slh_sign_internal` with `addrnd` omitted: the deterministic variant, PK.seed in its place.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \param message The message M (public).
/// \param sk The private key.
/// \param out Where the signature is written.
/// \return Nothing, or `errc::signing_fault` (the output is wiped).
template <class P>
[[nodiscard]] constexpr result<void, errc> sign_internal(std::span<const std::uint8_t> message, const private_key<P>& sk,
                                                         std::span<std::uint8_t, P::signature_size> out) noexcept
{
    return sign_internal<P>(message, sk, sk.bytes().reveal().template subspan<2 * P::n, P::n>(), out);
}

/// \brief `slh_verify_internal` (FIPS 205, Algorithm 20). Variable time; public data only.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \param message The message M.
/// \param sig The signature: exactly `P::signature_size` bytes, or it is refused.
/// \param pk The public key.
/// \return Nothing, or `errc::invalid_signature`.
template <class P>
[[nodiscard]] constexpr result<void, errc> verify_internal(std::span<const std::uint8_t> message, std::span<const std::uint8_t> sig,
                                                           const public_key<P>& pk) noexcept
{
    if (sig.size() != P::signature_size)
        return err(errc::invalid_signature);
    const std::array<std::span<const std::uint8_t>, 1> parts{message};
    if (!detail::verify_parts<P>(parts, sig.template first<P::signature_size>(), pk.bytes))
        return err(errc::invalid_signature);
    return ok();
}

/// \brief `slh_sign` (FIPS 205, Algorithm 22), hedged with randomness the caller supplies. Constant time in the
/// private key.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \param sk The private key.
/// \param message The message (public).
/// \param context The context string, 0 to 255 bytes (public); empty for none.
/// \param addrnd n bytes of additional randomness; they need not be secret.
/// \param out Where the signature is written.
/// \return Nothing, or `errc::invalid_length` (a context over 255 bytes) or `errc::signing_fault`.
template <class P>
[[nodiscard]] constexpr result<void, errc> sign(const private_key<P>& sk, std::span<const std::uint8_t> message,
                                                std::span<const std::uint8_t> context, std::span<const std::uint8_t, P::n> addrnd,
                                                std::span<std::uint8_t, P::signature_size> out) noexcept
{
    if (context.size() > 255)
        return err(errc::invalid_length);
    detail::message_head head;
    head.domain = {0, static_cast<std::uint8_t>(context.size())};
    const std::array<std::span<const std::uint8_t>, 3> parts{head.domain, context, message};
    if (!detail::sign_parts<P>(parts, sk.bytes().reveal(), addrnd, out))
        return err(errc::signing_fault);
    return ok();
}

/// \brief `slh_sign`, deterministic: the same key, message and context always give the same signature.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \param sk The private key.
/// \param message The message (public).
/// \param context The context string, 0 to 255 bytes (public); empty for none.
/// \param out Where the signature is written.
/// \return Nothing, or `errc::invalid_length` or `errc::signing_fault`.
template <class P>
[[nodiscard]] constexpr result<void, errc> sign_deterministic(const private_key<P>& sk, std::span<const std::uint8_t> message,
                                                              std::span<const std::uint8_t> context,
                                                              std::span<std::uint8_t, P::signature_size> out) noexcept
{
    return sign<P>(sk, message, context, sk.bytes().reveal().template subspan<2 * P::n, P::n>(), out);
}

/// \cond
namespace detail {

// n bytes of additional randomness from a source; false when it fails
template <std::size_t N, random_source_like Random>
constexpr bool draw(Random& random, std::array<std::uint8_t, N>& addrnd) noexcept
{
    std::array<std::byte, N> drawn{};
    const bool failed = random_failed(random.fill(drawn.data(), drawn.size()));
    for (std::size_t i = 0; i < N; ++i)
        addrnd[i] = std::to_integer<std::uint8_t>(drawn[i]);
    return !failed;
}

} // namespace detail
/// \endcond

/// \brief `slh_sign` (FIPS 205, Algorithm 22), hedged: the standard's default. Constant time in the private key.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \tparam Random A `random_source_like`.
/// \param sk The private key.
/// \param message The message (public).
/// \param context The context string, 0 to 255 bytes (public); empty for none.
/// \param random The source of randomness: n bytes are drawn.
/// \param out Where the signature is written.
/// \return Nothing, or `errc::invalid_length`, `errc::random_failed` or `errc::signing_fault`.
template <class P, random_source_like Random>
[[nodiscard]] constexpr result<void, errc> sign(const private_key<P>& sk, std::span<const std::uint8_t> message,
                                                std::span<const std::uint8_t> context, Random& random,
                                                std::span<std::uint8_t, P::signature_size> out) noexcept
{
    if (context.size() > 255)
        return err(errc::invalid_length);
    std::array<std::uint8_t, P::n> addrnd{};
    if (!detail::draw(random, addrnd))
        return err(errc::random_failed);
    return sign<P>(sk, message, context, std::span<const std::uint8_t, P::n>(addrnd), out);
}

/// \brief `slh_verify` (FIPS 205, Algorithm 24). Variable time; public data only.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \param pk The public key.
/// \param message The message.
/// \param sig The signature: exactly `P::signature_size` bytes, or it is refused.
/// \param context The context string the signer used; empty for none.
/// \return Nothing, or `errc::invalid_signature` (a context over 255 bytes included: no signature has one).
template <class P>
[[nodiscard]] constexpr result<void, errc> verify(const public_key<P>& pk, std::span<const std::uint8_t> message,
                                                  std::span<const std::uint8_t> sig, std::span<const std::uint8_t> context) noexcept
{
    if (context.size() > 255 || sig.size() != P::signature_size)
        return err(errc::invalid_signature);
    detail::message_head head;
    head.domain = {0, static_cast<std::uint8_t>(context.size())};
    const std::array<std::span<const std::uint8_t>, 3> parts{head.domain, context, message};
    if (!detail::verify_parts<P>(parts, sig.template first<P::signature_size>(), pk.bytes))
        return err(errc::invalid_signature);
    return ok();
}

/// \brief `hash_slh_sign` (FIPS 205, Algorithm 23), hedged with randomness the caller supplies: signs a digest of
/// the message. Constant time in the private key.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \param sk The private key.
/// \param ph The function the message was hashed with.
/// \param digest Its digest of the message: `prehash_digest_size(ph)` bytes (public).
/// \param context The context string, 0 to 255 bytes (public); empty for none.
/// \param addrnd n bytes of additional randomness; they need not be secret.
/// \param out Where the signature is written.
/// \return Nothing, or `errc::invalid_length` (the context, or a digest of the wrong length) or
/// `errc::signing_fault`.
template <class P>
[[nodiscard]] constexpr result<void, errc> sign_hash(const private_key<P>& sk, prehash ph, std::span<const std::uint8_t> digest,
                                                     std::span<const std::uint8_t> context, std::span<const std::uint8_t, P::n> addrnd,
                                                     std::span<std::uint8_t, P::signature_size> out) noexcept
{
    if (context.size() > 255 || prehash_digest_size(ph) == 0 || digest.size() != prehash_digest_size(ph))
        return err(errc::invalid_length);
    detail::message_head head;
    head.domain = {1, static_cast<std::uint8_t>(context.size())};
    head.oid[10] = detail::prehash_oid(ph);
    const std::array<std::span<const std::uint8_t>, 4> parts{head.domain, context, head.oid, digest};
    if (!detail::sign_parts<P>(parts, sk.bytes().reveal(), addrnd, out))
        return err(errc::signing_fault);
    return ok();
}

/// \brief `hash_slh_sign`, deterministic.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \param sk The private key.
/// \param ph The function the message was hashed with.
/// \param digest Its digest of the message: `prehash_digest_size(ph)` bytes (public).
/// \param context The context string, 0 to 255 bytes (public); empty for none.
/// \param out Where the signature is written.
/// \return Nothing, or `errc::invalid_length` or `errc::signing_fault`.
template <class P>
[[nodiscard]] constexpr result<void, errc> sign_hash_deterministic(const private_key<P>& sk, prehash ph, std::span<const std::uint8_t> digest,
                                                                   std::span<const std::uint8_t> context,
                                                                   std::span<std::uint8_t, P::signature_size> out) noexcept
{
    return sign_hash<P>(sk, ph, digest, context, sk.bytes().reveal().template subspan<2 * P::n, P::n>(), out);
}

/// \brief `hash_slh_sign` (FIPS 205, Algorithm 23), hedged: the standard's default.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \tparam Random A `random_source_like`.
/// \param sk The private key.
/// \param ph The function the message was hashed with.
/// \param digest Its digest of the message: `prehash_digest_size(ph)` bytes (public).
/// \param context The context string, 0 to 255 bytes (public); empty for none.
/// \param random The source of randomness: n bytes are drawn.
/// \param out Where the signature is written.
/// \return Nothing, or `errc::invalid_length`, `errc::random_failed` or `errc::signing_fault`.
template <class P, random_source_like Random>
[[nodiscard]] constexpr result<void, errc> sign_hash(const private_key<P>& sk, prehash ph, std::span<const std::uint8_t> digest,
                                                     std::span<const std::uint8_t> context, Random& random,
                                                     std::span<std::uint8_t, P::signature_size> out) noexcept
{
    if (context.size() > 255 || prehash_digest_size(ph) == 0 || digest.size() != prehash_digest_size(ph))
        return err(errc::invalid_length);
    std::array<std::uint8_t, P::n> addrnd{};
    if (!detail::draw(random, addrnd))
        return err(errc::random_failed);
    return sign_hash<P>(sk, ph, digest, context, std::span<const std::uint8_t, P::n>(addrnd), out);
}

/// \brief `hash_slh_verify` (FIPS 205, Algorithm 25). Variable time; public data only.
/// \ingroup slhdsa
/// \tparam P The parameter set.
/// \param pk The public key.
/// \param ph The function the message was hashed with.
/// \param digest Its digest of the message.
/// \param sig The signature: exactly `P::signature_size` bytes, or it is refused.
/// \param context The context string the signer used; empty for none.
/// \return Nothing, or `errc::invalid_signature` (a digest of the wrong length and a context over 255 bytes
/// included: no signature is over either).
template <class P>
[[nodiscard]] constexpr result<void, errc> verify_hash(const public_key<P>& pk, prehash ph, std::span<const std::uint8_t> digest,
                                                       std::span<const std::uint8_t> sig, std::span<const std::uint8_t> context) noexcept
{
    if (context.size() > 255 || sig.size() != P::signature_size || prehash_digest_size(ph) == 0 || digest.size() != prehash_digest_size(ph))
        return err(errc::invalid_signature);
    detail::message_head head;
    head.domain = {1, static_cast<std::uint8_t>(context.size())};
    head.oid[10] = detail::prehash_oid(ph);
    const std::array<std::span<const std::uint8_t>, 4> parts{head.domain, context, head.oid, digest};
    if (!detail::verify_parts<P>(parts, sig.template first<P::signature_size>(), pk.bytes))
        return err(errc::invalid_signature);
    return ok();
}

} // namespace snicholls::crypto::slhdsa

#endif /* snicholls_crypto_slhdsa_slh_dsa_hpp */
