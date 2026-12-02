//
//  slh_dsa_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// SLH-DSA against NIST's ACVP vectors (tests/fixtures/slhdsa/, a stated subset: tests/fixtures/README.md), then
// the edges: every part of a signature modified, wrong lengths, contexts, the pre-hash interface, a random source
// that fails, a private key whose parts do not belong together. Signing with a small (s) set is of the order of
// a second, so the edge cases use the fast (f) sets and the s sets sign only ACVP's cases.
#include <snicholls/crypto/slhdsa/slh_dsa.hpp>
#include <snicholls/crypto/test/fixtures.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <map>
#include <span>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

namespace slhdsa = snicholls::crypto::slhdsa;
namespace hashes = snicholls::crypto::detail;
using snicholls::crypto::errc;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::read_fixture;
using snicholls::crypto::test::to_hex;

// FIPS 205, Table 2, by the compiler: n, h, d, h', a, k, m, and the sizes of keys and signatures
static_assert(slhdsa::sha2_128s::n == 16 && slhdsa::sha2_128s::len == 35 && slhdsa::sha2_128s::m == 30);
static_assert(slhdsa::shake_128s::public_key_size == 32 && slhdsa::shake_128s::private_key_size == 64);
static_assert(slhdsa::shake_128s::signature_size == 7856 && slhdsa::shake_128f::signature_size == 17088);
static_assert(slhdsa::shake_192s::signature_size == 16224 && slhdsa::shake_192f::signature_size == 35664);
static_assert(slhdsa::shake_256s::signature_size == 29792 && slhdsa::shake_256f::signature_size == 49856);
static_assert(slhdsa::sha2_192f::m == 42 && slhdsa::sha2_256s::m == 47 && slhdsa::sha2_256f::m == 49);
static_assert(slhdsa::sha2_256f::len == 67 && slhdsa::sha2_192s::public_key_size == 48 && slhdsa::sha2_256s::private_key_size == 128);
static_assert(slhdsa::prehash_digest_size(slhdsa::prehash::sha2_224) == 28 && slhdsa::prehash_digest_size(slhdsa::prehash::shake128) == 32 &&
              slhdsa::prehash_digest_size(slhdsa::prehash::sha3_384) == 48 && slhdsa::prehash_digest_size(slhdsa::prehash::shake256) == 64 &&
              slhdsa::prehash_digest_size(static_cast<slhdsa::prehash>(200)) == 0);

namespace {

// The address (FIPS 205, section 4.2) and its compressed form (section 11.2), by the compiler
constexpr bool address_layout()
{
    slhdsa::detail::address a;
    a.set_layer(0x01020304);
    a.set_tree(0x1112131415161718);
    a.set_type_and_clear(slhdsa::detail::address::fors_tree);
    a.set_key_pair(0x21222324);
    a.set_tree_height(0x31323334);
    a.set_tree_index(0x41424344);
    const bool full = a.bytes == hex<32>("0102030400000000111213141516171800000003212223243132333441424344") && a.key_pair() == 0x21222324;
    const bool compressed = a.compressed() == hex<22>("04111213141516171803212223243132333441424344");
    a.set_type_and_clear(slhdsa::detail::address::wots_pk);
    return full && compressed && a.bytes == hex<32>("0102030400000000111213141516171800000001000000000000000000000000");
}
static_assert(address_layout());

// base_2b (Algorithm 4): 12-bit and 6-bit digits of the same bytes, and a 9-bit one across three bytes
constexpr bool base_2b_digits()
{
    constexpr std::array<std::uint8_t, 6> x{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc};
    std::array<std::uint32_t, 4> twelve{};
    slhdsa::detail::base_2b(x, 12, twelve);
    std::array<std::uint32_t, 8> six{};
    slhdsa::detail::base_2b(x, 6, six);
    std::array<std::uint32_t, 5> nine{};
    slhdsa::detail::base_2b(x, 9, nine);
    return twelve == std::array<std::uint32_t, 4>{0x123, 0x456, 0x789, 0xabc} &&
           six == std::array<std::uint32_t, 8>{0x04, 0x23, 0x11, 0x16, 0x1e, 0x09, 0x2a, 0x3c} &&
           nine == std::array<std::uint32_t, 5>{0x024, 0x0d1, 0x0b3, 0x189, 0x157};
}
static_assert(base_2b_digits());

// The WOTS+ digits (Algorithm 7): the nibbles and the checksum of 15 minus each, in three digits
constexpr bool wots_checksum()
{
    std::array<std::uint8_t, 16> zeros{}, ones{};
    for (auto& b : ones)
        b = 0xff;
    const auto low = slhdsa::detail::wots_digits<slhdsa::sha2_128f>(zeros);     // 32 digits of 0: the checksum is 480
    const auto high = slhdsa::detail::wots_digits<slhdsa::sha2_128f>(ones);     // 32 digits of 15: the checksum is 0
    return low[0] == 0 && low[31] == 0 && low[32] == 1 && low[33] == 14 && low[34] == 0 && high[0] == 15 && high[32] == 0 &&
           high[33] == 0 && high[34] == 0;
}
static_assert(wots_checksum());

// A WOTS+ chain (Algorithm 5) by the compiler, for both hash families: 3 steps then 4 are 7 steps, and are not 6
template <class P>
constexpr bool chains_compose()
{
    std::array<std::uint8_t, P::n> seed{}, a{}, b{}, c{};
    for (std::size_t i = 0; i < P::n; ++i) {
        seed[i] = static_cast<std::uint8_t>(i);
        a[i] = b[i] = c[i] = static_cast<std::uint8_t>(0x80 + i);
    }
    const slhdsa::detail::hasher<P> hs(seed);
    slhdsa::detail::address adrs;
    adrs.set_key_pair(5);
    adrs.set_chain(2);
    slhdsa::detail::chain<P>(hs, adrs, a, 0, 3);
    slhdsa::detail::chain<P>(hs, adrs, a, 3, 4);
    slhdsa::detail::chain<P>(hs, adrs, b, 0, 7);
    slhdsa::detail::chain<P>(hs, adrs, c, 0, 6);
    return a == b && a != c;
}
static_assert(chains_compose<slhdsa::sha2_128f>());
static_assert(chains_compose<slhdsa::sha2_256s>());
static_assert(chains_compose<slhdsa::shake_192s>());

// Runs f with the parameter set ACVP names; false for a name that is not one of the twelve
template <class F>
bool with_set(const std::string& name, F&& f)
{
    const auto is = [&](const char* n, auto tag) {
        if (name != n)
            return false;
        f(tag);
        return true;
    };
    return is("SLH-DSA-SHA2-128s", std::type_identity<slhdsa::sha2_128s>{}) || is("SLH-DSA-SHA2-128f", std::type_identity<slhdsa::sha2_128f>{}) ||
           is("SLH-DSA-SHA2-192s", std::type_identity<slhdsa::sha2_192s>{}) || is("SLH-DSA-SHA2-192f", std::type_identity<slhdsa::sha2_192f>{}) ||
           is("SLH-DSA-SHA2-256s", std::type_identity<slhdsa::sha2_256s>{}) || is("SLH-DSA-SHA2-256f", std::type_identity<slhdsa::sha2_256f>{}) ||
           is("SLH-DSA-SHAKE-128s", std::type_identity<slhdsa::shake_128s>{}) || is("SLH-DSA-SHAKE-128f", std::type_identity<slhdsa::shake_128f>{}) ||
           is("SLH-DSA-SHAKE-192s", std::type_identity<slhdsa::shake_192s>{}) || is("SLH-DSA-SHAKE-192f", std::type_identity<slhdsa::shake_192f>{}) ||
           is("SLH-DSA-SHAKE-256s", std::type_identity<slhdsa::shake_256s>{}) || is("SLH-DSA-SHAKE-256f", std::type_identity<slhdsa::shake_256f>{});
}

template <class Hash>
std::vector<std::uint8_t> hashed(std::span<const std::uint8_t> message)
{
    const auto d = hashes::wiped_hash<Hash>::hash(message);
    return {d.begin(), d.end()};
}

template <class Xof, std::size_t N>
std::vector<std::uint8_t> squeezed(std::span<const std::uint8_t> message)
{
    const auto d = hashes::wiped_xof<Xof>::template hash<N>(message);
    return {d.begin(), d.end()};
}

// The pre-hash function ACVP names, and its digest of a message by core's hashes
struct prehashed {
    slhdsa::prehash function;
    std::vector<std::uint8_t> digest;
};

prehashed prehash_of(const std::string& name, std::span<const std::uint8_t> message)
{
    using slhdsa::prehash;
    if (name == "SHA2-224")
        return {prehash::sha2_224, hashed<snicholls::sha224>(message)};
    if (name == "SHA2-256")
        return {prehash::sha2_256, hashed<snicholls::sha256>(message)};
    if (name == "SHA2-384")
        return {prehash::sha2_384, hashed<snicholls::sha384>(message)};
    if (name == "SHA2-512")
        return {prehash::sha2_512, hashed<snicholls::sha512>(message)};
    if (name == "SHA2-512/224")
        return {prehash::sha2_512_224, hashed<snicholls::sha512_224>(message)};
    if (name == "SHA2-512/256")
        return {prehash::sha2_512_256, hashed<snicholls::sha512_256>(message)};
    if (name == "SHA3-224")
        return {prehash::sha3_224, hashed<snicholls::sha3_224>(message)};
    if (name == "SHA3-256")
        return {prehash::sha3_256, hashed<snicholls::sha3_256>(message)};
    if (name == "SHA3-384")
        return {prehash::sha3_384, hashed<snicholls::sha3_384>(message)};
    if (name == "SHA3-512")
        return {prehash::sha3_512, hashed<snicholls::sha3_512>(message)};
    if (name == "SHAKE-128")
        return {prehash::shake128, squeezed<snicholls::shake128, 32>(message)};
    if (name == "SHAKE-256")
        return {prehash::shake256, squeezed<snicholls::shake256, 64>(message)};
    throw std::runtime_error("unknown pre-hash function: " + name);
}

template <class P>
std::span<std::uint8_t, P::signature_size> whole(std::vector<std::uint8_t>& sig)
{
    return std::span<std::uint8_t, P::signature_size>(sig.data(), P::signature_size);
}

template <class P>
std::span<const std::uint8_t, P::n> seed_of(const std::vector<std::uint8_t>& bytes)
{
    if (bytes.size() != P::n)
        throw std::runtime_error("a seed of the wrong length");
    return std::span<const std::uint8_t, P::n>(bytes.data(), P::n);
}

// Not constexpr, so that a key made from it is made when the test runs: a static whose initializer is a constant
// expression is one the compiler tries to evaluate, and a key generation in the constant evaluator takes minutes
std::size_t first_seed_byte()
{
    return 1;
}

// A key pair of a fast set, made once: the edge cases' keys
template <class P>
const slhdsa::private_key<P>& test_key()
{
    static const auto key = [] {
        std::array<std::uint8_t, 3 * P::n> seeds{};
        for (std::size_t i = 0; i < seeds.size(); ++i)
            seeds[i] = static_cast<std::uint8_t>(3 * i + first_seed_byte());
        const std::span<const std::uint8_t, 3 * P::n> s(seeds);
        return slhdsa::keygen_internal<P>(s.template subspan<0, P::n>(), s.template subspan<P::n, P::n>(), s.template subspan<2 * P::n, P::n>());
    }();
    return key;
}

const std::vector<std::uint8_t> message{'h', 'a', 's', 'h', '-', 'b', 'a', 's', 'e', 'd'};
const std::vector<std::uint8_t> context{'c', 't', 'x'};

} // namespace

TEST(CryptoSlhDsa, AcvpKeyGen)
{
    const auto rows = read_fixture("slhdsa/acvp_keygen.txt");
    ASSERT_EQ(rows.size(), 72u);
    std::map<std::string, int> per_set;
    for (const auto& r : rows) {
        const bool known = with_set(r[1], [&](auto tag) {
            using P = typename decltype(tag)::type;
            const auto sk_seed = hex_bytes(r[2]), sk_prf = hex_bytes(r[3]), pk_seed = hex_bytes(r[4]);
            const auto key = slhdsa::keygen_internal<P>(seed_of<P>(sk_seed), seed_of<P>(sk_prf), seed_of<P>(pk_seed));
            EXPECT_EQ(to_hex(key.bytes().reveal()), r[5]) << "tcId " << r[0];
            EXPECT_EQ(to_hex(key.public_key().bytes), r[6]) << "tcId " << r[0];
            // The encodings read back
            const auto again = slhdsa::private_key<P>::from_bytes(hex_bytes(r[5]));
            ASSERT_TRUE(again.is_ok());
            EXPECT_TRUE(again.unwrap().public_key() == slhdsa::public_key<P>::from_bytes(hex_bytes(r[6])).unwrap());
        });
        ASSERT_TRUE(known) << r[1];
        ++per_set[r[1]];
    }
    EXPECT_EQ(per_set.size(), 12u);
    std::printf("ACVP SLH-DSA keyGen: 72 key pairs reproduced, all twelve parameter sets\n");
}

TEST(CryptoSlhDsa, AcvpSigGen)
{
    const auto rows = read_fixture("slhdsa/acvp_siggen.txt");
    ASSERT_EQ(rows.size(), 68u);
    std::map<std::string, int> per_set, per_prehash;
    int hedged = 0;
    for (const auto& r : rows) {
        const bool known = with_set(r[1], [&](auto tag) {
            using P = typename decltype(tag)::type;
            const auto sk = slhdsa::private_key<P>::from_bytes(hex_bytes(r[4])).unwrap();
            const auto pk = sk.public_key();
            const auto addrnd = hex_bytes(r[5]), msg = hex_bytes(r[6]), ctx = hex_bytes(r[7]);
            std::vector<std::uint8_t> sig(P::signature_size);
            snicholls::result<void, errc> made = snicholls::err(errc::signing_fault), checked = snicholls::err(errc::invalid_signature);
            if (r[2] == "internal") {
                made = addrnd.empty() ? slhdsa::sign_internal<P>(msg, sk, whole<P>(sig)) : slhdsa::sign_internal<P>(msg, sk, seed_of<P>(addrnd), whole<P>(sig));
                checked = slhdsa::verify_internal<P>(msg, sig, pk);
            } else if (r[2] == "pure") {
                made = addrnd.empty() ? slhdsa::sign_deterministic<P>(sk, msg, ctx, whole<P>(sig)) : slhdsa::sign<P>(sk, msg, ctx, seed_of<P>(addrnd), whole<P>(sig));
                checked = slhdsa::verify<P>(pk, msg, sig, ctx);
            } else {
                const auto ph = prehash_of(r[3], msg);
                made = addrnd.empty() ? slhdsa::sign_hash_deterministic<P>(sk, ph.function, ph.digest, ctx, whole<P>(sig))
                                      : slhdsa::sign_hash<P>(sk, ph.function, ph.digest, ctx, seed_of<P>(addrnd), whole<P>(sig));
                checked = slhdsa::verify_hash<P>(pk, ph.function, ph.digest, sig, ctx);
                ++per_prehash[r[3]];
            }
            ASSERT_TRUE(made.is_ok()) << "tcId " << r[0];
            EXPECT_EQ(to_hex(hashes::sha256::hash(sig)), r[8]) << "tcId " << r[0] << " " << r[1] << " " << r[2];
            EXPECT_TRUE(checked.is_ok()) << "tcId " << r[0];
            hedged += !addrnd.empty();
        });
        ASSERT_TRUE(known) << r[1];
        ++per_set[r[1]];
    }
    EXPECT_EQ(per_set.size(), 12u);
    EXPECT_EQ(per_prehash.size(), 12u);
    std::printf("ACVP SLH-DSA sigGen: 68 signatures reproduced byte for byte (%d hedged), all twelve parameter sets, all twelve pre-hash functions\n",
                hedged);
}

TEST(CryptoSlhDsa, AcvpSigVer)
{
    const auto rows = read_fixture("slhdsa/acvp_sigver.txt");
    ASSERT_EQ(rows.size(), 20u);
    int valid = 0;
    for (const auto& r : rows) {
        const bool known = with_set(r[1], [&](auto tag) {
            using P = typename decltype(tag)::type;
            const auto pk = slhdsa::public_key<P>::from_bytes(hex_bytes(r[4])).unwrap();
            const auto msg = hex_bytes(r[5]), ctx = hex_bytes(r[6]), sig = hex_bytes(r[7]);
            snicholls::result<void, errc> checked = snicholls::err(errc::invalid_length);
            if (r[2] == "internal") {
                checked = slhdsa::verify_internal<P>(msg, sig, pk);
            } else if (r[2] == "pure") {
                checked = slhdsa::verify<P>(pk, msg, sig, ctx);
            } else {
                const auto ph = prehash_of(r[3], msg);
                checked = slhdsa::verify_hash<P>(pk, ph.function, ph.digest, sig, ctx);
            }
            if (r[8] == "valid") {
                EXPECT_TRUE(checked.is_ok()) << "tcId " << r[0];
                ++valid;
            } else {
                ASSERT_FALSE(checked.is_ok()) << "tcId " << r[0] << " " << r[8];
                EXPECT_EQ(checked.unwrap_err(), errc::invalid_signature);
            }
            if (r[8] == "too_small" || r[8] == "too_large") {
                EXPECT_NE(sig.size(), P::signature_size);
            } else {
                EXPECT_EQ(sig.size(), P::signature_size);
            }
        });
        ASSERT_TRUE(known) << r[1];
    }
    EXPECT_EQ(valid, 5);
    std::printf("ACVP SLH-DSA sigVer: 5 valid signatures accepted, 15 refused (modified message, R, FORS, hypertree; one byte short or long)\n");
}

template <class P>
class CryptoSlhDsaFast : public ::testing::Test {};
using fast_sets = ::testing::Types<slhdsa::sha2_128f, slhdsa::shake_128f, slhdsa::sha2_192f, slhdsa::shake_256f>;
TYPED_TEST_SUITE(CryptoSlhDsaFast, fast_sets);

TYPED_TEST(CryptoSlhDsaFast, EveryPartOfASignatureIsChecked)
{
    using P = TypeParam;
    const auto& sk = test_key<P>();
    const auto pk = sk.public_key();
    std::vector<std::uint8_t> sig(P::signature_size);
    ASSERT_TRUE(slhdsa::sign_deterministic<P>(sk, message, context, whole<P>(sig)).is_ok());
    ASSERT_TRUE(slhdsa::verify<P>(pk, message, sig, context).is_ok());

    // A bit in R, in each FORS tree's secret value and path, in each layer's WOTS+ signature and path, the last byte
    const std::size_t n = P::n, fors_tree = (1 + P::a) * n, fors = P::k * fors_tree, layer = (P::len + P::h_prime) * n;
    std::vector<std::size_t> positions{0, n - 1, sig.size() - 1};
    for (std::size_t i = 0; i < P::k; ++i) {
        positions.push_back(n + i * fors_tree);                   // the secret value
        positions.push_back(n + i * fors_tree + n + (i % P::a) * n + 3);   // a node of the path
    }
    for (std::size_t j = 0; j < P::d; ++j) {
        positions.push_back(n + fors + j * layer + (j % P::len) * n);   // a chain value
        positions.push_back(n + fors + j * layer + P::len * n + (j % P::h_prime) * n + 1);   // a node of the path
    }
    for (const std::size_t at : positions) {
        ASSERT_LT(at, sig.size());
        sig[at] ^= 0x01;
        const auto r = slhdsa::verify<P>(pk, message, sig, context);
        ASSERT_FALSE(r.is_ok()) << "byte " << at;
        EXPECT_EQ(r.unwrap_err(), errc::invalid_signature);
        sig[at] ^= 0x01;
    }
    ASSERT_TRUE(slhdsa::verify<P>(pk, message, sig, context).is_ok());

    // The message, the context, the key
    auto other = message;
    other[0] ^= 1;
    EXPECT_EQ(slhdsa::verify<P>(pk, other, sig, context).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(slhdsa::verify<P>(pk, message, sig, {}).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(slhdsa::verify<P>(pk, message, sig, message).unwrap_err(), errc::invalid_signature);
    for (const std::size_t at : {std::size_t{0}, n, 2 * n - 1}) {
        auto wrong = pk;
        wrong.bytes[at] ^= 0x80;
        EXPECT_EQ(slhdsa::verify<P>(wrong, message, sig, context).unwrap_err(), errc::invalid_signature) << "public key byte " << at;
    }

    // The length: one byte short, one long, empty
    const std::span<const std::uint8_t> all(sig);
    EXPECT_EQ(slhdsa::verify<P>(pk, message, all.first(sig.size() - 1), context).unwrap_err(), errc::invalid_signature);
    auto longer = sig;
    longer.push_back(0);
    EXPECT_EQ(slhdsa::verify<P>(pk, message, longer, context).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(slhdsa::verify<P>(pk, message, {}, context).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(slhdsa::verify_internal<P>(message, all.first(sig.size() - 1), pk).unwrap_err(), errc::invalid_signature);
}

TYPED_TEST(CryptoSlhDsaFast, TheThreeInterfacesAreSeparate)
{
    using P = TypeParam;
    const auto& sk = test_key<P>();
    const auto pk = sk.public_key();
    const auto digest = hashed<snicholls::sha512>(message);
    std::vector<std::uint8_t> pure(P::signature_size), internal(P::signature_size), pre(P::signature_size);
    ASSERT_TRUE(slhdsa::sign_deterministic<P>(sk, message, {}, whole<P>(pure)).is_ok());
    ASSERT_TRUE(slhdsa::sign_internal<P>(message, sk, whole<P>(internal)).is_ok());
    ASSERT_TRUE(slhdsa::sign_hash_deterministic<P>(sk, slhdsa::prehash::sha2_512, digest, {}, whole<P>(pre)).is_ok());
    EXPECT_NE(pure, internal);
    EXPECT_NE(pure, pre);

    EXPECT_TRUE(slhdsa::verify<P>(pk, message, pure, {}).is_ok());
    EXPECT_TRUE(slhdsa::verify_internal<P>(message, internal, pk).is_ok());
    EXPECT_TRUE(slhdsa::verify_hash<P>(pk, slhdsa::prehash::sha2_512, digest, pre, {}).is_ok());
    EXPECT_FALSE(slhdsa::verify<P>(pk, message, internal, {}).is_ok());
    EXPECT_FALSE(slhdsa::verify<P>(pk, message, pre, {}).is_ok());
    EXPECT_FALSE(slhdsa::verify_internal<P>(message, pure, pk).is_ok());
    EXPECT_FALSE(slhdsa::verify_hash<P>(pk, slhdsa::prehash::sha2_512, digest, pure, {}).is_ok());
    // The same digest under another function's name of the same length, and under a pure signature of the digest
    EXPECT_FALSE(slhdsa::verify_hash<P>(pk, slhdsa::prehash::sha3_512, digest, pre, {}).is_ok());
    EXPECT_FALSE(slhdsa::verify_hash<P>(pk, slhdsa::prehash::shake256, digest, pre, {}).is_ok());
    EXPECT_FALSE(slhdsa::verify<P>(pk, digest, pre, {}).is_ok());

    // The internal interface is the pure one without its head: M' = 0, the context's length, the context, M
    std::vector<std::uint8_t> framed{0, static_cast<std::uint8_t>(context.size())};
    framed.insert(framed.end(), context.begin(), context.end());
    framed.insert(framed.end(), message.begin(), message.end());
    ASSERT_TRUE(slhdsa::sign_deterministic<P>(sk, message, context, whole<P>(pure)).is_ok());
    ASSERT_TRUE(slhdsa::sign_internal<P>(framed, sk, whole<P>(internal)).is_ok());
    EXPECT_EQ(pure, internal);
}

TEST(CryptoSlhDsa, ContextsAndDigestsOfTheWrongLength)
{
    using P = slhdsa::sha2_128f;
    const auto& sk = test_key<P>();
    const auto pk = sk.public_key();
    std::vector<std::uint8_t> sig(P::signature_size);
    const std::vector<std::uint8_t> longest(255, 0x5a), too_long(256, 0x5a);
    ASSERT_TRUE(slhdsa::sign_deterministic<P>(sk, message, longest, whole<P>(sig)).is_ok());
    EXPECT_TRUE(slhdsa::verify<P>(pk, message, sig, longest).is_ok());
    EXPECT_EQ(slhdsa::verify<P>(pk, message, sig, too_long).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(slhdsa::sign_deterministic<P>(sk, message, too_long, whole<P>(sig)).unwrap_err(), errc::invalid_length);
    std::array<std::uint8_t, P::n> addrnd{};
    EXPECT_EQ(slhdsa::sign<P>(sk, message, too_long, addrnd, whole<P>(sig)).unwrap_err(), errc::invalid_length);
    snicholls::test_random_source random{1};
    EXPECT_EQ(slhdsa::sign<P>(sk, message, too_long, random, whole<P>(sig)).unwrap_err(), errc::invalid_length);

    const auto digest = hashed<snicholls::sha256>(message);
    ASSERT_TRUE(slhdsa::sign_hash_deterministic<P>(sk, slhdsa::prehash::sha2_256, digest, context, whole<P>(sig)).is_ok());
    EXPECT_TRUE(slhdsa::verify_hash<P>(pk, slhdsa::prehash::sha2_256, digest, sig, context).is_ok());
    const std::span<const std::uint8_t> d(digest);
    EXPECT_EQ(slhdsa::verify_hash<P>(pk, slhdsa::prehash::sha2_256, d.first(31), sig, context).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(slhdsa::verify_hash<P>(pk, slhdsa::prehash::sha2_512, d, sig, context).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(slhdsa::verify_hash<P>(pk, static_cast<slhdsa::prehash>(99), d, sig, context).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(slhdsa::verify_hash<P>(pk, slhdsa::prehash::sha2_256, d, sig, too_long).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(slhdsa::sign_hash_deterministic<P>(sk, slhdsa::prehash::sha2_256, d.first(31), context, whole<P>(sig)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(slhdsa::sign_hash_deterministic<P>(sk, slhdsa::prehash::sha2_384, d, context, whole<P>(sig)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(slhdsa::sign_hash_deterministic<P>(sk, static_cast<slhdsa::prehash>(99), d, context, whole<P>(sig)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(slhdsa::sign_hash_deterministic<P>(sk, slhdsa::prehash::sha2_256, d, too_long, whole<P>(sig)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(slhdsa::sign_hash<P>(sk, slhdsa::prehash::sha2_256, d.first(31), context, random, whole<P>(sig)).unwrap_err(), errc::invalid_length);
}

TEST(CryptoSlhDsa, KeysOfTheWrongLengthAreRefused)
{
    using P = slhdsa::shake_128f;
    const std::vector<std::uint8_t> bytes(P::private_key_size + 1, 7);
    const std::span<const std::uint8_t> all(bytes);
    EXPECT_TRUE(slhdsa::private_key<P>::from_bytes(all.first(P::private_key_size)).is_ok());
    EXPECT_EQ(slhdsa::private_key<P>::from_bytes(all).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(slhdsa::private_key<P>::from_bytes(all.first(P::private_key_size - 1)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(slhdsa::private_key<P>::from_bytes(all.first(P::public_key_size)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(slhdsa::private_key<P>::from_bytes({}).unwrap_err(), errc::invalid_length);
    EXPECT_TRUE(slhdsa::public_key<P>::from_bytes(all.first(P::public_key_size)).is_ok());
    EXPECT_EQ(slhdsa::public_key<P>::from_bytes(all.first(P::public_key_size + 1)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(slhdsa::public_key<P>::from_bytes(all.first(P::public_key_size - 1)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(slhdsa::public_key<P>::from_bytes({}).unwrap_err(), errc::invalid_length);
    // A key of another set of the same category is the same length and another key: its signatures do not verify
    const auto& sk = test_key<P>();
    std::vector<std::uint8_t> sig(P::signature_size);
    ASSERT_TRUE(slhdsa::sign_deterministic<P>(sk, message, {}, whole<P>(sig)).is_ok());
    const auto as_sha2 = slhdsa::public_key<slhdsa::sha2_128f>::from_bytes(sk.public_key().bytes).unwrap();
    EXPECT_EQ(slhdsa::verify<slhdsa::sha2_128f>(as_sha2, message, sig, {}).unwrap_err(), errc::invalid_signature);
}

TEST(CryptoSlhDsa, HedgedSigningDrawsFromTheSourceAndFailsClosed)
{
    using P = slhdsa::sha2_128f;
    const auto& sk = test_key<P>();
    const auto pk = sk.public_key();
    std::vector<std::uint8_t> deterministic(P::signature_size), a(P::signature_size), b(P::signature_size), c(P::signature_size);
    ASSERT_TRUE(slhdsa::sign_deterministic<P>(sk, message, context, whole<P>(deterministic)).is_ok());
    snicholls::test_random_source random{42}, same{42};
    ASSERT_TRUE(slhdsa::sign<P>(sk, message, context, random, whole<P>(a)).is_ok());
    ASSERT_TRUE(slhdsa::sign<P>(sk, message, context, random, whole<P>(b)).is_ok());
    EXPECT_NE(a, deterministic);
    EXPECT_NE(a, b);
    EXPECT_TRUE(slhdsa::verify<P>(pk, message, a, context).is_ok());
    EXPECT_TRUE(slhdsa::verify<P>(pk, message, b, context).is_ok());
    // The n bytes drawn are addrnd
    std::array<std::byte, P::n> drawn{};
    ASSERT_FALSE(snicholls::random_failed(same.fill(drawn.data(), drawn.size())));
    std::array<std::uint8_t, P::n> addrnd{};
    for (std::size_t i = 0; i < P::n; ++i)
        addrnd[i] = std::to_integer<std::uint8_t>(drawn[i]);
    ASSERT_TRUE(slhdsa::sign<P>(sk, message, context, addrnd, whole<P>(c)).is_ok());
    EXPECT_EQ(a, c);
    // The deterministic variant is the hedged one with PK.seed as addrnd
    ASSERT_TRUE(slhdsa::sign<P>(sk, message, context, std::span<const std::uint8_t, P::n>(pk.bytes.data(), P::n), whole<P>(c)).is_ok());
    EXPECT_EQ(c, deterministic);

    const auto digest = hashed<snicholls::sha256>(message);
    ASSERT_TRUE(slhdsa::sign_hash<P>(sk, slhdsa::prehash::sha2_256, digest, context, random, whole<P>(a)).is_ok());
    EXPECT_TRUE(slhdsa::verify_hash<P>(pk, slhdsa::prehash::sha2_256, digest, a, context).is_ok());

    snicholls::unavailable_random_source broken;
    std::vector<std::uint8_t> untouched(P::signature_size, 0xee);
    EXPECT_EQ(slhdsa::sign<P>(sk, message, context, broken, whole<P>(untouched)).unwrap_err(), errc::random_failed);
    EXPECT_EQ(slhdsa::sign_hash<P>(sk, slhdsa::prehash::sha2_256, digest, context, broken, whole<P>(untouched)).unwrap_err(), errc::random_failed);
    EXPECT_EQ(untouched, std::vector<std::uint8_t>(P::signature_size, 0xee));
    EXPECT_EQ(slhdsa::generate_key<P>(broken).unwrap_err(), errc::random_failed);
}

TEST(CryptoSlhDsa, GenerateKeyDrawsTheThreeSeedsInOrder)
{
    using P = slhdsa::shake_128f;
    snicholls::test_random_source random{2026}, same{2026};
    const auto key = slhdsa::generate_key<P>(random).unwrap();
    std::array<std::byte, 3 * P::n> drawn{};
    ASSERT_FALSE(snicholls::random_failed(same.fill(drawn.data(), drawn.size())));
    std::array<std::uint8_t, 3 * P::n> seeds{};
    for (std::size_t i = 0; i < seeds.size(); ++i)
        seeds[i] = std::to_integer<std::uint8_t>(drawn[i]);
    const std::span<const std::uint8_t, 3 * P::n> s(seeds);
    const auto expected = slhdsa::keygen_internal<P>(s.subspan<0, P::n>(), s.subspan<P::n, P::n>(), s.subspan<2 * P::n, P::n>());
    EXPECT_TRUE(key.bytes() == expected.bytes());
    EXPECT_EQ(to_hex(key.bytes().reveal().first(3 * P::n)), to_hex(seeds));
    EXPECT_TRUE(key.clone().bytes() == key.bytes());
    EXPECT_TRUE(key.public_key() == expected.public_key());
    const auto another = slhdsa::generate_key<P>(random).unwrap();
    EXPECT_FALSE(another.public_key() == key.public_key());

    std::vector<std::uint8_t> sig(P::signature_size);
    ASSERT_TRUE(slhdsa::sign<P>(key, message, {}, random, whole<P>(sig)).is_ok());
    EXPECT_TRUE(slhdsa::verify<P>(key.public_key(), message, sig, {}).is_ok());
    EXPECT_FALSE(slhdsa::verify<P>(another.public_key(), message, sig, {}).is_ok());
}

TEST(CryptoSlhDsa, APrivateKeyWhosePartsDoNotBelongTogetherSignsNothing)
{
    using P = slhdsa::sha2_128f;
    const auto& good = test_key<P>();
    for (const std::size_t at : {3 * P::n, 4 * P::n - 1}) {   // PK.root, which only a key generation could check
        std::vector<std::uint8_t> bytes(good.bytes().reveal().begin(), good.bytes().reveal().end());
        bytes[at] ^= 0x01;
        const auto bad = slhdsa::private_key<P>::from_bytes(bytes).unwrap();
        std::vector<std::uint8_t> sig(P::signature_size, 0xee);
        EXPECT_EQ(slhdsa::sign_deterministic<P>(bad, message, {}, whole<P>(sig)).unwrap_err(), errc::signing_fault);
        EXPECT_EQ(sig, std::vector<std::uint8_t>(P::signature_size, 0));   // wiped: nothing of it is released
        EXPECT_EQ(slhdsa::sign_internal<P>(message, bad, whole<P>(sig)).unwrap_err(), errc::signing_fault);
        const auto digest = hashed<snicholls::sha256>(message);
        EXPECT_EQ(slhdsa::sign_hash_deterministic<P>(bad, slhdsa::prehash::sha2_256, digest, {}, whole<P>(sig)).unwrap_err(), errc::signing_fault);
    }
}
