//
//  xwing_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// X-Wing (draft-connolly-cfrg-xwing-kem-11). The draft's own test vectors first (appendix C, converted into
// tests/fixtures/xwing/draft_11.txt), the first of them by the compiler; then the construction against its
// definition piece by piece, the input checks, the random-source forms and the KEM conformance kit.
#include <snicholls/crypto/kem/xwing.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/kem/kem.hpp>
#include <snicholls/crypto/kem/kem_conformance.hpp>
#include <snicholls/crypto/test/fixtures.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

namespace xwing = snicholls::crypto::xwing;
namespace mlkem = snicholls::crypto::mlkem;
namespace x25519 = snicholls::crypto::x25519;
using snicholls::crypto::errc;
using snicholls::crypto::secret_bytes;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::read_fixture;
using snicholls::crypto::test::to_hex;

// Section 5.1 and section 7
static_assert(xwing::encapsulation_key_size == 1216 && xwing::decapsulation_key_size == 32 && xwing::ciphertext_size == 1120 &&
              xwing::shared_secret_size == 32 && xwing::encapsulation_seed_size == 64 && xwing::hpke_kem_id == 25722);
static_assert(xwing::encapsulation_key_size == mlkem::encapsulation_key_size<3> + 32);
static_assert(xwing::ciphertext_size == mlkem::ciphertext_size<3> + 32);
// XWingLabel, "\./" then "/^\"
static_assert(xwing::detail::label == std::array<std::uint8_t, 6>{'\\', '.', '/', '/', '^', '\\'});
static_assert(snicholls::crypto::kem_like<xwing::x_wing>);
// Both decapsulation keys are secret: they move, they do not copy
static_assert(!std::is_copy_constructible_v<xwing::decapsulation_key> && std::is_nothrow_move_constructible_v<xwing::decapsulation_key>);
static_assert(!std::is_copy_constructible_v<xwing::expanded_decapsulation_key> &&
              std::is_nothrow_move_constructible_v<xwing::expanded_decapsulation_key>);

namespace {

// The draft's first vector (appendix C), computed by the compiler: key generation, encapsulation, decapsulation.
// The shared secret depends on every byte of the key pair and of the ciphertext
constexpr bool first_vector_at_compile_time()
{
    const auto pair = xwing::generate_key_derand(hex<32>("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"));
    const auto sent = xwing::encapsulate_derand(
        pair.ek, hex<64>("3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2"
                         "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2"));
    const secret_bytes<32> expected(hex<32>("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384"));
    return sent.shared_secret == expected && xwing::decapsulate(pair.dk, sent.ct) == expected;
}
static_assert(first_vector_at_compile_time());

struct scripted_source {
    std::span<const std::uint8_t> bytes;
    std::size_t at = 0;

    constexpr std::errc fill(std::byte* data, std::size_t size) noexcept
    {
        if (size > bytes.size() - at)
            return std::errc::resource_unavailable_try_again;
        for (std::size_t i = 0; i < size; ++i)
            data[i] = std::byte{bytes[at++]};
        return std::errc{};
    }
};

template <std::size_t N>
std::array<std::uint8_t, N> pattern(std::uint8_t tag)
{
    std::array<std::uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i)
        out[i] = static_cast<std::uint8_t>(tag + 13 * i);
    return out;
}

} // namespace

TEST(CryptoXWing, DraftAppendixCVectors)
{
    const auto rows = read_fixture("xwing/draft_11.txt");
    ASSERT_EQ(rows.size(), 3u);
    for (const auto& r : rows) {
        ASSERT_EQ(r[0], "xwing");
        const std::string id = "vector " + r[1];
        // GenerateKeyPairDerand(seed) = (sk, pk), and sk is the seed
        const auto pair = xwing::generate_key_derand(hex<32>(r[2]));
        EXPECT_EQ(to_hex(pair.dk.reveal()), r[3]) << id;
        EXPECT_EQ(to_hex(pair.ek.bytes()), r[4]) << id;
        // EncapsulateDerand(pk, eseed) = (ss, ct), to the key as it is read from its bytes
        const auto pk = xwing::encapsulation_key::from_bytes(hex_bytes(r[4]));
        ASSERT_TRUE(pk.is_ok()) << id;
        EXPECT_TRUE(pk.unwrap() == pair.ek) << id;
        const auto sent = xwing::encapsulate_derand(pk.unwrap(), hex<64>(r[5]));
        EXPECT_EQ(to_hex(sent.ct), r[6]) << id;
        EXPECT_EQ(to_hex(sent.shared_secret.reveal()), r[7]) << id;
        // Decapsulate(ct, sk) = ss: from the seed as it is read from its bytes, and from the expanded key
        const auto sk = xwing::decapsulation_key::from_bytes(hex_bytes(r[3]));
        ASSERT_TRUE(sk.is_ok()) << id;
        const auto ct = hex<1120>(r[6]);
        EXPECT_EQ(to_hex(xwing::decapsulate(sk.unwrap(), ct).reveal()), r[7]) << id;
        const auto expanded = xwing::expanded_decapsulation_key::expand(sk.unwrap());
        EXPECT_EQ(to_hex(xwing::decapsulate(expanded, ct).reveal()), r[7]) << id;
        EXPECT_EQ(to_hex(expanded.public_key().bytes()), r[4]) << id;
    }
}

// expandDecapsulationKey and the combiner, each from the components the draft names
TEST(CryptoXWing, ConstructionIsTheDraftsFromItsComponents)
{
    const auto seed = pattern<32>(1);
    const auto eseed = pattern<64>(2);
    const auto pair = xwing::generate_key_derand(seed);

    // expanded = SHAKE256(sk, 96): d, z for ML-KEM-768.KeyGen_internal, then the X25519 secret
    const auto expanded = snicholls::crypto::detail::shake256::hash<96>(seed);
    const std::span<const std::uint8_t, 96> e(expanded);
    const auto m = mlkem::keygen_internal<3>(e.first<32>(), e.subspan<32, 32>());
    const auto pk_x = x25519::public_key_from_secret(secret_bytes<32>(e.last<32>()));
    EXPECT_TRUE(pair.ek.ml_kem() == m.ek);
    EXPECT_TRUE(pair.ek.x25519() == pk_x);
    const auto key = xwing::expanded_decapsulation_key::expand(pair.dk);
    EXPECT_TRUE(key.ml_kem() == m.dk);
    EXPECT_EQ(to_hex(key.x25519().reveal()), to_hex(e.last<32>()));
    EXPECT_TRUE(key.seed() == pair.dk);
    EXPECT_TRUE(key.public_key() == pair.ek);

    // ct = ML-KEM ciphertext of eseed[0:32], then X25519(eseed[32:64], 9)
    const auto sent = xwing::encapsulate_derand(pair.ek, eseed);
    const std::span<const std::uint8_t, 64> es(eseed);
    const auto inner = mlkem::encaps_internal(m.ek, es.first<32>());
    const std::array<std::uint8_t, 32> nine{9};
    const auto ct_x = x25519::scalar_mult(es.last<32>(), nine);
    EXPECT_EQ(to_hex(std::span<const std::uint8_t>(sent.ct).first(1088)), to_hex(inner.ct));
    EXPECT_EQ(to_hex(std::span<const std::uint8_t>(sent.ct).last(32)), to_hex(ct_x));

    // ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || 5c2e2f2f5e5c)
    const auto ss_x = x25519::scalar_mult(es.last<32>(), pk_x.bytes);
    snicholls::crypto::detail::sha3_256 h;
    h.update(inner.shared_secret.reveal());
    h.update(ss_x);
    h.update(ct_x);
    h.update(pk_x.bytes);
    h.update(hex<6>("5c2e2f2f5e5c"));
    EXPECT_EQ(to_hex(sent.shared_secret.reveal()), to_hex(h.finish()));
    EXPECT_EQ(to_hex(xwing::detail::combiner(inner.shared_secret.reveal(), ss_x, ct_x, pk_x.bytes).reveal()),
              to_hex(sent.shared_secret.reveal()));
}

TEST(CryptoXWing, InputChecks)
{
    const auto pair = xwing::generate_key_derand(pattern<32>(3));
    const auto bytes = pair.ek.bytes();
    const std::span<const std::uint8_t> all(bytes);

    // Lengths
    for (const std::size_t n : {std::size_t{0}, std::size_t{32}, std::size_t{1184}, std::size_t{1215}}) {
        EXPECT_EQ(xwing::encapsulation_key::from_bytes(all.first(n)).unwrap_err(), errc::invalid_length) << n;
    }
    std::vector<std::uint8_t> longer(bytes.begin(), bytes.end());
    longer.push_back(0);
    EXPECT_EQ(xwing::encapsulation_key::from_bytes(longer).unwrap_err(), errc::invalid_length);
    for (const std::size_t n : {std::size_t{0}, std::size_t{31}, std::size_t{33}, std::size_t{2400}}) {
        const std::vector<std::uint8_t> wrong(n, 7);
        EXPECT_EQ(xwing::decapsulation_key::from_bytes(wrong).unwrap_err(), errc::invalid_length) << n;
    }
    const std::vector<std::uint8_t> seed(32, 7);
    EXPECT_TRUE(xwing::decapsulation_key::from_bytes(seed).is_ok());

    // FIPS 203's modulus check of the ML-KEM part: coefficient 0 set to 4095, and the last one of the vector
    auto unreduced = bytes;
    unreduced[0] = 0xff;
    unreduced[1] |= 0x0f;
    EXPECT_EQ(xwing::encapsulation_key::from_bytes(unreduced).unwrap_err(), errc::invalid_public_key);
    unreduced = bytes;
    unreduced[1150] |= 0xf0;
    unreduced[1151] = 0xff;
    EXPECT_EQ(xwing::encapsulation_key::from_bytes(unreduced).unwrap_err(), errc::invalid_public_key);
    // Neither ML-KEM's seed rho nor the X25519 key has a check: any bytes are a key
    auto other = bytes;
    for (std::size_t i = 1152; i < 1216; ++i)
        other[i] = 0xff;
    ASSERT_TRUE(xwing::encapsulation_key::from_bytes(other).is_ok());
    EXPECT_EQ(xwing::encapsulation_key::from_bytes(other).unwrap().bytes(), other);

    // The ciphertext's length, with both forms of the key
    const auto sent = xwing::encapsulate_derand(pair.ek, pattern<64>(4));
    const auto expanded = xwing::expanded_decapsulation_key::expand(pair.dk);
    const std::span<const std::uint8_t> c(sent.ct);
    EXPECT_TRUE(xwing::decapsulate(pair.dk, c).unwrap() == sent.shared_secret);
    EXPECT_TRUE(xwing::decapsulate(expanded, c).unwrap() == sent.shared_secret);
    for (const std::size_t n : {std::size_t{0}, std::size_t{1088}, std::size_t{1119}}) {
        EXPECT_EQ(xwing::decapsulate(pair.dk, c.first(n)).unwrap_err(), errc::invalid_length) << n;
        EXPECT_EQ(xwing::decapsulate(expanded, c.first(n)).unwrap_err(), errc::invalid_length) << n;
    }
    std::vector<std::uint8_t> long_ciphertext(sent.ct.begin(), sent.ct.end());
    long_ciphertext.push_back(0);
    EXPECT_EQ(xwing::decapsulate(pair.dk, std::span<const std::uint8_t>(long_ciphertext)).unwrap_err(), errc::invalid_length);
}

// Any change to the ciphertext, in the ML-KEM part or in the X25519 part, gives another secret and no error
TEST(CryptoXWing, ChangedCiphertextGivesAnotherSecret)
{
    const auto pair = xwing::generate_key_derand(pattern<32>(5));
    const auto sent = xwing::encapsulate_derand(pair.ek, pattern<64>(6));
    const auto expanded = xwing::expanded_decapsulation_key::expand(pair.dk);
    EXPECT_TRUE(xwing::decapsulate(expanded, sent.ct) == sent.shared_secret);
    std::vector<std::string> seen{to_hex(sent.shared_secret.reveal())};
    for (const std::size_t at : {std::size_t{0}, std::size_t{500}, std::size_t{1087}, std::size_t{1088}, std::size_t{1100}, std::size_t{1119}}) {
        auto c = sent.ct;
        c[at] ^= 0x01;
        const auto key = xwing::decapsulate(expanded, c);
        EXPECT_FALSE(key == sent.shared_secret) << at;
        EXPECT_TRUE(xwing::decapsulate(pair.dk, c) == key) << at;
        const auto text = to_hex(key.reveal());
        for (const auto& s : seen)
            EXPECT_NE(text, s) << at;
        seen.push_back(text);
    }
    // A small-order ephemeral key (all zero: X25519 gives zero) is not an error: the draft makes no such check
    auto c = sent.ct;
    for (std::size_t i = 1088; i < 1120; ++i)
        c[i] = 0;
    EXPECT_FALSE(xwing::decapsulate(expanded, c) == sent.shared_secret);
    // Another key's ciphertext
    const auto other = xwing::generate_key_derand(pattern<32>(7));
    EXPECT_FALSE(xwing::decapsulate(other.dk, sent.ct) == sent.shared_secret);
}

TEST(CryptoXWing, RandomSourceForms)
{
    // generate_key draws the 32-byte key; encapsulate draws the 64-byte seed
    const auto script = pattern<96>(8);
    scripted_source source{script};
    auto pair = xwing::generate_key(source);
    ASSERT_TRUE(pair.is_ok());
    EXPECT_EQ(source.at, 32u);
    const auto expected = xwing::generate_key_derand(std::span<const std::uint8_t>(script).first<32>());
    EXPECT_TRUE(pair.unwrap().ek == expected.ek);
    EXPECT_TRUE(pair.unwrap().dk == expected.dk);
    auto sent = xwing::encapsulate(expected.ek, source);
    ASSERT_TRUE(sent.is_ok());
    EXPECT_EQ(source.at, 96u);
    const auto expected_sent = xwing::encapsulate_derand(expected.ek, std::span<const std::uint8_t>(script).last<64>());
    EXPECT_EQ(sent.unwrap().ct, expected_sent.ct);
    EXPECT_TRUE(sent.unwrap().shared_secret == expected_sent.shared_secret);

    // A dry source, a source with half a seed, a source that always fails: nothing is made
    EXPECT_EQ(xwing::generate_key(source).unwrap_err(), errc::random_failed);
    scripted_source half{std::span<const std::uint8_t>(script).first(40)};
    EXPECT_EQ(xwing::encapsulate(expected.ek, half).unwrap_err(), errc::random_failed);
    snicholls::unavailable_random_source none;
    EXPECT_EQ(xwing::generate_key(none).unwrap_err(), errc::random_failed);
    EXPECT_EQ(xwing::encapsulate(expected.ek, none).unwrap_err(), errc::random_failed);

    snicholls::test_random_source random{11};
    auto a = xwing::generate_key(random).unwrap();
    auto b = xwing::generate_key(random).unwrap();
    EXPECT_FALSE(a.ek == b.ek);
    auto to_a = xwing::encapsulate(a.ek, random).unwrap();
    EXPECT_TRUE(xwing::decapsulate(a.dk, to_a.ct) == to_a.shared_secret);
    EXPECT_FALSE(xwing::decapsulate(b.dk, to_a.ct) == to_a.shared_secret);
}

TEST(CryptoXWing, KeysCloneMoveAndCompare)
{
    auto pair = xwing::generate_key_derand(pattern<32>(9));
    const auto copy = pair.dk.clone();
    EXPECT_TRUE(copy == pair.dk);
    EXPECT_EQ(to_hex(copy.reveal()), to_hex(pattern<32>(9)));
    auto expanded = xwing::expanded_decapsulation_key::expand(pair.dk);
    const auto moved = std::move(expanded);
    EXPECT_TRUE(moved.seed() == copy);
    // the source of a move is wiped
    EXPECT_TRUE(snicholls::crypto::ct::is_zero(expanded.seed().reveal()));      // NOLINT(bugprone-use-after-move)
    EXPECT_TRUE(snicholls::crypto::ct::is_zero(expanded.x25519().reveal()));    // NOLINT(bugprone-use-after-move)
    EXPECT_TRUE(snicholls::crypto::ct::is_zero(expanded.ml_kem().reveal()));    // NOLINT(bugprone-use-after-move)
    const xwing::encapsulation_key rebuilt(pair.ek.ml_kem(), pair.ek.x25519());
    EXPECT_TRUE(rebuilt == pair.ek);
}

// Section 5.6: DeriveKeyPair(ikm) = GenerateKeyPairDerand(SHAKE256(ikm, 32)), for input keying material of any length
TEST(CryptoXWing, HpkeDeriveKeyPair)
{
    for (const std::size_t n : {std::size_t{0}, std::size_t{1}, std::size_t{32}, std::size_t{200}}) {
        const std::vector<std::uint8_t> ikm(n, 0x42);
        const auto pair = xwing::hpke_derive_key_pair(ikm);
        const auto seed = snicholls::crypto::detail::shake256::hash<32>(ikm);
        EXPECT_EQ(to_hex(pair.dk.reveal()), to_hex(seed)) << n;
        EXPECT_TRUE(pair.ek == xwing::generate_key_derand(seed).ek) << n;
    }
}

// The mechanism as a type: the same answers as the functions, and the conformance kit
TEST(CryptoXWing, TypeGivesTheFunctionsAnswersAndConforms)
{
    using kem = xwing::x_wing;
    const auto seed = pattern<32>(10);
    const auto eseed = pattern<64>(11);
    const auto pair = kem::derive_key_pair(seed).unwrap();
    const auto direct = xwing::generate_key_derand(seed);
    EXPECT_TRUE(pair.public_key == direct.ek);
    EXPECT_TRUE(pair.secret_key == direct.dk);
    auto sent = kem::encapsulate_derand(pair.public_key, eseed).unwrap();
    const auto direct_sent = xwing::encapsulate_derand(direct.ek, eseed);
    EXPECT_EQ(sent.ciphertext, direct_sent.ct);
    EXPECT_TRUE(sent.shared_secret == direct_sent.shared_secret);
    EXPECT_TRUE(kem::decapsulate(pair.secret_key, sent.ciphertext).unwrap() == sent.shared_secret);
    EXPECT_EQ(kem::public_key_bytes(pair.public_key), direct.ek.bytes());
    EXPECT_EQ(to_hex(kem::secret_key_bytes(pair.secret_key).reveal()), to_hex(seed));

    snicholls::test_random_source random{2026};
    const auto failures = snicholls::crypto::check_kem<kem>(random);
    for (const auto& f : failures)
        ADD_FAILURE() << f;
}
