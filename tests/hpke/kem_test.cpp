//
//  kem_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
#include <snicholls/crypto/hpke/kem.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/rfc9180.hpp>
#include <gtest/gtest.h>

#include <snicholls/core/hash/kdf.hpp>
#include <snicholls/core/hash/sha2.hpp>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

using namespace snicholls::crypto;
using snicholls::crypto::test::bytes;
using snicholls::crypto::test::exactly;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::to_hex;

namespace {

using x25519_kem = hpke::dhkem_x25519_hkdf_sha256;
using p256_kem = hpke::dhkem_p256_hkdf_sha256;

static_assert(hpke::kem_like<x25519_kem> && hpke::authenticated_kem_like<x25519_kem>);
static_assert(hpke::kem_like<p256_kem> && hpke::authenticated_kem_like<p256_kem>);
static_assert(!hpke::kem_like<int>);
static_assert(x25519_kem::kem_id == 0x0020 && x25519_kem::n_secret == 32 && x25519_kem::n_enc == 32 && x25519_kem::n_pk == 32 &&
              x25519_kem::n_sk == 32 && x25519_kem::n_seed == 32);
static_assert(p256_kem::kem_id == 0x0010 && p256_kem::n_secret == 32 && p256_kem::n_enc == 65 && p256_kem::n_pk == 65 &&
              p256_kem::n_sk == 32 && p256_kem::n_seed == 32);

using wide_kem = hpke::xwing_kem;
static_assert(hpke::kem_like<wide_kem> && !hpke::authenticated_kem_like<wide_kem>);

// RFC 9180, appendix A.2.1 (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, Base): the ephemeral key from
// ikmE, enc and the shared secret, in a constant expression
constexpr bool rfc9180_a2_at_compile_time()
{
    constexpr auto ikm_e = hex<32>("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
    constexpr auto pk_r = hex<32>("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
    constexpr auto enc = hex<32>("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
    constexpr auto shared_secret = hex<32>("0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7");
    const auto pk = x25519_kem::deserialize_public_key(pk_r);
    if (!pk)
        return false;
    const auto e = x25519_kem::encap(*pk, ikm_e);
    return e.is_ok() && e->enc == enc && ct::equal(e->shared_secret.reveal(), shared_secret);
}
// MSVC's constant evaluator gets this vector wrong (19.5x; the cause is not yet known), so there it is checked at
// run time only, by the test below, which every compiler runs
#if !(defined(_MSC_VER) && !defined(__clang__))
static_assert(rfc9180_a2_at_compile_time(), "RFC 9180 A.2.1's encapsulation, in a constant expression");
#endif

TEST(CryptoHpkeKem, Rfc9180A2EncapsulatesAtRunTimeAsInTheConstantExpression)
{
    EXPECT_TRUE(rfc9180_a2_at_compile_time());
}

// LabeledExtract is HKDF-Extract over the labelled input, whole or in two parts: core's own function on the same bytes
constexpr bool labeled_extract_is_cores_hkdf_extract()
{
    constexpr std::array<std::uint8_t, 5> suite{'K', 'E', 'M', 0x00, 0x20};
    constexpr std::array<std::uint8_t, 6> ikm{1, 2, 3, 4, 5, 6};
    constexpr std::array<std::uint8_t, 4> salt{9, 8, 7, 6};
    constexpr std::array<std::uint8_t, 7 + 5 + 7 + 6> labeled{'H', 'P', 'K', 'E', '-', 'v', '1', 'K', 'E', 'M', 0x00, 0x20, 'e',
                                                              'a', 'e', '_', 'p', 'r', 'k', 1,   2,   3,   4,    5,    6};
    const auto whole = hpke::detail::labeled_extract<snicholls::crypto::detail::sha256>(suite, salt, "eae_prk", ikm);
    const auto parts = hpke::detail::labeled_extract<snicholls::crypto::detail::sha256>(suite, salt, "eae_prk", std::span(ikm).first(2),
                                                                                         std::span(ikm).subspan(2));
    const auto unsalted = hpke::detail::labeled_extract<snicholls::crypto::detail::sha256>(suite, {}, "eae_prk", ikm);
    const auto core = snicholls::hkdf_extract<snicholls::sha256>(salt, labeled);
    const auto core_unsalted = snicholls::hkdf_extract<snicholls::sha256>(std::span<const std::uint8_t>(), labeled);
    for (std::size_t i = 0; i < 32; ++i)
        if (whole.reveal()[i] != static_cast<std::uint8_t>(core.bytes[i]) || parts.reveal()[i] != whole.reveal()[i] ||
            unsalted.reveal()[i] != static_cast<std::uint8_t>(core_unsalted.bytes[i]))
            return false;
    return true;
}
static_assert(labeled_extract_is_cores_hkdf_extract());

x25519_kem::public_key x25519_public(std::string_view h)
{
    return x25519_kem::deserialize_public_key(hex<32>(h)).unwrap();
}

// Every DHKEM value of one vector: the three key pairs, both directions of the encapsulation
template <class Kem>
void check_vector(const test::rfc9180_vector& v)
{
    SCOPED_TRACE(v.name());
    const auto sk_r = Kem::derive_key_pair(bytes(v.ikm_r)).unwrap();
    const auto pk_r = Kem::public_key_of(sk_r);
    EXPECT_EQ(to_hex(Kem::serialize_public_key(pk_r)), to_hex(v.pk_r));
    EXPECT_TRUE(Kem::deserialize_public_key(bytes(v.pk_r)).unwrap() == pk_r);

    // The private key as the vector prints it reads back to the same key. X25519's is printed unclamped
    const auto read_sk_r = Kem::deserialize_private_key(bytes(v.sk_r)).unwrap();
    EXPECT_TRUE(Kem::public_key_of(read_sk_r) == pk_r);
    EXPECT_TRUE(Kem::serialize_private_key(read_sk_r) == Kem::serialize_private_key(sk_r));
    if (Kem::kem_id == 0x0020) {
        EXPECT_EQ(to_hex(Kem::serialize_private_key(sk_r).reveal()), to_hex(x25519::clamp(exactly<32>(v.sk_r))));
    } else {
        EXPECT_EQ(to_hex(Kem::serialize_private_key(sk_r).reveal()), to_hex(v.sk_r));
    }

    const auto sk_e = Kem::derive_key_pair(bytes(v.ikm_e)).unwrap();
    EXPECT_EQ(to_hex(Kem::serialize_public_key(Kem::public_key_of(sk_e))), to_hex(v.pk_e));
    EXPECT_EQ(to_hex(v.pk_e), to_hex(v.enc));

    const auto enc = exactly<Kem::n_enc>(v.enc);
    const auto seed = exactly<Kem::n_seed>(v.ikm_e);
    if (!v.has_sender_key()) {
        const auto made = Kem::encap(pk_r, seed).unwrap();
        EXPECT_EQ(to_hex(made.enc), to_hex(v.enc));
        EXPECT_EQ(to_hex(made.shared_secret.reveal()), to_hex(v.shared_secret));
        EXPECT_EQ(to_hex(Kem::decap(enc, sk_r).unwrap().reveal()), to_hex(v.shared_secret));
        return;
    }
    const auto sk_s = Kem::derive_key_pair(bytes(v.ikm_s)).unwrap();
    const auto pk_s = Kem::public_key_of(sk_s);
    EXPECT_EQ(to_hex(Kem::serialize_public_key(pk_s)), to_hex(v.pk_s));
    EXPECT_TRUE(Kem::public_key_of(Kem::deserialize_private_key(bytes(v.sk_s)).unwrap()) == pk_s);
    const auto made = Kem::auth_encap(pk_r, sk_s, seed).unwrap();
    EXPECT_EQ(to_hex(made.enc), to_hex(v.enc));
    EXPECT_EQ(to_hex(made.shared_secret.reveal()), to_hex(v.shared_secret));
    EXPECT_EQ(to_hex(Kem::auth_decap(enc, sk_r, pk_s).unwrap().reveal()), to_hex(v.shared_secret));
    // the unauthenticated secret of the same encapsulation is another one, and so is another sender's
    EXPECT_NE(to_hex(Kem::decap(enc, sk_r).unwrap().reveal()), to_hex(v.shared_secret));
    EXPECT_NE(to_hex(Kem::auth_decap(enc, sk_r, pk_r).unwrap().reveal()), to_hex(v.shared_secret));
}

const auto p256_point = "04ba7f6721d4721645ae7ddc399a22aa28493443188abed3d0461739793134896a6f18f71d9f6b6f97b5e440a58ce863a13a7d230c7b115e26aedd5d5c94f2fd46";
constexpr auto seed32 = hex<32>("f228860ce5a3c55199094bd799602113d6afcd860f9fc57ad0ba2bf90dc6b4d6");

} // namespace

TEST(CryptoHpkeKem, Rfc9180VectorsForBothKems)
{
    std::size_t x25519_vectors = 0, p256_vectors = 0;
    for (const auto& v : test::rfc9180_vectors()) {
        if (v.kem_id == 0x0020) {
            check_vector<x25519_kem>(v);
            ++x25519_vectors;
        } else if (v.kem_id == 0x0010) {
            check_vector<p256_kem>(v);
            ++p256_vectors;
        }
    }
    EXPECT_EQ(x25519_vectors, 32u);
    EXPECT_EQ(p256_vectors, 32u);
}

TEST(CryptoHpkeKem, DeriveKeyPairNeedsNskBytesAndTakesMore)
{
    const std::vector<std::uint8_t> ikm(48, 0x5a);
    for (std::size_t n = 0; n < 32; n += 31) {
        EXPECT_EQ(x25519_kem::derive_key_pair(std::span(ikm).first(n)).unwrap_err(), errc::invalid_length);
        EXPECT_EQ(p256_kem::derive_key_pair(std::span(ikm).first(n)).unwrap_err(), errc::invalid_length);
    }
    const auto a = p256_kem::derive_key_pair(std::span(ikm).first(32)).unwrap();
    const auto b = p256_kem::derive_key_pair(ikm).unwrap();
    const auto again = p256_kem::derive_key_pair(ikm).unwrap();
    EXPECT_FALSE(p256_kem::public_key_of(a) == p256_kem::public_key_of(b));
    EXPECT_TRUE(p256_kem::public_key_of(again) == p256_kem::public_key_of(b));
    EXPECT_TRUE(p256_kem::serialize_private_key(b.clone()) == p256_kem::serialize_private_key(b));
    const auto x = x25519_kem::derive_key_pair(ikm).unwrap();
    EXPECT_TRUE(x25519_kem::serialize_private_key(x.clone()) == x25519_kem::serialize_private_key(x));
    EXPECT_TRUE(x.clone().public_part() == x.public_part());
}

TEST(CryptoHpkeKem, P256PublicKeysAreValidated)
{
    const auto good = hex_bytes(p256_point);
    ASSERT_TRUE(p256_kem::deserialize_public_key(good).is_ok());
    EXPECT_EQ(to_hex(p256_kem::serialize_public_key(p256_kem::deserialize_public_key(good).unwrap())), p256_point);

    // lengths: empty, the identity's one byte, a compressed point, one byte short, one byte long
    const auto compressed = p256_kem::deserialize_public_key(good).unwrap().compressed();
    EXPECT_EQ(p256_kem::deserialize_public_key({}).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(p256_kem::deserialize_public_key(std::array<std::uint8_t, 1>{0}).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(p256_kem::deserialize_public_key(compressed).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(p256_kem::deserialize_public_key(std::span(good).first(64)).unwrap_err(), errc::invalid_length);
    auto longer = good;
    longer.push_back(0);
    EXPECT_EQ(p256_kem::deserialize_public_key(longer).unwrap_err(), errc::invalid_length);

    // the first byte: only 0x04
    for (const std::uint8_t first : std::array<std::uint8_t, 6>{0x00, 0x02, 0x03, 0x05, 0x06, 0x07}) {
        auto b = good;
        b[0] = first;
        EXPECT_EQ(p256_kem::deserialize_public_key(b).unwrap_err(), errc::invalid_public_key) << int(first);
    }

    // off the curve: any one bit of x or y
    for (const std::size_t at : {1u, 17u, 32u, 33u, 50u, 64u}) {
        auto b = good;
        b[at] ^= 0x01;
        EXPECT_EQ(p256_kem::deserialize_public_key(b).unwrap_err(), errc::invalid_public_key) << at;
    }

    // a coordinate at or above p: x = p, and the point (0, sqrt(b)) written with x = p
    auto x_is_p = good;
    const auto p = hex<32>("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    for (std::size_t i = 0; i < 32; ++i)
        x_is_p[1 + i] = p[i];
    EXPECT_EQ(p256_kem::deserialize_public_key(x_is_p).unwrap_err(), errc::invalid_public_key);
    const auto zero_x = hex_bytes("04000000000000000000000000000000000000000000000000000000000000000066485c780e2f83d72433bd5d84a06bb6541c2af31dae8717"
                                  "28bf856a174f93f4");
    ASSERT_TRUE(p256_kem::deserialize_public_key(zero_x).is_ok());
    auto p_for_zero = zero_x;
    for (std::size_t i = 0; i < 32; ++i)
        p_for_zero[1 + i] = p[i];
    EXPECT_EQ(p256_kem::deserialize_public_key(p_for_zero).unwrap_err(), errc::invalid_public_key);

    // all zero: not a point
    EXPECT_EQ(p256_kem::deserialize_public_key(std::vector<std::uint8_t>(65, 0)).unwrap_err(), errc::invalid_public_key);
    auto zeros_after_04 = std::vector<std::uint8_t>(65, 0);
    zeros_after_04[0] = 0x04;
    EXPECT_EQ(p256_kem::deserialize_public_key(zeros_after_04).unwrap_err(), errc::invalid_public_key);
}

TEST(CryptoHpkeKem, P256DecapRefusesAnEncapsulationThatIsNotAPoint)
{
    const auto sk = p256_kem::derive_key_pair(seed32).unwrap();
    const auto made = p256_kem::encap(p256_kem::public_key_of(sk), seed32).unwrap();
    ASSERT_TRUE(p256_kem::decap(made.enc, sk).is_ok());
    auto enc = made.enc;
    enc[40] ^= 0x80;
    EXPECT_EQ(p256_kem::decap(enc, sk).unwrap_err(), errc::invalid_public_key);
    EXPECT_EQ(p256_kem::auth_decap(enc, sk, p256_kem::public_key_of(sk)).unwrap_err(), errc::invalid_public_key);
    enc = made.enc;
    enc[0] = 0x02;
    EXPECT_EQ(p256_kem::decap(enc, sk).unwrap_err(), errc::invalid_public_key);
}

TEST(CryptoHpkeKem, P256PrivateKeysAreOneToNMinusOne)
{
    const auto n = hex<32>("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    auto n_minus_1 = n;
    n_minus_1[31] = 0x50;
    std::array<std::uint8_t, 32> zero{}, one{};
    one[31] = 1;
    EXPECT_EQ(p256_kem::deserialize_private_key(zero).unwrap_err(), errc::invalid_private_key);
    EXPECT_EQ(p256_kem::deserialize_private_key(n).unwrap_err(), errc::invalid_private_key);
    EXPECT_EQ(p256_kem::deserialize_private_key(std::array<std::uint8_t, 32>{0xff, 0xff, 0xff, 0xff, 0xff}).unwrap_err(), errc::invalid_private_key);
    EXPECT_TRUE(p256_kem::deserialize_private_key(one).is_ok());
    EXPECT_TRUE(p256_kem::deserialize_private_key(n_minus_1).is_ok());
    EXPECT_EQ(to_hex(p256_kem::serialize_private_key(p256_kem::deserialize_private_key(n_minus_1).unwrap()).reveal()), to_hex(n_minus_1));
    EXPECT_EQ(p256_kem::deserialize_private_key(std::span(n).first(31)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(p256_kem::deserialize_private_key(std::vector<std::uint8_t>(33, 1)).unwrap_err(), errc::invalid_length);
}

TEST(CryptoHpkeKem, X25519PrivateKeysAreClampedBothWays)
{
    std::array<std::uint8_t, 32> all_ones{};
    all_ones.fill(0xff);
    const auto sk = x25519_kem::deserialize_private_key(all_ones).unwrap();
    EXPECT_EQ(to_hex(x25519_kem::serialize_private_key(sk).reveal()), "f8ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    // the clamped and the unclamped bytes are the same key
    const auto clamped = x25519_kem::deserialize_private_key(x25519::clamp(all_ones)).unwrap();
    EXPECT_TRUE(clamped.public_part() == sk.public_part());
    EXPECT_TRUE(sk.public_part() == x25519::public_key_from_secret(secret_bytes<32>(all_ones)));
    // all zero clamps to 2^254: a key like any other
    EXPECT_TRUE(x25519_kem::deserialize_private_key(std::array<std::uint8_t, 32>{}).is_ok());
    EXPECT_EQ(x25519_kem::deserialize_private_key(std::span(all_ones).first(31)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(x25519_kem::deserialize_private_key(std::vector<std::uint8_t>(33, 1)).unwrap_err(), errc::invalid_length);
}

TEST(CryptoHpkeKem, X25519RefusesSmallOrderKeysAndWrongLengths)
{
    const auto sk = x25519_kem::derive_key_pair(seed32).unwrap();
    // the points of small order (RFC 7748, section 6.1's check), with the non-canonical forms of 0 and 1
    for (const char* const u : {"0000000000000000000000000000000000000000000000000000000000000000",
                                "0100000000000000000000000000000000000000000000000000000000000000",
                                "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
                                "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
                                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                                "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                                "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"}) {
        const auto pk = x25519_public(u);
        EXPECT_EQ(x25519_kem::encap(pk, seed32).unwrap_err(), errc::small_order) << u;
        EXPECT_EQ(x25519_kem::auth_encap(pk, sk, seed32).unwrap_err(), errc::small_order) << u;
        EXPECT_EQ(x25519_kem::decap(hex<32>(u), sk).unwrap_err(), errc::small_order) << u;
        // as the sender's key of an authenticated encapsulation
        const auto made = x25519_kem::encap(sk.public_part(), seed32).unwrap();
        EXPECT_EQ(x25519_kem::auth_decap(made.enc, sk, pk).unwrap_err(), errc::small_order) << u;
    }
    EXPECT_EQ(x25519_kem::deserialize_public_key(std::vector<std::uint8_t>(31, 9)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(x25519_kem::deserialize_public_key(std::vector<std::uint8_t>(33, 9)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(x25519_kem::deserialize_public_key({}).unwrap_err(), errc::invalid_length);
}

TEST(CryptoHpkeKem, AWrongKeyOrAChangedEncapsulationGivesAnotherSecret)
{
    const auto sk = x25519_kem::derive_key_pair(seed32).unwrap();
    auto other_seed = seed32;
    other_seed[0] ^= 1;
    const auto other = x25519_kem::derive_key_pair(other_seed).unwrap();
    const auto made = x25519_kem::encap(sk.public_part(), seed32).unwrap();
    const auto again = x25519_kem::encap(sk.public_part(), seed32).unwrap();
    const auto fresh = x25519_kem::encap(sk.public_part(), other_seed).unwrap();
    EXPECT_TRUE(made.shared_secret == again.shared_secret);
    EXPECT_EQ(made.enc, again.enc);
    EXPECT_NE(made.enc, fresh.enc);
    EXPECT_FALSE(made.shared_secret == fresh.shared_secret);
    EXPECT_TRUE(x25519_kem::decap(made.enc, sk).unwrap() == made.shared_secret);
    EXPECT_FALSE(x25519_kem::decap(made.enc, other).unwrap() == made.shared_secret);
    auto enc = made.enc;
    enc[5] ^= 0x10;
    EXPECT_FALSE(x25519_kem::decap(enc, sk).unwrap() == made.shared_secret);
}

TEST(CryptoHpkeKem, AKemWithXWingsSizesModelsTheConceptWithoutAuthentication)
{
    std::array<std::uint8_t, 64> seed{};
    for (std::size_t i = 0; i < seed.size(); ++i)
        seed[i] = static_cast<std::uint8_t>(3 * i + 1);
    const auto sk = wide_kem::derive_key_pair(seed32).unwrap();
    const auto pk = wide_kem::public_key_of(sk);
    EXPECT_TRUE(wide_kem::deserialize_public_key(wide_kem::serialize_public_key(pk)).unwrap() == pk);
    const auto made = wide_kem::encap(pk, seed).unwrap();
    EXPECT_EQ(made.enc.size(), 1120u);
    EXPECT_TRUE(wide_kem::decap(made.enc, sk).unwrap() == made.shared_secret);
}

TEST(CryptoHpkeKemDetail, LabeledExpandIsCoresHkdfExpandWithinItsLimits)
{
    using sha256 = snicholls::crypto::detail::sha256;
    using sha512 = snicholls::crypto::detail::sha512;
    const auto suite = hpke::detail::kem_suite_id(0x0010);
    EXPECT_EQ(to_hex(suite), "4b454d0010");
    const auto prk = hex<32>("0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7");
    const std::array<std::uint8_t, 3> info{7, 8, 9};

    // 42 bytes, against core's HKDF-Expand over I2OSP(42, 2) || "HPKE-v1" || suite_id || "candidate" || info
    std::array<std::uint8_t, 42> out{};
    ASSERT_TRUE(hpke::detail::labeled_expand<sha256>(suite, prk, "candidate", info, out));
    auto labeled = hex_bytes("002a" "48504b452d7631" "4b454d0010" "63616e646964617465" "070809");
    const auto core = snicholls::hkdf_expand<snicholls::sha256, 42>(prk, labeled);
    for (std::size_t i = 0; i < out.size(); ++i)
        ASSERT_EQ(out[i], static_cast<std::uint8_t>(core.bytes[i]));
    EXPECT_EQ(to_hex(hpke::detail::labeled_expand_fixed<sha256, 42>(suite, prk, "candidate", info).reveal()), to_hex(out));

    // the length is in the labelled info: a shorter output is not a prefix of a longer one
    std::array<std::uint8_t, 41> shorter{};
    ASSERT_TRUE(hpke::detail::labeled_expand<sha256>(suite, prk, "candidate", info, shorter));
    EXPECT_NE(to_hex(shorter), to_hex(std::span(out).first(41)));

    // the limits: 255 * HashLen bytes out, max_expand_info bytes of info; nothing is written beyond them
    std::vector<std::uint8_t> large(255 * 32 + 1, 0xee);
    EXPECT_TRUE(hpke::detail::labeled_expand<sha256>(suite, prk, "sec", info, std::span(large).first(255 * 32)));
    EXPECT_NE(large[255 * 32 - 1], 0xee);
    large.assign(large.size(), 0xee);
    EXPECT_FALSE(hpke::detail::labeled_expand<sha256>(suite, prk, "sec", info, large));
    EXPECT_EQ(large.front(), 0xee);
    std::vector<std::uint8_t> large512(255 * 64 + 1, 0xee);
    EXPECT_TRUE(hpke::detail::labeled_expand<sha512>(suite, prk, "sec", info, std::span(large512).first(255 * 64)));
    EXPECT_FALSE(hpke::detail::labeled_expand<sha512>(suite, prk, "sec", info, large512));
    const std::vector<std::uint8_t> long_info(hpke::detail::max_expand_info + 1, 1);
    EXPECT_TRUE(hpke::detail::labeled_expand<sha256>(suite, prk, "sec", std::span(long_info).first(hpke::detail::max_expand_info), out));
    out.fill(0xee);
    EXPECT_FALSE(hpke::detail::labeled_expand<sha256>(suite, prk, "sec", long_info, out));
    EXPECT_EQ(out[0], 0xee);
    EXPECT_TRUE(hpke::detail::labeled_expand<sha256>(suite, prk, "sec", info, {}));
}

// X-Wing as HPKE's KEM: DeriveKeyPair is the draft's (SHAKE256 of the keying material is the seed), the private key
// at rest is that seed, and an encapsulation that was changed gives another secret, never an error
TEST(CryptoHpkeKem, XWingDerivesItsKeyAsTheDraftSaysAndRejectsImplicitly)
{
    namespace xw = snicholls::crypto::xwing;
    using kem = hpke::xwing_kem;
    static_assert(kem::kem_id == 0x647a && kem::n_secret == 32 && kem::n_enc == 1120 && kem::n_pk == 1216 && kem::n_sk == 32 &&
                  kem::n_seed == 64);
    std::array<std::uint8_t, 40> ikm{};
    std::array<std::uint8_t, 64> seed{};
    for (std::size_t i = 0; i < ikm.size(); ++i)
        ikm[i] = static_cast<std::uint8_t>(7 * i + 3);
    for (std::size_t i = 0; i < seed.size(); ++i)
        seed[i] = static_cast<std::uint8_t>(11 * i + 1);

    const auto sk = kem::derive_key_pair(ikm).unwrap();
    const auto direct = xw::hpke_derive_key_pair(ikm);
    EXPECT_TRUE(kem::public_key_of(sk) == direct.ek);
    EXPECT_TRUE(kem::serialize_private_key(sk) == secret_bytes<32>(direct.dk.reveal()));
    EXPECT_EQ(kem::derive_key_pair(std::span<const std::uint8_t>(ikm).first(31)).unwrap_err(), errc::invalid_length);

    const auto again = kem::deserialize_private_key(kem::serialize_private_key(sk).reveal()).unwrap();
    EXPECT_TRUE(kem::public_key_of(again) == kem::public_key_of(sk));
    EXPECT_EQ(kem::deserialize_private_key(std::span<const std::uint8_t>(ikm).first(31)).unwrap_err(), errc::invalid_length);

    const auto pk = kem::public_key_of(sk);
    const auto made = kem::encap(pk, seed).unwrap();
    const auto plain = xw::encapsulate_derand(pk, seed);
    EXPECT_EQ(made.enc, plain.ct);
    EXPECT_TRUE(made.shared_secret == plain.shared_secret);
    EXPECT_TRUE(kem::decap(made.enc, sk).unwrap() == made.shared_secret);
    for (const std::size_t at : {std::size_t{0}, std::size_t{1087}, std::size_t{1088}, std::size_t{1119}}) {   // ML-KEM's part, X25519's part
        auto enc = made.enc;
        enc[at] ^= 0x01;
        const auto other = kem::decap(enc, sk);
        ASSERT_TRUE(other.is_ok()) << at;
        EXPECT_FALSE(*other == made.shared_secret) << at;
    }

    auto bytes = kem::serialize_public_key(pk);
    EXPECT_EQ(kem::deserialize_public_key(std::span<const std::uint8_t>(bytes).first(1215)).unwrap_err(), errc::invalid_length);
    bytes[0] = 0xff;   // an ML-KEM coefficient of 4095, above q
    bytes[1] |= 0x0f;
    EXPECT_EQ(kem::deserialize_public_key(bytes).unwrap_err(), errc::invalid_public_key);
}
