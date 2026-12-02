//
//  mldsa65_ed25519_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

#include <snicholls/crypto/composite/mldsa65_ed25519.hpp>
#include <snicholls/crypto/test/fixtures.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

namespace composite = snicholls::crypto::composite;
namespace hybrid = snicholls::crypto::composite::mldsa65_ed25519;
namespace mldsa = snicholls::crypto::mldsa;
namespace ed25519 = snicholls::crypto::ed25519;
using snicholls::crypto::errc;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::read_fixture;
using snicholls::crypto::test::to_hex;

namespace {

using bytes = std::vector<std::uint8_t>;

// RFC 10073's appendix E: the message, the context of sWithContext, and one line an algorithm
struct rfc_vectors {
    bytes message, context;
    std::vector<std::vector<std::string>> rows;

    rfc_vectors()
    {
        for (auto& r : read_fixture("composite/rfc10073.txt")) {
            if (r[0] == "m")
                message = hex_bytes(r[1]);
            else if (r[0] == "ctx")
                context = hex_bytes(r[1]);
            else
                rows.push_back(std::move(r));
        }
    }

    const std::vector<std::string>& of(const std::string& algorithm) const
    {
        for (const auto& r : rows)
            if (r[0] == algorithm)
                return r;
        throw std::runtime_error("no vector for " + algorithm);
    }
};

// The RFC's private key for this algorithm, and a signature of ours to alter
struct fixture_key {
    rfc_vectors vectors;
    hybrid::private_key key;
    hybrid::public_key pub;

    fixture_key() : key(hybrid::private_key::from_bytes(hex_bytes(vectors.of("id-MLDSA65-Ed25519-SHA512")[2])).unwrap()), pub(key.public_key()) {}
};

const fixture_key& rfc()
{
    static const fixture_key f;
    return f;
}

} // namespace

static_assert(!std::is_copy_constructible_v<hybrid::private_key>);
static_assert(std::is_nothrow_move_constructible_v<hybrid::private_key>);
static_assert(hybrid::public_key_bytes == 1984 && hybrid::private_key_bytes == 64 && hybrid::signature_bytes == 3373);   // RFC 10073, table 6
static_assert(hybrid::label.size() == 30 && composite::detail::prefix.size() == 32);
// The prefix as RFC 10073 section 2.2 prints it
static_assert(composite::detail::prefix == hex<32>("436f6d706f73697465416c676f726974686d5369676e61747572657332303235"));
// 1.3.6.1.5.5.7.6.48
static_assert(hybrid::oid == std::array<std::uint8_t, 10>{0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30});

TEST(CryptoCompositeMlDsa65Ed25519, Rfc10073AppendixDMessageRepresentative)
{
    // The RFC's two worked examples are for id-MLDSA65-ECDSA-P256-SHA512: the same construction with its label
    const auto label = snicholls::crypto::detail::literal_bytes("COMPSIG-MLDSA65-ECDSA-P256-SHA512");
    const bytes message = hex_bytes("00010203040506070809");
    const auto digest = snicholls::crypto::detail::sha512::hash(message);
    EXPECT_EQ(to_hex(digest), "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d85"
                              "4c342f903533");
    const auto plain = composite::detail::build_representative(label, {}, digest);
    EXPECT_EQ(to_hex(plain.view()),
              "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
              "000f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533");
    const bytes context = hex_bytes("0813061205162623");
    const auto with_context = composite::detail::build_representative(label, context, digest);
    EXPECT_EQ(to_hex(with_context.view()),
              "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
              "0808130612051626230f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d85"
              "4c342f903533");

    // This algorithm's own: the prefix, its label, the length, the context, SHA-512 of the message
    const auto mine = hybrid::message_representative(message, context).unwrap();
    EXPECT_EQ(to_hex(mine.view()), "436f6d706f73697465416c676f726974686d5369676e61747572657332303235" +
                                       to_hex(snicholls::crypto::test::bytes_of("COMPSIG-MLDSA65-Ed25519-SHA512")) + "080813061205162623" +
                                       to_hex(digest));
    EXPECT_EQ(mine.size, 32u + 30u + 1u + 8u + 64u);
    EXPECT_EQ(to_hex(hybrid::message_representative_of_digest(digest, context).unwrap().view()), to_hex(mine.view()));
    const bytes longest(255, 0x61);
    EXPECT_EQ(hybrid::message_representative(message, longest).unwrap().size, 382u);
    EXPECT_EQ(hybrid::message_representative(message, bytes(256, 0x61)).unwrap_err(), errc::invalid_length);
}

TEST(CryptoCompositeMlDsa65Ed25519, Rfc10073AppendixETestVector)
{
    const auto& v = rfc().vectors;
    const auto& r = v.of("id-MLDSA65-Ed25519-SHA512");
    ASSERT_EQ(to_hex(v.message), to_hex(snicholls::crypto::test::bytes_of("The quick brown fox jumps over the lazy dog.")));

    // The public key of the private key
    EXPECT_EQ(to_hex(rfc().pub.bytes), r[1]);
    EXPECT_EQ(to_hex(rfc().key.bytes().reveal()), r[2]);

    // Both published signatures verify under the published public key, each with its own context only
    const auto pub = hybrid::public_key::from_bytes(hex_bytes(r[1])).unwrap();
    const auto s = hybrid::signature::from_bytes(hex_bytes(r[3])).unwrap();
    const auto s_with_context = hybrid::signature::from_bytes(hex_bytes(r[4])).unwrap();
    EXPECT_TRUE(hybrid::verify(pub, v.message, {}, s).is_ok());
    EXPECT_TRUE(hybrid::verify(pub, v.message, v.context, s_with_context).is_ok());
    EXPECT_EQ(hybrid::verify(pub, v.message, v.context, s).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(hybrid::verify(pub, v.message, {}, s_with_context).unwrap_err(), errc::invalid_signature);

    // The private key signs: ML-DSA's half is hedged in the RFC, so it differs and verifies; Ed25519's half is
    // deterministic, so it is the RFC's byte for byte, which pins M'
    snicholls::test_random_source random{10073};
    for (const auto* context : {&v.context, static_cast<const bytes*>(nullptr)}) {
        const bytes ctx = context ? *context : bytes{};
        const auto& published = context ? s_with_context : s;
        const auto mine = rfc().key.sign(v.message, ctx, random).unwrap();
        EXPECT_TRUE(hybrid::verify(pub, v.message, ctx, mine).is_ok());
        EXPECT_EQ(to_hex(std::span(mine.bytes).last(64)), to_hex(std::span(published.bytes).last(64)));
        EXPECT_NE(to_hex(std::span(mine.bytes).first(3309)), to_hex(std::span(published.bytes).first(3309)));
    }

    // The components on their own: the ML-DSA half is ML-DSA-65.Sign(M', ctx = label), the Ed25519 half Ed25519.Sign(M')
    const auto m_prime = hybrid::message_representative(v.message, v.context).unwrap();
    const auto lattice = mldsa::signature<mldsa::ml_dsa_65>::from_bytes(std::span(s_with_context.bytes).first(3309)).unwrap();
    ed25519::signature curve;
    for (std::size_t i = 0; i < 64; ++i)
        curve.bytes[i] = s_with_context.bytes[3309 + i];
    EXPECT_TRUE(mldsa::verify(pub.mldsa_part(), m_prime.view(), hybrid::label, lattice).is_ok());
    EXPECT_FALSE(mldsa::verify(pub.mldsa_part(), m_prime.view(), {}, lattice).is_ok());   // not without the label as context
    EXPECT_TRUE(ed25519::verify(pub.ed25519_part(), m_prime.view(), curve).is_ok());
    EXPECT_FALSE(ed25519::verify(pub.ed25519_part(), v.message, curve).is_ok());           // nor over M itself
    EXPECT_EQ(to_hex(pub.mldsa_part().bytes), r[1].substr(0, 2 * 1952));
    EXPECT_EQ(to_hex(pub.ed25519_part().bytes), r[1].substr(2 * 1952));
}

TEST(CryptoCompositeMlDsa65Ed25519, Rfc10073AppendixEMlDsaOnItsOwn)
{
    // The appendix's vectors for ML-DSA alone: the public key of each seed, and both signatures (pure ML-DSA)
    const auto& v = rfc().vectors;
    const auto run = [&](const char* algorithm, auto tag) {
        using P = typename decltype(tag)::type;
        const auto& r = v.of(algorithm);
        const auto key = mldsa::private_key<P>::from_seed(hex<32>(r[2]));
        EXPECT_EQ(to_hex(key.public_key().bytes), r[1]) << algorithm;
        const auto pub = mldsa::public_key<P>::from_bytes(hex_bytes(r[1])).unwrap();
        const auto s = mldsa::signature<P>::from_bytes(hex_bytes(r[3])).unwrap();
        const auto s_with_context = mldsa::signature<P>::from_bytes(hex_bytes(r[4])).unwrap();
        EXPECT_TRUE(mldsa::verify(pub, v.message, {}, s).is_ok()) << algorithm;
        EXPECT_TRUE(mldsa::verify(pub, v.message, v.context, s_with_context).is_ok()) << algorithm;
        EXPECT_FALSE(mldsa::verify(pub, v.message, v.context, s).is_ok()) << algorithm;
    };
    run("id-ML-DSA-44", std::type_identity<mldsa::ml_dsa_44>{});
    run("id-ML-DSA-65", std::type_identity<mldsa::ml_dsa_65>{});
    run("id-ML-DSA-87", std::type_identity<mldsa::ml_dsa_87>{});
}

TEST(CryptoCompositeMlDsa65Ed25519, BothComponentsMustVerify)
{
    const auto& key = rfc().key;
    const auto& pub = rfc().pub;
    const bytes message = {'b', 'o', 't', 'h'};
    const bytes context = {'c'};
    const auto sig = key.sign_deterministic(message, context).unwrap();
    ASSERT_TRUE(hybrid::verify(pub, message, context, sig).is_ok());
    const auto refused = [&](const hybrid::public_key& k, const hybrid::signature& s) {
        const auto r = hybrid::verify(k, message, context, s);
        return !r.is_ok() && r.unwrap_err() == errc::invalid_signature;
    };

    // A valid ML-DSA half with a broken Ed25519 half, and the reverse: the same refusal, the same error
    auto bad = sig;
    bad.bytes[3309 + 5] ^= 1;   // Ed25519's R
    EXPECT_TRUE(refused(pub, bad));
    bad = sig;
    bad.bytes[3309 + 40] ^= 1;   // Ed25519's S
    EXPECT_TRUE(refused(pub, bad));
    bad = sig;
    bad.bytes[10] ^= 1;   // ML-DSA's c-tilde
    EXPECT_TRUE(refused(pub, bad));
    bad = sig;
    bad.bytes[3308] ^= 1;   // ML-DSA's hint
    EXPECT_TRUE(refused(pub, bad));
    for (std::size_t i = 0; i < sig.bytes.size(); i += 97) {
        bad = sig;
        bad.bytes[i] ^= 0x20;
        EXPECT_TRUE(refused(pub, bad)) << i;
    }

    // A signature whose halves are each valid, but for different keys or messages
    const auto other_key = hybrid::private_key::from_seeds(hex<32>("0100000000000000000000000000000000000000000000000000000000000000"),
                                                           hex<32>("0200000000000000000000000000000000000000000000000000000000000000"));
    const auto other = other_key.sign_deterministic(message, context).unwrap();
    auto mixed = sig;
    for (std::size_t i = 0; i < 64; ++i)
        mixed.bytes[3309 + i] = other.bytes[3309 + i];   // our ML-DSA half, their Ed25519 half
    EXPECT_TRUE(refused(pub, mixed));
    EXPECT_TRUE(refused(other_key.public_key(), mixed));
    // The keys mixed to match: the ML-DSA key of one and the Ed25519 key of the other accept it, as the scheme defines
    auto mixed_key = pub;
    for (std::size_t i = 0; i < 32; ++i)
        mixed_key.bytes[1952 + i] = other_key.public_key().bytes[1952 + i];
    EXPECT_TRUE(hybrid::verify(mixed_key, message, context, mixed).is_ok());
    EXPECT_TRUE(refused(mixed_key, sig));

    // An Ed25519 half signed over the message instead of M' (a component used outside the composite)
    const auto stray = ed25519::key_pair::from_seed(std::span(key.bytes().reveal()).subspan<32, 32>()).sign(message);
    auto stripped = sig;
    for (std::size_t i = 0; i < 64; ++i)
        stripped.bytes[3309 + i] = stray.bytes[i];
    EXPECT_TRUE(refused(pub, stripped));
    // An ML-DSA half made without the label as its context
    const auto m_prime = hybrid::message_representative(message, context).unwrap();
    const auto unlabelled = mldsa::sign_deterministic(mldsa::private_key<mldsa::ml_dsa_65>::from_seed(std::span(key.bytes().reveal()).first<32>()),
                                                      m_prime.view(), {}).unwrap();
    auto relabelled = sig;
    for (std::size_t i = 0; i < 3309; ++i)
        relabelled.bytes[i] = unlabelled.bytes[i];
    EXPECT_TRUE(refused(pub, relabelled));

    // An Ed25519 public key that does not decode (y = p), an altered one, an altered ML-DSA key
    auto undecodable = pub;
    const auto y_is_p = hex<32>("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    for (std::size_t i = 0; i < 32; ++i)
        undecodable.bytes[1952 + i] = y_is_p[i];
    EXPECT_TRUE(refused(undecodable, sig));
    auto altered = pub;
    altered.bytes[1952] ^= 1;
    EXPECT_TRUE(refused(altered, sig));
    altered = pub;
    altered.bytes[100] ^= 1;
    EXPECT_TRUE(refused(altered, sig));

    // Another message, another context
    EXPECT_FALSE(hybrid::verify(pub, bytes{'b', 'o', 't', 'i'}, context, sig).is_ok());
    EXPECT_FALSE(hybrid::verify(pub, message, {}, sig).is_ok());
    // Ed25519's S + L: refused by the component, so by the composite
    auto malleable = sig;
    const auto order = hex<32>("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    unsigned carry = 0;
    for (std::size_t i = 0; i < 32; ++i) {
        const unsigned sum = malleable.bytes[3309 + 32 + i] + order[i] + carry;
        malleable.bytes[3309 + 32 + i] = static_cast<std::uint8_t>(sum);
        carry = sum >> 8;
    }
    EXPECT_TRUE(refused(pub, malleable));
}

TEST(CryptoCompositeMlDsa65Ed25519, HedgedDeterministicAndFromADigest)
{
    const auto& key = rfc().key;
    const auto& pub = rfc().pub;
    const bytes message = {1, 2, 3, 4};
    const bytes context = {9, 9};
    const auto fixed = key.sign_deterministic(message, context).unwrap();
    EXPECT_EQ(key.sign_deterministic(message, context).unwrap(), fixed);
    EXPECT_EQ(key.sign(message, context, std::array<std::uint8_t, 32>{}).unwrap(), fixed);

    snicholls::test_random_source random{5}, again{5};
    const auto hedged = key.sign(message, context, random).unwrap();
    const auto second = key.sign(message, context, random).unwrap();
    EXPECT_NE(hedged, fixed);
    EXPECT_NE(hedged, second);
    EXPECT_TRUE(hybrid::verify(pub, message, context, hedged).is_ok());
    EXPECT_TRUE(hybrid::verify(pub, message, context, second).is_ok());
    std::array<std::byte, 32> drawn{};
    ASSERT_EQ(again.fill(drawn.data(), drawn.size()), std::errc{});
    std::array<std::uint8_t, 32> rnd{};
    for (std::size_t i = 0; i < 32; ++i)
        rnd[i] = std::to_integer<std::uint8_t>(drawn[i]);
    EXPECT_EQ(key.sign(message, context, rnd).unwrap(), hedged);   // the 32 bytes drawn are ML-DSA's rnd, and nothing else is drawn

    // The pre-hash made elsewhere (RFC 10073, section 10.5)
    const auto digest = snicholls::crypto::detail::sha512::hash(message);
    EXPECT_EQ(key.sign_digest(digest, context, std::array<std::uint8_t, 32>{}).unwrap(), fixed);
    EXPECT_TRUE(hybrid::verify_digest(pub, digest, context, hedged).is_ok());
    auto other_digest = digest;
    other_digest[0] ^= 1;
    EXPECT_EQ(hybrid::verify_digest(pub, other_digest, context, hedged).unwrap_err(), errc::invalid_signature);

    // The context: 255 bytes at most, for the signer and the verifier
    const bytes longest(255, 0x41), too_long(256, 0x41);
    const auto with_longest = key.sign_deterministic(message, longest).unwrap();
    EXPECT_TRUE(hybrid::verify(pub, message, longest, with_longest).is_ok());
    EXPECT_FALSE(hybrid::verify(pub, message, bytes(254, 0x41), with_longest).is_ok());
    EXPECT_EQ(key.sign_deterministic(message, too_long).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(key.sign(message, too_long, rnd).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(key.sign(message, too_long, random).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(key.sign_digest(digest, too_long, rnd).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(hybrid::verify(pub, message, too_long, fixed).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(hybrid::verify_digest(pub, digest, too_long, fixed).unwrap_err(), errc::invalid_length);

    snicholls::unavailable_random_source none;
    EXPECT_EQ(key.sign(message, context, none).unwrap_err(), errc::random_failed);
    EXPECT_EQ(hybrid::private_key::generate(none).unwrap_err(), errc::random_failed);
}

TEST(CryptoCompositeMlDsa65Ed25519, KeysToAndFromBytes)
{
    snicholls::test_random_source random{77}, again{77};
    auto key = hybrid::private_key::generate(random).unwrap();
    std::array<std::byte, 64> drawn{};
    ASSERT_EQ(again.fill(drawn.data(), drawn.size()), std::errc{});
    std::array<std::uint8_t, 64> seeds{};
    for (std::size_t i = 0; i < 64; ++i)
        seeds[i] = std::to_integer<std::uint8_t>(drawn[i]);
    EXPECT_EQ(to_hex(key.bytes().reveal()), to_hex(seeds));   // the ML-DSA seed first, then the Ed25519 seed

    const auto pub = key.public_key();
    const std::span<const std::uint8_t, 64> view(seeds);
    EXPECT_EQ(pub.mldsa_part(), mldsa::private_key<mldsa::ml_dsa_65>::from_seed(view.first<32>()).public_key());
    EXPECT_EQ(pub.ed25519_part(), ed25519::public_key_from_seed(view.subspan<32, 32>()));
    EXPECT_EQ(hybrid::private_key::from_seeds(view.first<32>(), view.subspan<32, 32>()).public_key(), pub);
    EXPECT_EQ(hybrid::private_key::from_bytes(seeds).unwrap().public_key(), pub);
    EXPECT_NE(hybrid::private_key::generate(random).unwrap().public_key(), pub);

    const auto copy = key.clone();
    EXPECT_EQ(copy.public_key(), pub);
    EXPECT_TRUE(copy.bytes() == key.bytes());
    const auto moved = std::move(key);
    EXPECT_EQ(moved.public_key(), pub);

    EXPECT_EQ(hybrid::private_key::from_bytes(std::span(seeds).first(63)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(hybrid::private_key::from_bytes(bytes(65)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(hybrid::public_key::from_bytes(bytes(1983)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(hybrid::public_key::from_bytes(bytes(1985)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(hybrid::public_key::from_bytes(pub.bytes).unwrap(), pub);
    EXPECT_EQ(hybrid::signature::from_bytes(bytes(3372)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(hybrid::signature::from_bytes(bytes(3374)).unwrap_err(), errc::invalid_length);
    // An ML-DSA-65 signature alone, or with the Ed25519 half cut short, is no composite signature
    EXPECT_EQ(hybrid::signature::from_bytes(bytes(3309)).unwrap_err(), errc::invalid_length);
}
