//
//  ml_dsa_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

#include <snicholls/crypto/mldsa/ml_dsa.hpp>
#include <snicholls/crypto/test/fixtures.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace mldsa = snicholls::crypto::mldsa;
using snicholls::crypto::errc;
using snicholls::crypto::secret_bytes;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::read_fixture;
using snicholls::crypto::test::to_hex;

namespace {

using bytes = std::vector<std::uint8_t>;
using mldsa::ml_dsa_44;
using mldsa::ml_dsa_65;
using mldsa::ml_dsa_87;

// The committed fixtures are a stated subset (tests/fixtures/README.md). A build with this macro, and with
// SNICHOLLS_CRYPTO_FIXTURE_DIR pointing at the output of scripts/generate_mldsa_fixtures.py --all, runs every
// vector of the source files and so does not hold the counts below
#if defined(SNICHOLLS_CRYPTO_MLDSA_ALL_VECTORS)
constexpr bool all_vectors = true;
#else
constexpr bool all_vectors = false;
#endif

void expect_count(std::size_t have, std::size_t committed, const char* what)
{
    if (!all_vectors) {
        EXPECT_EQ(have, committed) << what;
    }
    std::printf("%s: %zu\n", what, have);
}

std::string sha256_hex(std::span<const std::uint8_t> data) { return to_hex(snicholls::crypto::detail::sha256::hash(data)); }

std::array<std::uint8_t, 32> array32(const bytes& b)
{
    std::array<std::uint8_t, 32> a{};
    for (std::size_t i = 0; i < 32 && i < b.size(); ++i)
        a[i] = b[i];
    return a;
}

// A parameter set by ACVP's name or Wycheproof's number, handed to a generic lambda as a type
template <class F>
void with_set(const std::string& name, F&& f)
{
    if (name == "ML-DSA-44" || name == "44")
        f(std::type_identity<ml_dsa_44>{});
    else if (name == "ML-DSA-65" || name == "65")
        f(std::type_identity<ml_dsa_65>{});
    else if (name == "ML-DSA-87" || name == "87")
        f(std::type_identity<ml_dsa_87>{});
    else
        ADD_FAILURE() << "unknown parameter set " << name;
}

std::optional<mldsa::pre_hash> pre_hash_of(const std::string& name)
{
    static const std::map<std::string, mldsa::pre_hash> names{
        {"SHA2-224", mldsa::pre_hash::sha224},         {"SHA2-256", mldsa::pre_hash::sha256},
        {"SHA2-384", mldsa::pre_hash::sha384},         {"SHA2-512", mldsa::pre_hash::sha512},
        {"SHA2-512/224", mldsa::pre_hash::sha512_224}, {"SHA2-512/256", mldsa::pre_hash::sha512_256},
        {"SHA3-224", mldsa::pre_hash::sha3_224},       {"SHA3-256", mldsa::pre_hash::sha3_256},
        {"SHA3-384", mldsa::pre_hash::sha3_384},       {"SHA3-512", mldsa::pre_hash::sha3_512},
        {"SHAKE-128", mldsa::pre_hash::shake128},      {"SHAKE-256", mldsa::pre_hash::shake256}};
    const auto it = names.find(name);
    return it == names.end() ? std::nullopt : std::optional(it->second);
}

// SHA-256 of the deterministic ML-DSA-44 signature of "Hello world" under the baseline seed, empty context
// (Wycheproof mldsa_44_sign_seed_test.json, tcId 1)
constexpr std::string_view baseline_44_signature_sha256 = "8cd6fc03daa72e87210a4e721523e84c14f27733789075e65736744d4787fdd5";

// Published test keys: Wycheproof's baseline seed for the three sets (mldsa_*_sign_seed_test.json, tcId 1)
constexpr auto baseline_seed = hex<32>("2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a");

template <class P>
const mldsa::key_pair<P>& baseline()
{
    static const mldsa::key_pair<P> pair = mldsa::keygen_internal<P>(baseline_seed);
    return pair;
}

mldsa::mu_bytes mu_from(const bytes& b)
{
    mldsa::mu_bytes mu{};
    for (std::size_t i = 0; i < mu.size() && i < b.size(); ++i)
        mu[i] = b[i];
    return mu;
}

} // namespace

// --- at compile time ---

static_assert(!std::is_copy_constructible_v<mldsa::private_key<ml_dsa_65>>);
static_assert(std::is_nothrow_move_constructible_v<mldsa::private_key<ml_dsa_65>>);
#if !(defined(_MSC_VER) && !defined(__clang__))   // MSVC is given the empty key's constructor (ml_dsa.hpp says why)
static_assert(!std::is_default_constructible_v<mldsa::private_key<ml_dsa_65>>);
#endif
static_assert(ml_dsa_44::public_key_bytes == 1312 && ml_dsa_44::private_key_bytes == 2560 && ml_dsa_44::signature_bytes == 2420);
static_assert(ml_dsa_65::public_key_bytes == 1952 && ml_dsa_65::private_key_bytes == 4032 && ml_dsa_65::signature_bytes == 3309);
static_assert(ml_dsa_87::public_key_bytes == 2592 && ml_dsa_87::private_key_bytes == 4896 && ml_dsa_87::signature_bytes == 4627);
static_assert(mldsa::digest_bytes(mldsa::pre_hash::shake128) == 32 && mldsa::digest_bytes(mldsa::pre_hash::shake256) == 64);
static_assert(mldsa::digest_bytes(static_cast<mldsa::pre_hash>(0)) == 0 && mldsa::digest_bytes(static_cast<mldsa::pre_hash>(13)) == 0);

// The transform of X is the roots themselves, and a product by 1 comes back unchanged
static_assert([] {
    mldsa::detail::poly a{}, one{};
    for (std::size_t i = 0; i < a.size(); ++i)
        a[i] = static_cast<std::uint32_t>((i * 7919u + 13u) % mldsa::detail::q);
    one[0] = 1;
    auto a_hat = a;
    mldsa::detail::ntt(a_hat);
    mldsa::detail::ntt(one);
    for (std::size_t i = 0; i < a.size(); ++i)
        a_hat[i] = mldsa::detail::mul(a_hat[i], one[i]);
    mldsa::detail::inverse_ntt_of_product(a_hat);
    return a_hat == a;
}());

// ML-DSA-44 by the compiler: NIST ACVP keyGen tcId 1 (the public and private keys by their SHA-256), then
// Wycheproof's baseline (mldsa_44_sign_seed_test.json tcId 1): the key, the deterministic signature of
// "Hello world" by its SHA-256, and its verification
constexpr bool compile_time_key_generation()
{
    const auto pair = mldsa::keygen_internal<ml_dsa_44>(hex<32>("0b12fa1c4d28bc2ee27d7973ae400991b26c7d97497b4f4eef66d2d945bdd22b"));
    return snicholls::crypto::detail::sha256::hash(pair.public_key.bytes) ==
               hex<32>("a7c7d2055af14cf83f371b775bdc826a1f4c06ff753a141a9e99d15ddf27086b") &&
           snicholls::crypto::detail::sha256::hash(pair.private_key.bytes().reveal()) ==
               hex<32>("502286ec7f96bab99160a05371903f64c4d01eff35a2f45fb35c261c7560a029");
}
static_assert(compile_time_key_generation());

constexpr bool compile_time_signature()
{
    const auto key = mldsa::private_key<ml_dsa_44>::from_seed(baseline_seed);
    constexpr std::array<std::uint8_t, 11> message{'H', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};
    const auto sig = mldsa::sign_deterministic(key, message, {});
    if (!sig || !mldsa::verify(key.public_key(), message, {}, *sig))
        return false;
    auto other = *sig;
    other.bytes[40] ^= 1;
    return !mldsa::verify(key.public_key(), message, {}, other) &&
           snicholls::crypto::detail::sha256::hash(sig->bytes) == hex<32>(baseline_44_signature_sha256);
}
// About twenty seconds of Clang and thirty-five of GCC for the one signature, so the compiler is asked only when
// told to; the function runs in every build, in TheBaselineSignatureIsMadeAndVerified below
#if defined(SNICHOLLS_CRYPTO_TEST_SLOW_CONSTEXPR)
static_assert(compile_time_signature());
#endif

// --- NIST ACVP ---

TEST(CryptoMlDsaAcvp, KeyGenAllSeventyFive)
{
    const auto rows = read_fixture("mldsa/acvp_keygen.txt");
    ASSERT_EQ(rows.size(), 75u);
    int per_set[3] = {0, 0, 0};
    for (const auto& r : rows) {
        with_set(r[1], [&](auto tag) {
            using P = typename decltype(tag)::type;
            const auto pair = mldsa::keygen_internal<P>(hex<32>(r[2]));
            EXPECT_EQ(sha256_hex(pair.public_key.bytes), r[3]) << "tcId " << r[0];
            EXPECT_EQ(sha256_hex(pair.private_key.bytes().reveal()), r[4]) << "tcId " << r[0];
            EXPECT_EQ(pair.private_key.public_key(), pair.public_key);
            EXPECT_EQ(to_hex(pair.seed.reveal()), r[2]);
            ++per_set[P::k == 4 ? 0 : P::k == 6 ? 1 : 2];
        });
    }
    EXPECT_EQ(per_set[0], 25);
    EXPECT_EQ(per_set[1], 25);
    EXPECT_EQ(per_set[2], 25);
}

TEST(CryptoMlDsaAcvp, SigGenEveryInterfaceDeterministicAndHedged)
{
    const auto rows = read_fixture("mldsa/acvp_siggen.txt");
    expect_count(rows.size(), 30, "ACVP sigGen tests");
    std::map<std::string, int> kinds;
    for (const auto& r : rows) {
        with_set(r[1], [&](auto tag) {
            using P = typename decltype(tag)::type;
            const std::string& interface = r[2];
            const std::string& prehash = r[3];
            const auto rnd = array32(hex_bytes(r[4]));   // zeros when the test is deterministic
            const auto key = mldsa::private_key<P>::from_bytes(hex_bytes(r[5]));
            ASSERT_TRUE(key.is_ok()) << "tcId " << r[0];
            EXPECT_EQ(sha256_hex(key->public_key().bytes), r[8]) << "tcId " << r[0];
            const bytes input = hex_bytes(r[6]), context = hex_bytes(r[7]);
            mldsa::signature<P> sig;
            bool verified = false;
            if (interface == "mu") {
                const auto mu = mu_from(input);
                sig = mldsa::sign_mu(*key, mu, rnd);
                verified = mldsa::verify_mu(key->public_key(), mu, sig).is_ok();
            } else if (interface == "internal") {
                sig = mldsa::sign_internal(*key, input, rnd);
                verified = mldsa::verify_internal(key->public_key(), input, sig).is_ok();
            } else if (prehash == "pure") {
                sig = mldsa::sign(*key, input, context, rnd).unwrap();
                verified = mldsa::verify(key->public_key(), input, context, sig).is_ok();
                if (r[4].empty()) {
                    EXPECT_EQ(mldsa::sign_deterministic(*key, input, context).unwrap(), sig);
                }
            } else {
                const auto function = pre_hash_of(prehash);
                ASSERT_TRUE(function.has_value()) << prehash;
                sig = mldsa::hash_sign(*key, *function, input, context, rnd).unwrap();
                verified = mldsa::hash_verify(key->public_key(), *function, input, context, sig).is_ok();
                if (r[4].empty()) {
                    EXPECT_EQ(mldsa::hash_sign_deterministic(*key, *function, input, context).unwrap(), sig);
                }
                EXPECT_FALSE(mldsa::verify(key->public_key(), input, context, sig).is_ok());   // not a pure signature
                ++kinds["hash " + prehash];
            }
            EXPECT_EQ(sha256_hex(sig.bytes), r[9]) << "tcId " << r[0];
            EXPECT_TRUE(verified) << "tcId " << r[0];
            ++kinds[interface + (r[4].empty() ? " deterministic" : " hedged")];
        });
    }
    for (const char* kind : {"mu deterministic", "mu hedged", "internal deterministic", "internal hedged", "external deterministic",
                             "external hedged"}) {
        EXPECT_GE(kinds[kind], 3) << kind;
    }
    for (const char* function : {"SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-512/224", "SHA2-512/256", "SHA3-224", "SHA3-256",
                                 "SHA3-384", "SHA3-512", "SHAKE-128", "SHAKE-256"}) {
        EXPECT_GE(kinds[std::string("hash ") + function], 1) << function;
    }
}

TEST(CryptoMlDsaAcvp, SigVerAcceptsTheValidAndRefusesEachModification)
{
    const auto rows = read_fixture("mldsa/acvp_sigver.txt");
    expect_count(rows.size(), 24, "ACVP sigVer tests");
    std::map<std::string, int> reasons;
    for (const auto& r : rows) {
        with_set(r[1], [&](auto tag) {
            using P = typename decltype(tag)::type;
            const std::string& interface = r[2];
            const std::string& prehash = r[3];
            const auto key = mldsa::public_key<P>::from_bytes(hex_bytes(r[4]));
            const auto sig = mldsa::signature<P>::from_bytes(hex_bytes(r[7]));
            ASSERT_TRUE(key.is_ok() && sig.is_ok()) << "tcId " << r[0];
            const bytes input = hex_bytes(r[5]), context = hex_bytes(r[6]);
            bool verified = false;
            if (interface == "mu") {
                verified = mldsa::verify_mu(*key, mu_from(input), *sig).is_ok();
            } else if (interface == "internal") {
                verified = mldsa::verify_internal(*key, input, *sig).is_ok();
            } else if (prehash == "pure") {
                verified = mldsa::verify(*key, input, context, *sig).is_ok();
            } else {
                const auto function = pre_hash_of(prehash);
                ASSERT_TRUE(function.has_value()) << prehash;
                verified = mldsa::hash_verify(*key, *function, input, context, *sig).is_ok();
            }
            EXPECT_EQ(verified, r[8] == "valid") << "tcId " << r[0] << ": " << r[8];
            ++reasons[r[8]];
        });
    }
    for (const char* reason : {"valid", "message", "z", "hint", "commitment"}) {
        EXPECT_GE(reasons[reason], 3) << reason;
    }
}

// --- Wycheproof ---

namespace {

struct tally {
    int valid = 0, invalid = 0;
};

// One signing test, with the key already made (or refused): tcId result msg ctx mu rnd sha256(sig) flags
template <class P>
void run_sign_test(const std::optional<mldsa::private_key<P>>& key, const std::vector<std::string>& r, tally& counted)
{
    const std::string where = "tcId " + r[0];
    const bool valid = r[1] == "valid";
    ++(valid ? counted.valid : counted.invalid);
    if (!key) {
        EXPECT_FALSE(valid) << where;   // the key was refused: IncorrectPrivateKeyLength, InvalidPrivateKey
        return;
    }
    const bool hedged = r[5] != "none";
    const auto rnd = array32(hedged ? hex_bytes(r[5]) : bytes{});
    if (r[2] == "none") {   // an "Internal" test: mu alone
        ASSERT_TRUE(valid) << where;
        const auto mu = mu_from(hex_bytes(r[4]));
        const auto sig = mldsa::sign_mu(*key, mu, rnd);
        EXPECT_EQ(sha256_hex(sig.bytes), r[6]) << where;
        EXPECT_TRUE(mldsa::verify_mu(key->public_key(), mu, sig).is_ok()) << where;
        return;
    }
    const bytes message = hex_bytes(r[2]), context = r[3] == "none" ? bytes{} : hex_bytes(r[3]);
    const auto sig = hedged ? mldsa::sign(*key, message, context, rnd) : mldsa::sign_deterministic(*key, message, context);
    if (!valid) {
        EXPECT_EQ(sig.is_ok() ? errc{} : sig.unwrap_err(), errc::invalid_length) << where;   // InvalidContext
        EXPECT_FALSE(mldsa::message_representative(key->public_key(), message, context).is_ok()) << where;
        return;
    }
    ASSERT_TRUE(sig.is_ok()) << where;
    EXPECT_EQ(sha256_hex(sig->bytes), r[6]) << where;
    EXPECT_TRUE(mldsa::verify(key->public_key(), message, context, *sig).is_ok()) << where;
    if (r[4] != "none") {   // the same signature through the external-mu interface
        const auto mu = mldsa::message_representative(key->public_key(), message, context);
        ASSERT_TRUE(mu.is_ok()) << where;
        EXPECT_EQ(to_hex(*mu), r[4]) << where;
        EXPECT_EQ(mldsa::sign_mu(*key, *mu, rnd), *sig) << where;
    }
}

template <class P>
void wycheproof_sign_seed(const char* set, std::size_t committed)
{
    const auto rows = read_fixture(std::string("mldsa/wycheproof_") + set + "_sign_seed.txt");
    std::optional<mldsa::private_key<P>> key;
    tally counted;
    for (const auto& r : rows) {
        if (r[0] == "key") {   // key - seed sha256(public_key)
            key.reset();
            const bytes seed = hex_bytes(r[2]);
            if (seed.size() == 32) {   // a seed of any other length cannot be passed as one: refused by type
                key.emplace(mldsa::private_key<P>::from_seed(array32(seed)));
                EXPECT_EQ(sha256_hex(key->public_key().bytes), r[3]);
            }
            continue;
        }
        run_sign_test<P>(key, r, counted);
    }
    expect_count(static_cast<std::size_t>(counted.valid + counted.invalid), committed, "Wycheproof sign_seed tests");
    EXPECT_GE(counted.invalid, 4);
}

template <class P>
void wycheproof_sign_noseed(const char* set, std::size_t committed)
{
    const auto rows = read_fixture(std::string("mldsa/wycheproof_") + set + "_sign_noseed.txt");
    std::optional<mldsa::private_key<P>> key;
    tally counted;
    int refused_keys = 0;
    for (const auto& r : rows) {
        if (r[0] == "key") {   // key - seed private_key sha256(private_key) sha256(public_key)
            key.reset();
            bytes encoded;
            if (r[2] != "none") {   // the expanded key of a seed, checked by its SHA-256 and read back
                const auto expanded = mldsa::private_key<P>::from_seed(hex<32>(r[2]));
                encoded.assign(expanded.bytes().reveal().begin(), expanded.bytes().reveal().end());
            } else {
                encoded = hex_bytes(r[3]);
            }
            EXPECT_EQ(sha256_hex(encoded), r[4]);
            auto read = mldsa::private_key<P>::from_bytes(encoded);
            if (read.is_ok()) {
                EXPECT_EQ(sha256_hex(read->public_key().bytes), r[5]);
                key.emplace(std::move(*read));
            } else {
                EXPECT_EQ(read.unwrap_err(), encoded.size() == P::private_key_bytes ? errc::invalid_private_key : errc::invalid_length);
                ++refused_keys;
            }
            continue;
        }
        run_sign_test<P>(key, r, counted);
    }
    expect_count(static_cast<std::size_t>(counted.valid + counted.invalid), committed, "Wycheproof sign_noseed tests");
    EXPECT_EQ(refused_keys, 4);   // two of the wrong length, s1 out of range, s2 out of range
}

// A signature of the verify fixtures: hex, or "@<tcId>:<offset>=<hex>,..." on an earlier test's signature
bytes signature_bytes(const std::string& text, const std::map<std::string, bytes>& earlier)
{
    if (text.empty() || text[0] != '@')
        return hex_bytes(text);
    const std::size_t colon = text.find(':');
    bytes out = earlier.at(text.substr(1, colon - 1));
    for (std::size_t at = colon + 1; at < text.size();) {
        const std::size_t equals = text.find('=', at);
        std::size_t comma = text.find(',', equals);
        if (comma == std::string::npos)
            comma = text.size();
        const std::size_t offset = std::stoul(text.substr(at, equals - at));
        const bytes patch = hex_bytes(text.substr(equals + 1, comma - equals - 1));
        for (std::size_t i = 0; i < patch.size(); ++i)
            out.at(offset + i) = patch[i];
        at = comma + 1;
    }
    return out;
}

template <class P>
void wycheproof_verify(const char* set, std::size_t committed)
{
    const auto rows = read_fixture(std::string("mldsa/wycheproof_") + set + "_verify.txt");
    std::optional<mldsa::public_key<P>> key;
    std::map<std::string, bytes> earlier;
    std::map<std::string, int> flags;
    tally counted;
    for (const auto& r : rows) {
        if (r[0] == "key") {   // key - public_key
            key.reset();
            const auto read = mldsa::public_key<P>::from_bytes(hex_bytes(r[2]));
            if (read.is_ok()) {
                key.emplace(*read);
            } else {
                EXPECT_EQ(read.unwrap_err(), errc::invalid_length);
            }
            continue;
        }
        // tcId result msg ctx sig flags
        const std::string where = "tcId " + r[0] + " (" + r[5] + ")";
        const bool valid = r[1] == "valid";
        ++(valid ? counted.valid : counted.invalid);
        ++flags[r[5]];
        const bytes encoded = signature_bytes(r[4], earlier);
        if (r[4].empty() || r[4][0] != '@')
            earlier[r[0]] = encoded;
        const auto sig = mldsa::signature<P>::from_bytes(encoded);
        bool verified = false;
        if (key && sig.is_ok()) {
            const bytes message = hex_bytes(r[2]), context = r[3] == "none" ? bytes{} : hex_bytes(r[3]);
            const auto result = mldsa::verify(*key, message, context, *sig);
            verified = result.is_ok();
            if (context.size() > 255) {
                EXPECT_EQ(result.is_ok() ? errc{} : result.unwrap_err(), errc::invalid_length) << where;
            }
        }
        EXPECT_EQ(verified, valid) << where;
    }
    expect_count(static_cast<std::size_t>(counted.valid + counted.invalid), committed, "Wycheproof verify tests");
    for (const char* flag : {"InvalidHintsEncoding", "InfinityNormViolation", "IncorrectSignatureLength", "IncorrectPublicKeyLength",
                             "InvalidContext", "ModifiedSignature", "InvalidSignature,BoundaryCondition,ZeroPublicKey"}) {
        EXPECT_GE(flags[flag], 1) << flag;
    }
    EXPECT_GE(counted.valid, 4);
    std::printf("wycheproof mldsa %s verify: %d valid accepted, %d invalid refused\n", set, counted.valid, counted.invalid);
}

} // namespace

TEST(CryptoMlDsaWycheproof, SignFromASeed44) { wycheproof_sign_seed<ml_dsa_44>("44", 86); }
TEST(CryptoMlDsaWycheproof, SignFromASeed65) { wycheproof_sign_seed<ml_dsa_65>("65", 105); }
TEST(CryptoMlDsaWycheproof, SignFromASeed87) { wycheproof_sign_seed<ml_dsa_87>("87", 96); }
TEST(CryptoMlDsaWycheproof, SignFromAnExpandedKey44) { wycheproof_sign_noseed<ml_dsa_44>("44", 73); }
TEST(CryptoMlDsaWycheproof, SignFromAnExpandedKey65) { wycheproof_sign_noseed<ml_dsa_65>("65", 78); }
TEST(CryptoMlDsaWycheproof, SignFromAnExpandedKey87) { wycheproof_sign_noseed<ml_dsa_87>("87", 69); }
TEST(CryptoMlDsaWycheproof, Verify44) { wycheproof_verify<ml_dsa_44>("44", 74); }
TEST(CryptoMlDsaWycheproof, Verify65) { wycheproof_verify<ml_dsa_65>("65", 91); }
TEST(CryptoMlDsaWycheproof, Verify87) { wycheproof_verify<ml_dsa_87>("87", 113); }

TEST(CryptoMlDsaCompileTime, TheBaselineSignatureIsMadeAndVerified)
{
    // compile_time_signature() at run time, and the digest it holds against the fixture's
    const auto rows = read_fixture("mldsa/wycheproof_44_sign_seed.txt");
    ASSERT_EQ(rows[1][0], "1");
    EXPECT_EQ(rows[1][6], baseline_44_signature_sha256);
    EXPECT_TRUE(compile_time_signature());
}

// --- the arithmetic, against its definitions ---

TEST(CryptoMlDsaArithmetic, RoundingAgreesWithItsDefinitionForEveryResidue)
{
    using namespace mldsa::detail;
    const auto centred = [](std::uint32_t r, std::uint32_t modulus) {   // r mod+- modulus, as FIPS 204 defines it
        const std::int64_t m = r % modulus;
        return m > static_cast<std::int64_t>(modulus / 2) ? m - modulus : m;
    };
    const auto residue = [](std::int64_t x) { return static_cast<std::uint32_t>((x % q + q) % q); };
    std::uint64_t wrong = 0;
    for (std::uint32_t r = 0; r < q; ++r) {
        const auto p = power2round(r);
        const std::int64_t r0 = centred(r, 1u << d);
        wrong += p.low != residue(r0) || p.high != (r - r0) >> d;
        for (const std::uint32_t gamma2 : {(q - 1) / 88, (q - 1) / 32}) {
            std::int64_t low = centred(r, 2 * gamma2);
            std::uint32_t high = 0;
            if (r - low == q - 1)
                low -= 1;
            else
                high = static_cast<std::uint32_t>((r - low) / (2 * gamma2));
            const auto got = gamma2 == (q - 1) / 88 ? decompose<(q - 1) / 88>(r) : decompose<(q - 1) / 32>(r);
            wrong += got.high != high || got.low != residue(low);
            const std::uint32_t m = (q - 1) / (2 * gamma2);
            const std::uint32_t hinted = low > 0 ? (high + 1) % m : (high + m - 1) % m;
            wrong += (gamma2 == (q - 1) / 88 ? use_hint<(q - 1) / 88>(1, r) : use_hint<(q - 1) / 32>(1, r)) != hinted;
            wrong += (gamma2 == (q - 1) / 88 ? use_hint<(q - 1) / 88>(0, r) : use_hint<(q - 1) / 32>(0, r)) != high;
        }
        wrong += magnitude(r) != (r <= (q - 1) / 2 ? r : q - r);
        wrong += reduce_once(r) != r || reduce_once(r + q) != r;
    }
    EXPECT_EQ(wrong, 0u);
}

TEST(CryptoMlDsaArithmetic, MontgomeryProductsAndBoundsAgreeWithPlainArithmetic)
{
    using namespace mldsa::detail;
    const std::uint64_t r_inverse = pow_mod(r_mod_q, q - 2);
    std::uint64_t x = 0x243f6a8885a308d3ULL;
    for (int i = 0; i < 200000; ++i) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        const std::uint32_t a = static_cast<std::uint32_t>((x >> 33) % q), b = static_cast<std::uint32_t>((x >> 11) % q);
        ASSERT_EQ(mul(a, b), std::uint64_t{a} * b % q * r_inverse % q);
        ASSERT_EQ(add(a, b), (a + b) % q);
        ASSERT_EQ(sub(a, b), (a + q - b) % q);
    }
    for (const std::uint32_t edge : {0u, 1u, q - 1}) {
        EXPECT_EQ(mul(edge, q - 1), std::uint64_t{edge} * (q - 1) % q * r_inverse % q);
    }
    EXPECT_EQ(exceeds(100, 100), 1u);
    EXPECT_EQ(exceeds(99, 100), 0u);
    EXPECT_EQ(exceeds(q - 100, 100), 1u);
    EXPECT_EQ(exceeds(q - 99, 100), 0u);
    EXPECT_EQ(exceeds(0, 1), 0u);
}

TEST(CryptoMlDsaArithmetic, TheTransformMultipliesPolynomialsModuloXToThe256PlusOne)
{
    using namespace mldsa::detail;
    poly a{}, b{}, expected{};
    std::uint64_t x = 99;
    for (std::size_t i = 0; i < n; ++i) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        a[i] = static_cast<std::uint32_t>((x >> 33) % q);
        b[i] = static_cast<std::uint32_t>((x >> 13) % q);
    }
    for (std::size_t i = 0; i < n; ++i)
        for (std::size_t j = 0; j < n; ++j) {
            const std::uint32_t term = static_cast<std::uint32_t>(std::uint64_t{a[i]} * b[j] % q);
            const std::size_t at = (i + j) % n;
            expected[at] = i + j < n ? add(expected[at], term) : sub(expected[at], term);
        }
    ntt(a);
    ntt(b);
    for (std::size_t i = 0; i < n; ++i)
        a[i] = mul(a[i], b[i]);
    inverse_ntt_of_product(a);
    EXPECT_EQ(a, expected);
}

TEST(CryptoMlDsaArithmetic, PackingRoundTripsAtEveryWidthTheSchemeUses)
{
    using namespace mldsa::detail;
    for (const unsigned bits : {3u, 4u, 6u, 10u, 13u, 18u, 20u}) {
        poly p{}, back{};
        for (std::size_t i = 0; i < n; ++i)
            p[i] = static_cast<std::uint32_t>((i * 2654435761u) & ((1u << bits) - 1));
        p[0] = (1u << bits) - 1;
        p[1] = 0;
        std::vector<std::uint8_t> packed(32 * bits);
        pack(p, bits, packed);
        unpack(packed, bits, back);
        EXPECT_EQ(back, p) << bits;
    }
    // A centred polynomial: eta - c at three bits, and the range check of an imported key
    poly s{}, back{};
    for (std::size_t i = 0; i < n; ++i)
        s[i] = sub(2, static_cast<std::uint32_t>(i % 5));   // 2, 1, 0, -1, -2
    std::array<std::uint8_t, 96> packed{};
    pack_centred(s, 2, 3, packed);
    EXPECT_EQ(unpack_centred(packed, 2, 3, 4, back), 0u);
    EXPECT_EQ(back, s);
    packed[0] = static_cast<std::uint8_t>(packed[0] | 0x07);   // the first coefficient becomes 7: out of range
    EXPECT_EQ(unpack_centred(packed, 2, 3, 4, back), 1u);
}

// --- edge cases ---

namespace {

template <class P>
void context_limits()
{
    const auto& pair = baseline<P>();
    const bytes message = {1, 2, 3};
    const bytes longest(255, 0x41), too_long(256, 0x41);
    const auto sig = mldsa::sign_deterministic(pair.private_key, message, longest);
    ASSERT_TRUE(sig.is_ok());
    EXPECT_TRUE(mldsa::verify(pair.public_key, message, longest, *sig).is_ok());
    EXPECT_EQ(mldsa::verify(pair.public_key, message, {}, *sig).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(mldsa::verify(pair.public_key, message, bytes(254, 0x41), *sig).unwrap_err(), errc::invalid_signature);

    const std::array<std::uint8_t, 32> rnd{};
    snicholls::test_random_source random{1};
    EXPECT_EQ(mldsa::sign_deterministic(pair.private_key, message, too_long).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(mldsa::sign(pair.private_key, message, too_long, rnd).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(mldsa::sign(pair.private_key, message, too_long, random).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(mldsa::verify(pair.public_key, message, too_long, *sig).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(mldsa::hash_sign_deterministic(pair.private_key, mldsa::pre_hash::sha512, message, too_long).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(mldsa::hash_sign(pair.private_key, mldsa::pre_hash::sha512, message, too_long, rnd).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(mldsa::hash_sign(pair.private_key, mldsa::pre_hash::sha512, message, too_long, random).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(mldsa::hash_verify(pair.public_key, mldsa::pre_hash::sha512, message, too_long, *sig).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(mldsa::message_representative(pair.public_key, message, too_long).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(mldsa::hash_message_representative(pair.public_key, mldsa::pre_hash::sha512, message, too_long).unwrap_err(),
              errc::invalid_length);
}

// Where the hint starts in a signature
template <class P>
constexpr std::size_t hint_offset = P::signature_bytes - P::omega - P::k;

template <class P>
void malformed_signatures()
{
    const auto& pair = baseline<P>();
    const bytes message = {'m', 's', 'g'};
    const auto sig = mldsa::sign_deterministic(pair.private_key, message, {}).unwrap();
    const auto refused = [&](const mldsa::signature<P>& s) {
        const auto r = mldsa::verify(pair.public_key, message, {}, s);
        return !r.is_ok() && r.unwrap_err() == errc::invalid_signature;
    };
    ASSERT_TRUE(mldsa::verify(pair.public_key, message, {}, sig).is_ok());

    // Any one bit, anywhere: c-tilde, each polynomial of z, the hint positions, the hint ends
    for (std::size_t i = 0; i < sig.bytes.size(); i += 61) {
        auto bad = sig;
        bad.bytes[i] ^= 0x10;
        EXPECT_TRUE(refused(bad)) << i;
    }
    for (std::size_t i = sig.bytes.size() - P::omega - P::k; i < sig.bytes.size(); ++i) {
        for (const std::uint8_t flip : {std::uint8_t{0x01}, std::uint8_t{0x80}}) {
            auto bad = sig;
            bad.bytes[i] ^= flip;
            EXPECT_TRUE(refused(bad)) << i;
        }
    }

    // z at the bound: the first coefficient's bits all zero is z = gamma1, beyond gamma1 - beta
    {
        auto bad = sig;
        bad.bytes[P::challenge_bytes] = 0;
        bad.bytes[P::challenge_bytes + 1] = 0;
        bad.bytes[P::challenge_bytes + 2] = static_cast<std::uint8_t>(bad.bytes[P::challenge_bytes + 2] & (P::gamma1_bits == 17 ? 0xfc : 0xf0));
        EXPECT_TRUE(refused(bad));
    }

    // The hint, rewritten by hand. ends[i] is where polynomial i's positions stop
    const std::size_t h = hint_offset<P>;
    const auto ends = [&](const mldsa::signature<P>& s, std::size_t i) -> std::size_t { return s.bytes[h + P::omega + i]; };
    const std::size_t total = ends(sig, P::k - 1);
    ASSERT_GE(total, 2u);
    ASSERT_LT(total, P::omega);
    std::size_t poly = 0;   // a polynomial with at least two hints
    while (poly < P::k && ends(sig, poly) - (poly == 0 ? 0 : ends(sig, poly - 1)) < 2)
        ++poly;
    ASSERT_LT(poly, P::k);
    const std::size_t first = poly == 0 ? 0 : ends(sig, poly - 1);
    {
        auto bad = sig;   // two positions out of order
        std::swap(bad.bytes[h + first], bad.bytes[h + first + 1]);
        EXPECT_TRUE(refused(bad));
    }
    {
        auto bad = sig;   // a position repeated
        bad.bytes[h + first + 1] = bad.bytes[h + first];
        EXPECT_TRUE(refused(bad));
    }
    {
        auto bad = sig;   // a non-zero byte after the last position
        bad.bytes[h + total] = 1;
        EXPECT_TRUE(refused(bad));
        bad = sig;
        bad.bytes[h + P::omega - 1] = 0xff;
        EXPECT_TRUE(refused(bad));
    }
    {
        auto bad = sig;   // an end beyond omega
        bad.bytes[h + P::omega + P::k - 1] = static_cast<std::uint8_t>(P::omega + 1);
        EXPECT_TRUE(refused(bad));
        bad.bytes[h + P::omega + P::k - 1] = 0xff;
        EXPECT_TRUE(refused(bad));
    }
    {
        auto bad = sig;   // ends that go backwards
        bad.bytes[h + P::omega] = static_cast<std::uint8_t>(total);
        bad.bytes[h + P::omega + 1] = 0;
        EXPECT_TRUE(refused(bad));
    }
    {
        auto bad = sig;   // every hint dropped: well formed, and wrong
        for (std::size_t i = h; i < bad.bytes.size(); ++i)
            bad.bytes[i] = 0;
        EXPECT_TRUE(refused(bad));
    }
    {
        mldsa::signature<P> zero;   // all zeros: z = gamma1 everywhere
        EXPECT_TRUE(refused(zero));
    }

    // The right signature under another key, message, or scheme
    const auto other = mldsa::keygen_internal<P>(hex<32>("0100000000000000000000000000000000000000000000000000000000000000"));
    EXPECT_TRUE(!mldsa::verify(other.public_key, message, {}, sig).is_ok());
    EXPECT_TRUE(!mldsa::verify(pair.public_key, bytes{'m', 's', 'h'}, {}, sig).is_ok());
    EXPECT_TRUE(!mldsa::hash_verify(pair.public_key, mldsa::pre_hash::sha512, message, {}, sig).is_ok());
    EXPECT_TRUE(!mldsa::verify_internal(pair.public_key, message, sig).is_ok());
    auto altered = pair.public_key;
    altered.bytes[40] ^= 1;   // t1
    EXPECT_TRUE(!mldsa::verify(altered, message, {}, sig).is_ok());
    altered = pair.public_key;
    altered.bytes[0] ^= 1;   // rho
    EXPECT_TRUE(!mldsa::verify(altered, message, {}, sig).is_ok());
}

template <class P>
void imported_private_keys()
{
    const auto& pair = baseline<P>();
    const auto good = pair.private_key.bytes().reveal();
    const bytes encoded(good.begin(), good.end());
    const auto read = mldsa::private_key<P>::from_bytes(encoded);
    ASSERT_TRUE(read.is_ok());
    EXPECT_EQ(read->public_key(), pair.public_key);
    EXPECT_TRUE(read->bytes() == pair.private_key.bytes());

    const auto refused = [&](const bytes& b) {
        const auto r = mldsa::private_key<P>::from_bytes(b);
        return r.is_ok() ? errc{} : r.unwrap_err();
    };
    EXPECT_EQ(refused(bytes(encoded.begin(), encoded.end() - 1)), errc::invalid_length);
    bytes longer = encoded;
    longer.push_back(0);
    EXPECT_EQ(refused(longer), errc::invalid_length);
    EXPECT_EQ(refused({}), errc::invalid_length);

    const std::size_t s_bytes = 32 * (P::eta == 2 ? 3 : 4);
    const std::size_t s1 = 128, s2 = s1 + P::l * s_bytes, t0 = s2 + P::k * s_bytes;
    {
        bytes bad = encoded;   // the first coefficient of s1 beyond eta: 7 of [0, 4], or 15 of [0, 8]
        bad[s1] = static_cast<std::uint8_t>(bad[s1] | (P::eta == 2 ? 0x07 : 0x0f));
        EXPECT_EQ(refused(bad), errc::invalid_private_key);
    }
    {
        bytes bad = encoded;   // the last coefficient of s2 beyond eta
        bad[t0 - 1] = static_cast<std::uint8_t>(bad[t0 - 1] | (P::eta == 2 ? 0xe0 : 0xf0));
        EXPECT_EQ(refused(bad), errc::invalid_private_key);
    }
    for (const std::size_t at : {std::size_t{0}, std::size_t{64}, std::size_t{127}, s1 + 5, s2 + 5, t0, encoded.size() - 1}) {
        bytes bad = encoded;   // rho, tr, an in-range change of s1 or s2, t0: each no longer the key of its own parts
        bad[at] ^= 0x01;
        const auto verdict = refused(bad);
        EXPECT_EQ(verdict, errc::invalid_private_key) << at;
    }
    {
        // K is the one part nothing else depends on: another K is another valid key with the same public key,
        // whose deterministic signatures differ and verify
        bytes changed = encoded;
        changed[32] ^= 0x01;
        const auto key = mldsa::private_key<P>::from_bytes(changed);
        ASSERT_TRUE(key.is_ok());
        EXPECT_EQ(key->public_key(), pair.public_key);
        const bytes message = {9};
        const auto a = mldsa::sign_deterministic(pair.private_key, message, {}).unwrap();
        const auto b = mldsa::sign_deterministic(*key, message, {}).unwrap();
        EXPECT_NE(a, b);
        EXPECT_TRUE(mldsa::verify(pair.public_key, message, {}, b).is_ok());
    }
    EXPECT_EQ(mldsa::public_key<P>::from_bytes(bytes(P::public_key_bytes - 1)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(mldsa::public_key<P>::from_bytes(bytes(P::public_key_bytes + 1)).unwrap_err(), errc::invalid_length);
    EXPECT_TRUE(mldsa::public_key<P>::from_bytes(bytes(P::public_key_bytes, 0xff)).is_ok());   // every t1 is in range
    EXPECT_EQ(mldsa::signature<P>::from_bytes(bytes(P::signature_bytes - 1)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(mldsa::signature<P>::from_bytes(bytes(P::signature_bytes + 1)).unwrap_err(), errc::invalid_length);
}

// A source that fails after a number of bytes
struct failing_after {
    std::size_t left;
    std::errc fill(std::byte* data, std::size_t size) noexcept
    {
        if (size > left)
            return std::errc::io_error;
        left -= size;
        for (std::size_t i = 0; i < size; ++i)
            data[i] = std::byte{0x5a};
        return std::errc{};
    }
};

template <class P>
void hedged_and_deterministic()
{
    const auto& pair = baseline<P>();
    const bytes message = {'h', 'e', 'd', 'g', 'e'};
    const bytes context = {'c', 't', 'x'};
    const auto deterministic = mldsa::sign_deterministic(pair.private_key, message, context).unwrap();
    EXPECT_EQ(mldsa::sign_deterministic(pair.private_key, message, context).unwrap(), deterministic);
    EXPECT_EQ(mldsa::sign(pair.private_key, message, context, std::array<std::uint8_t, 32>{}).unwrap(), deterministic);

    snicholls::test_random_source random{2026}, again{2026};
    const auto hedged = mldsa::sign(pair.private_key, message, context, random).unwrap();
    const auto second = mldsa::sign(pair.private_key, message, context, random).unwrap();
    EXPECT_NE(hedged, deterministic);
    EXPECT_NE(hedged, second);
    EXPECT_TRUE(mldsa::verify(pair.public_key, message, context, hedged).is_ok());
    EXPECT_TRUE(mldsa::verify(pair.public_key, message, context, second).is_ok());
    // The source gave rnd, and nothing else was drawn: the same 32 bytes by hand give the same signature
    std::array<std::byte, 32> drawn{};
    ASSERT_EQ(again.fill(drawn.data(), drawn.size()), std::errc{});
    std::array<std::uint8_t, 32> rnd{};
    for (std::size_t i = 0; i < 32; ++i)
        rnd[i] = std::to_integer<std::uint8_t>(drawn[i]);
    EXPECT_EQ(mldsa::sign(pair.private_key, message, context, rnd).unwrap(), hedged);

    // HashML-DSA: hedged, deterministic, from a digest, and apart from pure ML-DSA
    const auto function = mldsa::pre_hash::sha512;
    const auto hashed = mldsa::hash_sign(pair.private_key, function, message, context, random).unwrap();
    EXPECT_TRUE(mldsa::hash_verify(pair.public_key, function, message, context, hashed).is_ok());
    EXPECT_FALSE(mldsa::verify(pair.public_key, message, context, hashed).is_ok());
    EXPECT_FALSE(mldsa::hash_verify(pair.public_key, mldsa::pre_hash::sha3_512, message, context, hashed).is_ok());
    const auto digest = snicholls::crypto::detail::sha512::hash(message);
    const auto mu = mldsa::prehashed_message_representative(pair.public_key, function, digest, context);
    ASSERT_TRUE(mu.is_ok());
    EXPECT_EQ(*mu, mldsa::hash_message_representative(pair.public_key, function, message, context).unwrap());
    EXPECT_TRUE(mldsa::verify_mu(pair.public_key, *mu, hashed).is_ok());
    EXPECT_EQ(mldsa::sign_mu(pair.private_key, *mu, std::array<std::uint8_t, 32>{}),
              mldsa::hash_sign_deterministic(pair.private_key, function, message, context).unwrap());
    const auto by_mu = mldsa::sign_mu(pair.private_key, *mu, random);
    ASSERT_TRUE(by_mu.is_ok());
    EXPECT_TRUE(mldsa::hash_verify(pair.public_key, function, message, context, *by_mu).is_ok());
    // A digest of the wrong length for its function, and a function that is none
    EXPECT_EQ(mldsa::prehashed_message_representative(pair.public_key, mldsa::pre_hash::sha256, digest, context).unwrap_err(),
              errc::invalid_length);
    EXPECT_EQ(mldsa::prehashed_message_representative(pair.public_key, function, std::span(digest).first(63), context).unwrap_err(),
              errc::invalid_length);
    EXPECT_EQ(mldsa::prehashed_message_representative(pair.public_key, static_cast<mldsa::pre_hash>(0), {}, context).unwrap_err(),
              errc::invalid_length);
    EXPECT_EQ(mldsa::hash_message_representative(pair.public_key, static_cast<mldsa::pre_hash>(13), message, context).unwrap_err(),
              errc::invalid_length);
    EXPECT_EQ(mldsa::hash_sign_deterministic(pair.private_key, static_cast<mldsa::pre_hash>(200), message, context).unwrap_err(),
              errc::invalid_length);

    // A source that fails: nothing is made
    snicholls::unavailable_random_source none;
    EXPECT_EQ(mldsa::sign(pair.private_key, message, context, none).unwrap_err(), errc::random_failed);
    EXPECT_EQ(mldsa::hash_sign(pair.private_key, function, message, context, none).unwrap_err(), errc::random_failed);
    EXPECT_EQ(mldsa::sign_mu(pair.private_key, *mu, none).unwrap_err(), errc::random_failed);
    EXPECT_EQ(mldsa::keygen<P>(none).unwrap_err(), errc::random_failed);
    failing_after dry{31};
    EXPECT_EQ(mldsa::keygen<P>(dry).unwrap_err(), errc::random_failed);
    EXPECT_EQ(mldsa::sign(pair.private_key, message, context, dry).unwrap_err(), errc::random_failed);
}

template <class P>
void generated_keys()
{
    snicholls::test_random_source random{7}, again{7};
    auto pair = mldsa::keygen<P>(random).unwrap();
    std::array<std::byte, 32> drawn{};
    ASSERT_EQ(again.fill(drawn.data(), drawn.size()), std::errc{});
    std::array<std::uint8_t, 32> seed{};
    for (std::size_t i = 0; i < 32; ++i)
        seed[i] = std::to_integer<std::uint8_t>(drawn[i]);
    EXPECT_EQ(to_hex(pair.seed.reveal()), to_hex(seed));   // the seed is the 32 bytes drawn, and is handed back to be stored
    const auto same = mldsa::keygen_internal<P>(seed);
    EXPECT_EQ(same.public_key, pair.public_key);
    EXPECT_TRUE(same.private_key.bytes() == pair.private_key.bytes());
    EXPECT_NE(mldsa::keygen<P>(random).unwrap().public_key, pair.public_key);

    // The stored form is the seed: expanded on use, it signs as the key pair does
    const auto restored = mldsa::private_key<P>::from_seed(pair.seed.reveal());
    const bytes message = {1};
    EXPECT_EQ(mldsa::sign_deterministic(restored, message, {}).unwrap(), mldsa::sign_deterministic(pair.private_key, message, {}).unwrap());

    // A copy is made on purpose; a move leaves the source wiped
    const auto copy = pair.private_key.clone();
    EXPECT_TRUE(copy.bytes() == pair.private_key.bytes());
    EXPECT_EQ(copy.public_key(), pair.public_key);
    auto moved = std::move(pair.private_key);
    EXPECT_TRUE(moved.bytes() == copy.bytes());
    EXPECT_TRUE(pair.private_key.bytes() == secret_bytes<P::private_key_bytes>{});   // NOLINT: the moved-from key is all zeros
}

} // namespace

TEST(CryptoMlDsaContext, TwoHundredAndFiftyFiveBytesAtMost)
{
    context_limits<ml_dsa_44>();
    context_limits<ml_dsa_65>();
    context_limits<ml_dsa_87>();
}

TEST(CryptoMlDsaVerify, MalformedAndAlteredSignaturesAreRefused)
{
    malformed_signatures<ml_dsa_44>();
    malformed_signatures<ml_dsa_65>();
    malformed_signatures<ml_dsa_87>();
}

TEST(CryptoMlDsaPrivateKey, AnExpandedKeyIsCheckedWhenItIsRead)
{
    imported_private_keys<ml_dsa_44>();
    imported_private_keys<ml_dsa_65>();
    imported_private_keys<ml_dsa_87>();
}

TEST(CryptoMlDsaSign, HedgedDeterministicPreHashedAndAFailingSource)
{
    hedged_and_deterministic<ml_dsa_44>();
    hedged_and_deterministic<ml_dsa_65>();
    hedged_and_deterministic<ml_dsa_87>();
}

TEST(CryptoMlDsaKeyGen, TheSeedIsTheKeyAtRest)
{
    generated_keys<ml_dsa_44>();
    generated_keys<ml_dsa_65>();
    generated_keys<ml_dsa_87>();
}

TEST(CryptoMlDsaVerify, AKeyOfOneParameterSetIsNotAKeyOfAnother)
{
    const auto& pair = baseline<ml_dsa_65>();
    EXPECT_EQ(mldsa::public_key<ml_dsa_87>::from_bytes(pair.public_key.bytes).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(mldsa::private_key<ml_dsa_44>::from_bytes(pair.private_key.bytes().reveal()).unwrap_err(), errc::invalid_length);
    // The same seed gives unrelated keys in each set: the dimensions are hashed in with it
    const auto& other = baseline<ml_dsa_87>();
    EXPECT_NE(to_hex(std::span(pair.public_key.bytes).first(32)), to_hex(std::span(other.public_key.bytes).first(32)));
}
