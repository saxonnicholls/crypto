//
//  kem_interface_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// kem_interface: the virtual twin gives the bytes of the concept for every mechanism, refuses every wrong length
// and writes nothing then; kem_from_interface is kem_like again and passes the conformance kit.
#include <snicholls/crypto/kem/kem_interface.hpp>

#include <snicholls/core/interfaces/random_source.hpp>
#include <snicholls/core/interfaces/random_source_reference.hpp>
#include <snicholls/crypto/kem/kem_conformance.hpp>
#include <snicholls/crypto/kem/xwing.hpp>
#include <snicholls/crypto/mlkem/ml_kem.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>
#include <vector>

namespace {

using snicholls::crypto::errc;
using snicholls::crypto::kem_adapter;
using snicholls::crypto::kem_from_interface;
using snicholls::crypto::kem_interface;
using snicholls::crypto::kem_like;
using snicholls::crypto::kem_of;
namespace mlkem = snicholls::crypto::mlkem;
namespace xwing = snicholls::crypto::xwing;

// K through its adapter and back: a kem_like type whose every call is a virtual call
template <kem_like K>
using through_interface = kem_from_interface<kem_of<K>, K::public_key_size, K::secret_key_size, K::ciphertext_size,
                                             K::shared_secret_size, K::key_seed_size, K::encapsulation_seed_size>;

static_assert(kem_like<through_interface<mlkem::ml_kem_512>>);
static_assert(kem_like<through_interface<mlkem::ml_kem_768>>);
static_assert(kem_like<through_interface<mlkem::ml_kem_1024>>);
static_assert(kem_like<through_interface<xwing::x_wing>>);
static_assert(std::is_final_v<kem_adapter<mlkem::ml_kem_768>>);
static_assert(std::has_virtual_destructor_v<kem_interface>);
static_assert(!std::is_default_constructible_v<kem_interface>);

// The sizes are the concept's, at compile time
static_assert(kem_of<mlkem::ml_kem_768>.public_key_size() == 1184 && kem_of<mlkem::ml_kem_768>.secret_key_size() == 2400 &&
              kem_of<mlkem::ml_kem_768>.ciphertext_size() == 1088 && kem_of<mlkem::ml_kem_768>.shared_secret_size() == 32 &&
              kem_of<mlkem::ml_kem_768>.key_seed_size() == 64 && kem_of<mlkem::ml_kem_768>.encapsulation_seed_size() == 32);

// Through the interface in a constant expression: a key pair, an encapsulation and its decapsulation, and the
// bytes are the concept's
constexpr bool agrees_at_compile_time()
{
    using K = mlkem::ml_kem_512;
    const kem_interface& kem = kem_of<K>;
    std::array<std::uint8_t, K::key_seed_size> key_seed{};
    std::array<std::uint8_t, K::encapsulation_seed_size> seed{};
    key_seed[0] = 1;
    seed[0] = 2;
    std::array<std::uint8_t, K::public_key_size> public_key{};
    std::array<std::uint8_t, K::secret_key_size> secret_key{};
    std::array<std::uint8_t, K::ciphertext_size> ciphertext{};
    std::array<std::uint8_t, K::shared_secret_size> sent{}, received{};
    if (!kem.derive_key_pair(key_seed, public_key, secret_key).is_ok() ||
        !kem.encapsulate_derand(public_key, seed, ciphertext, sent).is_ok() ||
        !kem.decapsulate(secret_key, ciphertext, received).is_ok())
        return false;
    auto pair = K::derive_key_pair(key_seed);
    auto made = K::encapsulate_derand(pair.unwrap().public_key, seed);
    return sent == received && ciphertext == made.unwrap().ciphertext &&
           public_key == K::public_key_bytes(pair.unwrap().public_key);
}
static_assert(agrees_at_compile_time());

template <std::size_t N>
std::array<std::uint8_t, N> counted(std::uint8_t from)
{
    std::array<std::uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i)
        out[i] = static_cast<std::uint8_t>(from + i * 7);
    return out;
}

bool same(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b)
{
    return std::equal(a.begin(), a.end(), b.begin(), b.end());
}

bool untouched(std::span<const std::uint8_t> bytes)
{
    return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t b) { return b == 0xA5; });
}

template <class K>
class KemInterface : public ::testing::Test {};
using mechanisms = ::testing::Types<mlkem::ml_kem_512, mlkem::ml_kem_768, mlkem::ml_kem_1024, xwing::x_wing>;
TYPED_TEST_SUITE(KemInterface, mechanisms);

TYPED_TEST(KemInterface, ReportsTheSizesOfTheConcept)
{
    using K = TypeParam;
    const kem_interface& kem = kem_of<K>;
    EXPECT_EQ(kem.public_key_size(), K::public_key_size);
    EXPECT_EQ(kem.secret_key_size(), K::secret_key_size);
    EXPECT_EQ(kem.ciphertext_size(), K::ciphertext_size);
    EXPECT_EQ(kem.shared_secret_size(), K::shared_secret_size);
    EXPECT_EQ(kem.key_seed_size(), K::key_seed_size);
    EXPECT_EQ(kem.encapsulation_seed_size(), K::encapsulation_seed_size);
}

TYPED_TEST(KemInterface, GivesTheBytesOfTheConceptFromTheSameSeeds)
{
    using K = TypeParam;
    const kem_interface& kem = kem_of<K>;
    const auto key_seed = counted<K::key_seed_size>(1);
    const auto seed = counted<K::encapsulation_seed_size>(99);

    auto expected_pair = K::derive_key_pair(key_seed);
    ASSERT_TRUE(expected_pair.is_ok());
    auto expected = K::encapsulate_derand(expected_pair.unwrap().public_key, seed);
    ASSERT_TRUE(expected.is_ok());

    std::vector<std::uint8_t> public_key(kem.public_key_size()), secret_key(kem.secret_key_size());
    std::vector<std::uint8_t> ciphertext(kem.ciphertext_size()), sent(kem.shared_secret_size()), received(kem.shared_secret_size());
    ASSERT_TRUE(kem.derive_key_pair(key_seed, public_key, secret_key).is_ok());
    EXPECT_TRUE(same(public_key, K::public_key_bytes(expected_pair.unwrap().public_key)));
    EXPECT_TRUE(same(secret_key, K::secret_key_bytes(expected_pair.unwrap().secret_key).reveal()));

    ASSERT_TRUE(kem.encapsulate_derand(public_key, seed, ciphertext, sent).is_ok());
    EXPECT_TRUE(same(ciphertext, expected.unwrap().ciphertext));
    EXPECT_TRUE(same(sent, expected.unwrap().shared_secret.reveal()));

    ASSERT_TRUE(kem.decapsulate(secret_key, ciphertext, received).is_ok());
    EXPECT_EQ(received, sent);
    EXPECT_TRUE(kem.check_public_key(public_key).is_ok());
    EXPECT_TRUE(kem.check_secret_key(secret_key).is_ok());
}

TYPED_TEST(KemInterface, AgreesAKeyFromARandomSource)
{
    using K = TypeParam;
    const kem_interface& kem = kem_of<K>;
    snicholls::test_random_source test_source{11};
    snicholls::random_source_adapter<snicholls::test_random_source&> random(test_source);

    std::vector<std::uint8_t> public_key(kem.public_key_size()), secret_key(kem.secret_key_size());
    std::vector<std::uint8_t> ciphertext(kem.ciphertext_size()), sent(kem.shared_secret_size()), received(kem.shared_secret_size());
    std::vector<std::uint8_t> again(kem.ciphertext_size()), sent_again(kem.shared_secret_size());
    ASSERT_TRUE(kem.generate_key(random, public_key, secret_key).is_ok());
    ASSERT_TRUE(kem.encapsulate(public_key, random, ciphertext, sent).is_ok());
    ASSERT_TRUE(kem.encapsulate(public_key, random, again, sent_again).is_ok());
    ASSERT_TRUE(kem.decapsulate(secret_key, ciphertext, received).is_ok());
    EXPECT_EQ(received, sent);
    EXPECT_NE(ciphertext, again);
    EXPECT_NE(sent, sent_again);
}

TYPED_TEST(KemInterface, RefusesEveryWrongLengthAndWritesNothing)
{
    using K = TypeParam;
    const kem_interface& kem = kem_of<K>;
    const auto key_seed = counted<K::key_seed_size>(3);
    const auto seed = counted<K::encapsulation_seed_size>(5);
    std::vector<std::uint8_t> public_key(kem.public_key_size()), secret_key(kem.secret_key_size());
    std::vector<std::uint8_t> ciphertext(kem.ciphertext_size()), secret(kem.shared_secret_size());
    ASSERT_TRUE(kem.derive_key_pair(key_seed, public_key, secret_key).is_ok());
    ASSERT_TRUE(kem.encapsulate_derand(public_key, seed, ciphertext, secret).is_ok());

    snicholls::test_random_source test_source{13};
    snicholls::random_source_adapter<snicholls::test_random_source&> random(test_source);

    // One byte short and one byte long, for each argument in turn; the outputs keep their fill
    for (const int delta : {-1, 1}) {
        const auto resized = [delta](std::size_t n) { return static_cast<std::size_t>(static_cast<std::ptrdiff_t>(n) + delta); };
        const auto other = [&resized](std::span<const std::uint8_t> bytes) {
            std::vector<std::uint8_t> out(bytes.begin(), bytes.end());
            out.resize(resized(bytes.size()));
            return out;
        };
        std::vector<std::uint8_t> pk(kem.public_key_size(), 0xA5), sk(kem.secret_key_size(), 0xA5);
        std::vector<std::uint8_t> ct(kem.ciphertext_size(), 0xA5), ss(kem.shared_secret_size(), 0xA5);
        std::vector<std::uint8_t> pk_other(resized(pk.size()), 0xA5), sk_other(resized(sk.size()), 0xA5);
        std::vector<std::uint8_t> ct_other(resized(ct.size()), 0xA5), ss_other(resized(ss.size()), 0xA5);
        const auto expect_refused = [&](snicholls::result<void, errc> made, const char* what) {
            EXPECT_TRUE(!made.is_ok() && made.unwrap_err() == errc::invalid_length) << what << ", delta " << delta;
            EXPECT_TRUE(untouched(pk) && untouched(sk) && untouched(ct) && untouched(ss) && untouched(pk_other) &&
                        untouched(sk_other) && untouched(ct_other) && untouched(ss_other))
                << what << " wrote to an output, delta " << delta;
        };

        expect_refused(kem.derive_key_pair(other(key_seed), pk, sk), "derive_key_pair, seed");
        expect_refused(kem.derive_key_pair(key_seed, pk_other, sk), "derive_key_pair, public key");
        expect_refused(kem.derive_key_pair(key_seed, pk, sk_other), "derive_key_pair, secret key");
        expect_refused(kem.generate_key(random, pk_other, sk), "generate_key, public key");
        expect_refused(kem.generate_key(random, pk, sk_other), "generate_key, secret key");

        expect_refused(kem.encapsulate_derand(other(public_key), seed, ct, ss), "encapsulate_derand, public key");
        expect_refused(kem.encapsulate_derand(public_key, other(seed), ct, ss), "encapsulate_derand, seed");
        expect_refused(kem.encapsulate_derand(public_key, seed, ct_other, ss), "encapsulate_derand, ciphertext");
        expect_refused(kem.encapsulate_derand(public_key, seed, ct, ss_other), "encapsulate_derand, shared secret");
        expect_refused(kem.encapsulate(other(public_key), random, ct, ss), "encapsulate, public key");
        expect_refused(kem.encapsulate(public_key, random, ct_other, ss), "encapsulate, ciphertext");
        expect_refused(kem.encapsulate(public_key, random, ct, ss_other), "encapsulate, shared secret");

        expect_refused(kem.decapsulate(other(secret_key), ciphertext, ss), "decapsulate, secret key");
        expect_refused(kem.decapsulate(secret_key, other(ciphertext), ss), "decapsulate, ciphertext");
        expect_refused(kem.decapsulate(secret_key, ciphertext, ss_other), "decapsulate, shared secret");

        expect_refused(kem.check_public_key(other(public_key)), "check_public_key");
        expect_refused(kem.check_secret_key(other(secret_key)), "check_secret_key");
    }
}

TYPED_TEST(KemInterface, ReportsAFailedRandomSourceAndWritesNothing)
{
    using K = TypeParam;
    const kem_interface& kem = kem_of<K>;
    const auto key_seed = counted<K::key_seed_size>(17);
    std::vector<std::uint8_t> public_key(kem.public_key_size()), secret_key(kem.secret_key_size());
    ASSERT_TRUE(kem.derive_key_pair(key_seed, public_key, secret_key).is_ok());

    snicholls::unavailable_random_source none;
    snicholls::random_source_adapter<snicholls::unavailable_random_source&> random(none);
    std::vector<std::uint8_t> pk(kem.public_key_size(), 0xA5), sk(kem.secret_key_size(), 0xA5);
    std::vector<std::uint8_t> ct(kem.ciphertext_size(), 0xA5), ss(kem.shared_secret_size(), 0xA5);
    const auto no_pair = kem.generate_key(random, pk, sk);
    EXPECT_TRUE(!no_pair.is_ok() && no_pair.unwrap_err() == errc::random_failed);
    const auto no_encapsulation = kem.encapsulate(public_key, random, ct, ss);
    EXPECT_TRUE(!no_encapsulation.is_ok() && no_encapsulation.unwrap_err() == errc::random_failed);
    EXPECT_TRUE(untouched(pk) && untouched(sk) && untouched(ct) && untouched(ss));
}

TYPED_TEST(KemInterface, BackBehindTheConceptPassesTheConformanceKit)
{
    snicholls::test_random_source random{19};
    const auto failures = snicholls::crypto::check_kem<through_interface<TypeParam>>(random);
    EXPECT_TRUE(failures.empty()) << (failures.empty() ? "" : failures.front());
}

TYPED_TEST(KemInterface, BackBehindTheConceptGivesTheSameBytes)
{
    using K = TypeParam;
    using V = through_interface<K>;
    const auto key_seed = counted<K::key_seed_size>(23);
    const auto seed = counted<K::encapsulation_seed_size>(29);
    auto direct = K::derive_key_pair(key_seed);
    auto virtual_pair = V::derive_key_pair(key_seed);
    ASSERT_TRUE(direct.is_ok() && virtual_pair.is_ok());
    EXPECT_EQ(V::public_key_bytes(virtual_pair.unwrap().public_key), K::public_key_bytes(direct.unwrap().public_key));
    EXPECT_TRUE(V::secret_key_bytes(virtual_pair.unwrap().secret_key) == K::secret_key_bytes(direct.unwrap().secret_key));
    auto a = K::encapsulate_derand(direct.unwrap().public_key, seed);
    auto b = V::encapsulate_derand(virtual_pair.unwrap().public_key, seed);
    ASSERT_TRUE(a.is_ok() && b.is_ok());
    EXPECT_EQ(a.unwrap().ciphertext, b.unwrap().ciphertext);
    EXPECT_TRUE(a.unwrap().shared_secret == b.unwrap().shared_secret);
    // Each opens the other's ciphertext
    auto opened = V::decapsulate(virtual_pair.unwrap().secret_key, a.unwrap().ciphertext);
    ASSERT_TRUE(opened.is_ok());
    EXPECT_TRUE(opened.unwrap() == a.unwrap().shared_secret);
}

TEST(KemInterfaceKeys, AMlKemPublicKeyWithACoefficientAboveQIsRefusedAsTheMechanismRefusesIt)
{
    const kem_interface& kem = kem_of<mlkem::ml_kem_768>;
    const std::vector<std::uint8_t> all_ones(kem.public_key_size(), 0xFF);
    std::vector<std::uint8_t> ct(kem.ciphertext_size(), 0xA5), ss(kem.shared_secret_size(), 0xA5);
    const auto seed = counted<32>(1);
    const auto checked = kem.check_public_key(all_ones);
    EXPECT_TRUE(!checked.is_ok() && checked.unwrap_err() == errc::invalid_public_key);
    const auto made = kem.encapsulate_derand(all_ones, seed, ct, ss);
    EXPECT_TRUE(!made.is_ok() && made.unwrap_err() == errc::invalid_public_key);
    EXPECT_TRUE(untouched(ct) && untouched(ss));
    using V = through_interface<mlkem::ml_kem_768>;
    const auto parsed = V::parse_public_key(all_ones);
    EXPECT_TRUE(!parsed.is_ok() && parsed.unwrap_err() == errc::invalid_public_key);
}

TEST(KemInterfaceKeys, AMlKemSecretKeyWhoseHashDoesNotMatchIsRefused)
{
    const kem_interface& kem = kem_of<mlkem::ml_kem_768>;
    std::vector<std::uint8_t> public_key(kem.public_key_size()), secret_key(kem.secret_key_size());
    ASSERT_TRUE(kem.derive_key_pair(counted<64>(31), public_key, secret_key).is_ok());
    std::vector<std::uint8_t> ciphertext(kem.ciphertext_size()), sent(kem.shared_secret_size());
    ASSERT_TRUE(kem.encapsulate_derand(public_key, counted<32>(37), ciphertext, sent).is_ok());
    secret_key[secret_key.size() - 40] ^= 0x01;   // inside H(ek)
    std::vector<std::uint8_t> ss(kem.shared_secret_size(), 0xA5);
    const auto checked = kem.check_secret_key(secret_key);
    EXPECT_TRUE(!checked.is_ok() && checked.unwrap_err() == errc::invalid_private_key);
    const auto opened = kem.decapsulate(secret_key, ciphertext, ss);
    EXPECT_TRUE(!opened.is_ok() && opened.unwrap_err() == errc::invalid_private_key);
    EXPECT_TRUE(untouched(ss));
}

// An implementation chosen while the program runs: one object that forwards to whichever it was told to
class chosen_kem final : public kem_interface {
public:
    void choose(const kem_interface& to) noexcept { to_ = &to; }
    std::size_t public_key_size() const noexcept override { return to_->public_key_size(); }
    std::size_t secret_key_size() const noexcept override { return to_->secret_key_size(); }
    std::size_t ciphertext_size() const noexcept override { return to_->ciphertext_size(); }
    std::size_t shared_secret_size() const noexcept override { return to_->shared_secret_size(); }
    std::size_t key_seed_size() const noexcept override { return to_->key_seed_size(); }
    std::size_t encapsulation_seed_size() const noexcept override { return to_->encapsulation_seed_size(); }
    snicholls::result<void, errc> generate_key(snicholls::random_source_interface& random, std::span<std::uint8_t> public_key,
                                               std::span<std::uint8_t> secret_key) const noexcept override
    {
        return to_->generate_key(random, public_key, secret_key);
    }
    snicholls::result<void, errc> derive_key_pair(std::span<const std::uint8_t> seed, std::span<std::uint8_t> public_key,
                                                  std::span<std::uint8_t> secret_key) const noexcept override
    {
        return to_->derive_key_pair(seed, public_key, secret_key);
    }
    snicholls::result<void, errc> encapsulate(std::span<const std::uint8_t> public_key, snicholls::random_source_interface& random,
                                              std::span<std::uint8_t> ciphertext, std::span<std::uint8_t> shared_secret) const noexcept override
    {
        return to_->encapsulate(public_key, random, ciphertext, shared_secret);
    }
    snicholls::result<void, errc> encapsulate_derand(std::span<const std::uint8_t> public_key, std::span<const std::uint8_t> seed,
                                                     std::span<std::uint8_t> ciphertext,
                                                     std::span<std::uint8_t> shared_secret) const noexcept override
    {
        return to_->encapsulate_derand(public_key, seed, ciphertext, shared_secret);
    }
    snicholls::result<void, errc> decapsulate(std::span<const std::uint8_t> secret_key, std::span<const std::uint8_t> ciphertext,
                                              std::span<std::uint8_t> shared_secret) const noexcept override
    {
        return to_->decapsulate(secret_key, ciphertext, shared_secret);
    }
    snicholls::result<void, errc> check_public_key(std::span<const std::uint8_t> public_key) const noexcept override
    {
        return to_->check_public_key(public_key);
    }
    snicholls::result<void, errc> check_secret_key(std::span<const std::uint8_t> secret_key) const noexcept override
    {
        return to_->check_secret_key(secret_key);
    }

private:
    const kem_interface* to_ = &kem_of<mlkem::ml_kem_768>;
};

chosen_kem chosen;

TEST(KemFromInterface, RunsATemplateOverAnImplementationChosenAtRunTime)
{
    using K = mlkem::ml_kem_768;
    using V = kem_from_interface<chosen, K::public_key_size, K::secret_key_size, K::ciphertext_size, K::shared_secret_size,
                                 K::key_seed_size, K::encapsulation_seed_size>;
    static_assert(kem_like<V>);
    chosen.choose(kem_of<K>);
    snicholls::test_random_source random{41};
    EXPECT_TRUE(snicholls::crypto::check_kem<V>(random).empty());

    // Told to be another mechanism, the sizes are no longer the type's: every call is refused
    chosen.choose(kem_of<mlkem::ml_kem_1024>);
    const auto refused = V::derive_key_pair(counted<K::key_seed_size>(43));
    EXPECT_TRUE(!refused.is_ok() && refused.unwrap_err() == errc::invalid_length);
    chosen.choose(kem_of<K>);
}

} // namespace
