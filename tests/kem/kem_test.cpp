//
//  kem_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// kem_like: the library's mechanisms model it, and a type that lacks a size, a member, the right result type or
// noexcept does not. A concept is tested by the compiler.
#include <snicholls/crypto/kem/kem.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>
#include <snicholls/crypto/kem/xwing.hpp>
#include <snicholls/crypto/mlkem/ml_kem.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace {

using snicholls::result;
using snicholls::crypto::errc;
using snicholls::crypto::kem_like;
using snicholls::crypto::secret_bytes;
namespace mlkem = snicholls::crypto::mlkem;
namespace xwing = snicholls::crypto::xwing;

static_assert(kem_like<mlkem::ml_kem_512>);
static_assert(kem_like<mlkem::ml_kem_768>);
static_assert(kem_like<mlkem::ml_kem_1024>);
static_assert(kem_like<xwing::x_wing>);

static_assert(!kem_like<int>);
static_assert(!kem_like<mlkem::encapsulation_key<3>>);

// The smallest model: one byte of everything. Each broken variant below changes one thing
struct tiny_types {
    static constexpr std::size_t public_key_size = 1, secret_key_size = 1, ciphertext_size = 1, shared_secret_size = 1,
                                 key_seed_size = 1, encapsulation_seed_size = 1;
    using public_key_type = std::array<std::uint8_t, 1>;
    using secret_key_type = secret_bytes<1>;
    using ciphertext_type = std::array<std::uint8_t, 1>;
    using shared_secret_type = secret_bytes<1>;
    struct key_pair {
        public_key_type public_key{};
        secret_key_type secret_key;
    };
    struct encapsulation {
        ciphertext_type ciphertext{};
        shared_secret_type shared_secret;
    };
};

struct tiny_operations : tiny_types {
    template <snicholls::random_source_like Random>
    static result<key_pair, errc> generate_key(Random&) noexcept;
    static result<key_pair, errc> derive_key_pair(std::span<const std::uint8_t, 1>) noexcept;
    template <snicholls::random_source_like Random>
    static result<encapsulation, errc> encapsulate(const public_key_type&, Random&) noexcept;
    static result<encapsulation, errc> encapsulate_derand(const public_key_type&, std::span<const std::uint8_t, 1>) noexcept;
    static result<public_key_type, errc> parse_public_key(std::span<const std::uint8_t>) noexcept;
    static std::array<std::uint8_t, 1> public_key_bytes(const public_key_type&) noexcept;
    static result<secret_key_type, errc> parse_secret_key(std::span<const std::uint8_t>) noexcept;
    static secret_bytes<1> secret_key_bytes(const secret_key_type&) noexcept;
};

struct tiny : tiny_operations {
    static result<shared_secret_type, errc> decapsulate(const secret_key_type&, std::span<const std::uint8_t, 1>) noexcept;
};
static_assert(kem_like<tiny>);

// No decapsulate
static_assert(!kem_like<tiny_operations>);

// decapsulate that may throw
struct throwing : tiny_operations {
    static result<shared_secret_type, errc> decapsulate(const secret_key_type&, std::span<const std::uint8_t, 1>);
};
static_assert(!kem_like<throwing>);

// decapsulate that returns the secret bare, with no way to report an error
struct bare : tiny_operations {
    static shared_secret_type decapsulate(const secret_key_type&, std::span<const std::uint8_t, 1>) noexcept;
};
static_assert(!kem_like<bare>);

// A shared secret that is not a wiping secret_bytes of the stated size
struct plain_secret : tiny_operations {
    using shared_secret_type = std::array<std::uint8_t, 1>;
    static result<shared_secret_type, errc> decapsulate(const secret_key_type&, std::span<const std::uint8_t, 1>) noexcept;
};
static_assert(!kem_like<plain_secret>);

// A ciphertext size that is not the ciphertext's
struct wrong_size : tiny {
    static constexpr std::size_t ciphertext_size = 2;
};
static_assert(!kem_like<wrong_size>);

// Generic code written once for any mechanism: the sizes are constants, the round trip is the same three calls
template <kem_like K, snicholls::random_source_like Random>
bool round_trip(Random& random)
{
    auto pair = K::generate_key(random);
    if (!pair.is_ok())
        return false;
    auto sent = K::encapsulate(pair.unwrap().public_key, random);
    if (!sent.is_ok())
        return false;
    const std::array<std::uint8_t, K::ciphertext_size> on_the_wire = sent.unwrap().ciphertext;
    auto received = K::decapsulate(pair.unwrap().secret_key, on_the_wire);
    return received.is_ok() && received.unwrap() == sent.unwrap().shared_secret;
}

} // namespace

TEST(CryptoKemConcept, EveryModelRoundTripsThroughGenericCode)
{
    snicholls::test_random_source random{1};
    EXPECT_TRUE(round_trip<mlkem::ml_kem_512>(random));
    EXPECT_TRUE(round_trip<mlkem::ml_kem_768>(random));
    EXPECT_TRUE(round_trip<mlkem::ml_kem_1024>(random));
    EXPECT_TRUE(round_trip<xwing::x_wing>(random));
}

TEST(CryptoKemConcept, SizesAreTheStandards)
{
    EXPECT_EQ(mlkem::ml_kem_768::public_key_size, 1184u);
    EXPECT_EQ(mlkem::ml_kem_1024::ciphertext_size, 1568u);
    EXPECT_EQ(xwing::x_wing::public_key_size, 1216u);
    EXPECT_EQ(xwing::x_wing::secret_key_size, 32u);
    EXPECT_EQ(xwing::x_wing::ciphertext_size, 1120u);
    EXPECT_EQ(xwing::x_wing::encapsulation_seed_size, 64u);
}
