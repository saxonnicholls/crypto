//
//  kem_conformance_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// check_kem: the library's mechanisms pass, and a mechanism broken on purpose in each way the kit looks for is
// caught, with the failure it should report. The broken mechanisms wrap ML-KEM-512 and change one thing each.
#include <snicholls/crypto/kem/kem_conformance.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>
#include <snicholls/crypto/kem/xwing.hpp>
#include <snicholls/crypto/mlkem/ml_kem.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <system_error>
#include <vector>

namespace {

using snicholls::crypto::check_kem;
using snicholls::crypto::errc;
using snicholls::crypto::kem_like;
namespace mlkem = snicholls::crypto::mlkem;
namespace xwing = snicholls::crypto::xwing;
using good = mlkem::ml_kem_512;

bool reports(const std::vector<std::string>& failures, const std::string& text)
{
    return std::any_of(failures.begin(), failures.end(), [&](const std::string& f) { return f.find(text) != std::string::npos; });
}

template <kem_like K>
std::vector<std::string> run()
{
    snicholls::test_random_source random{77};
    return check_kem<K>(random);
}

// Decapsulation ignores the ciphertext's last byte: a changed ciphertext gives the sender's secret
struct ignores_last_byte : good {
    static snicholls::result<shared_secret_type, errc> decapsulate(const secret_key_type& key,
                                                                   std::span<const std::uint8_t, ciphertext_size> c) noexcept
    {
        ciphertext_type repaired{};
        for (std::size_t i = 0; i < ciphertext_size; ++i)
            repaired[i] = c[i];
        repaired[ciphertext_size - 1] = static_cast<std::uint8_t>(repaired[ciphertext_size - 1] & 0xfe);
        return good::decapsulate(key, repaired);
    }
    template <snicholls::random_source_like Random>
    static snicholls::result<encapsulation, errc> encapsulate(const public_key_type& key, Random& random) noexcept
    {
        // only ciphertexts whose last bit is clear, so the honest round trip still works
        for (;;) {
            auto made = good::encapsulate(key, random);
            if (!made.is_ok() || (made.unwrap().ciphertext[ciphertext_size - 1] & 1) == 0)
                return made;
        }
    }
};
static_assert(kem_like<ignores_last_byte>);

// Encapsulation that ignores its random source
struct fixed_encapsulation : good {
    template <snicholls::random_source_like Random>
    static snicholls::result<encapsulation, errc> encapsulate(const public_key_type& key, Random&) noexcept
    {
        const std::array<std::uint8_t, 32> m{1};
        return good::encapsulate_derand(key, m);
    }
};

// Decapsulation that returns a constant
struct wrong_secret : good {
    static snicholls::result<shared_secret_type, errc> decapsulate(const secret_key_type&,
                                                                   std::span<const std::uint8_t, ciphertext_size>) noexcept
    {
        return snicholls::ok(shared_secret_type(std::array<std::uint8_t, 32>{9}));
    }
};

// derive_key_pair that ignores its seed
struct fixed_key : good {
    static snicholls::result<key_pair, errc> derive_key_pair(std::span<const std::uint8_t, key_seed_size>) noexcept
    {
        const std::array<std::uint8_t, 64> seed{5};
        return good::derive_key_pair(seed);
    }
    template <snicholls::random_source_like Random>
    static snicholls::result<key_pair, errc> generate_key(Random&) noexcept
    {
        const std::array<std::uint8_t, 64> seed{5};
        return good::derive_key_pair(seed);
    }
};

// parse_public_key that accepts a key one byte too long
struct lenient_parse : good {
    static snicholls::result<public_key_type, errc> parse_public_key(std::span<const std::uint8_t> bytes) noexcept
    {
        return good::parse_public_key(bytes.first(bytes.size() < public_key_size ? bytes.size() : public_key_size));
    }
};

// generate_key that reports the wrong error when the random source fails
struct wrong_error : good {
    template <snicholls::random_source_like Random>
    static snicholls::result<key_pair, errc> generate_key(Random& random) noexcept
    {
        auto pair = good::generate_key(random);
        if (!pair.is_ok())
            return snicholls::err(errc::invalid_length);
        return pair;
    }
};

} // namespace

TEST(CryptoKemConformance, TheLibrarysMechanismsConform)
{
    EXPECT_TRUE(run<mlkem::ml_kem_512>().empty());
    EXPECT_TRUE(run<mlkem::ml_kem_768>().empty());
    EXPECT_TRUE(run<mlkem::ml_kem_1024>().empty());
    EXPECT_TRUE(run<xwing::x_wing>().empty());
    for (const auto& f : run<mlkem::ml_kem_768>())
        ADD_FAILURE() << f;
    for (const auto& f : run<xwing::x_wing>())
        ADD_FAILURE() << f;
}

TEST(CryptoKemConformance, AChangedCiphertextThatStillOpensIsCaught)
{
    EXPECT_TRUE(reports(run<ignores_last_byte>(), "one bit changed"));
}

TEST(CryptoKemConformance, EncapsulationThatRepeatsIsCaught)
{
    const auto failures = run<fixed_encapsulation>();
    EXPECT_TRUE(reports(failures, "same ciphertext"));
    EXPECT_TRUE(reports(failures, "same shared secret"));
    EXPECT_TRUE(reports(failures, "encapsulate did not report random_failed"));
}

TEST(CryptoKemConformance, AWrongSharedSecretIsCaught)
{
    const auto failures = run<wrong_secret>();
    EXPECT_TRUE(reports(failures, "decapsulate did not give the shared secret of encapsulate"));
    EXPECT_TRUE(reports(failures, "encapsulate_derand"));
    EXPECT_TRUE(reports(failures, "parsed keys did not round-trip"));
}

TEST(CryptoKemConformance, KeysThatIgnoreTheirSeedAreCaught)
{
    const auto failures = run<fixed_key>();
    EXPECT_TRUE(reports(failures, "key pair of another seed"));
    EXPECT_TRUE(reports(failures, "another key pair's secret key"));
    EXPECT_TRUE(reports(failures, "generate_key did not report random_failed"));
}

TEST(CryptoKemConformance, AParserThatAcceptsAWrongLengthIsCaught)
{
    EXPECT_TRUE(reports(run<lenient_parse>(), "parse_public_key accepted a key of the wrong length"));
}

TEST(CryptoKemConformance, TheWrongErrorForAFailedRandomSourceIsCaught)
{
    const auto failures = run<wrong_error>();
    EXPECT_EQ(failures.size(), 1u);
    EXPECT_TRUE(reports(failures, "generate_key did not report random_failed"));
}

TEST(CryptoKemConformance, ARandomSourceThatFailsFromTheStartIsReported)
{
    snicholls::unavailable_random_source none;
    const auto failures = check_kem<good>(none);
    ASSERT_EQ(failures.size(), 1u);
    EXPECT_NE(failures[0].find("generate_key failed"), std::string::npos);
}
