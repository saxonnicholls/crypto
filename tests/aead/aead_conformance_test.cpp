//
//  aead_conformance_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  aead/aead_conformance.hpp: the four models pass the kit; implementations broken on purpose, one in each way
//  the kit looks for, are caught; check_same_aead accepts an implementation beside itself and refuses another
//  algorithm and an implementation that differs in one byte.
//
#include <snicholls/crypto/aead/aead_conformance.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aead = snicholls::crypto::aead;
using snicholls::crypto::errc;
using snicholls::err;
using snicholls::ok;
using snicholls::result;

namespace {

using key_view = std::span<const std::uint8_t, 32>;
using nonce_view = std::span<const std::uint8_t, 12>;
using tag_view = std::span<const std::uint8_t, 16>;
using bytes_view = std::span<const std::uint8_t>;
using bytes_out = std::span<std::uint8_t>;

// Broken on purpose, each in one way
struct ignores_aad : aead::chacha20_poly1305 {
    static result<aead::tag, errc> seal(key_view k, nonce_view n, bytes_view, bytes_view in, bytes_out out) noexcept
    {
        return aead::chacha20_poly1305_seal(k, n, {}, in, out);
    }
    static result<void, errc> open(key_view k, nonce_view n, bytes_view, bytes_view in, tag_view t, bytes_out out) noexcept
    {
        return aead::chacha20_poly1305_open(k, n, {}, in, t, out);
    }
};
struct checks_half_the_tag : aead::chacha20_poly1305 {
    static result<void, errc> open(key_view k, nonce_view n, bytes_view aad, bytes_view in, tag_view t, bytes_out out) noexcept
    {
        std::vector<std::uint8_t> again(in.size());
        std::vector<std::uint8_t> plain(in.size());
        // decrypt without the tag (ChaCha20 is its own inverse), then compare eight bytes of the tag only
        const auto made = aead::chacha20_poly1305_seal(k, n, aad, in, plain);
        (void)made;
        const auto real = aead::chacha20_poly1305_seal(k, n, aad, plain, again).unwrap();
        if (!std::equal(real.begin(), real.begin() + 8, t.begin())) {
            std::fill(out.begin(), out.end(), std::uint8_t{0});
            return err(errc::authentication_failed);
        }
        if (out.size() != in.size())
            return err(errc::invalid_length);
        std::copy(plain.begin(), plain.end(), out.begin());
        return ok();
    }
};
struct releases_unauthenticated : aead::chacha20_poly1305 {
    static result<void, errc> open(key_view k, nonce_view n, bytes_view aad, bytes_view in, tag_view t, bytes_out out) noexcept
    {
        auto opened = aead::chacha20_poly1305_open(k, n, aad, in, t, out);
        if (!opened.is_ok() && opened.unwrap_err() == errc::authentication_failed)
            std::fill(out.begin(), out.end(), std::uint8_t{0x55});   // not zeroed
        return opened;
    }
};
struct counts_its_calls : aead::chacha20_poly1305 {
    static result<aead::tag, errc> seal(key_view k, nonce_view n, bytes_view aad, bytes_view in, bytes_out out) noexcept
    {
        static std::uint8_t calls = 0;
        auto tag = aead::chacha20_poly1305_seal(k, n, aad, in, out);
        if (tag.is_ok())
            tag.unwrap()[0] ^= static_cast<std::uint8_t>(++calls & 1);
        return tag;
    }
};
struct writes_past_the_end : aead::chacha20_poly1305 {
    static result<aead::tag, errc> seal(key_view k, nonce_view n, bytes_view aad, bytes_view in, bytes_out out) noexcept
    {
        auto tag = aead::chacha20_poly1305_seal(k, n, aad, in, out);
        if (tag.is_ok())
            out.data()[out.size()] = 0;   // one byte beyond: the kit's buffers have room for it
        return tag;
    }
};
struct accepts_a_short_output : aead::chacha20_poly1305 {
    static result<aead::tag, errc> seal(key_view k, nonce_view n, bytes_view aad, bytes_view in, bytes_out out) noexcept
    {
        if (out.size() + 1 == in.size())
            return aead::chacha20_poly1305_seal(k, n, aad, in.first(out.size()), out);
        return aead::chacha20_poly1305_seal(k, n, aad, in, out);
    }
};
struct unnamed : aead::chacha20_poly1305 {
    static constexpr std::string_view name() noexcept { return ""; }
};
// The same algorithm with one bit of one ciphertext changed, at one length only: what a vectorised implementation
// with a wrong tail would do
struct wrong_at_one_length : aead::chacha20_poly1305 {
    static result<aead::tag, errc> seal(key_view k, nonce_view n, bytes_view aad, bytes_view in, bytes_out out) noexcept
    {
        auto tag = aead::chacha20_poly1305_seal(k, n, aad, in, out);
        if (tag.is_ok() && in.size() == 65)
            out[64] ^= 1;
        return tag;
    }
    static result<void, errc> open(key_view k, nonce_view n, bytes_view aad, bytes_view in, tag_view t, bytes_out out) noexcept
    {
        if (in.size() != 65 || out.size() != 65)
            return aead::chacha20_poly1305_open(k, n, aad, in, t, out);
        std::vector<std::uint8_t> fixed(in.begin(), in.end());
        fixed[64] ^= 1;
        return aead::chacha20_poly1305_open(k, n, aad, fixed, t, out);
    }
};

bool mentions(const std::vector<std::string>& failures, std::string_view what)
{
    return std::any_of(failures.begin(), failures.end(), [&](const std::string& f) { return f.find(what) != std::string::npos; });
}

std::string joined(const std::vector<std::string>& failures)
{
    std::string out;
    for (const auto& f : failures)
        out += f + "\n";
    return out;
}

} // namespace

static_assert(aead::aead_like<ignores_aad> && aead::aead_like<wrong_at_one_length> && aead::aead_like<unnamed>);

TEST(CryptoAeadConformance, TheFourModelsPass)
{
    EXPECT_TRUE(aead::check_aead<aead::chacha20_poly1305>().empty()) << joined(aead::check_aead<aead::chacha20_poly1305>());
    EXPECT_TRUE(aead::check_aead<aead::xchacha20_poly1305>().empty()) << joined(aead::check_aead<aead::xchacha20_poly1305>());
    EXPECT_TRUE(aead::check_aead<aead::aes128_gcm>().empty()) << joined(aead::check_aead<aead::aes128_gcm>());
    EXPECT_TRUE(aead::check_aead<aead::aes256_gcm>().empty()) << joined(aead::check_aead<aead::aes256_gcm>());
}

TEST(CryptoAeadConformance, AModelFromAnInterfaceObjectPassesToo)
{
    using model = aead::aead_from_interface<aead::aead_of<aead::aes256_gcm>, 32, 12, 16>;
    EXPECT_TRUE(aead::check_aead<model>().empty()) << joined(aead::check_aead<model>());
}

TEST(CryptoAeadConformance, AnImplementationThatIgnoresTheAssociatedDataIsCaught)
{
    const auto failures = aead::check_aead<ignores_aad>();
    EXPECT_TRUE(mentions(failures, "associated data with a byte added")) << joined(failures);
    EXPECT_TRUE(mentions(failures, "other associated data")) << joined(failures);
    EXPECT_TRUE(mentions(failures, "without its associated data")) << joined(failures);
}

TEST(CryptoAeadConformance, AnImplementationThatChecksHalfTheTagIsCaught)
{
    const auto failures = aead::check_aead<checks_half_the_tag>();
    EXPECT_TRUE(mentions(failures, "a tag with a bit changed in byte 15")) << joined(failures);
    EXPECT_FALSE(mentions(failures, "a tag with a bit changed in byte 0")) << joined(failures);
}

TEST(CryptoAeadConformance, AnImplementationThatLeavesUnauthenticatedOutputIsCaught)
{
    const auto failures = aead::check_aead<releases_unauthenticated>();
    EXPECT_TRUE(mentions(failures, "did not zero its output")) << joined(failures);
}

TEST(CryptoAeadConformance, AnImplementationWhoseSealIsNotAFunctionOfItsInputsIsCaught)
{
    EXPECT_TRUE(mentions(aead::check_aead<counts_its_calls>(), "not a function of its inputs"));
}

TEST(CryptoAeadConformance, AnImplementationThatWritesPastItsOutputIsCaught)
{
    EXPECT_TRUE(mentions(aead::check_aead<writes_past_the_end>(), "wrote outside"));
}

TEST(CryptoAeadConformance, AnImplementationThatAcceptsAShortOutputIsCaught)
{
    const auto failures = aead::check_aead<accepts_a_short_output>();
    EXPECT_TRUE(mentions(failures, "an output one byte short was not errc::invalid_length")) << joined(failures);
}

TEST(CryptoAeadConformance, AnImplementationWithoutANameIsCaught)
{
    EXPECT_TRUE(mentions(aead::check_aead<unnamed>(), "no name"));
}

TEST(CryptoAeadConformance, EveryFailureStartsWithTheAlgorithmsName)
{
    for (const auto& f : aead::check_aead<ignores_aad>())
        EXPECT_EQ(f.rfind("ChaCha20-Poly1305: ", 0), 0u) << f;
}

TEST(CryptoAeadConformance, AnImplementationIsTheSameAsItself)
{
    EXPECT_TRUE((aead::check_same_aead<aead::chacha20_poly1305, aead::chacha20_poly1305>().empty()));
    using through_interface = aead::aead_from_interface<aead::aead_of<aead::aes128_gcm>, 16, 12, 16>;
    EXPECT_TRUE((aead::check_same_aead<aead::aes128_gcm, through_interface>().empty()));
}

TEST(CryptoAeadConformance, TwoAlgorithmsAreNotTheSame)
{
    const auto sizes = aead::check_same_aead<aead::aes128_gcm, aead::aes256_gcm>();
    ASSERT_EQ(sizes.size(), 1u);
    EXPECT_EQ(sizes[0], "AES-128-GCM and AES-256-GCM: the sizes differ");
    const auto bytes = aead::check_same_aead<aead::chacha20_poly1305, aead::aes256_gcm>();
    EXPECT_TRUE(mentions(bytes, "the ciphertexts differ"));
    EXPECT_TRUE(mentions(bytes, "the tags differ"));
    EXPECT_TRUE(mentions(bytes, "does not open"));
}

TEST(CryptoAeadConformance, AnImplementationWrongAtOneLengthPassesAloneAndIsCaughtBesideTheReference)
{
    // It round-trips with itself, so the kit for one implementation cannot see it
    EXPECT_TRUE(aead::check_aead<wrong_at_one_length>().empty()) << joined(aead::check_aead<wrong_at_one_length>());
    // Beside the reference it is found, at the length where it is wrong and nowhere else
    const auto failures = aead::check_same_aead<aead::chacha20_poly1305, wrong_at_one_length>();
    ASSERT_FALSE(failures.empty());
    for (const auto& f : failures)
        EXPECT_NE(f.find("(65 bytes"), std::string::npos) << f;
    EXPECT_TRUE(mentions(failures, "the ciphertexts differ"));
}
