//
//  aead_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  aead/aead.hpp: the models are aead_like and reproduce the algorithms' published vectors in a constant
//  expression; the virtual interface gives the same bytes and refuses wrong lengths; aead_from_interface makes a
//  model from a run-time object.
//
#include <snicholls/crypto/aead/aead.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <string_view>
#include <vector>

namespace aead = snicholls::crypto::aead;
using snicholls::crypto::errc;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::to_hex;

namespace {

constexpr std::string_view sunscreen =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
constexpr auto key_80 = hex<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
constexpr auto nonce_rfc = hex<12>("070000004041424344454647");
constexpr auto aad_rfc = hex<12>("50515253c0c1c2c3c4c5c6c7");
constexpr auto tag_rfc = hex<16>("1ae10b594f09e26a7e902ecbd0600691");

constexpr std::array<std::uint8_t, 114> sunscreen_bytes()
{
    std::array<std::uint8_t, 114> b{};
    for (std::size_t i = 0; i < b.size(); ++i)
        b[i] = static_cast<std::uint8_t>(sunscreen[i]);
    return b;
}

// An AEAD that is not one: no name
struct nameless {
    static constexpr std::size_t key_size = 32, nonce_size = 12, tag_size = 16;
    static snicholls::result<aead::tag, errc> seal(std::span<const std::uint8_t, 32>, std::span<const std::uint8_t, 12>,
                                                   std::span<const std::uint8_t>, std::span<const std::uint8_t>,
                                                   std::span<std::uint8_t>) noexcept;
    static snicholls::result<void, errc> open(std::span<const std::uint8_t, 32>, std::span<const std::uint8_t, 12>,
                                              std::span<const std::uint8_t>, std::span<const std::uint8_t>,
                                              std::span<const std::uint8_t, 16>, std::span<std::uint8_t>) noexcept;
};
// And one whose seal may throw
struct throwing : aead::chacha20_poly1305 {
    static snicholls::result<aead::tag, errc> seal(std::span<const std::uint8_t, 32>, std::span<const std::uint8_t, 12>,
                                                   std::span<const std::uint8_t>, std::span<const std::uint8_t>, std::span<std::uint8_t>);
};

// An implementation chosen while the program runs: it forwards to whichever object it was pointed at
class chosen final : public aead::aead_interface {
public:
    constexpr explicit chosen(const aead::aead_interface& to) noexcept : to_(&to) {}
    constexpr std::string_view name() const noexcept override { return to_->name(); }
    constexpr std::size_t key_size() const noexcept override { return to_->key_size(); }
    constexpr std::size_t nonce_size() const noexcept override { return to_->nonce_size(); }
    constexpr std::size_t tag_size() const noexcept override { return to_->tag_size(); }
    constexpr snicholls::result<void, errc> seal(std::span<const std::uint8_t> key, std::span<const std::uint8_t> nonce,
                                                 std::span<const std::uint8_t> aad, std::span<const std::uint8_t> plaintext,
                                                 std::span<std::uint8_t> ciphertext, std::span<std::uint8_t> tag) const noexcept override
    {
        return to_->seal(key, nonce, aad, plaintext, ciphertext, tag);
    }
    constexpr snicholls::result<void, errc> open(std::span<const std::uint8_t> key, std::span<const std::uint8_t> nonce,
                                                 std::span<const std::uint8_t> aad, std::span<const std::uint8_t> ciphertext,
                                                 std::span<const std::uint8_t> tag, std::span<std::uint8_t> plaintext) const noexcept override
    {
        return to_->open(key, nonce, aad, ciphertext, tag, plaintext);
    }

private:
    const aead::aead_interface* to_;
};

const chosen run_time_choice{aead::aead_of<aead::chacha20_poly1305>};
using from_run_time = aead::aead_from_interface<run_time_choice, 32, 12, 16>;
using wrong_sizes = aead::aead_from_interface<run_time_choice, 16, 12, 16>;

// A template written for the concept: seals, opens, and says whether the message came back
template <aead::aead_like A>
constexpr bool round_trips(std::span<const std::uint8_t, A::key_size> key, std::span<const std::uint8_t, A::nonce_size> nonce)
{
    const std::array<std::uint8_t, 40> message{1, 2, 3};
    std::array<std::uint8_t, 40> sealed{}, back{};
    const auto tag = A::seal(key, nonce, {}, message, sealed);
    return tag.is_ok() && A::open(key, nonce, {}, sealed, tag.unwrap(), back).is_ok() && back == message;
}

} // namespace

// The contract, at compile time
static_assert(aead::aead_like<aead::chacha20_poly1305> && aead::aead_like<aead::xchacha20_poly1305>);
static_assert(aead::aead_like<aead::aes128_gcm> && aead::aead_like<aead::aes256_gcm>);
static_assert(aead::aead_like<from_run_time>);
static_assert(!aead::aead_like<nameless> && !aead::aead_like<throwing> && !aead::aead_like<int>);
static_assert(aead::xchacha20_poly1305::nonce_size == 24 && aead::aes128_gcm::key_size == 16);
static_assert(aead::aes256_gcm::name() == "AES-256-GCM" && aead::xchacha20_poly1305::name() == "XChaCha20-Poly1305");

// RFC 8439 section 2.8.2 in a constant expression: through the model, and through the virtual interface
static_assert([] {
    const auto message = sunscreen_bytes();
    std::array<std::uint8_t, 114> sealed{}, back{};
    const auto tag = aead::chacha20_poly1305::seal(key_80, nonce_rfc, aad_rfc, message, sealed);
    return tag.is_ok() && tag.unwrap() == tag_rfc && sealed[0] == 0xd3 && sealed[113] == 0x16 &&
           aead::chacha20_poly1305::open(key_80, nonce_rfc, aad_rfc, sealed, tag_rfc, back).is_ok() && back == message;
}());
static_assert([] {
    const aead::aead_interface& a = aead::aead_of<aead::chacha20_poly1305>;
    const auto message = sunscreen_bytes();
    std::array<std::uint8_t, 114> sealed{}, back{};
    std::array<std::uint8_t, 16> tag{};
    return a.seal(key_80, nonce_rfc, aad_rfc, message, sealed, tag).is_ok() && tag == tag_rfc &&
           a.open(key_80, nonce_rfc, aad_rfc, sealed, tag, back).is_ok() && back == message;
}());
// NIST's AES-256-GCM test case 14 (a zero key, nonce and block) through the model
static_assert([] {
    const std::array<std::uint8_t, 32> key{};
    const std::array<std::uint8_t, 12> nonce{};
    const std::array<std::uint8_t, 16> block{};
    std::array<std::uint8_t, 16> sealed{};
    const auto tag = aead::aes256_gcm::seal(key, nonce, {}, block, sealed);
    return tag.is_ok() && sealed == hex<16>("cea7403d4d606b6e074ec5d3baf39d18") && tag.unwrap() == hex<16>("d0d1c8a799996bf0265b98b5d48ab919");
}());
static_assert(round_trips<aead::xchacha20_poly1305>(key_80, hex<24>("404142434445464748494a4b4c4d4e4f5051525354555657")));
static_assert(round_trips<aead::aes128_gcm>(hex<16>("000102030405060708090a0b0c0d0e0f"), nonce_rfc));

TEST(CryptoAeadInterface, TheAdapterReportsItsAlgorithmsNameAndSizes)
{
    const aead::aead_interface& x = aead::aead_of<aead::xchacha20_poly1305>;
    EXPECT_EQ(x.name(), "XChaCha20-Poly1305");
    EXPECT_EQ(x.key_size(), 32u);
    EXPECT_EQ(x.nonce_size(), 24u);
    EXPECT_EQ(x.tag_size(), 16u);
    const aead::aead_interface& g = aead::aead_of<aead::aes128_gcm>;
    EXPECT_EQ(g.name(), "AES-128-GCM");
    EXPECT_EQ(g.key_size(), 16u);
    EXPECT_EQ(g.nonce_size(), 12u);
    EXPECT_EQ(aead::aead_of<aead::aes256_gcm>.name(), "AES-256-GCM");
    EXPECT_EQ(aead::aead_of<aead::chacha20_poly1305>.name(), "ChaCha20-Poly1305");
}

TEST(CryptoAeadInterface, TheInterfaceGivesTheBytesOfTheFreeFunctions)
{
    const std::vector<std::uint8_t> message(sunscreen.begin(), sunscreen.end());
    const auto check = [&](const aead::aead_interface& a, std::span<const std::uint8_t> key, std::span<const std::uint8_t> nonce,
                           const std::vector<std::uint8_t>& expected, const aead::tag& expected_tag) {
        std::vector<std::uint8_t> sealed(message.size()), back(message.size());
        aead::tag tag{};
        ASSERT_TRUE(a.seal(key, nonce, aad_rfc, message, sealed, tag).is_ok()) << a.name();
        EXPECT_EQ(sealed, expected) << a.name();
        EXPECT_EQ(tag, expected_tag) << a.name();
        ASSERT_TRUE(a.open(key, nonce, aad_rfc, sealed, tag, back).is_ok()) << a.name();
        EXPECT_EQ(back, message) << a.name();
    };
    std::vector<std::uint8_t> expected(message.size());
    const auto key16 = hex<16>("000102030405060708090a0b0c0d0e0f");
    const auto xnonce = hex<24>("404142434445464748494a4b4c4d4e4f5051525354555657");

    auto tag = aead::chacha20_poly1305_seal(key_80, nonce_rfc, aad_rfc, message, expected).unwrap();
    EXPECT_EQ(tag, tag_rfc);
    check(aead::aead_of<aead::chacha20_poly1305>, key_80, nonce_rfc, expected, tag);
    tag = aead::xchacha20_poly1305_seal(key_80, xnonce, aad_rfc, message, expected).unwrap();
    EXPECT_EQ(to_hex(tag), "c0875924c1c7987947deafd8780acf49");
    check(aead::aead_of<aead::xchacha20_poly1305>, key_80, xnonce, expected, tag);
    tag = aead::aes256_gcm_seal(key_80, nonce_rfc, aad_rfc, message, expected).unwrap();
    check(aead::aead_of<aead::aes256_gcm>, key_80, nonce_rfc, expected, tag);
    tag = aead::aes128_gcm_seal(key16, nonce_rfc, aad_rfc, message, expected).unwrap();
    check(aead::aead_of<aead::aes128_gcm>, key16, nonce_rfc, expected, tag);
}

TEST(CryptoAeadInterface, AWrongLengthIsInvalidLengthAndNothingIsWritten)
{
    const aead::aead_interface& a = aead::aead_of<aead::chacha20_poly1305>;
    const std::vector<std::uint8_t> message(40, 7);
    std::vector<std::uint8_t> out(40, 0xAA), tag(16, 0xAA);
    const std::vector<std::uint8_t> untouched(40, 0xAA), untouched_tag(16, 0xAA);
    const std::span<const std::uint8_t> key(key_80), nonce(nonce_rfc);

    EXPECT_EQ(a.seal(key.first(31), nonce, {}, message, out, tag).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(a.seal(key, nonce.first(11), {}, message, out, tag).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(a.seal(key, nonce, {}, message, out, std::span(tag).first(15)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(a.seal(key, nonce, {}, message, std::span(out).first(39), tag).unwrap_err(), errc::invalid_length);
    const std::vector<std::uint8_t> long_key(33, 1), long_nonce(24, 1);
    EXPECT_EQ(a.seal(long_key, nonce, {}, message, out, tag).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(a.seal(key, long_nonce, {}, message, out, tag).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(out, untouched);
    EXPECT_EQ(tag, untouched_tag);

    EXPECT_EQ(a.open(key.first(31), nonce, {}, message, tag, out).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(a.open(key, nonce.first(11), {}, message, tag, out).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(a.open(key, nonce, {}, message, std::span(tag).first(15), out).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(a.open(key, nonce, {}, message, tag, std::span(out).first(39)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(out, untouched);
    // the right lengths and a tag that is not the message's: refused, and the output zeroed
    EXPECT_EQ(a.open(key, nonce, {}, message, tag, out).unwrap_err(), errc::authentication_failed);
    EXPECT_EQ(out, std::vector<std::uint8_t>(40, 0));
}

TEST(CryptoAeadInterface, AModelFromARunTimeObjectDoesWhatTheObjectDoes)
{
    EXPECT_EQ(from_run_time::name(), "ChaCha20-Poly1305");
    EXPECT_TRUE(round_trips<from_run_time>(key_80, nonce_rfc));
    const auto message = sunscreen_bytes();
    std::array<std::uint8_t, 114> sealed{}, back{};
    const auto tag = from_run_time::seal(key_80, nonce_rfc, aad_rfc, message, sealed);
    ASSERT_TRUE(tag.is_ok());
    EXPECT_EQ(tag.unwrap(), tag_rfc);
    EXPECT_TRUE(aead::chacha20_poly1305_open(key_80, nonce_rfc, aad_rfc, sealed, tag.unwrap(), back).is_ok());
    EXPECT_EQ(back, message);
    auto bad = tag.unwrap();
    bad[0] ^= 1;
    EXPECT_EQ(from_run_time::open(key_80, nonce_rfc, aad_rfc, sealed, bad, back).unwrap_err(), errc::authentication_failed);
}

TEST(CryptoAeadInterface, AModelWithSizesThatAreNotTheObjectsReturnsInvalidLength)
{
    const auto key16 = hex<16>("000102030405060708090a0b0c0d0e0f");
    const std::array<std::uint8_t, 8> message{};
    std::array<std::uint8_t, 8> out{};
    EXPECT_EQ(wrong_sizes::seal(key16, nonce_rfc, {}, message, out).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(wrong_sizes::open(key16, nonce_rfc, {}, message, tag_rfc, out).unwrap_err(), errc::invalid_length);
    EXPECT_FALSE(round_trips<wrong_sizes>(key16, nonce_rfc));
}
