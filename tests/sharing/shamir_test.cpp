//
//  shamir_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// Shamir's secret sharing over GF(2^8). The field is held to the products and the inverse FIPS 197 works by hand
// (section 4.2: {57} x {83} = {c1}, {57} x {13} = {fe}; section 5.1.1's S-box starts from {53}^-1 = {ca}); one split
// is worked by hand below; the rest are properties every split must have. Another implementation's agreement is
// shamir_oracles_test.cpp's.
#include <snicholls/crypto/sharing/shamir.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <system_error>
#include <type_traits>
#include <vector>

namespace sh = snicholls::crypto::shamir;
using snicholls::crypto::errc;
using snicholls::crypto::secret_bytes;
using snicholls::crypto::test::hex;

namespace {

// A source that hands out the bytes it was given, in order: the coefficients of a split worked by hand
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

// A secret's bytes as an array a test can compare and change
template <std::size_t N>
std::array<std::uint8_t, N> open(const secret_bytes<N>& s)
{
    std::array<std::uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i)
        out[i] = s.reveal()[i];
    return out;
}

template <std::size_t N>
std::vector<sh::share<N>> pick(const auto& shares, std::initializer_list<std::size_t> which)
{
    std::vector<sh::share<N>> out;
    for (const std::size_t i : which)
        out.push_back(shares[i].clone());
    return out;
}

constexpr std::array<std::uint8_t, 2> hand_coefficients{0x53, 0xca};

// One byte, 2 of 3, in a constant expression. The polynomial is 0x42 + 0x53 x: at 1, 0x42 ^ 0x53 = 0x11; at 2,
// 0x53 doubled is 0xa6, and 0x42 ^ 0xa6 = 0xe4; at 3, 0x53 tripled is 0xa6 ^ 0x53 = 0xf5, and 0x42 ^ 0xf5 = 0xb7
constexpr bool hand_worked = [] {
    scripted_source random{hand_coefficients};
    const auto shares = sh::split<3>(secret_bytes<1>(std::array<std::uint8_t, 1>{0x42}), 2, random).unwrap_unchecked();
    if (shares[0].x() != 1 || shares[1].x() != 2 || shares[2].x() != 3)
        return false;
    if (shares[0].y().reveal()[0] != 0x11 || shares[1].y().reveal()[0] != 0xe4 || shares[2].y().reveal()[0] != 0xb7)
        return false;
    const std::array<sh::share<1>, 2> two{shares[2].clone(), shares[0].clone()};
    return sh::combine<1>(two).unwrap_unchecked().reveal()[0] == 0x42;
}();
static_assert(hand_worked);

static_assert(sh::detail::multiply(0x57, 0x83) == 0xc1 && sh::detail::multiply(0x57, 0x13) == 0xfe);
static_assert(sh::detail::invert(0x53) == 0xca && sh::detail::invert(1) == 1 && sh::detail::invert(0) == 0);
static_assert(!std::is_copy_constructible_v<sh::share<32>>);
static_assert(sh::share<32>::size_bytes == 33);

} // namespace

TEST(CryptoSharingField, IsTheFieldOfAes)
{
    for (unsigned a = 0; a < 256; ++a) {
        const auto x = static_cast<std::uint8_t>(a);
        EXPECT_EQ(sh::detail::multiply(x, 1), x);
        EXPECT_EQ(sh::detail::multiply(x, 0), 0);
        EXPECT_EQ(sh::detail::multiply(x, 2), static_cast<std::uint8_t>((a << 1) ^ ((a & 0x80) ? 0x11b : 0)));   // xtime
        if (a != 0) {
            EXPECT_EQ(sh::detail::multiply(x, sh::detail::invert(x)), 1) << a;
        }
        for (unsigned b = 0; b < 256; b += 7) {
            const auto y = static_cast<std::uint8_t>(b);
            EXPECT_EQ(sh::detail::multiply(x, y), sh::detail::multiply(y, x));
            EXPECT_EQ(sh::detail::multiply(x, static_cast<std::uint8_t>(y ^ 0x35)),
                      static_cast<std::uint8_t>(sh::detail::multiply(x, y) ^ sh::detail::multiply(x, 0x35)));
        }
    }
}

TEST(CryptoSharingShamir, EverySubsetOfThresholdSharesRebuildsTheSecret)
{
    const auto secret = hex<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    snicholls::test_random_source random{7};
    for (const std::size_t threshold : {2u, 3u, 4u, 5u}) {
        const auto shares = sh::split<5>(secret_bytes<32>(secret), threshold, random).unwrap();
        int subsets = 0;
        for (unsigned mask = 0; mask < 32; ++mask) {
            std::vector<sh::share<32>> chosen;
            for (std::size_t i = 0; i < 5; ++i)
                if (mask & (1u << i))
                    chosen.push_back(shares[i].clone());
            if (chosen.size() < threshold)
                continue;
            const auto rebuilt = sh::combine<32>(chosen, threshold);
            ASSERT_TRUE(rebuilt) << threshold << " " << mask;
            EXPECT_EQ(open(*rebuilt), secret) << threshold << " " << mask;
            ++subsets;
        }
        EXPECT_GT(subsets, 0);
    }
}

TEST(CryptoSharingShamir, FewerThanTheThresholdRebuildSomethingElse)
{
    // Not a proof of secrecy, which is the scheme's; a check that the threshold is what was asked for
    const auto secret = hex<16>("ffeeddccbbaa99887766554433221100");
    snicholls::test_random_source random{11};
    const auto shares = sh::split<4>(secret_bytes<16>(secret), 3, random).unwrap();
    const auto two = pick<16>(shares, {0, 1});
    EXPECT_NE(open(sh::combine<16>(two).unwrap()), secret);
    EXPECT_EQ(sh::combine<16>(two, 3).unwrap_err(), errc::invalid_threshold);
    const auto three = pick<16>(shares, {3, 0, 2});
    EXPECT_EQ(open(sh::combine<16>(three).unwrap()), secret);
}

TEST(CryptoSharingShamir, AShareBeyondTheThresholdIsCheckedAgainstTheOthers)
{
    const auto secret = hex<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    snicholls::test_random_source random{3};
    const auto shares = sh::split<5>(secret_bytes<32>(secret), 3, random).unwrap();
    auto all = pick<32>(shares, {0, 1, 2, 3, 4});
    EXPECT_EQ(open(sh::combine<32>(all, 3).unwrap()), secret);
    // one bit of one byte of a share beyond the threshold
    auto bytes = open(all[4].to_bytes());
    bytes[17] ^= 0x01;
    all[4] = sh::share<32>::from_bytes(bytes).unwrap();
    EXPECT_EQ(sh::combine<32>(all, 3).unwrap_err(), errc::inconsistent_shares);
    // the same wrong share among the first three: the others then disagree with what those three give
    std::swap(all[0], all[4]);
    EXPECT_EQ(sh::combine<32>(all, 3).unwrap_err(), errc::inconsistent_shares);
    // with exactly the threshold nothing can be checked: a wrong secret, and no error
    const std::vector<sh::share<32>> three = pick<32>(all, {0, 1, 2});
    const auto wrong = sh::combine<32>(three, 3);
    ASSERT_TRUE(wrong);
    EXPECT_NE(open(*wrong), secret);
}

TEST(CryptoSharingShamir, RefusesSharesAndThresholdsThatCannotBeRight)
{
    const auto secret = hex<16>("000102030405060708090a0b0c0d0e0f");
    snicholls::test_random_source random{5};
    EXPECT_EQ(sh::split<3>(secret_bytes<16>(secret), 1, random).unwrap_err(), errc::invalid_threshold);
    EXPECT_EQ(sh::split<3>(secret_bytes<16>(secret), 0, random).unwrap_err(), errc::invalid_threshold);
    EXPECT_EQ(sh::split<3>(secret_bytes<16>(secret), 4, random).unwrap_err(), errc::invalid_threshold);
    const auto shares = sh::split<3>(secret_bytes<16>(secret), 2, random).unwrap();
    // the same share twice is one point, not two
    const auto twice = pick<16>(shares, {1, 1});
    EXPECT_EQ(sh::combine<16>(twice).unwrap_err(), errc::invalid_share);
    const auto twice_among_three = pick<16>(shares, {0, 2, 0});
    EXPECT_EQ(sh::combine<16>(twice_among_three, 2).unwrap_err(), errc::invalid_share);
    const auto one = pick<16>(shares, {0});
    EXPECT_EQ(sh::combine<16>(one).unwrap_err(), errc::invalid_threshold);
    EXPECT_EQ(sh::combine<16>(std::span<const sh::share<16>>{}).unwrap_err(), errc::invalid_threshold);
    const auto two = pick<16>(shares, {0, 1});
    EXPECT_EQ(sh::combine<16>(two, 1).unwrap_err(), errc::invalid_threshold);
    // number 0 is where the secret is: no share has it, and an empty share is refused
    std::array<std::uint8_t, 17> zero{};
    EXPECT_EQ(sh::share<16>::from_bytes(zero).unwrap_err(), errc::invalid_share);
    EXPECT_EQ(sh::share<16>::make(0, secret_bytes<16>(secret)).unwrap_err(), errc::invalid_share);
    std::vector<sh::share<16>> with_empty = pick<16>(shares, {0});
    with_empty.emplace_back();
    EXPECT_EQ(sh::combine<16>(with_empty).unwrap_err(), errc::invalid_share);
}

TEST(CryptoSharingShamir, AShareAtRestIsItsNumberThenItsBytes)
{
    const auto secret = hex<16>("000102030405060708090a0b0c0d0e0f");
    snicholls::test_random_source random{9};
    const auto shares = sh::split<3>(secret_bytes<16>(secret), 2, random).unwrap();
    for (std::size_t i = 0; i < 3; ++i) {
        const auto bytes = open(shares[i].to_bytes());
        EXPECT_EQ(bytes[0], i + 1);
        for (std::size_t b = 0; b < 16; ++b)
            EXPECT_EQ(bytes[1 + b], shares[i].y().reveal()[b]);
        const auto back = sh::share<16>::from_bytes(bytes).unwrap();
        EXPECT_EQ(back.x(), shares[i].x());
        EXPECT_EQ(open(back.y()), open(shares[i].y()));
    }
}

TEST(CryptoSharingShamir, FailsClosedWhenTheRandomSourceFails)
{
    const auto secret = hex<16>("000102030405060708090a0b0c0d0e0f");
    snicholls::unavailable_random_source none;
    EXPECT_EQ(sh::split<3>(secret_bytes<16>(secret), 2, none).unwrap_err(), errc::random_failed);
    // a source that runs dry part of the way through: still nothing
    const std::array<std::uint8_t, 5> few{1, 2, 3, 4, 5};
    scripted_source dry{few};
    EXPECT_EQ(sh::split<3>(secret_bytes<16>(secret), 2, dry).unwrap_err(), errc::random_failed);
}

TEST(CryptoSharingShamir, DrawsAFreshPolynomialEachTimeAndEachByteItsOwn)
{
    const auto secret = hex<16>("00000000000000000000000000000000");
    snicholls::test_random_source random{1};
    const auto first = sh::split<3>(secret_bytes<16>(secret), 2, random).unwrap();
    const auto second = sh::split<3>(secret_bytes<16>(secret), 2, random).unwrap();
    EXPECT_NE(open(first[0].y()), open(second[0].y()));
    // sixteen equal bytes of secret are not sixteen equal bytes of share
    const auto y = open(first[0].y());
    bool all_equal = true;
    for (std::size_t b = 1; b < 16; ++b)
        all_equal = all_equal && y[b] == y[0];
    EXPECT_FALSE(all_equal);
}

TEST(CryptoSharingShamir, TheMostSharesAndTheHighestThreshold)
{
    const auto secret = hex<8>("0123456789abcdef");
    snicholls::test_random_source random{255};
    const auto shares = sh::split<255>(secret_bytes<8>(secret), 255, random).unwrap();
    EXPECT_EQ(shares[254].x(), 255);
    EXPECT_EQ(open(sh::combine<8>(std::span<const sh::share<8>>(shares)).unwrap()), secret);
    const auto low = sh::split<255>(secret_bytes<8>(secret), 2, random).unwrap();
    const auto ends = pick<8>(low, {254, 0});
    EXPECT_EQ(open(sh::combine<8>(ends).unwrap()), secret);
    EXPECT_EQ(open(sh::combine<8>(std::span<const sh::share<8>>(low), 2).unwrap()), secret);   // 253 further shares, all agreeing
}
