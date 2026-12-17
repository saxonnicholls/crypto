//
//  der_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
#include <snicholls/crypto/detail/der.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

using namespace snicholls::crypto::detail;
using snicholls::crypto::test::hex_bytes;

namespace {

// At compile time: SEQUENCE { INTEGER 5, OCTET STRING ab cd }
constexpr bool reads_a_sequence()
{
    constexpr std::uint8_t der[] = {0x30, 0x07, 0x02, 0x01, 0x05, 0x04, 0x02, 0xab, 0xcd};
    constexpr std::uint8_t five[] = {0x05};
    der_reader outer(der);
    const auto sequence = outer.next(0x30);
    if (!sequence || !outer.done())
        return false;
    der_reader in(*sequence);
    if (!in.at(0x02) || in.at(0x04))
        return false;
    const auto integer = in.next(0x02);
    const auto octets = in.next(0x04);
    return integer && octets && in.done() && !in.at(0x04) && der_is(*integer, five) && octets->size() == 2 && (*octets)[1] == 0xcd;
}
static_assert(reads_a_sequence());

bool reads(const std::vector<std::uint8_t>& der, std::uint8_t tag, std::size_t expected)
{
    der_reader r(der);
    const auto v = r.next(tag);
    return v && r.done() && v->size() == expected;
}

} // namespace

TEST(CryptoDetailDer, LengthsInEveryFormTheReaderAccepts)
{
    EXPECT_TRUE(reads(hex_bytes("0400"), 0x04, 0));
    std::vector<std::uint8_t> short_form{0x04, 0x7f};
    short_form.resize(2 + 0x7f);
    EXPECT_TRUE(reads(short_form, 0x04, 0x7f));
    std::vector<std::uint8_t> one_byte{0x04, 0x81, 0x80};
    one_byte.resize(3 + 0x80);
    EXPECT_TRUE(reads(one_byte, 0x04, 0x80));
    std::vector<std::uint8_t> two_bytes{0x04, 0x82, 0x01, 0x00};
    two_bytes.resize(4 + 0x100);
    EXPECT_TRUE(reads(two_bytes, 0x04, 0x100));
    std::vector<std::uint8_t> largest{0x04, 0x82, 0xff, 0xff};
    largest.resize(4 + 0xffff);
    EXPECT_TRUE(reads(largest, 0x04, 0xffff));
}

TEST(CryptoDetailDer, LengthsThatAreNotDerAreRefused)
{
    const auto refused = [](std::vector<std::uint8_t> der, std::size_t size) {
        der.resize(size);
        der_reader r(der);
        return !r.next(0x04) && !r.done();   // and the reader has not moved
    };
    EXPECT_TRUE(refused({0x04, 0x80}, 2));                       // indefinite
    EXPECT_TRUE(refused({0x04, 0x81, 0x7f}, 3 + 0x7f));          // the long form where the short one fits
    EXPECT_TRUE(refused({0x04, 0x82, 0x00, 0x80}, 4 + 0x80));    // a leading zero
    EXPECT_TRUE(refused({0x04, 0x83, 0x01, 0x00, 0x00}, 5 + 0x10000));   // three length bytes
    EXPECT_TRUE(refused({0x04, 0x05, 0x01}, 3));                 // longer than what is left
    EXPECT_TRUE(refused({0x04, 0x82, 0x01}, 3));                 // the length itself cut short
    EXPECT_TRUE(refused({0x04}, 1));                             // no length
    EXPECT_TRUE(refused({0x05, 0x00}, 2));                       // another tag
}

TEST(CryptoDetailDer, ElementsAreReadInOrderAndTrailingBytesAreSeen)
{
    const auto der = hex_bytes("0201010402aabbff");
    der_reader r(der);
    EXPECT_TRUE(r.at(0x02));
    EXPECT_FALSE(r.next(0x04));
    ASSERT_TRUE(r.next(0x02));
    EXPECT_TRUE(r.at(0x04));
    ASSERT_TRUE(r.next(0x04));
    EXPECT_FALSE(r.done());       // 0xff is left
    EXPECT_TRUE(r.at(0xff));
    EXPECT_FALSE(r.next(0xff));   // a tag without a length
    der_reader empty{std::span<const std::uint8_t>{}};
    EXPECT_TRUE(empty.done());
    EXPECT_FALSE(empty.at(0x30));
    EXPECT_FALSE(empty.next(0x30));
}

TEST(CryptoDetailDer, AnIntegerIsNonNegativeAndMinimal)
{
    const auto magnitude = [](const char* contents) {
        const auto v = hex_bytes(contents);
        const auto m = der_unsigned(v);
        return m ? static_cast<int>(m->size()) : -1;
    };
    EXPECT_EQ(magnitude("00"), 1);
    EXPECT_EQ(magnitude("7f"), 1);
    EXPECT_EQ(magnitude("0080"), 1);     // the zero that keeps it positive is dropped
    EXPECT_EQ(magnitude("010000"), 3);
    EXPECT_EQ(magnitude(""), -1);
    EXPECT_EQ(magnitude("80"), -1);      // negative
    EXPECT_EQ(magnitude("0001"), -1);    // a zero that is not needed
    EXPECT_EQ(magnitude("0000"), -1);
}

TEST(CryptoDetailDer, ContentsAreComparedWhole)
{
    constexpr std::uint8_t oid[] = {0x2a, 0x86, 0x48};
    EXPECT_TRUE(der_is(hex_bytes("2a8648"), oid));
    EXPECT_FALSE(der_is(hex_bytes("2a8649"), oid));
    EXPECT_FALSE(der_is(hex_bytes("2a86"), oid));
    EXPECT_FALSE(der_is(hex_bytes("2a864800"), oid));
    EXPECT_FALSE(der_is(hex_bytes(""), oid));
}
