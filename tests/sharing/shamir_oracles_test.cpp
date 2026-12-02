//
//  shamir_oracles_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  Shamir's secret sharing against another implementation (shamir-secret-sharing, which keeps the layout and the
//  field of HashiCorp Vault's shamir package), tests/fixtures/oracles/shamir.txt: the shares of each row rebuilt
//  the row's secret there. Here the same coefficients must give the same shares, and the shares the same secret.
//
#include <snicholls/crypto/sharing/shamir.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/oracles.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <system_error>
#include <vector>

namespace sh = snicholls::crypto::shamir;
using snicholls::crypto::errc;
using snicholls::crypto::secret_bytes;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::oracle_rows;

namespace {

// The coefficients a row was made with, handed out in the order split draws them
struct scripted_source {
    std::vector<std::uint8_t> bytes;
    std::size_t at = 0;

    std::errc fill(std::byte* data, std::size_t size) noexcept
    {
        if (size > bytes.size() - at)
            return std::errc::resource_unavailable_try_again;
        for (std::size_t i = 0; i < size; ++i)
            data[i] = std::byte{bytes[at++]};
        return std::errc{};
    }
};

std::vector<std::vector<std::uint8_t>> shares_of(const std::string& column)
{
    std::vector<std::vector<std::uint8_t>> out;
    for (std::size_t at = 0; at <= column.size();) {
        const std::size_t comma = std::min(column.find(',', at), column.size());
        out.push_back(hex_bytes(column.substr(at, comma - at)));
        at = comma + 1;
    }
    return out;
}

// One row, for a secret of N bytes split into Shares shares: false when the row is of another shape
template <std::size_t N, std::size_t Shares>
bool replay(std::size_t threshold, const std::vector<std::uint8_t>& secret, const std::vector<std::uint8_t>& coefficients,
            const std::vector<std::vector<std::uint8_t>>& expected)
{
    if (secret.size() != N || expected.size() != Shares)
        return false;
    std::array<std::uint8_t, N> bytes{};
    std::copy(secret.begin(), secret.end(), bytes.begin());
    scripted_source random{coefficients};
    const auto made = sh::split<Shares>(secret_bytes<N>(std::span<const std::uint8_t, N>(bytes)), threshold, random);
    EXPECT_TRUE(made);
    if (!made)
        return true;
    EXPECT_EQ(random.at, coefficients.size());   // exactly the coefficients, each once
    std::vector<sh::share<N>> read;
    for (std::size_t s = 0; s < Shares; ++s) {
        const auto at_rest = (*made)[s].to_bytes();
        EXPECT_EQ(std::vector<std::uint8_t>(at_rest.reveal().begin(), at_rest.reveal().end()), expected[s]) << "share " << s + 1;
        read.push_back(sh::share<N>::from_bytes(std::span<const std::uint8_t, N + 1>(expected[s].data(), N + 1)).unwrap());
    }
    // the first threshold, the last threshold, and all of them with the further ones checked: as the oracle was asked
    for (const auto subset : {std::span<const sh::share<N>>(read).first(threshold), std::span<const sh::share<N>>(read).last(threshold),
                              std::span<const sh::share<N>>(read)}) {
        const auto rebuilt = sh::combine<N>(subset, threshold);
        EXPECT_TRUE(rebuilt);
        if (rebuilt) {
            EXPECT_EQ(std::vector<std::uint8_t>(rebuilt->reveal().begin(), rebuilt->reveal().end()), secret);
        }
    }
    return true;
}

} // namespace

TEST(CryptoSharingShamirOracles, TheSameCoefficientsGiveTheSharesAnotherImplementationRebuildsFrom)
{
    int rows = 0, replayed = 0;
    for (const auto& f : oracle_rows("shamir.txt")) {
        const std::size_t threshold = std::stoul(f[0]);
        const auto secret = hex_bytes(f[1]), coefficients = hex_bytes(f[2]);
        const auto expected = shares_of(f[3]);
        ASSERT_EQ(coefficients.size(), secret.size() * (threshold - 1));
        // The shapes the generator's fixed rows have; its random rows are 16 to 64 bytes in 2 to 11 shares
        bool done = replay<1, 3>(threshold, secret, coefficients, expected) || replay<8, 255>(threshold, secret, coefficients, expected) ||
                    replay<24, 10>(threshold, secret, coefficients, expected) || replay<32, 20>(threshold, secret, coefficients, expected) ||
                    replay<33, 9>(threshold, secret, coefficients, expected);
#define SNICHOLLS_CRYPTO_TEST_SHAPES(N)                                                                                                             \
    done = done || replay<N, 2>(threshold, secret, coefficients, expected) || replay<N, 3>(threshold, secret, coefficients, expected) ||          \
           replay<N, 4>(threshold, secret, coefficients, expected) || replay<N, 5>(threshold, secret, coefficients, expected) ||                  \
           replay<N, 6>(threshold, secret, coefficients, expected) || replay<N, 7>(threshold, secret, coefficients, expected) ||                  \
           replay<N, 8>(threshold, secret, coefficients, expected) || replay<N, 9>(threshold, secret, coefficients, expected) ||                  \
           replay<N, 10>(threshold, secret, coefficients, expected) || replay<N, 11>(threshold, secret, coefficients, expected)
        SNICHOLLS_CRYPTO_TEST_SHAPES(16);
        SNICHOLLS_CRYPTO_TEST_SHAPES(32);
        SNICHOLLS_CRYPTO_TEST_SHAPES(48);
        SNICHOLLS_CRYPTO_TEST_SHAPES(64);
#undef SNICHOLLS_CRYPTO_TEST_SHAPES
        replayed += done ? 1 : 0;
        ++rows;
    }
    EXPECT_EQ(rows, 32);
    EXPECT_EQ(replayed, rows);   // no row of a shape this test does not replay
}
