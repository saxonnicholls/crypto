//
//  shamir_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// Shamir's secret sharing of a 32-byte key (constant time): split and combine at 2 of 3, 3 of 5 and 5 of 9, and a
// combine that checks further shares. Refuses to run unless a split worked by hand comes out.
#include <snicholls/crypto/sharing/shamir.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>

#include <benchmark/benchmark.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <system_error>
#include <vector>

namespace {

namespace sh = snicholls::crypto::shamir;
using snicholls::crypto::secret_bytes;

constexpr std::array<std::uint8_t, 32> key{0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
                                           0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};

template <std::size_t Shares, std::size_t Threshold>
void Split(benchmark::State& state)
{
    snicholls::test_random_source random{1};
    const secret_bytes<32> secret{std::span<const std::uint8_t, 32>(key)};
    for (auto _ : state)
        benchmark::DoNotOptimize(sh::split<Shares>(secret, Threshold, random));
}
BENCHMARK(Split<3, 2>);
BENCHMARK(Split<5, 3>);
BENCHMARK(Split<9, 5>);

// Given: how many shares combine is handed. Above the threshold, the further ones are checked
template <std::size_t Shares, std::size_t Threshold, std::size_t Given>
void Combine(benchmark::State& state)
{
    snicholls::test_random_source random{1};
    const auto shares = sh::split<Shares>(secret_bytes<32>(std::span<const std::uint8_t, 32>(key)), Threshold, random).unwrap();
    std::vector<sh::share<32>> given;
    for (std::size_t i = 0; i < Given; ++i)
        given.push_back(shares[i].clone());
    for (auto _ : state)
        benchmark::DoNotOptimize(sh::combine<32>(given, Threshold));
}
BENCHMARK(Combine<3, 2, 2>);
BENCHMARK(Combine<3, 2, 3>);
BENCHMARK(Combine<5, 3, 3>);
BENCHMARK(Combine<9, 5, 5>);
BENCHMARK(Combine<9, 5, 9>);

struct two_bytes {
    std::size_t at = 0;
    std::errc fill(std::byte* data, std::size_t size) noexcept
    {
        constexpr std::array<std::uint8_t, 1> coefficient{0x53};
        for (std::size_t i = 0; i < size; ++i)
            data[i] = std::byte{coefficient[at++ % 1]};
        return std::errc{};
    }
};

} // namespace

int main(int argc, char** argv)
{
    // 0x42 + 0x53 x over the field of AES: 0x11 at 1, 0xe4 at 2, 0xb7 at 3
    two_bytes random;
    const auto worked = sh::split<3>(secret_bytes<1>(std::array<std::uint8_t, 1>{0x42}), 2, random);
    if (!worked || (*worked)[0].y().reveal()[0] != 0x11 || (*worked)[1].y().reveal()[0] != 0xe4 || (*worked)[2].y().reveal()[0] != 0xb7) {
        std::fprintf(stderr, "shamir_benchmark: the split worked by hand does not come out; refusing to benchmark\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
