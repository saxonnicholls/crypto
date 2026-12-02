//
//  ml_kem_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// ML-KEM (FIPS 203), constant time: key generation, encapsulation and decapsulation at the three parameter sets,
// and reading an encapsulation key with its modulus check. Refuses to run unless NIST's ACVP key-generation
// vector 26 (ML-KEM-768) reproduces and its key pair round-trips.
#include <snicholls/crypto/mlkem/ml_kem.hpp>

#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <benchmark/benchmark.h>

#include <array>
#include <cstdint>
#include <cstdio>

namespace {

namespace mlkem = snicholls::crypto::mlkem;
using snicholls::crypto::test::hex;

constexpr auto seed_d = hex<32>("662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb");
constexpr auto seed_z = hex<32>("c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05");
constexpr auto ek_sha256 = hex<32>("1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165");
constexpr auto dk_sha256 = hex<32>("c9080ab64d442e821563837d4212f611ee0f7cdeca271e7f9623a4c7dd2c5a6a");
constexpr std::array<std::uint8_t, 32> message{1, 2, 3, 4, 5, 6, 7, 8};

template <std::size_t K>
void KeyGen(benchmark::State& state)
{
    for (auto _ : state)
        benchmark::DoNotOptimize(mlkem::keygen_internal<K>(seed_d, seed_z));
}
BENCHMARK(KeyGen<2>)->Name("MlKem512KeyGen");
BENCHMARK(KeyGen<3>)->Name("MlKem768KeyGen");
BENCHMARK(KeyGen<4>)->Name("MlKem1024KeyGen");

template <std::size_t K>
void Encaps(benchmark::State& state)
{
    const auto pair = mlkem::keygen_internal<K>(seed_d, seed_z);
    for (auto _ : state)
        benchmark::DoNotOptimize(mlkem::encaps_internal(pair.ek, message));
}
BENCHMARK(Encaps<2>)->Name("MlKem512Encaps");
BENCHMARK(Encaps<3>)->Name("MlKem768Encaps");
BENCHMARK(Encaps<4>)->Name("MlKem1024Encaps");

template <std::size_t K>
void Decaps(benchmark::State& state)
{
    const auto pair = mlkem::keygen_internal<K>(seed_d, seed_z);
    const auto sent = mlkem::encaps_internal(pair.ek, message);
    for (auto _ : state)
        benchmark::DoNotOptimize(mlkem::decaps(pair.dk, sent.ct));
}
BENCHMARK(Decaps<2>)->Name("MlKem512Decaps");
BENCHMARK(Decaps<3>)->Name("MlKem768Decaps");
BENCHMARK(Decaps<4>)->Name("MlKem1024Decaps");

// Implicit rejection costs what a valid ciphertext costs: the two are the same path
void DecapsRejected(benchmark::State& state)
{
    const auto pair = mlkem::keygen_internal<3>(seed_d, seed_z);
    auto sent = mlkem::encaps_internal(pair.ek, message);
    sent.ct[0] ^= 1;
    for (auto _ : state)
        benchmark::DoNotOptimize(mlkem::decaps(pair.dk, sent.ct));
}
BENCHMARK(DecapsRejected)->Name("MlKem768DecapsImplicitRejection");

// Variable time; public data only
void ReadEncapsulationKey(benchmark::State& state)
{
    const auto pair = mlkem::keygen_internal<3>(seed_d, seed_z);
    for (auto _ : state)
        benchmark::DoNotOptimize(mlkem::encapsulation_key<3>::from_bytes(pair.ek.bytes()));
}
BENCHMARK(ReadEncapsulationKey)->Name("MlKem768ReadEncapsulationKey");

} // namespace

int main(int argc, char** argv)
{
    const auto pair = mlkem::keygen_internal<3>(seed_d, seed_z);
    const auto sent = mlkem::encaps_internal(pair.ek, message);
    if (snicholls::crypto::detail::sha256::hash(pair.ek.bytes()) != ek_sha256 ||
        snicholls::crypto::detail::sha256::hash(pair.dk.reveal()) != dk_sha256 ||
        !(mlkem::decaps(pair.dk, sent.ct) == sent.shared_secret)) {
        std::fprintf(stderr, "ml_kem_benchmark: NIST's ACVP key-generation vector 26 does not reproduce; refusing to benchmark\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
