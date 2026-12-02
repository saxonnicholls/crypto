//
//  xwing_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// X-Wing (X25519 and ML-KEM-768), constant time: key generation, encapsulation, and decapsulation from the seed
// and from an expanded key. Refuses to run unless the first test vector of draft-connolly-cfrg-xwing-kem-11
// reproduces.
#include <snicholls/crypto/kem/xwing.hpp>

#include <snicholls/crypto/test/hex.hpp>

#include <benchmark/benchmark.h>

#include <cstdio>

namespace {

namespace xwing = snicholls::crypto::xwing;
using snicholls::crypto::secret_bytes;
using snicholls::crypto::test::hex;

constexpr auto seed = hex<32>("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
constexpr auto eseed = hex<64>("3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2"
                               "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2");
constexpr auto expected = hex<32>("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384");

void XWingKeyGen(benchmark::State& state)
{
    for (auto _ : state)
        benchmark::DoNotOptimize(xwing::generate_key_derand(seed));
}
BENCHMARK(XWingKeyGen);

void XWingEncapsulate(benchmark::State& state)
{
    const auto pair = xwing::generate_key_derand(seed);
    for (auto _ : state)
        benchmark::DoNotOptimize(xwing::encapsulate_derand(pair.ek, eseed));
}
BENCHMARK(XWingEncapsulate);

// Expands the seed each time: an ML-KEM-768 key generation and an X25519 multiplication more
void XWingDecapsulateFromSeed(benchmark::State& state)
{
    const auto pair = xwing::generate_key_derand(seed);
    const auto sent = xwing::encapsulate_derand(pair.ek, eseed);
    for (auto _ : state)
        benchmark::DoNotOptimize(xwing::decapsulate(pair.dk, sent.ct));
}
BENCHMARK(XWingDecapsulateFromSeed);

void XWingDecapsulateExpanded(benchmark::State& state)
{
    const auto pair = xwing::generate_key_derand(seed);
    const auto sent = xwing::encapsulate_derand(pair.ek, eseed);
    const auto expanded = xwing::expanded_decapsulation_key::expand(pair.dk);
    for (auto _ : state)
        benchmark::DoNotOptimize(xwing::decapsulate(expanded, sent.ct));
}
BENCHMARK(XWingDecapsulateExpanded);

} // namespace

int main(int argc, char** argv)
{
    const auto pair = xwing::generate_key_derand(seed);
    const auto sent = xwing::encapsulate_derand(pair.ek, eseed);
    const secret_bytes<32> answer(expected);
    if (!(sent.shared_secret == answer) || !(xwing::decapsulate(pair.dk, sent.ct) == answer)) {
        std::fprintf(stderr, "xwing_benchmark: the draft's first test vector does not reproduce; refusing to benchmark\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
