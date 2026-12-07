//
//  kem_interface_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// kem/kem_interface.hpp: what the run-time form costs. ML-KEM-768 through the concept, with keys parsed once, and
// through kem_interface, where a key is bytes and is parsed and checked by every call. Refuses to run unless NIST's
// ACVP key-generation vector 26 (ML-KEM-768) reproduces through the interface.
#include <snicholls/crypto/kem/kem_interface.hpp>

#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/mlkem/ml_kem.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <benchmark/benchmark.h>

#include <array>
#include <cstdint>
#include <cstdio>

namespace {

using K = snicholls::crypto::mlkem::ml_kem_768;
using snicholls::crypto::kem_interface;
using snicholls::crypto::kem_of;
using snicholls::crypto::test::hex;

// d || z of the vector
constexpr auto key_seed = hex<64>("662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb"
                                  "c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05");
constexpr auto ek_sha256 = hex<32>("1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165");
constexpr auto dk_sha256 = hex<32>("c9080ab64d442e821563837d4212f611ee0f7cdeca271e7f9623a4c7dd2c5a6a");
constexpr std::array<std::uint8_t, K::encapsulation_seed_size> seed{1, 2, 3, 4, 5, 6, 7, 8};

struct bytes {
    std::array<std::uint8_t, K::public_key_size> public_key{};
    std::array<std::uint8_t, K::secret_key_size> secret_key{};
    std::array<std::uint8_t, K::ciphertext_size> ciphertext{};
    std::array<std::uint8_t, K::shared_secret_size> sent{}, received{};
};

void KemKeyGenConcept(benchmark::State& state)
{
    for (auto _ : state)
        benchmark::DoNotOptimize(K::derive_key_pair(key_seed));
}
BENCHMARK(KemKeyGenConcept);

void KemKeyGenInterface(benchmark::State& state)
{
    const kem_interface* kem = &kem_of<K>;
    benchmark::DoNotOptimize(kem);
    bytes b;
    for (auto _ : state) {
        benchmark::DoNotOptimize(kem->derive_key_pair(key_seed, b.public_key, b.secret_key));
        benchmark::DoNotOptimize(b);
    }
}
BENCHMARK(KemKeyGenInterface);

void KemEncapsulateConcept(benchmark::State& state)
{
    const auto pair = K::derive_key_pair(key_seed);
    for (auto _ : state)
        benchmark::DoNotOptimize(K::encapsulate_derand(pair.unwrap().public_key, seed));
}
BENCHMARK(KemEncapsulateConcept);

void KemEncapsulateInterface(benchmark::State& state)
{
    const kem_interface* kem = &kem_of<K>;
    benchmark::DoNotOptimize(kem);
    bytes b;
    if (!kem->derive_key_pair(key_seed, b.public_key, b.secret_key).is_ok())
        state.SkipWithError("derive_key_pair failed");
    for (auto _ : state) {
        benchmark::DoNotOptimize(kem->encapsulate_derand(b.public_key, seed, b.ciphertext, b.sent));
        benchmark::DoNotOptimize(b);
    }
}
BENCHMARK(KemEncapsulateInterface);

void KemDecapsulateConcept(benchmark::State& state)
{
    const auto pair = K::derive_key_pair(key_seed);
    const auto made = K::encapsulate_derand(pair.unwrap().public_key, seed);
    for (auto _ : state)
        benchmark::DoNotOptimize(K::decapsulate(pair.unwrap().secret_key, made.unwrap().ciphertext));
}
BENCHMARK(KemDecapsulateConcept);

void KemDecapsulateInterface(benchmark::State& state)
{
    const kem_interface* kem = &kem_of<K>;
    benchmark::DoNotOptimize(kem);
    bytes b;
    if (!kem->derive_key_pair(key_seed, b.public_key, b.secret_key).is_ok() ||
        !kem->encapsulate_derand(b.public_key, seed, b.ciphertext, b.sent).is_ok())
        state.SkipWithError("the key pair or the encapsulation failed");
    for (auto _ : state) {
        benchmark::DoNotOptimize(kem->decapsulate(b.secret_key, b.ciphertext, b.received));
        benchmark::DoNotOptimize(b);
    }
}
BENCHMARK(KemDecapsulateInterface);

} // namespace

int main(int argc, char** argv)
{
    const kem_interface& kem = kem_of<K>;
    bytes b;
    if (!kem.derive_key_pair(key_seed, b.public_key, b.secret_key).is_ok() ||
        snicholls::crypto::detail::sha256::hash(b.public_key) != ek_sha256 ||
        snicholls::crypto::detail::sha256::hash(b.secret_key) != dk_sha256 ||
        !kem.encapsulate_derand(b.public_key, seed, b.ciphertext, b.sent).is_ok() ||
        !kem.decapsulate(b.secret_key, b.ciphertext, b.received).is_ok() || b.sent != b.received) {
        std::fprintf(stderr, "kem_interface_benchmark: NIST's ACVP key-generation vector 26 does not reproduce through the "
                             "interface; refusing to benchmark\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    if (benchmark::ReportUnrecognizedArguments(argc, argv))
        return 1;
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
