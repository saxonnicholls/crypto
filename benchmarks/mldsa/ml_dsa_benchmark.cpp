//
//  ml_dsa_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204): key generation from a seed, reading an expanded private key (which
// recomputes the public key to check it), signing (constant time in the key) and verification (variable time).
// Signing is a rejection loop, so one message's time is not the scheme's: SignDeterministic walks 64 messages.
// Refuses to run unless Wycheproof's baseline signature of each set reproduces.
#include <snicholls/crypto/mldsa/ml_dsa.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <benchmark/benchmark.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <string_view>

namespace {

namespace mldsa = snicholls::crypto::mldsa;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::to_hex;

constexpr auto seed = hex<32>("2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a");
constexpr std::array<std::uint8_t, 11> hello{'H', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};

template <class P>
void KeyGenFromSeed(benchmark::State& state)
{
    for (auto _ : state) {
        auto key = mldsa::private_key<P>::from_seed(seed);
        benchmark::DoNotOptimize(key);
    }
}
BENCHMARK(KeyGenFromSeed<mldsa::ml_dsa_44>);
BENCHMARK(KeyGenFromSeed<mldsa::ml_dsa_65>);
BENCHMARK(KeyGenFromSeed<mldsa::ml_dsa_87>);

template <class P>
void PrivateKeyFromBytes(benchmark::State& state)
{
    const auto key = mldsa::private_key<P>::from_seed(seed);
    for (auto _ : state) {
        auto read = mldsa::private_key<P>::from_bytes(key.bytes().reveal());
        benchmark::DoNotOptimize(read);
    }
}
BENCHMARK(PrivateKeyFromBytes<mldsa::ml_dsa_44>);
BENCHMARK(PrivateKeyFromBytes<mldsa::ml_dsa_65>);
BENCHMARK(PrivateKeyFromBytes<mldsa::ml_dsa_87>);

// The mean over 64 messages: each takes its own number of attempts (about 4.25, 5.1 and 3.85 on average)
template <class P>
void SignDeterministic(benchmark::State& state)
{
    const auto key = mldsa::private_key<P>::from_seed(seed);
    std::array<std::uint8_t, 32> message{};
    for (auto _ : state) {
        message[0] = static_cast<std::uint8_t>((message[0] + 1) & 63);
        auto sig = mldsa::sign_deterministic(key, message, {});
        benchmark::DoNotOptimize(sig);
    }
}
BENCHMARK(SignDeterministic<mldsa::ml_dsa_44>);
BENCHMARK(SignDeterministic<mldsa::ml_dsa_65>);
BENCHMARK(SignDeterministic<mldsa::ml_dsa_87>);

template <class P>
void Verify(benchmark::State& state)
{
    const auto key = mldsa::private_key<P>::from_seed(seed);
    const auto sig = mldsa::sign_deterministic(key, hello, {}).unwrap();
    for (auto _ : state) {
        auto ok = mldsa::verify(key.public_key(), hello, {}, sig);
        benchmark::DoNotOptimize(ok);
    }
}
BENCHMARK(Verify<mldsa::ml_dsa_44>);
BENCHMARK(Verify<mldsa::ml_dsa_65>);
BENCHMARK(Verify<mldsa::ml_dsa_87>);

// HashML-DSA with SHA-512 over a megabyte: the hash, then one signature of 64 bytes
void HashSignSha512OneMegabyte65(benchmark::State& state)
{
    const auto key = mldsa::private_key<mldsa::ml_dsa_65>::from_seed(seed);
    static std::array<std::uint8_t, 1 << 20> message{};
    for (auto _ : state) {
        auto sig = mldsa::hash_sign_deterministic(key, mldsa::pre_hash::sha512, message, {});
        benchmark::DoNotOptimize(sig);
    }
}
BENCHMARK(HashSignSha512OneMegabyte65);

template <class P>
bool reproduces(std::string_view expected)
{
    const auto key = mldsa::private_key<P>::from_seed(seed);
    const auto sig = mldsa::sign_deterministic(key, hello, {});
    return sig.is_ok() && to_hex(snicholls::crypto::detail::sha256::hash(sig->bytes)) == expected &&
           mldsa::verify(key.public_key(), hello, {}, *sig).is_ok();
}

} // namespace

int main(int argc, char** argv)
{
    // Wycheproof mldsa_{44,65,87}_sign_seed_test.json, tcId 1: the signature of "Hello world", by its SHA-256
    if (!reproduces<mldsa::ml_dsa_44>("8cd6fc03daa72e87210a4e721523e84c14f27733789075e65736744d4787fdd5") ||
        !reproduces<mldsa::ml_dsa_65>("39fbbb0d97a52c79844213b325af823a7f16a174e00a5b3daeb3e6e6d1c89681") ||
        !reproduces<mldsa::ml_dsa_87>("1ad45bd0419e694375bd38ec11d8e0c228ab9ffac2fce4adbe6218d9c949e293")) {
        std::fprintf(stderr, "ml_dsa_benchmark: Wycheproof's baseline signatures do not reproduce; refusing to benchmark\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
