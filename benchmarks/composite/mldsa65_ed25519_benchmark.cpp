//
//  mldsa65_ed25519_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// Composite ML-DSA, id-MLDSA65-Ed25519-SHA512 (RFC 10073): the private key from its 64 bytes (both components
// expanded), signing (constant time in the key; the mean over 64 messages, since ML-DSA's half is a rejection loop)
// and verification (variable time), with a verification that fails in its first half beside one that passes: both
// halves are always evaluated. Refuses to run unless RFC 10073's test key gives its public key and the Ed25519 half
// of its signature.
#include <snicholls/crypto/composite/mldsa65_ed25519.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <benchmark/benchmark.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <span>

namespace {

namespace hybrid = snicholls::crypto::composite::mldsa65_ed25519;
using snicholls::crypto::test::bytes_of;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::to_hex;

// RFC 10073, appendix E, id-MLDSA65-Ed25519-SHA512: sk
constexpr auto stored = hex<64>("23a578205289555e65ddf567601cb4715fb593a7796a8f71d668c3bca876d937"
                                "60e9741f5fb8a68b3c490b93e4aa0e5d82206ef3b8e2242e1bcf4729f2e146aa");

void PrivateKeyFromBytes(benchmark::State& state)
{
    for (auto _ : state) {
        auto key = hybrid::private_key::from_bytes(stored);
        benchmark::DoNotOptimize(key);
    }
}
BENCHMARK(PrivateKeyFromBytes);

void SignDeterministic(benchmark::State& state)
{
    const auto key = hybrid::private_key::from_bytes(stored).unwrap();
    std::array<std::uint8_t, 32> message{};
    for (auto _ : state) {
        message[0] = static_cast<std::uint8_t>((message[0] + 1) & 63);
        auto sig = key.sign_deterministic(message, {});
        benchmark::DoNotOptimize(sig);
    }
}
BENCHMARK(SignDeterministic);

void Verify(benchmark::State& state)
{
    const auto key = hybrid::private_key::from_bytes(stored).unwrap();
    const auto pub = key.public_key();
    const std::array<std::uint8_t, 4> message{1, 2, 3, 4};
    const auto sig = key.sign_deterministic(message, {}).unwrap();
    for (auto _ : state) {
        auto ok = hybrid::verify(pub, message, {}, sig);
        benchmark::DoNotOptimize(ok);
    }
}
BENCHMARK(Verify);

// The ML-DSA half wrong from its first bytes: the Ed25519 half is evaluated all the same
void VerifyRefusedInTheFirstHalf(benchmark::State& state)
{
    const auto key = hybrid::private_key::from_bytes(stored).unwrap();
    const auto pub = key.public_key();
    const std::array<std::uint8_t, 4> message{1, 2, 3, 4};
    auto sig = key.sign_deterministic(message, {}).unwrap();
    sig.bytes[0] ^= 1;
    for (auto _ : state) {
        auto ok = hybrid::verify(pub, message, {}, sig);
        benchmark::DoNotOptimize(ok);
    }
}
BENCHMARK(VerifyRefusedInTheFirstHalf);

} // namespace

int main(int argc, char** argv)
{
    const auto message = bytes_of("The quick brown fox jumps over the lazy dog.");
    const auto key = hybrid::private_key::from_bytes(stored);
    const auto sig = key ? key->sign_deterministic(message, {}) : snicholls::err(snicholls::crypto::errc::invalid_length);
    if (!key || !sig ||
        to_hex(snicholls::crypto::detail::sha256::hash(key->public_key().bytes)) != "10775911b6c3c2dbf3c98485be51c5cc2c1b9ca5d2047a7faedab1d6cd573c27" ||
        to_hex(std::span(sig->bytes).last(64)) != "4be430a76bb7184a93be676ec1f2a2a7aaac46dc75087c90f4cad5ed5dce888d"
                                                  "e46fb37df48a861072de770367ce90a16eefc48cb5b580d7a19b46d21af94a05" ||
        !hybrid::verify(key->public_key(), message, {}, *sig).is_ok()) {
        std::fprintf(stderr, "mldsa65_ed25519_benchmark: RFC 10073's test vector does not reproduce; refusing to benchmark\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
