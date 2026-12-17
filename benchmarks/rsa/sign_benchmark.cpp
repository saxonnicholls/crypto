//
//  sign_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// RSA signing (constant time: CRT, fixed-window exponentiation, the signature verified before it is released) and
// reading a key (its checks and its consistency signature), 2048 bits. Refuses to run unless Wycheproof's signature
// reproduces.
#include <snicholls/crypto/rsa/sign.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/rsa_test_key.hpp>

#include <benchmark/benchmark.h>

#include <cstdio>
#include <span>
#include <vector>

namespace {

namespace rsa = snicholls::crypto::rsa;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::to_hex;

const char* const message_hex = "0000000000000000000000000000000000000000";
const char* const signature_hex =
    "8a1b220cb2ab415dc760eb7f5bb10335a3cca269d7dbbf7d0962ba79f9cf7b43a5fc09c99a1584f07403473d6c189a83"
    "6897a5b6f8ea9fa22d601e6ba5f7411fe27c638b81b1a22363583a80fce8c7df3e40fb51bd0e60d0a6653f79f3bcb7ec"
    "3e9dc14cfb5b31ab1735bca692d50ac03f979dda92747c6430f8045efa3513ba6e0ce3e9e35570e1c30c8ebe589b4419"
    "2e1344ca83dfa576fc6fdc7bf1cd7cee875b001c8c02ce8d602769e4bd9d241c4857182a0089a8b67644e73eef105c55"
    "0efa47a40874289395ac0c4e02fd4ba98e130a4c2d1b95521c6af4a002ac3bdc6e52122ae4c08cc3da1c896e059acbdd"
    "ec574ac0432f6103dd97273d8803c102";

void RsaSign2048(benchmark::State& state)
{
    const auto der = hex_bytes(snicholls::crypto::test::rsa_2048_pkcs8_hex);
    const auto key = rsa::private_key::from_pkcs8_der(der).unwrap();
    const auto msg = hex_bytes(message_hex);
    std::vector<std::uint8_t> sig(key.modulus_bytes());
    for (auto _ : state)
        benchmark::DoNotOptimize(rsa::sign_pkcs1v15_sha256(key, msg, sig));
}
BENCHMARK(RsaSign2048)->Unit(benchmark::kMicrosecond);

void RsaReadPrivateKey2048(benchmark::State& state)
{
    const auto der = hex_bytes(snicholls::crypto::test::rsa_2048_pkcs8_hex);
    for (auto _ : state)
        benchmark::DoNotOptimize(rsa::private_key::from_pkcs8_der(der));
}
BENCHMARK(RsaReadPrivateKey2048)->Unit(benchmark::kMicrosecond);

} // namespace

int main(int argc, char** argv)
{
    const auto der = hex_bytes(snicholls::crypto::test::rsa_2048_pkcs8_hex);
    const auto key = rsa::private_key::from_pkcs8_der(der);
    const auto msg = hex_bytes(message_hex);
    std::vector<std::uint8_t> sig(256);
    if (!key || !rsa::sign_pkcs1v15_sha256(*key, msg, sig) || to_hex(std::span<const std::uint8_t>(sig)) != signature_hex) {
        std::fprintf(stderr, "sign_benchmark (RSA): Wycheproof's signature does not reproduce; refusing to time a wrong implementation\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    if (benchmark::ReportUnrecognizedArguments(argc, argv))
        return 1;
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
