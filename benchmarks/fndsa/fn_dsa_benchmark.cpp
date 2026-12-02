//
//  fn_dsa_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// FN-DSA (Falcon 1.2) verification of Falcon-512: decoding a public key (with its transform), opening a signed
// message, and the parts of a verification: hashing to a point, decoding the signature, the norm check (three
// transforms). All variable time: public data. Refuses to run unless the round-3 submission's first known-answer
// test opens to its message.
#include <snicholls/crypto/fndsa/fn_dsa.hpp>
#include <snicholls/crypto/test/falcon_kat.hpp>

#include <benchmark/benchmark.h>

#include <cstdint>
#include <cstdio>
#include <span>

namespace {

namespace fndsa = snicholls::crypto::fndsa;
using P = fndsa::fn_dsa_512;
using snicholls::crypto::test::falcon512_kat0_message;
using snicholls::crypto::test::falcon512_kat0_public_key;
using snicholls::crypto::test::falcon512_kat0_signed_message;

const std::span<const std::uint8_t> package(falcon512_kat0_signed_message);
const auto nonce = package.subspan(2).first<fndsa::nonce_bytes>();
const auto compressed = package.subspan(2 + fndsa::nonce_bytes + falcon512_kat0_message.size() + 1);

void FnDsa512PublicKeyFromBytes(benchmark::State& state)
{
    for (auto _ : state) {
        auto key = fndsa::public_key<P>::from_bytes(falcon512_kat0_public_key);
        benchmark::DoNotOptimize(key);
    }
}
BENCHMARK(FnDsa512PublicKeyFromBytes);

void FnDsa512Open(benchmark::State& state)
{
    const auto key = fndsa::public_key<P>::from_bytes(falcon512_kat0_public_key).unwrap();
    for (auto _ : state) {
        auto message = fndsa::open(key, package);
        benchmark::DoNotOptimize(message);
    }
}
BENCHMARK(FnDsa512Open);

void FnDsa512HashToPoint(benchmark::State& state)
{
    for (auto _ : state) {
        auto c = fndsa::hash_to_point<P>(nonce, falcon512_kat0_message);
        benchmark::DoNotOptimize(c);
    }
}
BENCHMARK(FnDsa512HashToPoint);

void FnDsa512DecodeCompressed(benchmark::State& state)
{
    for (auto _ : state) {
        auto s2 = fndsa::decode_compressed<P>(compressed, false);
        benchmark::DoNotOptimize(s2);
    }
}
BENCHMARK(FnDsa512DecodeCompressed);

void FnDsa512VerifyPoint(benchmark::State& state)
{
    const auto key = fndsa::public_key<P>::from_bytes(falcon512_kat0_public_key).unwrap();
    const auto c = fndsa::hash_to_point<P>(nonce, falcon512_kat0_message);
    const auto s2 = fndsa::decode_compressed<P>(compressed, false).unwrap();
    for (auto _ : state) {
        auto verdict = fndsa::verify_point<P>(key, c, s2);
        benchmark::DoNotOptimize(verdict);
    }
}
BENCHMARK(FnDsa512VerifyPoint);

} // namespace

int main(int argc, char** argv)
{
    const auto key = fndsa::public_key<P>::from_bytes(falcon512_kat0_public_key);
    const bool opens = key.is_ok() && fndsa::open(key.unwrap(), package).is_ok() &&
                       fndsa::open(key.unwrap(), package).unwrap().size() == falcon512_kat0_message.size();
    auto changed = falcon512_kat0_signed_message;
    changed[60] ^= 1;
    if (!opens || fndsa::open(key.unwrap(), changed).is_ok()) {
        std::fprintf(stderr, "fn_dsa_benchmark: the round-3 known-answer test does not verify; refusing to benchmark\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
