//
//  taproot_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// Taproot: the output key (variable time, public) beside the tweaked private key (constant time), a leaf hash and
// the address. Refused unless BIP-86's first vector comes out.
#include <snicholls/crypto/address/bitcoin.hpp>
#include <snicholls/crypto/secp256k1/taproot.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <benchmark/benchmark.h>

#include <array>
#include <cstdio>
#include <string_view>

using namespace snicholls::crypto::secp256k1;
namespace address = snicholls::crypto::address;
using snicholls::crypto::test::hex;

namespace {
// BIP-341's first key-path vector
const auto key_bytes = hex<32>("6b973d88838f27366ed61c9ad6367663045cb456e28335c109e30717ae0c6baa");
const xonly_public_key bip86_internal{hex<32>("cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115")};

void TaprootOutputKey(benchmark::State& state)
{
    for (auto _ : state)
        benchmark::DoNotOptimize(taproot_output_key(bip86_internal));
}
BENCHMARK(TaprootOutputKey);

void TaprootTweakedKey(benchmark::State& state)
{
    const auto key = private_key::from_bytes(key_bytes).unwrap();
    for (auto _ : state)
        benchmark::DoNotOptimize(taproot_tweaked_key(key));
}
BENCHMARK(TaprootTweakedKey);

void TapleafHash(benchmark::State& state)
{
    const auto script = hex<34>("20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac");
    for (auto _ : state)
        benchmark::DoNotOptimize(tapleaf_hash(script));
}
BENCHMARK(TapleafHash);

void P2trAddress(benchmark::State& state)
{
    const auto pub = private_key::from_bytes(key_bytes).unwrap().public_key();
    for (auto _ : state)
        benchmark::DoNotOptimize(address::p2tr_address(pub));
}
BENCHMARK(P2trAddress);
} // namespace

int main(int argc, char** argv)
{
    const auto output = taproot_output_key(bip86_internal);
    const auto tweaked = taproot_tweaked_key(private_key::from_bytes(key_bytes).unwrap());
    const auto text = output ? address::p2tr_output_address(output->key) : address::p2tr_output_address(bip86_internal);
    if (!output || !tweaked || !text ||
        std::string_view(text->data(), text->size()) != "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr" ||
        tweaked->reveal()[0] != 0x24 || tweaked->reveal()[31] != 0xd9) {
        std::fprintf(stderr, "taproot_benchmark: BIP-86's and BIP-341's vectors do not come out; refusing to benchmark\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
