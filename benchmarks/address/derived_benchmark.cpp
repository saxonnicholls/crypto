//
//  derived_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// The address of an extended public key's child: the public derivation alone, then with the Ethereum and the TRON
// address, and the extended public key read from its text. Refused unless the development mnemonic's first account
// comes out.
#include <snicholls/crypto/address/derived.hpp>

#include <benchmark/benchmark.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

namespace {

namespace a = snicholls::crypto::address;
namespace hd = snicholls::crypto::hd;

constexpr std::string_view account_text =
    "xpub6DyUKdwoLWmUJ4Tn9Bbsdtx7B5Ws18mEN19e5HT52ikE53FiUheSQXrZUNPovqfyKmw4579A1Mm3GXXKM39N64uooBfJ4tNAzFsEbodRTx4";

const hd::extended_public_key& account()
{
    static const hd::extended_public_key k = hd::extended_public_key::parse(account_text).unwrap();
    return k;
}

void ParseExtendedPublicKey(benchmark::State& state)
{
    for (auto _ : state)
        benchmark::DoNotOptimize(hd::extended_public_key::parse(account_text));
}
BENCHMARK(ParseExtendedPublicKey);

void PublicChildAlone(benchmark::State& state)
{
    const auto& k = account();
    std::uint32_t i = 0;
    for (auto _ : state)
        benchmark::DoNotOptimize(k.derive_child(i++ & 0x7fffffffu));
}
BENCHMARK(PublicChildAlone);

void EthereumAddressAt(benchmark::State& state)
{
    const auto& k = account();
    std::uint32_t i = 0;
    for (auto _ : state)
        benchmark::DoNotOptimize(a::ethereum_address_at(k, i++ & 0x7fffffffu));
}
BENCHMARK(EthereumAddressAt);

void TronAddressAt(benchmark::State& state)
{
    const auto& k = account();
    std::uint32_t i = 0;
    for (auto _ : state)
        benchmark::DoNotOptimize(a::tron_address_at(k, i++ & 0x7fffffffu));
}
BENCHMARK(TronAddressAt);

void P2wpkhAddressAt(benchmark::State& state)
{
    const auto& k = account();
    std::uint32_t i = 0;
    for (auto _ : state)
        benchmark::DoNotOptimize(a::p2wpkh_address_at(k, i++ & 0x7fffffffu));
}
BENCHMARK(P2wpkhAddressAt);

} // namespace

int main(int argc, char** argv)
{
    const auto first = a::ethereum_address_at(account(), 0);
    if (!first || std::string(first->data(), first->size()) != "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266") {
        std::fprintf(stderr, "derived_benchmark: the development mnemonic's first account does not come out; refusing to benchmark\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
