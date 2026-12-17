//
//  aead_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  aead/aead.hpp: what the two forms of the interface cost. ChaCha20-Poly1305 sealed by the free function, through
//  the aead_like model, through aead_interface, and through a model made from an interface object.
//
#include <snicholls/crypto/aead/aead.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <benchmark/benchmark.h>

#include <cstdio>
#include <string_view>
#include <vector>

namespace {

namespace aead = snicholls::crypto::aead;
using snicholls::crypto::test::hex;

constexpr auto key = hex<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
constexpr auto nonce = hex<12>("070000004041424344454647");
using from_object = aead::aead_from_interface<aead::aead_of<aead::chacha20_poly1305>, 32, 12, 16>;

void AeadSealFreeFunction(benchmark::State& state)
{
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(state.range(0)), 7);
    for (auto _ : state)
        benchmark::DoNotOptimize(aead::chacha20_poly1305_seal(key, nonce, {}, buf, buf));
    state.SetBytesProcessed(state.iterations() * state.range(0));
}
BENCHMARK(AeadSealFreeFunction)->Arg(64)->Arg(16384);

template <aead::aead_like A>
void AeadSealModel(benchmark::State& state)
{
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(state.range(0)), 7);
    for (auto _ : state)
        benchmark::DoNotOptimize(A::seal(key, nonce, {}, buf, buf));
    state.SetBytesProcessed(state.iterations() * state.range(0));
}
BENCHMARK(AeadSealModel<aead::chacha20_poly1305>)->Name("AeadSealModel")->Arg(64)->Arg(16384);
BENCHMARK(AeadSealModel<from_object>)->Name("AeadSealModelFromInterface")->Arg(64)->Arg(16384);

void AeadSealInterface(benchmark::State& state)
{
    const aead::aead_interface* a = &aead::aead_of<aead::chacha20_poly1305>;
    benchmark::DoNotOptimize(a);
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(state.range(0)), 7);
    aead::tag tag{};
    for (auto _ : state) {
        benchmark::DoNotOptimize(a->seal(key, nonce, {}, buf, buf, tag));
        benchmark::DoNotOptimize(tag);
    }
    state.SetBytesProcessed(state.iterations() * state.range(0));
}
BENCHMARK(AeadSealInterface)->Arg(64)->Arg(16384);

} // namespace

int main(int argc, char** argv)
{
    constexpr std::string_view s = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const std::vector<std::uint8_t> pt(s.begin(), s.end());
    std::vector<std::uint8_t> ct(pt.size());
    aead::tag tag{};
    const aead::aead_interface& a = aead::aead_of<aead::chacha20_poly1305>;
    if (!a.seal(key, nonce, hex<12>("50515253c0c1c2c3c4c5c6c7"), pt, ct, tag).is_ok() || tag != hex<16>("1ae10b594f09e26a7e902ecbd0600691")) {
        std::fprintf(stderr, "aead_benchmark: RFC 8439's tag does not reproduce through the interface; refusing to time it\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    if (benchmark::ReportUnrecognizedArguments(argc, argv))
        return 1;
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
