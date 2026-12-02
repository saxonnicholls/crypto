//
//  hqc_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// HQC-KEM: key generation, encapsulation and decapsulation for HQC-1, HQC-3 and HQC-5, and their one expensive
// part, the dense constant-time multiplication modulo X^n - 1 (one in key generation, two in encapsulation, four
// in decapsulation). Refuses to run unless the reference implementation's first known-answer test of each
// parameter set (release v5.1.0, PQCkemKAT_32.rsp, count 0) reproduces.
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/hqc/hqc.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <benchmark/benchmark.h>

#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>

namespace {

namespace hqc = snicholls::crypto::hqc;
using snicholls::crypto::secret_bytes;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::to_hex;

// Count 0 of each known-answer file: the seed (the same for the three), then the message and salt its generator drew
constexpr auto seed = hex<32>("7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d");
constexpr auto message = hex<32>("8626ed79d451140800e03b59b956f8210e556067407d13dc90fa9e8b872bfb8f");   // its first k bytes
constexpr auto salt_1 = hex<16>("efb3b24da2bcf2c843ff1580ef5a1c1b");
constexpr auto salt_3_and_5 = hex<16>("147c03f7a5bebba406c8fae1874d7f13");

template <class P>
secret_bytes<P::k> message_of()
{
    return secret_bytes<P::k>(std::span<const std::uint8_t, 32>(message).first<P::k>());
}

template <class P>
bool reproduces(std::span<const std::uint8_t, 16> salt, std::string_view ek_sha256, std::string_view ct_sha256, std::string_view shared)
{
    const auto sha256 = [](std::span<const std::uint8_t> data) { return to_hex(snicholls::crypto::detail::sha256::hash(data)); };
    const auto keys = hqc::generate_key_pair<P>(secret_bytes<32>(seed));
    const auto sent = hqc::encapsulate(keys.ek, message_of<P>(), salt);
    return sent.is_ok() && sha256(keys.ek.bytes) == ek_sha256 && sha256(sent.unwrap().ciphertext.bytes) == ct_sha256 &&
           to_hex(sent.unwrap().shared_secret.reveal()) == shared &&
           to_hex(hqc::decapsulate(keys.dk, sent.unwrap().ciphertext).reveal()) == shared;
}

template <class P>
void HqcGenerateKeyPair(benchmark::State& state)
{
    const secret_bytes<32> s(seed);
    for (auto _ : state) {
        auto keys = hqc::generate_key_pair<P>(s);
        benchmark::DoNotOptimize(keys);
    }
}

template <class P>
void HqcEncapsulate(benchmark::State& state)
{
    const auto keys = hqc::generate_key_pair<P>(secret_bytes<32>(seed));
    const auto m = message_of<P>();
    for (auto _ : state) {
        auto sent = hqc::encapsulate(keys.ek, m, salt_3_and_5);
        benchmark::DoNotOptimize(sent);
    }
}

template <class P>
void HqcDecapsulate(benchmark::State& state)
{
    const auto keys = hqc::generate_key_pair<P>(secret_bytes<32>(seed));
    const auto sent = hqc::encapsulate(keys.ek, message_of<P>(), salt_3_and_5);
    for (auto _ : state) {
        auto k = hqc::decapsulate(keys.dk, sent.unwrap().ciphertext);
        benchmark::DoNotOptimize(k);
    }
}

// The implicit rejection takes the same path: side by side with the accepted ciphertext above
template <class P>
void HqcDecapsulateRejected(benchmark::State& state)
{
    const auto keys = hqc::generate_key_pair<P>(secret_bytes<32>(seed));
    auto c = hqc::encapsulate(keys.ek, message_of<P>(), salt_3_and_5).unwrap().ciphertext;
    c.bytes[7] ^= 0x20;
    for (auto _ : state) {
        auto k = hqc::decapsulate(keys.dk, c);
        benchmark::DoNotOptimize(k);
    }
}

template <class P>
void HqcMultiply(benchmark::State& state)
{
    hqc::detail::xof ctx;
    ctx.update(seed);
    hqc::detail::vec<P> sparse{}, dense{}, product{};
    hqc::detail::sample_fixed_weight_biased<P>(ctx, sparse, P::omega_r);
    hqc::detail::sample_vector<P>(ctx, dense);
    for (auto _ : state) {
        hqc::detail::multiply<P>(product, sparse, dense);
        benchmark::DoNotOptimize(product);
    }
}

BENCHMARK(HqcGenerateKeyPair<hqc::hqc_1>)->Unit(benchmark::kMillisecond);
BENCHMARK(HqcEncapsulate<hqc::hqc_1>)->Unit(benchmark::kMillisecond);
BENCHMARK(HqcDecapsulate<hqc::hqc_1>)->Unit(benchmark::kMillisecond);
BENCHMARK(HqcGenerateKeyPair<hqc::hqc_3>)->Unit(benchmark::kMillisecond);
BENCHMARK(HqcEncapsulate<hqc::hqc_3>)->Unit(benchmark::kMillisecond);
BENCHMARK(HqcDecapsulate<hqc::hqc_3>)->Unit(benchmark::kMillisecond);
BENCHMARK(HqcDecapsulateRejected<hqc::hqc_3>)->Unit(benchmark::kMillisecond);
BENCHMARK(HqcGenerateKeyPair<hqc::hqc_5>)->Unit(benchmark::kMillisecond);
BENCHMARK(HqcEncapsulate<hqc::hqc_5>)->Unit(benchmark::kMillisecond);
BENCHMARK(HqcDecapsulate<hqc::hqc_5>)->Unit(benchmark::kMillisecond);
BENCHMARK(HqcMultiply<hqc::hqc_1>)->Unit(benchmark::kMillisecond);
BENCHMARK(HqcMultiply<hqc::hqc_3>)->Unit(benchmark::kMillisecond);
BENCHMARK(HqcMultiply<hqc::hqc_5>)->Unit(benchmark::kMillisecond);

} // namespace

int main(int argc, char** argv)
{
    const bool ok =
        reproduces<hqc::hqc_1>(salt_1, "bcdb395f7b6b95c6526bdf9bd5a0570e28037ccb0e1bdb44e23d7c7ed98500f3",
                               "ed9be65c0dc1174c7340f8cf97961a41614b69421c0d4d60061f8a4deed0c8d0",
                               "68e999c2931d37540dbc4a295c505ac3fc778a68917276cc66703b5217678f48") &&
        reproduces<hqc::hqc_3>(salt_3_and_5, "56d8770b54af7deb645c83f996580dbf5c0c82793b5a79003c61885468bdb62c",
                               "1358850b9b18e841139e918642725895e769b3fa365b63d11ea624a9dc34246f",
                               "8b7e784fd0a71aa2ad8ba0bb603787158206af84d0c68a5334cada2f930a411f") &&
        reproduces<hqc::hqc_5>(salt_3_and_5, "3223da019014e832c23548b0614b93aedeb0dbeaa9c0a75547e937e8e9a03b9d",
                               "c85b8be0a406ef1e8b14bc06a4b523c40e2eebd460c1bc1bfadc6eca38190d89",
                               "5f6ec41a35aad41d438c9096b96838e49b98cbc5b0d7d2a18330572f37beebb3");
    if (!ok) {
        std::fprintf(stderr, "hqc_benchmark: the reference release's known-answer tests do not reproduce; refusing to benchmark\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
