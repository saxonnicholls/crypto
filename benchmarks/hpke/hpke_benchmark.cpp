//
//  hpke_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// HPKE (constant time): the sender's and the recipient's setup in Base and Auth mode, a context's seal and open of 64
// bytes and of 16 kB, an export, and the single-shot seal and open, on DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
// ChaCha20Poly1305 and on DHKEM(P-256, HKDF-SHA256), HKDF-SHA512, AES-256-GCM. Refuses to run unless RFC 9180's
// appendix A.2.1 and A.4.4 reproduce.
#include <snicholls/crypto/hpke/hpke.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <benchmark/benchmark.h>

#include <array>
#include <cstdio>
#include <string>
#include <vector>

namespace {

using namespace snicholls::crypto;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::to_hex;

using x_suite = hpke::suite<hpke::dhkem_x25519_hkdf_sha256, hpke::hkdf_sha256, hpke::chacha20_poly1305>;
using p_suite = hpke::suite<hpke::dhkem_p256_hkdf_sha256, hpke::hkdf_sha512, hpke::aes256_gcm>;

constexpr auto info = hex<20>("4f6465206f6e2061204772656369616e2055726e");
constexpr auto psk = hex<32>("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82");
constexpr auto psk_id = hex<22>("456e6e796e20447572696e206172616e204d6f726961");
constexpr auto aad = hex<7>("436f756e742d30");
constexpr auto plaintext = hex<29>("4265617574792069732074727574682c20747275746820626561757479");

// The key material of a suite: RFC 9180's ikmE, ikmR and ikmS for its KEM
template <class Suite>
struct keys;
template <>
struct keys<x_suite> {
    static constexpr auto ikm_e = hex<32>("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
    static constexpr auto ikm_r = hex<32>("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df");
    static constexpr auto ikm_s = hex<32>("43104f973f42df8449edaea18506159f92ad7b17cf60e93ddb13d1820a233654");
    using kem = hpke::dhkem_x25519_hkdf_sha256;
};
template <>
struct keys<p_suite> {
    static constexpr auto ikm_e = hex<32>("f228860ce5a3c55199094bd799602113d6afcd860f9fc57ad0ba2bf90dc6b4d6");
    static constexpr auto ikm_r = hex<32>("ae64a8fd36e1ba98611029e15ce8768dd8ed535b965ffb9d2c36eceaef241d5d");
    static constexpr auto ikm_s = hex<32>("43104f973f42df8449edaea18506159f92ad7b17cf60e93ddb13d1820a233654");
    using kem = hpke::dhkem_p256_hkdf_sha256;
};

template <class Suite>
void HpkeSetupBaseS(benchmark::State& state)
{
    const auto pk = keys<Suite>::kem::derive_key_pair(keys<Suite>::ikm_r).unwrap().public_part();
    for (auto _ : state)
        benchmark::DoNotOptimize(Suite::setup_base_s(pk, info, keys<Suite>::ikm_e));
}
BENCHMARK(HpkeSetupBaseS<x_suite>);
BENCHMARK(HpkeSetupBaseS<p_suite>);

template <class Suite>
void HpkeSetupBaseR(benchmark::State& state)
{
    const auto sk = keys<Suite>::kem::derive_key_pair(keys<Suite>::ikm_r).unwrap();
    const auto enc = Suite::setup_base_s(sk.public_part(), info, keys<Suite>::ikm_e).unwrap().enc;
    for (auto _ : state)
        benchmark::DoNotOptimize(Suite::setup_base_r(enc, sk, info));
}
BENCHMARK(HpkeSetupBaseR<x_suite>);
BENCHMARK(HpkeSetupBaseR<p_suite>);

template <class Suite>
void HpkeSetupAuthPskS(benchmark::State& state)
{
    const auto pk = keys<Suite>::kem::derive_key_pair(keys<Suite>::ikm_r).unwrap().public_part();
    const auto sender = keys<Suite>::kem::derive_key_pair(keys<Suite>::ikm_s).unwrap();
    for (auto _ : state)
        benchmark::DoNotOptimize(Suite::setup_auth_psk_s(pk, info, psk, psk_id, sender, keys<Suite>::ikm_e));
}
BENCHMARK(HpkeSetupAuthPskS<x_suite>);
BENCHMARK(HpkeSetupAuthPskS<p_suite>);

template <class Suite>
void HpkeSetupAuthPskR(benchmark::State& state)
{
    const auto sk = keys<Suite>::kem::derive_key_pair(keys<Suite>::ikm_r).unwrap();
    const auto sender = keys<Suite>::kem::derive_key_pair(keys<Suite>::ikm_s).unwrap();
    const auto enc = Suite::setup_auth_psk_s(sk.public_part(), info, psk, psk_id, sender, keys<Suite>::ikm_e).unwrap().enc;
    for (auto _ : state)
        benchmark::DoNotOptimize(Suite::setup_auth_psk_r(enc, sk, info, psk, psk_id, sender.public_part()));
}
BENCHMARK(HpkeSetupAuthPskR<x_suite>);
BENCHMARK(HpkeSetupAuthPskR<p_suite>);

// One context sealing message after message, each of state.range(0) bytes
template <class Suite>
void HpkeContextSeal(benchmark::State& state)
{
    const auto pk = keys<Suite>::kem::derive_key_pair(keys<Suite>::ikm_r).unwrap().public_part();
    auto sent = Suite::setup_base_s(pk, info, keys<Suite>::ikm_e).unwrap();
    const std::vector<std::uint8_t> message(static_cast<std::size_t>(state.range(0)), 0x42);
    std::vector<std::uint8_t> ciphertext(message.size() + 16);
    for (auto _ : state) {
        benchmark::DoNotOptimize(sent.context.seal(aad, message, ciphertext));
        benchmark::DoNotOptimize(ciphertext.data());
    }
    state.SetBytesProcessed(state.iterations() * state.range(0));
}
BENCHMARK(HpkeContextSeal<x_suite>)->Arg(64)->Arg(16384);
BENCHMARK(HpkeContextSeal<p_suite>)->Arg(64)->Arg(16384);

// A sender and a recipient in step: one message sealed and opened in each iteration (subtract HpkeContextSeal for open)
template <class Suite>
void HpkeContextSealAndOpen(benchmark::State& state)
{
    const auto sk = keys<Suite>::kem::derive_key_pair(keys<Suite>::ikm_r).unwrap();
    auto sent = Suite::setup_base_s(sk.public_part(), info, keys<Suite>::ikm_e).unwrap();
    auto received = Suite::setup_base_r(sent.enc, sk, info).unwrap();
    const std::vector<std::uint8_t> message(static_cast<std::size_t>(state.range(0)), 0x42);
    std::vector<std::uint8_t> ciphertext(message.size() + 16), opened(message.size());
    bool all = true;
    for (auto _ : state) {
        all &= sent.context.seal(aad, message, ciphertext).is_ok();
        all &= received.open(aad, ciphertext, opened).is_ok();
        benchmark::DoNotOptimize(opened.data());
    }
    if (!all)
        state.SkipWithError("a message did not open");
    state.SetBytesProcessed(state.iterations() * state.range(0));
}
BENCHMARK(HpkeContextSealAndOpen<x_suite>)->Arg(64)->Arg(16384);
BENCHMARK(HpkeContextSealAndOpen<p_suite>)->Arg(64)->Arg(16384);

template <class Suite>
void HpkeExport32(benchmark::State& state)
{
    const auto pk = keys<Suite>::kem::derive_key_pair(keys<Suite>::ikm_r).unwrap().public_part();
    const auto sent = Suite::setup_base_s(pk, info, keys<Suite>::ikm_e).unwrap();
    for (auto _ : state)
        benchmark::DoNotOptimize(sent.context.template export_secret<32>(aad));
}
BENCHMARK(HpkeExport32<x_suite>);
BENCHMARK(HpkeExport32<p_suite>);

template <class Suite>
void HpkeSingleShotSeal(benchmark::State& state)
{
    const auto pk = keys<Suite>::kem::derive_key_pair(keys<Suite>::ikm_r).unwrap().public_part();
    std::array<std::uint8_t, plaintext.size() + 16> ciphertext{};
    for (auto _ : state)
        benchmark::DoNotOptimize(Suite::seal_base(pk, info, aad, plaintext, ciphertext, keys<Suite>::ikm_e));
}
BENCHMARK(HpkeSingleShotSeal<x_suite>);
BENCHMARK(HpkeSingleShotSeal<p_suite>);

template <class Suite>
void HpkeSingleShotOpen(benchmark::State& state)
{
    const auto sk = keys<Suite>::kem::derive_key_pair(keys<Suite>::ikm_r).unwrap();
    std::array<std::uint8_t, plaintext.size() + 16> ciphertext{};
    std::array<std::uint8_t, plaintext.size()> opened{};
    const auto enc = Suite::seal_base(sk.public_part(), info, aad, plaintext, ciphertext, keys<Suite>::ikm_e).unwrap();
    for (auto _ : state)
        benchmark::DoNotOptimize(Suite::open_base(enc, sk, info, aad, ciphertext, opened));
}
BENCHMARK(HpkeSingleShotOpen<x_suite>);
BENCHMARK(HpkeSingleShotOpen<p_suite>);

// RFC 9180 A.2.1's first ciphertext (Base) and A.4.4's (AuthPSK), sealed here and opened again
bool vectors_reproduce()
{
    std::array<std::uint8_t, plaintext.size() + 16> ciphertext{};
    std::array<std::uint8_t, plaintext.size()> opened{};
    const auto x_sk = keys<x_suite>::kem::derive_key_pair(keys<x_suite>::ikm_r).unwrap();
    const auto x_enc = x_suite::seal_base(x_sk.public_part(), info, aad, plaintext, ciphertext, keys<x_suite>::ikm_e);
    if (!x_enc.is_ok() || to_hex(ciphertext) != "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28" ||
        !x_suite::open_base(*x_enc, x_sk, info, aad, ciphertext, opened).is_ok() || opened != plaintext)
        return false;
    const auto p_sk = keys<p_suite>::kem::derive_key_pair(keys<p_suite>::ikm_r).unwrap();
    const auto p_sender = keys<p_suite>::kem::derive_key_pair(keys<p_suite>::ikm_s).unwrap();
    const auto p_enc = p_suite::seal_auth_psk(p_sk.public_part(), info, aad, plaintext, ciphertext, psk, psk_id, p_sender, keys<p_suite>::ikm_e);
    return p_enc.is_ok() && to_hex(ciphertext) == "39b23f5c413932ee827c2214644439973869613c670b169d90b5d4ca304af1fd40a04dbc3cba713bf282ee748c" &&
           p_suite::open_auth_psk(*p_enc, p_sk, info, aad, ciphertext, opened, psk, psk_id, p_sender.public_part()).is_ok() && opened == plaintext;
}

} // namespace

int main(int argc, char** argv)
{
    if (!vectors_reproduce()) {
        std::fprintf(stderr, "hpke_benchmark: RFC 9180's ciphertexts do not reproduce; refusing to time a wrong implementation\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    if (benchmark::ReportUnrecognizedArguments(argc, argv))
        return 1;
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
