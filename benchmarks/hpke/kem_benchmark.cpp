//
//  kem_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// HPKE's KEMs (constant time): DeriveKeyPair, Encap, Decap, AuthEncap and AuthDecap for DHKEM(X25519, HKDF-SHA256) and
// DHKEM(P-256, HKDF-SHA256). Refuses to run unless RFC 9180's encapsulations reproduce (appendix A.2.1 and A.4.4).
#include <snicholls/crypto/hpke/kem.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <benchmark/benchmark.h>

#include <algorithm>
#include <cstdio>

namespace {

using namespace snicholls::crypto;
using snicholls::crypto::test::hex;

constexpr auto x_ikm_e = hex<32>("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
constexpr auto x_ikm_r = hex<32>("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df");
constexpr auto x_secret = hex<32>("0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7");
constexpr auto p_ikm_e = hex<32>("f228860ce5a3c55199094bd799602113d6afcd860f9fc57ad0ba2bf90dc6b4d6");
constexpr auto p_ikm_r = hex<32>("ae64a8fd36e1ba98611029e15ce8768dd8ed535b965ffb9d2c36eceaef241d5d");
constexpr auto p_ikm_s = hex<32>("43104f973f42df8449edaea18506159f92ad7b17cf60e93ddb13d1820a233654");
constexpr auto p_secret = hex<32>("7c6c091d7cfff77a14cb4b84c7601d4cdeecce18289367fd399e5740e42063a9");

template <class Kem>
void HpkeKemDeriveKeyPair(benchmark::State& state)
{
    for (auto _ : state)
        benchmark::DoNotOptimize(Kem::derive_key_pair(p_ikm_r));
}
BENCHMARK(HpkeKemDeriveKeyPair<hpke::dhkem_x25519_hkdf_sha256>);
BENCHMARK(HpkeKemDeriveKeyPair<hpke::dhkem_p256_hkdf_sha256>);

template <class Kem>
void HpkeKemEncap(benchmark::State& state)
{
    const auto pk = Kem::derive_key_pair(p_ikm_r).unwrap().public_part();
    for (auto _ : state)
        benchmark::DoNotOptimize(Kem::encap(pk, p_ikm_e));
}
BENCHMARK(HpkeKemEncap<hpke::dhkem_x25519_hkdf_sha256>);
BENCHMARK(HpkeKemEncap<hpke::dhkem_p256_hkdf_sha256>);

template <class Kem>
void HpkeKemDecap(benchmark::State& state)
{
    const auto sk = Kem::derive_key_pair(p_ikm_r).unwrap();
    const auto enc = Kem::encap(sk.public_part(), p_ikm_e).unwrap().enc;
    for (auto _ : state)
        benchmark::DoNotOptimize(Kem::decap(enc, sk));
}
BENCHMARK(HpkeKemDecap<hpke::dhkem_x25519_hkdf_sha256>);
BENCHMARK(HpkeKemDecap<hpke::dhkem_p256_hkdf_sha256>);

template <class Kem>
void HpkeKemAuthEncap(benchmark::State& state)
{
    const auto pk = Kem::derive_key_pair(p_ikm_r).unwrap().public_part();
    const auto sender = Kem::derive_key_pair(p_ikm_s).unwrap();
    for (auto _ : state)
        benchmark::DoNotOptimize(Kem::auth_encap(pk, sender, p_ikm_e));
}
BENCHMARK(HpkeKemAuthEncap<hpke::dhkem_x25519_hkdf_sha256>);
BENCHMARK(HpkeKemAuthEncap<hpke::dhkem_p256_hkdf_sha256>);

template <class Kem>
void HpkeKemAuthDecap(benchmark::State& state)
{
    const auto sk = Kem::derive_key_pair(p_ikm_r).unwrap();
    const auto sender = Kem::derive_key_pair(p_ikm_s).unwrap();
    const auto enc = Kem::auth_encap(sk.public_part(), sender, p_ikm_e).unwrap().enc;
    for (auto _ : state)
        benchmark::DoNotOptimize(Kem::auth_decap(enc, sk, sender.public_part()));
}
BENCHMARK(HpkeKemAuthDecap<hpke::dhkem_x25519_hkdf_sha256>);
BENCHMARK(HpkeKemAuthDecap<hpke::dhkem_p256_hkdf_sha256>);

bool vectors_reproduce()
{
    using x = hpke::dhkem_x25519_hkdf_sha256;
    using p = hpke::dhkem_p256_hkdf_sha256;
    const auto x_sk = x::derive_key_pair(x_ikm_r).unwrap();
    const auto x_made = x::encap(x_sk.public_part(), x_ikm_e);
    if (!x_made.is_ok() || !std::equal(x_secret.begin(), x_secret.end(), x_made->shared_secret.reveal().begin()))
        return false;
    const auto x_back = x::decap(x_made->enc, x_sk);
    if (!x_back.is_ok() || !(*x_back == x_made->shared_secret))
        return false;
    const auto p_sk = p::derive_key_pair(p_ikm_r).unwrap();
    const auto p_sender = p::derive_key_pair(p_ikm_s).unwrap();
    const auto p_made = p::auth_encap(p_sk.public_part(), p_sender, p_ikm_e);
    if (!p_made.is_ok() || !std::equal(p_secret.begin(), p_secret.end(), p_made->shared_secret.reveal().begin()))
        return false;
    const auto p_back = p::auth_decap(p_made->enc, p_sk, p_sender.public_part());
    return p_back.is_ok() && *p_back == p_made->shared_secret;
}

} // namespace

int main(int argc, char** argv)
{
    if (!vectors_reproduce()) {
        std::fprintf(stderr, "kem_benchmark: RFC 9180's encapsulations do not reproduce; refusing to time a wrong implementation\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    if (benchmark::ReportUnrecognizedArguments(argc, argv))
        return 1;
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
