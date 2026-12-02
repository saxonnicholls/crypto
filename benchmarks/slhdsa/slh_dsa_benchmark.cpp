//
//  slh_dsa_benchmark.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// SLH-DSA (FIPS 205): key generation, signing (constant time in the private key) and verification (variable
// time, public data) for the small and the fast set of each hash family at category 1, and the fast sets at
// category 5. Signing with a small set is of the order of a second: that is the scheme, not the code. Refuses to
// run unless NIST's ACVP key generation vectors for the four category 1 sets and an ACVP signature come out.
#include <snicholls/crypto/slhdsa/slh_dsa.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <benchmark/benchmark.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace {

namespace slhdsa = snicholls::crypto::slhdsa;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::to_hex;

// ACVP SLH-DSA-keyGen-FIPS205, tcId 1 (SHA2-128s), 11 (SHAKE-128s), 21 (SHA2-128f) and 31 (SHAKE-128f)
struct key_vector {
    std::string_view sk_seed, sk_prf, pk_seed, pk;
};
constexpr key_vector sha2_128s_key{"1010a04fbdbbe331ef54e52b4e58bcb0", "0a7334ac5998af386cd155d989d6246c", "50db57e8f03f02b7c670e4611f07c8cf",
                                   "50db57e8f03f02b7c670e4611f07c8cf3c91e93cd3e8586312337465d64b2056"};
constexpr key_vector shake_128s_key{"c13b555bad20c172b8702e3089583b24", "be3132e870df144768c86f9cf7c03005", "54196874e067b61054299203378df038",
                                    "54196874e067b61054299203378df038c4745d9ca27f6a09ca30b1e66f77c406"};
constexpr key_vector sha2_128f_key{"e5a7e79dc46b94bde6cbffc93ecad53c", "2598a43798e5e2b37ce6554ee2e0b94a", "0fe9f62e3bfe273ba8e205bf8b4d8e24",
                                   "0fe9f62e3bfe273ba8e205bf8b4d8e2487bdf348ee063567c9e4f05fbd7bd7a6"};
constexpr key_vector shake_128f_key{"f90d489f34b126b49fa16c118464c33a", "59bb92c38104a17ec8a779a284f1c881", "4da13165d75c1ab54de5ef827cd52e57",
                                    "4da13165d75c1ab54de5ef827cd52e57e638b304afe165140d9fd0934b110563"};

// ACVP SLH-DSA-sigGen-FIPS205, tcId 138: SLH-DSA-SHAKE-128f, the internal interface, deterministic. The expected
// signature is 17,088 bytes; this is its SHA-256
constexpr std::string_view acvp_138_sk = "570d6784092786a39a854d6635182ccd008538566572c2451ee03ffa572e88ab"
                                         "25998f0660d7ad9eeba72a164bcd664659f20fb66ff806c7831639d0cb16905e";
constexpr std::string_view acvp_138_message =
    "098063c699f75624e74f7687420be689c495c6428b20e7315e6d07d594fce011c18550b2e51623d3ddf011f630f9bfaceb70b635c4a6c45a"
    "3348dcbcca3415f845a78002b7d2fa7acb8be84f7a1a793b2ad109a9f525b942880884df90ee5ec6408c10aa34e97ef41aab5b7ee84c63b7"
    "286cab28fa55855652b5ec36c614252609d09cded2a1a7d5fa03ff7a7b0cf7743f4bf4b5156796dc6be34cdcbf79f81925d68adfc0a2031d"
    "22c1909032f0399e91abafbe2e4bfd93b05c81d6bfca978a94326bb5ab881fee0a230113fa4639ecb90ba656038c4c918c3568e0900d4124"
    "d48ad76cddf3aa3802b34b7adc89c8183d12e400ef6b156c9e49a855c122a1569ede9dc35f77ff9d0c96c219f9ebda348b29023264df0271"
    "4e37e3dc91b6cec4cc4465b7be5442404448e0f2dd64a38225390c8fe76e9a04965b17a2b744e5ec889f7d9d6d006e98b9e9a0fee498cd66"
    "da9a2076a356644ae1d3b72cecfc29e547c58baaca7e1d46b0b0e64bb97cd84d88049fe0292cb11349481b8a461e48a035597bbde6556a79"
    "7b4aa3556aae93fd5efe4b349d5e3fc28271ff35f89890540550f94c7a364cd3393d3f68ef3485497e1323d7734ef12ea6f5f33329a4b6bb"
    "b39389eff7111081d6be838f8de5b875a528d9af5444e78f40f15e8ab82392bccccd4ea8a92a7257c2781c5add311f0480ac56bc60838801"
    "3b33196a69d3faf21961c1adea3921fbe43a32dd4623c3595bc75eb215ac1d8d7a39e1cb255792f455627ea18b7bccdf5e6c687e10033a1d"
    "ff3fc1fbc84f5597024d29b61880684db843e08140c2991dc226016b4420daa4eff94b8ea54a3835e3be63";
constexpr std::string_view acvp_138_signature_sha256 = "d1f4919fbb92011c5ad7c9e83e5c72d8430a74476ac4695f75c9e016d7e3de3e";

const std::vector<std::uint8_t> message{'a', ' ', 'r', 'e', 'l', 'e', 'a', 's', 'e', ' ', 'm', 'a', 'n', 'i', 'f', 'e', 's', 't'};

// The seeds through a function that is not constexpr, so that no compiler tries a key generation of its own
template <class P>
slhdsa::private_key<P> key_of(const key_vector& v)
{
    const auto sk_seed = hex_bytes(v.sk_seed), sk_prf = hex_bytes(v.sk_prf), pk_seed = hex_bytes(v.pk_seed);
    return slhdsa::keygen_internal<P>(std::span<const std::uint8_t, P::n>(sk_seed.data(), P::n), std::span<const std::uint8_t, P::n>(sk_prf.data(), P::n),
                                      std::span<const std::uint8_t, P::n>(pk_seed.data(), P::n));
}

// For the sets without a vector above: seeds that count
template <class P>
slhdsa::private_key<P> counted_key()
{
    std::vector<std::uint8_t> seeds(3 * P::n);
    for (std::size_t i = 0; i < seeds.size(); ++i)
        seeds[i] = static_cast<std::uint8_t>(i);
    return slhdsa::keygen_internal<P>(std::span<const std::uint8_t, P::n>(seeds.data(), P::n), std::span<const std::uint8_t, P::n>(seeds.data() + P::n, P::n),
                                      std::span<const std::uint8_t, P::n>(seeds.data() + 2 * P::n, P::n));
}

template <class P>
void SlhDsaKeyGen(benchmark::State& state)
{
    for (auto _ : state) {
        auto key = counted_key<P>();
        benchmark::DoNotOptimize(key);
    }
}

template <class P>
void SlhDsaSign(benchmark::State& state)
{
    const auto key = counted_key<P>();
    const auto sig = std::make_unique<slhdsa::signature<P>>();
    for (auto _ : state) {
        auto r = slhdsa::sign_deterministic<P>(key, message, {}, *sig);
        benchmark::DoNotOptimize(r);
        benchmark::DoNotOptimize(sig->data());
    }
}

template <class P>
void SlhDsaVerify(benchmark::State& state)
{
    const auto key = counted_key<P>();
    const auto pk = key.public_key();
    const auto sig = std::make_unique<slhdsa::signature<P>>();
    if (!slhdsa::sign_deterministic<P>(key, message, {}, *sig).is_ok()) {
        state.SkipWithError("signing failed");
        return;
    }
    for (auto _ : state) {
        auto r = slhdsa::verify<P>(pk, message, *sig, {});
        benchmark::DoNotOptimize(r);
    }
}

BENCHMARK(SlhDsaKeyGen<slhdsa::sha2_128s>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaSign<slhdsa::sha2_128s>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaVerify<slhdsa::sha2_128s>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaKeyGen<slhdsa::sha2_128f>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaSign<slhdsa::sha2_128f>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaVerify<slhdsa::sha2_128f>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaKeyGen<slhdsa::shake_128s>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaSign<slhdsa::shake_128s>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaVerify<slhdsa::shake_128s>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaKeyGen<slhdsa::shake_128f>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaSign<slhdsa::shake_128f>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaVerify<slhdsa::shake_128f>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaKeyGen<slhdsa::sha2_256f>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaSign<slhdsa::sha2_256f>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaVerify<slhdsa::sha2_256f>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaKeyGen<slhdsa::shake_256f>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaSign<slhdsa::shake_256f>)->Unit(benchmark::kMillisecond);
BENCHMARK(SlhDsaVerify<slhdsa::shake_256f>)->Unit(benchmark::kMillisecond);

template <class P>
bool key_comes_out(const key_vector& v)
{
    return to_hex(key_of<P>(v).public_key().bytes) == v.pk;
}

bool signature_comes_out()
{
    using P = slhdsa::shake_128f;
    const auto sk = slhdsa::private_key<P>::from_bytes(hex_bytes(acvp_138_sk));
    const auto msg = hex_bytes(acvp_138_message);
    const auto sig = std::make_unique<slhdsa::signature<P>>();
    if (!sk.is_ok() || !slhdsa::sign_internal<P>(msg, sk.unwrap(), *sig).is_ok())
        return false;
    return to_hex(snicholls::crypto::detail::sha256::hash(*sig)) == acvp_138_signature_sha256 &&
           slhdsa::verify_internal<P>(msg, *sig, sk.unwrap().public_key()).is_ok();
}

} // namespace

int main(int argc, char** argv)
{
    if (!key_comes_out<slhdsa::sha2_128s>(sha2_128s_key) || !key_comes_out<slhdsa::shake_128s>(shake_128s_key) ||
        !key_comes_out<slhdsa::sha2_128f>(sha2_128f_key) || !key_comes_out<slhdsa::shake_128f>(shake_128f_key) || !signature_comes_out()) {
        std::fprintf(stderr, "slh_dsa_benchmark: NIST's ACVP vectors do not reproduce; refusing to benchmark\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
