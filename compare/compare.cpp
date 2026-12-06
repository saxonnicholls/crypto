//
//  compare.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  The library timed beside the known ones, on the same inputs: libsecp256k1 (secp256k1), libsodium (Ed25519,
//  X25519, ChaCha20-Poly1305, AES-256-GCM), OpenSSL (Ed25519, X25519, P-256, RSA, the two AEADs) and liboqs
//  (ML-KEM-768, HQC-3, ML-DSA-65, SLH-DSA-SHA2-128f). Test-only,
//  built with -DSNICHOLLS_CRYPTO_BUILD_COMPARE=ON in the oracle image; compare/run.sh runs it and
//  scripts/compare_md.py writes COMPARISON.md from its output.
//
//  A benchmark is named <Operation>/<library>, with /<bytes> after it for the AEADs. Before anything is timed the
//  libraries are made to agree: byte for byte where the operation is deterministic (RFC 6979 and BIP-340
//  signatures, Ed25519, the shared secrets, the AEADs' ciphertext and tag, RSA PKCS#1 v1.5), and by verifying each
//  other's signature where it is not (OpenSSL's ECDSA nonces are random). The post-quantum ones: ML-KEM's keys,
//  ciphertext and secret byte for byte from the same seeds; ML-DSA and SLH-DSA by each side verifying the other's
//  signature. A disagreement refuses the run. HQC is the one exception, stated at its check: the two libraries
//  follow different versions of a specification that is not yet a standard.
//
//  What is compared is what an application calls. Each library keeps its own key object, made once outside the
//  timed loop; the work inside the loop is one operation.
//
#include <snicholls/crypto/aead/aes256_gcm.hpp>
#include <snicholls/crypto/aead/chacha20_poly1305.hpp>
#include <snicholls/crypto/curve25519/ed25519.hpp>
#include <snicholls/crypto/curve25519/x25519.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/hqc/hqc.hpp>
#include <snicholls/crypto/mldsa/ml_dsa.hpp>
#include <snicholls/crypto/mlkem/ml_kem.hpp>
#include <snicholls/crypto/p256/ecdh.hpp>
#include <snicholls/crypto/p256/ecdsa.hpp>
#include <snicholls/crypto/rsa/sign.hpp>
#include <snicholls/crypto/secp256k1/ecdsa.hpp>
#include <snicholls/crypto/secp256k1/schnorr.hpp>
#include <snicholls/crypto/slhdsa/slh_dsa.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/rsa_test_key.hpp>

#include <benchmark/benchmark.h>

#include <oqs/oqs.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdh.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/x509.h>
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_recovery.h>
#include <secp256k1_schnorrsig.h>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace {

namespace c = snicholls::crypto;
using c::test::hex;
using c::test::hex_bytes;
using bytes32 = std::array<std::uint8_t, 32>;
using bytes64 = std::array<std::uint8_t, 64>;

// Published keys only: RFC 6979's and RFC 8032's, RFC 7748's, Wycheproof's RSA key
constexpr auto k1_key = hex<32>("0000000000000000000000000000000000000000000000000000000000000001");
constexpr auto ed_seed = hex<32>("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
constexpr auto x_secret = hex<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
constexpr auto x_peer = hex<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
constexpr auto p256_key = hex<32>("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
constexpr auto p256_peer = hex<32>("5449836690d75caf29f0dd029ddb31b3ddb8aba9d2d515c5012465e817d4a9dc");
constexpr auto aead_key = hex<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
constexpr auto aead_nonce = hex<12>("070000004041424344454647");
constexpr std::string_view text = "Satoshi Nakamoto";

bytes32 message_hash()
{
    return c::detail::sha256::hash(c::test::bytes_of(text));
}

std::span<const std::uint8_t> message()
{
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

// ---------------------------------------------------------------------------------------------------------------
// secp256k1: this library and libsecp256k1
// ---------------------------------------------------------------------------------------------------------------

secp256k1_context* k1()
{
    static secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    return ctx;
}

void Secp256k1PublicKey_snicholls(benchmark::State& state)
{
    const auto key = c::secp256k1::private_key::from_bytes(k1_key).unwrap();
    for (auto _ : state)
        benchmark::DoNotOptimize(key.public_key());
}
void Secp256k1PublicKey_libsecp256k1(benchmark::State& state)
{
    secp256k1_pubkey pk;
    for (auto _ : state) {
        benchmark::DoNotOptimize(secp256k1_ec_pubkey_create(k1(), &pk, k1_key.data()));
        benchmark::DoNotOptimize(pk);
    }
}

void Secp256k1EcdsaSign_snicholls(benchmark::State& state)
{
    const auto key = c::secp256k1::private_key::from_bytes(k1_key).unwrap();
    const auto h = message_hash();
    for (auto _ : state)
        benchmark::DoNotOptimize(c::secp256k1::sign(key, h));
}
void Secp256k1EcdsaSign_libsecp256k1(benchmark::State& state)
{
    const auto h = message_hash();
    secp256k1_ecdsa_recoverable_signature sig;
    for (auto _ : state) {
        benchmark::DoNotOptimize(secp256k1_ecdsa_sign_recoverable(k1(), &sig, h.data(), k1_key.data(), nullptr, nullptr));
        benchmark::DoNotOptimize(sig);
    }
}

void Secp256k1EcdsaVerify_snicholls(benchmark::State& state)
{
    const auto key = c::secp256k1::private_key::from_bytes(k1_key).unwrap();
    const auto pub = key.public_key();
    const auto h = message_hash();
    const auto sig = c::secp256k1::sign(key, h).sig;
    for (auto _ : state)
        benchmark::DoNotOptimize(c::secp256k1::verify(pub, h, sig));
}
void Secp256k1EcdsaVerify_libsecp256k1(benchmark::State& state)
{
    const auto h = message_hash();
    secp256k1_pubkey pk;
    secp256k1_ecdsa_signature sig;
    (void)secp256k1_ec_pubkey_create(k1(), &pk, k1_key.data());
    (void)secp256k1_ecdsa_sign(k1(), &sig, h.data(), k1_key.data(), nullptr, nullptr);
    for (auto _ : state)
        benchmark::DoNotOptimize(secp256k1_ecdsa_verify(k1(), &sig, h.data(), &pk));
}

void Secp256k1EcdsaRecover_snicholls(benchmark::State& state)
{
    const auto key = c::secp256k1::private_key::from_bytes(k1_key).unwrap();
    const auto h = message_hash();
    const auto sig = c::secp256k1::sign(key, h);
    for (auto _ : state)
        benchmark::DoNotOptimize(c::secp256k1::recover(h, sig.sig, sig.recovery_id));
}
void Secp256k1EcdsaRecover_libsecp256k1(benchmark::State& state)
{
    const auto h = message_hash();
    secp256k1_ecdsa_recoverable_signature sig;
    (void)secp256k1_ecdsa_sign_recoverable(k1(), &sig, h.data(), k1_key.data(), nullptr, nullptr);
    secp256k1_pubkey pk;
    for (auto _ : state) {
        benchmark::DoNotOptimize(secp256k1_ecdsa_recover(k1(), &pk, &sig, h.data()));
        benchmark::DoNotOptimize(pk);
    }
}

void Secp256k1SchnorrSign_snicholls(benchmark::State& state)
{
    const auto key = c::secp256k1::private_key::from_bytes(k1_key).unwrap();
    const auto h = message_hash();
    const bytes32 aux{};
    for (auto _ : state)
        benchmark::DoNotOptimize(c::secp256k1::schnorr_sign(key, h, aux));
}
void Secp256k1SchnorrSign_libsecp256k1(benchmark::State& state)
{
    const auto h = message_hash();
    const bytes32 aux{};
    secp256k1_keypair kp;
    (void)secp256k1_keypair_create(k1(), &kp, k1_key.data());
    bytes64 sig{};
    for (auto _ : state) {
        benchmark::DoNotOptimize(secp256k1_schnorrsig_sign32(k1(), sig.data(), h.data(), &kp, aux.data()));
        benchmark::DoNotOptimize(sig);
    }
}

void Secp256k1SchnorrVerify_snicholls(benchmark::State& state)
{
    const auto key = c::secp256k1::private_key::from_bytes(k1_key).unwrap();
    const auto pub = c::secp256k1::xonly_public_key_of(key);
    const auto h = message_hash();
    const auto sig = c::secp256k1::schnorr_sign(key, h, bytes32{});
    for (auto _ : state)
        benchmark::DoNotOptimize(c::secp256k1::schnorr_verify(pub, h, sig));
}
void Secp256k1SchnorrVerify_libsecp256k1(benchmark::State& state)
{
    const auto h = message_hash();
    const bytes32 aux{};
    secp256k1_keypair kp;
    (void)secp256k1_keypair_create(k1(), &kp, k1_key.data());
    secp256k1_xonly_pubkey pk;
    (void)secp256k1_keypair_xonly_pub(k1(), &pk, nullptr, &kp);
    bytes64 sig{};
    (void)secp256k1_schnorrsig_sign32(k1(), sig.data(), h.data(), &kp, aux.data());
    for (auto _ : state)
        benchmark::DoNotOptimize(secp256k1_schnorrsig_verify(k1(), sig.data(), h.data(), h.size(), &pk));
}

// ---------------------------------------------------------------------------------------------------------------
// Ed25519 and X25519: this library, libsodium and OpenSSL
// ---------------------------------------------------------------------------------------------------------------

struct sodium_ed25519 {
    bytes32 pk{};
    bytes64 sk{};
    sodium_ed25519() { crypto_sign_seed_keypair(pk.data(), sk.data(), ed_seed.data()); }
};

EVP_PKEY* openssl_ed25519_private()
{
    static EVP_PKEY* key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, ed_seed.data(), ed_seed.size());
    return key;
}
EVP_PKEY* openssl_ed25519_public()
{
    static EVP_PKEY* key = [] {
        const sodium_ed25519 k;
        return EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, k.pk.data(), k.pk.size());
    }();
    return key;
}

bytes64 openssl_ed25519_sign(EVP_MD_CTX* ctx)
{
    bytes64 sig{};
    std::size_t n = sig.size();
    EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, openssl_ed25519_private());
    EVP_DigestSign(ctx, sig.data(), &n, message().data(), message().size());
    return sig;
}

void Ed25519Sign_snicholls(benchmark::State& state)
{
    const auto kp = c::ed25519::key_pair::from_seed(ed_seed);
    for (auto _ : state)
        benchmark::DoNotOptimize(kp.sign(message()));
}
void Ed25519Sign_libsodium(benchmark::State& state)
{
    const sodium_ed25519 k;
    bytes64 sig{};
    for (auto _ : state) {
        crypto_sign_detached(sig.data(), nullptr, message().data(), message().size(), k.sk.data());
        benchmark::DoNotOptimize(sig);
    }
}
void Ed25519Sign_OpenSSL(benchmark::State& state)
{
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    for (auto _ : state)
        benchmark::DoNotOptimize(openssl_ed25519_sign(ctx));
    EVP_MD_CTX_free(ctx);
}

void Ed25519Verify_snicholls(benchmark::State& state)
{
    const auto kp = c::ed25519::key_pair::from_seed(ed_seed);
    const auto pub = kp.public_key();
    const auto sig = kp.sign(message());
    for (auto _ : state)
        benchmark::DoNotOptimize(c::ed25519::verify(pub, message(), sig));
}
void Ed25519Verify_libsodium(benchmark::State& state)
{
    const sodium_ed25519 k;
    bytes64 sig{};
    crypto_sign_detached(sig.data(), nullptr, message().data(), message().size(), k.sk.data());
    for (auto _ : state)
        benchmark::DoNotOptimize(crypto_sign_verify_detached(sig.data(), message().data(), message().size(), k.pk.data()));
}
void Ed25519Verify_OpenSSL(benchmark::State& state)
{
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    const bytes64 sig = openssl_ed25519_sign(ctx);
    for (auto _ : state) {
        EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, openssl_ed25519_public());
        benchmark::DoNotOptimize(EVP_DigestVerify(ctx, sig.data(), sig.size(), message().data(), message().size()));
    }
    EVP_MD_CTX_free(ctx);
}

bytes32 openssl_x25519(EVP_PKEY* mine, EVP_PKEY* theirs)
{
    bytes32 out{};
    std::size_t n = out.size();
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(mine, nullptr);
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive_set_peer(ctx, theirs);
    EVP_PKEY_derive(ctx, out.data(), &n);
    EVP_PKEY_CTX_free(ctx);
    return out;
}

void X25519SharedSecret_snicholls(benchmark::State& state)
{
    const c::secret_bytes<32> secret(x_secret);
    const c::x25519::public_key peer{x_peer};
    for (auto _ : state) {
        auto k = c::x25519::shared_secret(secret, peer);
        benchmark::DoNotOptimize(k);
    }
}
void X25519SharedSecret_libsodium(benchmark::State& state)
{
    bytes32 out{};
    for (auto _ : state) {
        benchmark::DoNotOptimize(crypto_scalarmult_curve25519(out.data(), x_secret.data(), x_peer.data()));
        benchmark::DoNotOptimize(out);
    }
}
void X25519SharedSecret_OpenSSL(benchmark::State& state)
{
    EVP_PKEY* mine = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, x_secret.data(), x_secret.size());
    EVP_PKEY* theirs = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, x_peer.data(), x_peer.size());
    for (auto _ : state)
        benchmark::DoNotOptimize(openssl_x25519(mine, theirs));
    EVP_PKEY_free(theirs);
    EVP_PKEY_free(mine);
}

// ---------------------------------------------------------------------------------------------------------------
// P-256: this library and OpenSSL
// ---------------------------------------------------------------------------------------------------------------

// OpenSSL's key for a private scalar, with its public point computed
EC_KEY* openssl_p256(const bytes32& d)
{
    EC_KEY* key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM* k = BN_bin2bn(d.data(), 32, nullptr);
    EC_POINT* q = EC_POINT_new(EC_KEY_get0_group(key));
    EC_POINT_mul(EC_KEY_get0_group(key), q, k, nullptr, nullptr, nullptr);
    EC_KEY_set_private_key(key, k);
    EC_KEY_set_public_key(key, q);
    EC_POINT_free(q);
    BN_free(k);
    return key;
}

ECDSA_SIG* openssl_signature(const std::array<std::uint8_t, 64>& rs)
{
    ECDSA_SIG* sig = ECDSA_SIG_new();
    ECDSA_SIG_set0(sig, BN_bin2bn(rs.data(), 32, nullptr), BN_bin2bn(rs.data() + 32, 32, nullptr));
    return sig;
}

void P256EcdsaSign_snicholls(benchmark::State& state)
{
    const auto key = c::p256::private_key::from_bytes(p256_key).unwrap();
    const auto h = message_hash();
    for (auto _ : state)
        benchmark::DoNotOptimize(c::p256::sign(key, h));
}
void P256EcdsaSign_OpenSSL(benchmark::State& state)
{
    EC_KEY* key = openssl_p256(p256_key);
    const auto h = message_hash();
    for (auto _ : state) {
        ECDSA_SIG* sig = ECDSA_do_sign(h.data(), 32, key);
        benchmark::DoNotOptimize(sig);
        ECDSA_SIG_free(sig);
    }
    EC_KEY_free(key);
}

void P256EcdsaVerify_snicholls(benchmark::State& state)
{
    const auto key = c::p256::private_key::from_bytes(p256_key).unwrap();
    const auto pub = key.public_key();
    const auto h = message_hash();
    const auto sig = c::p256::sign(key, h);
    for (auto _ : state)
        benchmark::DoNotOptimize(c::p256::verify(pub, h, sig));
}
void P256EcdsaVerify_OpenSSL(benchmark::State& state)
{
    EC_KEY* key = openssl_p256(p256_key);
    const auto h = message_hash();
    ECDSA_SIG* sig = openssl_signature(c::p256::sign(c::p256::private_key::from_bytes(p256_key).unwrap(), h).jose());
    for (auto _ : state)
        benchmark::DoNotOptimize(ECDSA_do_verify(h.data(), 32, sig, key));
    ECDSA_SIG_free(sig);
    EC_KEY_free(key);
}

bytes32 openssl_p256_ecdh(EC_KEY* mine, EC_KEY* theirs)
{
    bytes32 out{};
    ECDH_compute_key(out.data(), out.size(), EC_KEY_get0_public_key(theirs), mine, nullptr);
    return out;
}

void P256SharedSecret_snicholls(benchmark::State& state)
{
    const auto key = c::p256::private_key::from_bytes(p256_key).unwrap();
    const auto peer = c::p256::private_key::from_bytes(p256_peer).unwrap().public_key();
    for (auto _ : state)
        benchmark::DoNotOptimize(c::p256::shared_secret(key, peer));
}
void P256SharedSecret_OpenSSL(benchmark::State& state)
{
    EC_KEY* mine = openssl_p256(p256_key);
    EC_KEY* theirs = openssl_p256(p256_peer);
    for (auto _ : state)
        benchmark::DoNotOptimize(openssl_p256_ecdh(mine, theirs));
    EC_KEY_free(theirs);
    EC_KEY_free(mine);
}

// ---------------------------------------------------------------------------------------------------------------
// RSA-2048, PKCS#1 v1.5 with SHA-256 (RS256): this library and OpenSSL
// ---------------------------------------------------------------------------------------------------------------

EVP_PKEY* openssl_rsa()
{
    static EVP_PKEY* key = [] {
        const auto der = hex_bytes(c::test::rsa_2048_pkcs8_hex);
        const unsigned char* p = der.data();
        return d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(der.size()));
    }();
    return key;
}

std::vector<std::uint8_t> openssl_rsa_sign(EVP_MD_CTX* ctx)
{
    std::vector<std::uint8_t> sig(256);
    std::size_t n = sig.size();
    EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, openssl_rsa());
    EVP_DigestSign(ctx, sig.data(), &n, message().data(), message().size());
    return sig;
}

void Rsa2048Sign_snicholls(benchmark::State& state)
{
    const auto der = hex_bytes(c::test::rsa_2048_pkcs8_hex);
    const auto key = c::rsa::private_key::from_pkcs8_der(der).unwrap();
    std::vector<std::uint8_t> sig(key.modulus_bytes());
    for (auto _ : state)
        benchmark::DoNotOptimize(c::rsa::sign_pkcs1v15_sha256(key, message(), sig));
}
void Rsa2048Sign_OpenSSL(benchmark::State& state)
{
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    for (auto _ : state)
        benchmark::DoNotOptimize(openssl_rsa_sign(ctx));
    EVP_MD_CTX_free(ctx);
}

void Rsa2048Verify_snicholls(benchmark::State& state)
{
    const auto der = hex_bytes(c::test::rsa_2048_pkcs8_hex);
    const auto key = c::rsa::private_key::from_pkcs8_der(der).unwrap();
    std::vector<std::uint8_t> sig(key.modulus_bytes());
    (void)c::rsa::sign_pkcs1v15_sha256(key, message(), sig);
    for (auto _ : state)
        benchmark::DoNotOptimize(c::rsa::verify_pkcs1v15_sha256(key.public_key(), message(), sig));
}
void Rsa2048Verify_OpenSSL(benchmark::State& state)
{
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    const auto sig = openssl_rsa_sign(ctx);
    for (auto _ : state) {
        EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, openssl_rsa());
        benchmark::DoNotOptimize(EVP_DigestVerify(ctx, sig.data(), sig.size(), message().data(), message().size()));
    }
    EVP_MD_CTX_free(ctx);
}

// ---------------------------------------------------------------------------------------------------------------
// The AEADs: seal of n bytes with no associated data. This library, libsodium and OpenSSL
// ---------------------------------------------------------------------------------------------------------------

struct sealed {
    std::vector<std::uint8_t> ciphertext;
    std::array<std::uint8_t, 16> tag{};
    bool operator==(const sealed&) const = default;
};

sealed openssl_seal(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher, std::span<const std::uint8_t> plaintext)
{
    sealed out{std::vector<std::uint8_t>(plaintext.size()), {}};
    int n = 0;
    EVP_EncryptInit_ex(ctx, cipher, nullptr, aead_key.data(), aead_nonce.data());
    EVP_EncryptUpdate(ctx, out.ciphertext.data(), &n, plaintext.data(), static_cast<int>(plaintext.size()));
    EVP_EncryptFinal_ex(ctx, out.ciphertext.data() + n, &n);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, out.tag.data());
    return out;
}

std::vector<std::uint8_t> plaintext_of(std::size_t n)
{
    std::vector<std::uint8_t> p(n);
    for (std::size_t i = 0; i < n; ++i)
        p[i] = static_cast<std::uint8_t>(i * 131 + 7);
    return p;
}

void ChaCha20Poly1305Seal_snicholls(benchmark::State& state)
{
    const auto in = plaintext_of(static_cast<std::size_t>(state.range(0)));
    std::vector<std::uint8_t> out(in.size());
    for (auto _ : state)
        benchmark::DoNotOptimize(c::aead::chacha20_poly1305_seal(aead_key, aead_nonce, {}, in, out));
    state.SetBytesProcessed(state.iterations() * state.range(0));
}
void ChaCha20Poly1305Seal_libsodium(benchmark::State& state)
{
    const auto in = plaintext_of(static_cast<std::size_t>(state.range(0)));
    std::vector<std::uint8_t> out(in.size());
    std::array<std::uint8_t, 16> tag{};
    for (auto _ : state) {
        crypto_aead_chacha20poly1305_ietf_encrypt_detached(out.data(), tag.data(), nullptr, in.data(), in.size(), nullptr, 0,
                                                           nullptr, aead_nonce.data(), aead_key.data());
        benchmark::DoNotOptimize(tag);
    }
    state.SetBytesProcessed(state.iterations() * state.range(0));
}
void ChaCha20Poly1305Seal_OpenSSL(benchmark::State& state)
{
    const auto in = plaintext_of(static_cast<std::size_t>(state.range(0)));
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    for (auto _ : state)
        benchmark::DoNotOptimize(openssl_seal(ctx, EVP_chacha20_poly1305(), in));
    EVP_CIPHER_CTX_free(ctx);
    state.SetBytesProcessed(state.iterations() * state.range(0));
}

void Aes256GcmSeal_snicholls(benchmark::State& state)
{
    const auto in = plaintext_of(static_cast<std::size_t>(state.range(0)));
    std::vector<std::uint8_t> out(in.size());
    for (auto _ : state)
        benchmark::DoNotOptimize(c::aead::aes256_gcm_seal(aead_key, aead_nonce, {}, in, out));
    state.SetBytesProcessed(state.iterations() * state.range(0));
}
void Aes256GcmSeal_libsodium(benchmark::State& state)
{
    if (!crypto_aead_aes256gcm_is_available()) {
        state.SkipWithError("libsodium's AES-256-GCM needs AES-NI and CLMUL, which this CPU does not have");
        return;
    }
    const auto in = plaintext_of(static_cast<std::size_t>(state.range(0)));
    std::vector<std::uint8_t> out(in.size());
    std::array<std::uint8_t, 16> tag{};
    for (auto _ : state) {
        crypto_aead_aes256gcm_encrypt_detached(out.data(), tag.data(), nullptr, in.data(), in.size(), nullptr, 0, nullptr,
                                               aead_nonce.data(), aead_key.data());
        benchmark::DoNotOptimize(tag);
    }
    state.SetBytesProcessed(state.iterations() * state.range(0));
}
void Aes256GcmSeal_OpenSSL(benchmark::State& state)
{
    const auto in = plaintext_of(static_cast<std::size_t>(state.range(0)));
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    for (auto _ : state)
        benchmark::DoNotOptimize(openssl_seal(ctx, EVP_aes_256_gcm(), in));
    EVP_CIPHER_CTX_free(ctx);
    state.SetBytesProcessed(state.iterations() * state.range(0));
}

// ---------------------------------------------------------------------------------------------------------------
// The post-quantum algorithms: this library and liboqs
// ---------------------------------------------------------------------------------------------------------------

// Published seeds only: NIST's ACVP key generation vectors (ML-KEM test 26, SLH-DSA test 21), the HQC reference
// release's first known-answer test, and a constant for ML-DSA
constexpr auto mlkem_d = hex<32>("662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb");
constexpr auto mlkem_z = hex<32>("c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05");
constexpr auto mlkem_m = hex<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
constexpr auto hqc_seed = hex<32>("7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d");
constexpr auto hqc_m = hex<24>("8626ed79d451140800e03b59b956f8210e556067407d13dc");
constexpr auto hqc_salt = hex<16>("147c03f7a5bebba406c8fae1874d7f13");
constexpr auto mldsa_seed = hex<32>("2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a");
constexpr auto slh_sk_seed = hex<16>("e5a7e79dc46b94bde6cbffc93ecad53c");
constexpr auto slh_sk_prf = hex<16>("2598a43798e5e2b37ce6554ee2e0b94a");
constexpr auto slh_pk_seed = hex<16>("0fe9f62e3bfe273ba8e205bf8b4d8e24");

using slh_set = c::slhdsa::sha2_128f;
using dsa_set = c::mldsa::ml_dsa_65;

// A liboqs key encapsulation mechanism with a key pair of its own making
struct oqs_kem {
    OQS_KEM* kem;
    std::vector<std::uint8_t> pk, sk, ct, ss;

    explicit oqs_kem(const char* name) : kem(OQS_KEM_new(name))
    {
        if (kem == nullptr) {
            std::fprintf(stderr, "compare: liboqs was built without %s\n", name);
            std::exit(1);
        }
        pk.resize(kem->length_public_key);
        sk.resize(kem->length_secret_key);
        ct.resize(kem->length_ciphertext);
        ss.resize(kem->length_shared_secret);
        (void)OQS_KEM_keypair(kem, pk.data(), sk.data());
        (void)OQS_KEM_encaps(kem, ct.data(), ss.data(), pk.data());
    }
    oqs_kem(const oqs_kem&) = delete;
    oqs_kem& operator=(const oqs_kem&) = delete;
    ~oqs_kem() { OQS_KEM_free(kem); }
};

// A liboqs signature scheme with a key pair of its own making and its signature of the message
struct oqs_sig {
    OQS_SIG* sig;
    std::vector<std::uint8_t> pk, sk, signature;

    explicit oqs_sig(const char* name) : sig(OQS_SIG_new(name))
    {
        if (sig == nullptr) {
            std::fprintf(stderr, "compare: liboqs was built without %s\n", name);
            std::exit(1);
        }
        pk.resize(sig->length_public_key);
        sk.resize(sig->length_secret_key);
        signature.resize(sig->length_signature);
        (void)OQS_SIG_keypair(sig, pk.data(), sk.data());
        std::size_t n = signature.size();
        (void)OQS_SIG_sign(sig, signature.data(), &n, message().data(), message().size(), sk.data());
        signature.resize(n);
    }
    oqs_sig(const oqs_sig&) = delete;
    oqs_sig& operator=(const oqs_sig&) = delete;
    ~oqs_sig() { OQS_SIG_free(sig); }
};

void MlKem768KeyGen_snicholls(benchmark::State& state)
{
    for (auto _ : state) {
        auto pair = c::mlkem::keygen_internal<3>(mlkem_d, mlkem_z);
        benchmark::DoNotOptimize(pair);
    }
}
void MlKem768KeyGen_liboqs(benchmark::State& state)
{
    oqs_kem k(OQS_KEM_alg_ml_kem_768);
    std::array<std::uint8_t, 64> seed{};
    std::copy(mlkem_d.begin(), mlkem_d.end(), seed.begin());
    std::copy(mlkem_z.begin(), mlkem_z.end(), seed.begin() + 32);
    for (auto _ : state) {
        benchmark::DoNotOptimize(OQS_KEM_keypair_derand(k.kem, k.pk.data(), k.sk.data(), seed.data()));
        benchmark::DoNotOptimize(k.sk.data());
    }
}
void MlKem768Encapsulate_snicholls(benchmark::State& state)
{
    const auto pair = c::mlkem::keygen_internal<3>(mlkem_d, mlkem_z);
    for (auto _ : state) {
        auto sent = c::mlkem::encaps_internal(pair.ek, mlkem_m);
        benchmark::DoNotOptimize(sent);
    }
}
void MlKem768Encapsulate_liboqs(benchmark::State& state)
{
    oqs_kem k(OQS_KEM_alg_ml_kem_768);
    for (auto _ : state) {
        benchmark::DoNotOptimize(OQS_KEM_encaps_derand(k.kem, k.ct.data(), k.ss.data(), k.pk.data(), mlkem_m.data()));
        benchmark::DoNotOptimize(k.ss.data());
    }
}
void MlKem768Decapsulate_snicholls(benchmark::State& state)
{
    const auto pair = c::mlkem::keygen_internal<3>(mlkem_d, mlkem_z);
    const auto sent = c::mlkem::encaps_internal(pair.ek, mlkem_m);
    for (auto _ : state) {
        auto secret = c::mlkem::decaps(pair.dk, sent.ct);
        benchmark::DoNotOptimize(secret);
    }
}
void MlKem768Decapsulate_liboqs(benchmark::State& state)
{
    oqs_kem k(OQS_KEM_alg_ml_kem_768);
    for (auto _ : state) {
        benchmark::DoNotOptimize(OQS_KEM_decaps(k.kem, k.ss.data(), k.ct.data(), k.sk.data()));
        benchmark::DoNotOptimize(k.ss.data());
    }
}

void Hqc3KeyGen_snicholls(benchmark::State& state)
{
    const c::secret_bytes<32> seed(hqc_seed);
    for (auto _ : state) {
        auto pair = c::hqc::generate_key_pair<c::hqc::hqc_3>(seed);
        benchmark::DoNotOptimize(pair);
    }
}
void Hqc3KeyGen_liboqs(benchmark::State& state)
{
    oqs_kem k(OQS_KEM_alg_hqc_3);
    for (auto _ : state) {
        benchmark::DoNotOptimize(OQS_KEM_keypair(k.kem, k.pk.data(), k.sk.data()));
        benchmark::DoNotOptimize(k.sk.data());
    }
}
void Hqc3Encapsulate_snicholls(benchmark::State& state)
{
    const auto pair = c::hqc::generate_key_pair<c::hqc::hqc_3>(c::secret_bytes<32>(hqc_seed));
    const c::secret_bytes<24> m(hqc_m);
    for (auto _ : state) {
        auto sent = c::hqc::encapsulate(pair.ek, m, hqc_salt);
        benchmark::DoNotOptimize(sent);
    }
}
void Hqc3Encapsulate_liboqs(benchmark::State& state)
{
    oqs_kem k(OQS_KEM_alg_hqc_3);
    for (auto _ : state) {
        benchmark::DoNotOptimize(OQS_KEM_encaps(k.kem, k.ct.data(), k.ss.data(), k.pk.data()));
        benchmark::DoNotOptimize(k.ss.data());
    }
}
void Hqc3Decapsulate_snicholls(benchmark::State& state)
{
    const auto pair = c::hqc::generate_key_pair<c::hqc::hqc_3>(c::secret_bytes<32>(hqc_seed));
    const auto sent = c::hqc::encapsulate(pair.ek, c::secret_bytes<24>(hqc_m), hqc_salt);
    for (auto _ : state) {
        auto secret = c::hqc::decapsulate(pair.dk, sent.unwrap().ciphertext);
        benchmark::DoNotOptimize(secret);
    }
}
void Hqc3Decapsulate_liboqs(benchmark::State& state)
{
    oqs_kem k(OQS_KEM_alg_hqc_3);
    for (auto _ : state) {
        benchmark::DoNotOptimize(OQS_KEM_decaps(k.kem, k.ss.data(), k.ct.data(), k.sk.data()));
        benchmark::DoNotOptimize(k.ss.data());
    }
}

void MlDsa65KeyGen_snicholls(benchmark::State& state)
{
    for (auto _ : state) {
        auto key = c::mldsa::private_key<dsa_set>::from_seed(mldsa_seed);
        benchmark::DoNotOptimize(key);
    }
}
void MlDsa65KeyGen_liboqs(benchmark::State& state)
{
    oqs_sig s(OQS_SIG_alg_ml_dsa_65);
    for (auto _ : state) {
        benchmark::DoNotOptimize(OQS_SIG_keypair(s.sig, s.pk.data(), s.sk.data()));
        benchmark::DoNotOptimize(s.sk.data());
    }
}
// Both sign hedged, the standard's default: the number of rejected attempts varies with the randomness, and the
// time is the mean over them
void MlDsa65Sign_snicholls(benchmark::State& state)
{
    const auto key = c::mldsa::private_key<dsa_set>::from_seed(mldsa_seed);
    std::array<std::uint8_t, 32> rnd{};
    std::uint64_t counter = 0;
    for (auto _ : state) {
        ++counter;
        for (std::size_t i = 0; i < 8; ++i)
            rnd[i] = static_cast<std::uint8_t>(counter >> (8 * i));
        auto sig = c::mldsa::sign(key, message(), {}, rnd);
        benchmark::DoNotOptimize(sig);
    }
}
void MlDsa65Sign_liboqs(benchmark::State& state)
{
    oqs_sig s(OQS_SIG_alg_ml_dsa_65);
    for (auto _ : state) {
        std::size_t n = s.signature.size();
        benchmark::DoNotOptimize(OQS_SIG_sign(s.sig, s.signature.data(), &n, message().data(), message().size(), s.sk.data()));
        benchmark::DoNotOptimize(s.signature.data());
    }
}
void MlDsa65Verify_snicholls(benchmark::State& state)
{
    const auto key = c::mldsa::private_key<dsa_set>::from_seed(mldsa_seed);
    const auto sig = c::mldsa::sign_deterministic(key, message(), {});
    for (auto _ : state) {
        auto ok = c::mldsa::verify(key.public_key(), message(), {}, sig.unwrap());
        benchmark::DoNotOptimize(ok);
    }
}
void MlDsa65Verify_liboqs(benchmark::State& state)
{
    oqs_sig s(OQS_SIG_alg_ml_dsa_65);
    for (auto _ : state)
        benchmark::DoNotOptimize(OQS_SIG_verify(s.sig, message().data(), message().size(), s.signature.data(), s.signature.size(), s.pk.data()));
}

void SlhDsaSha2128fKeyGen_snicholls(benchmark::State& state)
{
    for (auto _ : state) {
        auto key = c::slhdsa::keygen_internal<slh_set>(slh_sk_seed, slh_sk_prf, slh_pk_seed);
        benchmark::DoNotOptimize(key);
    }
}
void SlhDsaSha2128fKeyGen_liboqs(benchmark::State& state)
{
    oqs_sig s(OQS_SIG_alg_slh_dsa_pure_sha2_128f);
    for (auto _ : state) {
        benchmark::DoNotOptimize(OQS_SIG_keypair(s.sig, s.pk.data(), s.sk.data()));
        benchmark::DoNotOptimize(s.sk.data());
    }
}
void SlhDsaSha2128fSign_snicholls(benchmark::State& state)
{
    const auto key = c::slhdsa::keygen_internal<slh_set>(slh_sk_seed, slh_sk_prf, slh_pk_seed);
    const auto sig = std::make_unique<c::slhdsa::signature<slh_set>>();
    for (auto _ : state) {
        auto ok = c::slhdsa::sign_deterministic(key, message(), {}, *sig);
        benchmark::DoNotOptimize(ok);
        benchmark::DoNotOptimize(sig->data());
    }
}
void SlhDsaSha2128fSign_liboqs(benchmark::State& state)
{
    oqs_sig s(OQS_SIG_alg_slh_dsa_pure_sha2_128f);
    for (auto _ : state) {
        std::size_t n = s.signature.size();
        benchmark::DoNotOptimize(OQS_SIG_sign(s.sig, s.signature.data(), &n, message().data(), message().size(), s.sk.data()));
        benchmark::DoNotOptimize(s.signature.data());
    }
}
void SlhDsaSha2128fVerify_snicholls(benchmark::State& state)
{
    const auto key = c::slhdsa::keygen_internal<slh_set>(slh_sk_seed, slh_sk_prf, slh_pk_seed);
    const auto sig = std::make_unique<c::slhdsa::signature<slh_set>>();
    (void)c::slhdsa::sign_deterministic(key, message(), {}, *sig);
    const auto pk = key.public_key();
    for (auto _ : state) {
        auto ok = c::slhdsa::verify(pk, message(), *sig, {});
        benchmark::DoNotOptimize(ok);
    }
}
void SlhDsaSha2128fVerify_liboqs(benchmark::State& state)
{
    oqs_sig s(OQS_SIG_alg_slh_dsa_pure_sha2_128f);
    for (auto _ : state)
        benchmark::DoNotOptimize(OQS_SIG_verify(s.sig, message().data(), message().size(), s.signature.data(), s.signature.size(), s.pk.data()));
}

#define SNICHOLLS_CRYPTO_COMPARE(operation, library) BENCHMARK(operation##_##library)->Name(#operation "/" #library)

SNICHOLLS_CRYPTO_COMPARE(Secp256k1PublicKey, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Secp256k1PublicKey, libsecp256k1);
SNICHOLLS_CRYPTO_COMPARE(Secp256k1EcdsaSign, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Secp256k1EcdsaSign, libsecp256k1);
SNICHOLLS_CRYPTO_COMPARE(Secp256k1EcdsaVerify, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Secp256k1EcdsaVerify, libsecp256k1);
SNICHOLLS_CRYPTO_COMPARE(Secp256k1EcdsaRecover, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Secp256k1EcdsaRecover, libsecp256k1);
SNICHOLLS_CRYPTO_COMPARE(Secp256k1SchnorrSign, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Secp256k1SchnorrSign, libsecp256k1);
SNICHOLLS_CRYPTO_COMPARE(Secp256k1SchnorrVerify, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Secp256k1SchnorrVerify, libsecp256k1);
SNICHOLLS_CRYPTO_COMPARE(Ed25519Sign, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Ed25519Sign, libsodium);
SNICHOLLS_CRYPTO_COMPARE(Ed25519Sign, OpenSSL);
SNICHOLLS_CRYPTO_COMPARE(Ed25519Verify, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Ed25519Verify, libsodium);
SNICHOLLS_CRYPTO_COMPARE(Ed25519Verify, OpenSSL);
SNICHOLLS_CRYPTO_COMPARE(X25519SharedSecret, snicholls);
SNICHOLLS_CRYPTO_COMPARE(X25519SharedSecret, libsodium);
SNICHOLLS_CRYPTO_COMPARE(X25519SharedSecret, OpenSSL);
SNICHOLLS_CRYPTO_COMPARE(P256EcdsaSign, snicholls);
SNICHOLLS_CRYPTO_COMPARE(P256EcdsaSign, OpenSSL);
SNICHOLLS_CRYPTO_COMPARE(P256EcdsaVerify, snicholls);
SNICHOLLS_CRYPTO_COMPARE(P256EcdsaVerify, OpenSSL);
SNICHOLLS_CRYPTO_COMPARE(P256SharedSecret, snicholls);
SNICHOLLS_CRYPTO_COMPARE(P256SharedSecret, OpenSSL);
SNICHOLLS_CRYPTO_COMPARE(Rsa2048Sign, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Rsa2048Sign, OpenSSL);
SNICHOLLS_CRYPTO_COMPARE(Rsa2048Verify, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Rsa2048Verify, OpenSSL);
SNICHOLLS_CRYPTO_COMPARE(ChaCha20Poly1305Seal, snicholls)->Arg(64)->Arg(1024)->Arg(16384);
SNICHOLLS_CRYPTO_COMPARE(ChaCha20Poly1305Seal, libsodium)->Arg(64)->Arg(1024)->Arg(16384);
SNICHOLLS_CRYPTO_COMPARE(ChaCha20Poly1305Seal, OpenSSL)->Arg(64)->Arg(1024)->Arg(16384);
SNICHOLLS_CRYPTO_COMPARE(Aes256GcmSeal, snicholls)->Arg(64)->Arg(1024)->Arg(16384);
SNICHOLLS_CRYPTO_COMPARE(Aes256GcmSeal, libsodium)->Arg(64)->Arg(1024)->Arg(16384);
SNICHOLLS_CRYPTO_COMPARE(Aes256GcmSeal, OpenSSL)->Arg(64)->Arg(1024)->Arg(16384);
SNICHOLLS_CRYPTO_COMPARE(MlKem768KeyGen, snicholls);
SNICHOLLS_CRYPTO_COMPARE(MlKem768KeyGen, liboqs);
SNICHOLLS_CRYPTO_COMPARE(MlKem768Encapsulate, snicholls);
SNICHOLLS_CRYPTO_COMPARE(MlKem768Encapsulate, liboqs);
SNICHOLLS_CRYPTO_COMPARE(MlKem768Decapsulate, snicholls);
SNICHOLLS_CRYPTO_COMPARE(MlKem768Decapsulate, liboqs);
SNICHOLLS_CRYPTO_COMPARE(Hqc3KeyGen, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Hqc3KeyGen, liboqs);
SNICHOLLS_CRYPTO_COMPARE(Hqc3Encapsulate, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Hqc3Encapsulate, liboqs);
SNICHOLLS_CRYPTO_COMPARE(Hqc3Decapsulate, snicholls);
SNICHOLLS_CRYPTO_COMPARE(Hqc3Decapsulate, liboqs);
SNICHOLLS_CRYPTO_COMPARE(MlDsa65KeyGen, snicholls);
SNICHOLLS_CRYPTO_COMPARE(MlDsa65KeyGen, liboqs);
SNICHOLLS_CRYPTO_COMPARE(MlDsa65Sign, snicholls);
SNICHOLLS_CRYPTO_COMPARE(MlDsa65Sign, liboqs);
SNICHOLLS_CRYPTO_COMPARE(MlDsa65Verify, snicholls);
SNICHOLLS_CRYPTO_COMPARE(MlDsa65Verify, liboqs);
SNICHOLLS_CRYPTO_COMPARE(SlhDsaSha2128fKeyGen, snicholls);
SNICHOLLS_CRYPTO_COMPARE(SlhDsaSha2128fKeyGen, liboqs);
SNICHOLLS_CRYPTO_COMPARE(SlhDsaSha2128fSign, snicholls);
SNICHOLLS_CRYPTO_COMPARE(SlhDsaSha2128fSign, liboqs);
SNICHOLLS_CRYPTO_COMPARE(SlhDsaSha2128fVerify, snicholls);
SNICHOLLS_CRYPTO_COMPARE(SlhDsaSha2128fVerify, liboqs);

// ---------------------------------------------------------------------------------------------------------------
// The libraries agree before anything is timed
// ---------------------------------------------------------------------------------------------------------------

int disagreements = 0;

void agree(bool ok, const char* what)
{
    if (!ok) {
        std::fprintf(stderr, "compare: the libraries disagree on %s\n", what);
        ++disagreements;
    }
}

void check_secp256k1()
{
    const auto key = c::secp256k1::private_key::from_bytes(k1_key).unwrap();
    const auto h = message_hash();
    secp256k1_pubkey pk;
    (void)secp256k1_ec_pubkey_create(k1(), &pk, k1_key.data());
    std::array<std::uint8_t, 33> compressed{};
    std::size_t n = compressed.size();
    (void)secp256k1_ec_pubkey_serialize(k1(), compressed.data(), &n, &pk, SECP256K1_EC_COMPRESSED);
    agree(key.public_key().compressed() == compressed, "the secp256k1 public key");

    const auto ours = c::secp256k1::sign(key, h);
    secp256k1_ecdsa_recoverable_signature rs;
    (void)secp256k1_ecdsa_sign_recoverable(k1(), &rs, h.data(), k1_key.data(), nullptr, nullptr);
    bytes64 compact{};
    int recid = 0;
    (void)secp256k1_ecdsa_recoverable_signature_serialize_compact(k1(), compact.data(), &recid, &rs);
    agree(ours.sig.compact() == compact && ours.recovery_id == recid, "the RFC 6979 ECDSA signature and its recovery id");
    agree(static_cast<bool>(c::secp256k1::verify(key.public_key(), h, ours.sig)), "verifying the ECDSA signature");
    const auto recovered = c::secp256k1::recover(h, ours.sig, ours.recovery_id);
    agree(recovered && recovered->compressed() == compressed, "the recovered public key");

    const bytes32 aux{};
    secp256k1_keypair kp;
    (void)secp256k1_keypair_create(k1(), &kp, k1_key.data());
    bytes64 schnorr{};
    (void)secp256k1_schnorrsig_sign32(k1(), schnorr.data(), h.data(), &kp, aux.data());
    const auto ours_schnorr = c::secp256k1::schnorr_sign(key, h, aux);
    agree(ours_schnorr.bytes == schnorr, "the BIP-340 signature");
    agree(static_cast<bool>(c::secp256k1::schnorr_verify(c::secp256k1::xonly_public_key_of(key), h, ours_schnorr)),
          "verifying the BIP-340 signature");
}

void check_curve25519()
{
    const auto kp = c::ed25519::key_pair::from_seed(ed_seed);
    const auto ours = kp.sign(message());
    const sodium_ed25519 k;
    bytes64 theirs{};
    crypto_sign_detached(theirs.data(), nullptr, message().data(), message().size(), k.sk.data());
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    agree(kp.public_key().bytes == k.pk && ours.bytes == theirs, "the Ed25519 key and signature (libsodium)");
    agree(ours.bytes == openssl_ed25519_sign(ctx), "the Ed25519 signature (OpenSSL)");
    EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, openssl_ed25519_public());
    agree(EVP_DigestVerify(ctx, ours.bytes.data(), ours.bytes.size(), message().data(), message().size()) == 1 &&
              c::ed25519::verify(kp.public_key(), message(), ours).is_ok(),
          "verifying the Ed25519 signature");
    EVP_MD_CTX_free(ctx);

    const auto shared = c::x25519::shared_secret(c::secret_bytes<32>(x_secret), c::x25519::public_key{x_peer});
    bytes32 sodium{};
    (void)crypto_scalarmult_curve25519(sodium.data(), x_secret.data(), x_peer.data());
    EVP_PKEY* mine = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, x_secret.data(), x_secret.size());
    EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, x_peer.data(), x_peer.size());
    agree(shared.is_ok() && std::equal(sodium.begin(), sodium.end(), shared.unwrap().reveal().begin()) &&
              sodium == openssl_x25519(mine, peer),
          "the X25519 shared secret");
    EVP_PKEY_free(peer);
    EVP_PKEY_free(mine);
}

void check_p256_and_rsa()
{
    const auto key = c::p256::private_key::from_bytes(p256_key).unwrap();
    const auto peer = c::p256::private_key::from_bytes(p256_peer).unwrap();
    const auto h = message_hash();
    EC_KEY* theirs = openssl_p256(p256_key);
    EC_KEY* their_peer = openssl_p256(p256_peer);
    ECDSA_SIG* ours = openssl_signature(c::p256::sign(key, h).jose());
    agree(ECDSA_do_verify(h.data(), 32, ours, theirs) == 1, "this library's P-256 signature, verified by OpenSSL");
    ECDSA_SIG_free(ours);
    ECDSA_SIG* made = ECDSA_do_sign(h.data(), 32, theirs);
    c::p256::signature sig;
    BN_bn2binpad(ECDSA_SIG_get0_r(made), sig.r.data(), 32);
    BN_bn2binpad(ECDSA_SIG_get0_s(made), sig.s.data(), 32);
    ECDSA_SIG_free(made);
    agree(static_cast<bool>(c::p256::verify(key.public_key(), h, sig)), "OpenSSL's P-256 signature, verified by this library");
    const auto z = c::p256::shared_secret(key, peer.public_key());
    const auto zz = openssl_p256_ecdh(theirs, their_peer);
    agree(z.is_ok() && std::equal(zz.begin(), zz.end(), z.unwrap().reveal().begin()), "the P-256 shared secret");
    EC_KEY_free(their_peer);
    EC_KEY_free(theirs);

    const auto der = hex_bytes(c::test::rsa_2048_pkcs8_hex);
    const auto rsa_key = c::rsa::private_key::from_pkcs8_der(der);
    std::vector<std::uint8_t> signature(256);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    agree(openssl_rsa() != nullptr && rsa_key && c::rsa::sign_pkcs1v15_sha256(*rsa_key, message(), signature).is_ok() &&
              signature == openssl_rsa_sign(ctx) &&
              c::rsa::verify_pkcs1v15_sha256(rsa_key->public_key(), message(), signature).is_ok(),
          "the RSA-2048 PKCS#1 v1.5 signature");
    EVP_MD_CTX_free(ctx);
}

void check_aeads()
{
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    for (const std::size_t n : {std::size_t{64}, std::size_t{1024}, std::size_t{16384}}) {
        const auto in = plaintext_of(n);
        sealed ours{std::vector<std::uint8_t>(n), {}}, sodium{std::vector<std::uint8_t>(n), {}};
        const auto tag = c::aead::chacha20_poly1305_seal(aead_key, aead_nonce, {}, in, ours.ciphertext);
        if (tag)
            ours.tag = *tag;
        crypto_aead_chacha20poly1305_ietf_encrypt_detached(sodium.ciphertext.data(), sodium.tag.data(), nullptr, in.data(),
                                                           in.size(), nullptr, 0, nullptr, aead_nonce.data(), aead_key.data());
        agree(tag && ours == sodium && ours == openssl_seal(ctx, EVP_chacha20_poly1305(), in), "ChaCha20-Poly1305's ciphertext and tag");

        const auto gcm_tag = c::aead::aes256_gcm_seal(aead_key, aead_nonce, {}, in, ours.ciphertext);
        if (gcm_tag)
            ours.tag = *gcm_tag;
        agree(gcm_tag && ours == openssl_seal(ctx, EVP_aes_256_gcm(), in), "AES-256-GCM's ciphertext and tag (OpenSSL)");
        if (crypto_aead_aes256gcm_is_available()) {
            crypto_aead_aes256gcm_encrypt_detached(sodium.ciphertext.data(), sodium.tag.data(), nullptr, in.data(), in.size(),
                                                   nullptr, 0, nullptr, aead_nonce.data(), aead_key.data());
            agree(ours == sodium, "AES-256-GCM's ciphertext and tag (libsodium)");
        }
    }
    EVP_CIPHER_CTX_free(ctx);
}

bool same(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b)
{
    return std::equal(a.begin(), a.end(), b.begin(), b.end());
}

void check_post_quantum()
{
    // ML-KEM-768: the same seeds give the same keys, the same m the same ciphertext and secret
    {
        oqs_kem k(OQS_KEM_alg_ml_kem_768);
        const auto pair = c::mlkem::keygen_internal<3>(mlkem_d, mlkem_z);
        const auto sent = c::mlkem::encaps_internal(pair.ek, mlkem_m);
        std::array<std::uint8_t, 64> seed{};
        std::copy(mlkem_d.begin(), mlkem_d.end(), seed.begin());
        std::copy(mlkem_z.begin(), mlkem_z.end(), seed.begin() + 32);
        const bool derand = k.kem->length_keypair_seed == 64 && k.kem->length_encaps_seed == 32 &&
                            OQS_KEM_keypair_derand(k.kem, k.pk.data(), k.sk.data(), seed.data()) == OQS_SUCCESS &&
                            OQS_KEM_encaps_derand(k.kem, k.ct.data(), k.ss.data(), k.pk.data(), mlkem_m.data()) == OQS_SUCCESS;
        agree(derand && same(pair.ek.bytes(), k.pk) && same(pair.dk.reveal(), k.sk), "the ML-KEM-768 key pair");
        agree(derand && same(sent.ct, k.ct) && same(sent.shared_secret.reveal(), k.ss), "the ML-KEM-768 ciphertext and shared secret");
        std::vector<std::uint8_t> theirs(32);
        agree(OQS_KEM_decaps(k.kem, theirs.data(), sent.ct.data(), k.sk.data()) == OQS_SUCCESS &&
                  same(c::mlkem::decaps(pair.dk, sent.ct).reveal(), theirs),
              "ML-KEM-768 decapsulation");
    }
    // HQC-3 is the exception to the rule. HQC is not a standard yet, and the two libraries follow different
    // versions of the HQC team's specification: this library version 5.1 (2026-11-09), liboqs 0.16.0 the one of
    // 2025-08-22, before GF(2^8) became the field of AES. The sizes and the parameters are the same and the work
    // is the same, but neither opens the other's ciphertext; so each is checked against itself, and the sizes
    // against each other
    {
        oqs_kem k(OQS_KEM_alg_hqc_3);
        const auto pair = c::hqc::generate_key_pair<c::hqc::hqc_3>(c::secret_bytes<32>(hqc_seed));
        const auto sent = c::hqc::encapsulate(pair.ek, c::secret_bytes<24>(hqc_m), hqc_salt);
        std::vector<std::uint8_t> ss(k.ss.size());
        agree(pair.ek.bytes.size() == k.pk.size() && c::hqc::ciphertext<c::hqc::hqc_3>::size_bytes == k.ct.size(),
              "HQC-3's key and ciphertext sizes");
        agree(sent.is_ok() && c::hqc::decapsulate(pair.dk, sent.unwrap().ciphertext) == sent.unwrap().shared_secret,
              "HQC-3: this library decapsulates its own ciphertext");
        agree(OQS_KEM_decaps(k.kem, ss.data(), k.ct.data(), k.sk.data()) == OQS_SUCCESS && ss == k.ss,
              "HQC-3: liboqs decapsulates its own ciphertext");
    }
    // ML-DSA-65: each verifies the other's signature (an empty context)
    {
        oqs_sig s(OQS_SIG_alg_ml_dsa_65);
        const auto key = c::mldsa::private_key<dsa_set>::from_seed(mldsa_seed);
        const auto ours = c::mldsa::sign_deterministic(key, message(), {});
        agree(ours.is_ok() && OQS_SIG_verify(s.sig, message().data(), message().size(), ours.unwrap().bytes.data(), ours.unwrap().bytes.size(),
                                             key.public_key().bytes.data()) == OQS_SUCCESS,
              "this library's ML-DSA-65 signature, verified by liboqs");
        const auto pk = c::mldsa::public_key<dsa_set>::from_bytes(s.pk);
        const auto sig = c::mldsa::signature<dsa_set>::from_bytes(s.signature);
        agree(pk.is_ok() && sig.is_ok() && c::mldsa::verify(pk.unwrap(), message(), {}, sig.unwrap()).is_ok(),
              "liboqs's ML-DSA-65 signature, verified by this library");
    }
    // SLH-DSA-SHA2-128f: the same
    {
        oqs_sig s(OQS_SIG_alg_slh_dsa_pure_sha2_128f);
        const auto key = c::slhdsa::keygen_internal<slh_set>(slh_sk_seed, slh_sk_prf, slh_pk_seed);
        const auto ours = std::make_unique<c::slhdsa::signature<slh_set>>();
        agree(c::slhdsa::sign_deterministic(key, message(), {}, *ours).is_ok() &&
                  OQS_SIG_verify(s.sig, message().data(), message().size(), ours->data(), ours->size(), key.public_key().bytes.data()) == OQS_SUCCESS,
              "this library's SLH-DSA-SHA2-128f signature, verified by liboqs");
        const auto pk = c::slhdsa::public_key<slh_set>::from_bytes(s.pk);
        agree(pk.is_ok() && c::slhdsa::verify(pk.unwrap(), message(), s.signature, {}).is_ok(),
              "liboqs's SLH-DSA-SHA2-128f signature, verified by this library");
    }
}

} // namespace

int main(int argc, char** argv)
{
    if (sodium_init() < 0) {
        std::fprintf(stderr, "compare: libsodium did not initialise\n");
        return 1;
    }
    check_secp256k1();
    check_curve25519();
    check_p256_and_rsa();
    check_aeads();
    check_post_quantum();
    if (disagreements != 0) {
        std::fprintf(stderr, "compare: refusing to time libraries that disagree\n");
        return 1;
    }
    benchmark::Initialize(&argc, argv);
    if (benchmark::ReportUnrecognizedArguments(argc, argv))
        return 1;
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
