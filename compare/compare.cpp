//
//  compare.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  The library timed beside the known ones, on the same inputs: libsecp256k1 (secp256k1), libsodium (Ed25519,
//  X25519, ChaCha20-Poly1305, AES-256-GCM) and OpenSSL (Ed25519, X25519, P-256, RSA, the two AEADs). Test-only,
//  built with -DSNICHOLLS_CRYPTO_BUILD_COMPARE=ON in the oracle image; compare/run.sh runs it and
//  scripts/compare_md.py writes COMPARISON.md from its output.
//
//  A benchmark is named <Operation>/<library>, with /<bytes> after it for the AEADs. Before anything is timed the
//  libraries are made to agree: byte for byte where the operation is deterministic (RFC 6979 and BIP-340
//  signatures, Ed25519, the shared secrets, the AEADs' ciphertext and tag, RSA PKCS#1 v1.5), and by verifying each
//  other's signature where it is not (OpenSSL's ECDSA nonces are random). A disagreement refuses the run.
//
//  What is compared is what an application calls. Each library keeps its own key object, made once outside the
//  timed loop; the work inside the loop is one operation.
//
#include <snicholls/crypto/aead/aes256_gcm.hpp>
#include <snicholls/crypto/aead/chacha20_poly1305.hpp>
#include <snicholls/crypto/curve25519/ed25519.hpp>
#include <snicholls/crypto/curve25519/x25519.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/p256/ecdh.hpp>
#include <snicholls/crypto/p256/ecdsa.hpp>
#include <snicholls/crypto/rsa/sign.hpp>
#include <snicholls/crypto/secp256k1/ecdsa.hpp>
#include <snicholls/crypto/secp256k1/schnorr.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/rsa_test_key.hpp>

#include <benchmark/benchmark.h>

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
