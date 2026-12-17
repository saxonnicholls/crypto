//
//  secret_marking.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  The constant-time check, in the style of ctgrind: every secret input (private keys, seeds, nonces' auxiliary
//  data, mnemonic entropy and text, X25519 secrets) is marked undefined for Valgrind's memcheck, and every secret
//  path of the library runs on it. Memcheck reports any conditional jump or memory address that depends on an
//  undefined byte, so a branch or a table index on a secret fails the run. The results the library deliberately
//  reveals go through ct::declassify, which this program maps to VALGRIND_MAKE_MEM_DEFINED; outputs (signatures,
//  public keys) are declassified here before they are used.
//
//      valgrind --error-exitcode=1 ./snicholls_crypto_ct_secret_marking            every secret path; must pass
//      valgrind --error-exitcode=1 ./snicholls_crypto_ct_secret_marking --control  a deliberate leak; must FAIL
//
//  Not covered, by design: the base58 codec on xprv text and BIP-39 text rendering's caller-side copies (documented
//  as variable time or the caller's), and verification (public data).
//

#include <valgrind/memcheck.h>

#define SNICHOLLS_CRYPTO_DECLASSIFY(pointer, size) VALGRIND_MAKE_MEM_DEFINED(pointer, size)

#include <snicholls/crypto/aead/aead.hpp>
#include <snicholls/crypto/aead/aes128_gcm.hpp>
#include <snicholls/crypto/aead/aes256_gcm.hpp>
#include <snicholls/crypto/aead/aes_key_wrap.hpp>
#include <snicholls/crypto/aead/chacha20_poly1305.hpp>
#include <snicholls/crypto/bip39/mnemonic.hpp>
#include <snicholls/crypto/composite/mldsa65_ed25519.hpp>
#include <snicholls/crypto/curve25519/ed25519.hpp>
#include <snicholls/crypto/curve25519/x25519.hpp>
#include <snicholls/crypto/hd/bip32.hpp>
#include <snicholls/crypto/hd/slip10.hpp>
#include <snicholls/crypto/hpke/hpke.hpp>
#include <snicholls/crypto/hqc/hqc.hpp>
#include <snicholls/crypto/jose/ecdh_es.hpp>
#include <snicholls/crypto/kem/xwing.hpp>
#include <snicholls/crypto/kem/kem_interface.hpp>
#include <snicholls/crypto/mlkem/ml_kem.hpp>
#include <snicholls/crypto/mldsa/ml_dsa.hpp>
#include <snicholls/crypto/p256/ecdh.hpp>
#include <snicholls/crypto/p256/ecdsa.hpp>
#include <snicholls/crypto/p384/ecdh.hpp>
#include <snicholls/crypto/p384/ecdsa.hpp>
#include <snicholls/crypto/rsa/sign.hpp>
#include <snicholls/crypto/secp256k1/ecdsa.hpp>
#include <snicholls/crypto/secp256k1/schnorr.hpp>
#include <snicholls/crypto/secp256k1/taproot.hpp>
#include <snicholls/crypto/sharing/shamir.hpp>
#include <snicholls/crypto/slhdsa/slh_dsa.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

template <class T>
void mark_secret(T& x)
{
    VALGRIND_MAKE_MEM_UNDEFINED(&x, sizeof x);
}

// The empty statement that follows the request tells the compiler that memory may have changed, so that x is read
// again from memory, which is now defined. Without it a copy of x kept in a register stays undefined for memcheck
// and a later branch on it is reported (Clang on AArch64 kept one, in the HPKE paths)
template <class T>
void make_public(T& x)
{
    VALGRIND_MAKE_MEM_DEFINED(&x, sizeof x);
    __asm__ volatile("" : : "r"(&x) : "memory");
}

// Whether an operation succeeded, where that is public (a seal's lengths, a tag that was checked). A result that
// holds no value has bytes nothing wrote, and they can be what a secret left in a register: comparing the whole
// object, as Clang on AArch64 does, is then a branch on undefined bytes for memcheck. The object is made public
// before it is asked
template <class R>
bool public_outcome(R result)
{
    make_public(result);
    return result.is_ok();
}

int failures = 0;

void check(bool ok, const char* what)
{
    std::printf("  %-44s %s\n", what, ok ? "ok" : "WRONG");
    failures += !ok;
}

std::array<std::uint8_t, 32> bytes32(std::uint8_t first)
{
    std::array<std::uint8_t, 32> a{};
    for (std::size_t i = 0; i < 32; ++i)
        a[i] = static_cast<std::uint8_t>(first + 7 * i);
    a[0] = 0x3a;   // below n, for secp256k1
    return a;
}

void secp256k1_paths()
{
    using namespace snicholls::crypto::secp256k1;
    auto key_bytes = bytes32(1);
    mark_secret(key_bytes);
    const auto key = private_key::from_bytes(key_bytes).unwrap();
    auto pub = key.public_key();
    make_public(pub);
    check(public_key::parse(pub.compressed()).is_ok(), "secp256k1 public key");

    std::array<std::uint8_t, 32> hash{};
    hash[0] = 1;
    auto sig = sign(key, hash);
    make_public(sig);
    check(static_cast<bool>(verify(pub, hash, sig.sig)), "ECDSA sign (RFC 6979, low-S)");

    auto aux = bytes32(9);
    mark_secret(aux);
    auto xonly = xonly_public_key_of(key);
    auto ssig = schnorr_sign(key, hash, aux);
    make_public(xonly);
    make_public(ssig);
    check(static_cast<bool>(schnorr_verify(xonly, hash, ssig)), "BIP-340 sign");

    // Taproot: the private key that signs for the output key, with and without a script tree's root (public)
    taproot_hash root{};
    root[0] = 7;
    for (const bool rooted : {false, true}) {
        auto tweaked = rooted ? taproot_tweaked_key(key, root) : taproot_tweaked_key(key);
        check(tweaked.is_ok(), "taproot tweaked key");
        auto tsig = schnorr_sign(*tweaked, hash, aux);
        auto tpub = xonly_public_key_of(*tweaked);
        make_public(tsig);
        make_public(tpub);
        const auto output = rooted ? taproot_output_key(xonly, root) : taproot_output_key(xonly);
        check(output.is_ok() && output->key == tpub && static_cast<bool>(schnorr_verify(tpub, hash, tsig)), "taproot key path");
    }
}

void aead_paths()
{
    namespace aead = snicholls::crypto::aead;
    auto key = bytes32(5);
    std::array<std::uint8_t, 100> msg{};
    for (std::size_t i = 0; i < msg.size(); ++i)
        msg[i] = static_cast<std::uint8_t>(i * 13);
    mark_secret(key);
    mark_secret(msg);
    std::array<std::uint8_t, 24> nonce{};
    std::array<std::uint8_t, 100> ct{}, back{};
    auto tag = aead::xchacha20_poly1305_seal(key, nonce, {}, msg, ct).unwrap();
    make_public(ct);
    make_public(tag);
    const bool opened = aead::xchacha20_poly1305_open(key, nonce, {}, ct, tag, back).is_ok();
    make_public(back);
    make_public(msg);
    check(opened && back == msg, "XChaCha20-Poly1305 seal and open");

    std::array<std::uint8_t, 12> n12{};
    mark_secret(msg);
    auto gtag = aead::aes256_gcm_seal(key, n12, {}, msg, ct).unwrap();
    make_public(ct);
    make_public(gtag);
    const bool gopened = aead::aes256_gcm_open(key, n12, {}, ct, gtag, back).is_ok();
    make_public(back);
    make_public(msg);
    check(gopened && back == msg, "AES-256-GCM seal and open (the computed S-box)");

    auto key16 = std::span<const std::uint8_t, 16>(key.data(), 16);
    mark_secret(msg);
    auto g128 = aead::aes128_gcm_seal(key16, n12, {}, msg, ct).unwrap();
    make_public(ct);
    make_public(g128);
    const bool g128_opened = aead::aes128_gcm_open(key16, n12, {}, ct, g128, back).is_ok();
    make_public(back);
    make_public(msg);
    check(g128_opened && back == msg, "AES-128-GCM seal and open");

    // The same paths behind the two forms of the interface (aead/aead.hpp): the adapters branch on lengths only
    const aead::aead_interface& object = aead::aead_of<aead::chacha20_poly1305>;
    std::array<std::uint8_t, 16> itag{};
    mark_secret(msg);
    const bool isealed = object.seal(key, n12, {}, msg, ct, itag).is_ok();
    make_public(ct);
    make_public(itag);
    using from_object = aead::aead_from_interface<aead::aead_of<aead::chacha20_poly1305>, 32, 12, 16>;
    const bool iopened = from_object::open(key, n12, {}, ct, itag, back).is_ok();
    make_public(back);
    make_public(msg);
    check(isealed && iopened && back == msg, "ChaCha20-Poly1305 through aead_interface and aead_from_interface");

    std::array<std::uint8_t, 32> cek{};
    for (std::size_t i = 0; i < cek.size(); ++i)
        cek[i] = static_cast<std::uint8_t>(i);
    mark_secret(cek);
    std::array<std::uint8_t, 40> wrapped{};
    std::array<std::uint8_t, 32> unwrapped{};
    (void)aead::aes256_key_wrap(key, cek, wrapped);
    make_public(wrapped);
    const bool uw = aead::aes256_key_unwrap(key, wrapped, unwrapped).is_ok();
    make_public(unwrapped);
    make_public(cek);
    check(uw && unwrapped == cek, "AES-256 key wrap and unwrap");
}

void p256_paths()
{
    namespace p256 = snicholls::crypto::p256;
    auto key_bytes = bytes32(3);   // 0x3a... is below P-256's n too
    mark_secret(key_bytes);
    const auto key = p256::private_key::from_bytes(key_bytes).unwrap();
    auto pub = key.public_key();
    make_public(pub);
    check(p256::public_key::parse(pub.compressed()).is_ok(), "P-256 public key");

    std::array<std::uint8_t, 32> hash{};
    hash[0] = 1;
    auto sig = p256::sign(key, hash);
    make_public(sig);
    check(static_cast<bool>(p256::verify(pub, hash, sig)), "P-256 ECDSA sign (RFC 6979)");

    // PKCS#8 as Apple issues it: the structure and the public key are public, the 32 bytes of the key are secret
    make_public(key_bytes);
    constexpr std::array<std::uint8_t, 36> head{0x30, 0x81, 0x93, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
                                                0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
                                                0x03, 0x01, 0x07, 0x04, 0x79, 0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20};
    constexpr std::array<std::uint8_t, 17> middle{0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
                                                  0x03, 0x01, 0x07, 0xa1, 0x44, 0x03, 0x42, 0x00};
    std::array<std::uint8_t, 150> p8{};
    const auto point = pub.uncompressed();
    std::copy(head.begin(), head.end(), p8.begin());
    std::copy(key_bytes.begin(), key_bytes.end(), p8.begin() + 36);
    std::copy(middle.begin(), middle.end(), p8.begin() + 68);
    std::copy(point.begin(), point.end(), p8.begin() + 85);
    VALGRIND_MAKE_MEM_UNDEFINED(p8.data() + 36, 32);
    const auto read = p256::private_key::from_pkcs8_der(p8);
    p8[36] ^= 1;   // another key beside the same public key: refused, by the declassified comparison
    const auto other = p256::private_key::from_pkcs8_der(p8);
    bool same = read.is_ok() && snicholls::crypto::ct::equal(read.unwrap().reveal(), key_bytes);
    make_public(same);
    check(same && !other.is_ok(), "P-256 private key from PKCS#8, with its public key checked");
}

// P-256 ECDH and JOSE's ECDH-ES on both curves: the private keys secret, the peers' keys public
// P-384: a private key's validity, its public key and ECDH, the keys secret, the peers' keys public
void p384_paths()
{
    namespace p384 = snicholls::crypto::p384;
    std::array<std::uint8_t, 48> a{}, b{};
    for (std::size_t i = 0; i < 48; ++i) {
        a[i] = static_cast<std::uint8_t>(0x3a + 7 * i);
        b[i] = static_cast<std::uint8_t>(0x29 + 11 * i);
    }
    a[0] = b[0] = 0x3a;   // below n
    mark_secret(a);
    mark_secret(b);
    const auto ka = p384::private_key::from_bytes(a).unwrap(), kb = p384::private_key::from_bytes(b).unwrap();
    auto pa = ka.public_key(), pb = kb.public_key();
    make_public(pa);
    make_public(pb);
    check(p384::public_key::parse(pa.compressed()).is_ok(), "P-384 public key");
    auto za = p384::shared_secret(ka, pb).unwrap(), zb = p384::shared_secret(kb, pa).unwrap();
    auto equal = za == zb;
    make_public(equal);
    check(equal, "P-384 ECDH shared secret");
}

// A source of coefficients that are themselves secret: every byte it hands out is undefined for memcheck
struct secret_coefficients {
    std::uint8_t next = 31;
    std::errc fill(std::byte* data, std::size_t size) noexcept
    {
        for (std::size_t i = 0; i < size; ++i)
            data[i] = std::byte{next = static_cast<std::uint8_t>(next * 5 + 17)};
        VALGRIND_MAKE_MEM_UNDEFINED(data, size);
        return std::errc{};
    }
};

void sharing_paths()
{
    using namespace snicholls::crypto;
    auto s = bytes32(23);
    mark_secret(s);
    secret_coefficients random;
    // The secret, the coefficients and every share's bytes are secret; the numbers and the threshold are not
    const auto shares = shamir::split<5>(secret_bytes<32>(std::span<const std::uint8_t, 32>(s)), 3, random).unwrap();
    const std::array<shamir::share<32>, 5> all{shares[4].clone(), shares[1].clone(), shares[0].clone(), shares[2].clone(), shares[3].clone()};
    // three, and five with the two further ones checked: the verdict of that check is the one thing declassified
    auto three = shamir::combine<32>(std::span<const shamir::share<32>>(all).first(3)).unwrap();
    auto five = shamir::combine<32>(all, 3).unwrap();
    std::array<std::uint8_t, 32> a{}, b{};
    for (std::size_t i = 0; i < 32; ++i) {
        a[i] = three.reveal()[i];
        b[i] = five.reveal()[i];
    }
    make_public(a);
    make_public(b);
    make_public(s);
    check(a == s && b == s, "Shamir split and combine");
}

// SLH-DSA: SK.seed and SK.prf are secret, and so is every hash input derived from them. What the signature
// publishes (the randomizer, the FORS public key, each tree's root, the signature itself) is declassified by the
// library where it becomes public; the digest's indices and the chain lengths taken from those are public
template <class P>
void slhdsa_path(const char* what)
{
    using namespace snicholls::crypto;
    std::array<std::uint8_t, P::n> sk_seed{}, sk_prf{}, pk_seed{}, addrnd{};
    for (std::size_t i = 0; i < P::n; ++i) {
        sk_seed[i] = static_cast<std::uint8_t>(0x11 + 3 * i);
        sk_prf[i] = static_cast<std::uint8_t>(0x71 + 5 * i);
        pk_seed[i] = static_cast<std::uint8_t>(0xc3 + 7 * i);
        addrnd[i] = static_cast<std::uint8_t>(0x2b + 11 * i);
    }
    mark_secret(sk_seed);
    mark_secret(sk_prf);
    const auto sk = slhdsa::keygen_internal<P>(sk_seed, sk_prf, pk_seed);
    const auto pk = sk.public_key();   // PK.seed, and PK.root as key generation published it
    const std::array<std::uint8_t, 5> msg{1, 2, 3, 4, 5};
    const std::array<std::uint8_t, 3> ctx{7, 8, 9};
    static slhdsa::signature<P> sig;
    bool ok = slhdsa::sign_deterministic<P>(sk, msg, ctx, sig).is_ok() && slhdsa::verify<P>(pk, msg, sig, ctx).is_ok();
    ok = ok && slhdsa::sign<P>(sk, msg, ctx, addrnd, sig).is_ok() && slhdsa::verify<P>(pk, msg, sig, ctx).is_ok();
    std::array<std::uint8_t, 32> digest{};
    digest[0] = 9;
    ok = ok && slhdsa::sign_hash_deterministic<P>(sk, slhdsa::prehash::sha2_256, digest, ctx, sig).is_ok() &&
         slhdsa::verify_hash<P>(pk, slhdsa::prehash::sha2_256, digest, sig, ctx).is_ok();
    ok = ok && slhdsa::sign_internal<P>(msg, sk, sig).is_ok() && slhdsa::verify_internal<P>(msg, sig, pk).is_ok();
    check(ok, what);
}

void slhdsa_paths()
{
    using namespace snicholls::crypto;
    slhdsa_path<slhdsa::sha2_128f>("SLH-DSA-SHA2-128f key generation and signing");
    slhdsa_path<slhdsa::sha2_192f>("SLH-DSA-SHA2-192f key generation and signing");
    slhdsa_path<slhdsa::shake_128f>("SLH-DSA-SHAKE-128f key generation and signing");
}

// ML-KEM: the seeds d and z and the encapsulation randomness m are secret, and with them the secret vector, the
// noise, the decrypted message and the shared secrets. What key generation publishes is public: the encapsulation
// key (its seed rho is declassified inside, since the matrix is sampled from it by rejection), and its copy and
// hash inside the decapsulation key. A valid and a damaged ciphertext take the same path through decapsulation
template <std::size_t K>
void mlkem_path(const std::array<std::uint8_t, 32>& d, const std::array<std::uint8_t, 32>& z,
                const std::array<std::uint8_t, 32>& m, const char* what)
{
    using namespace snicholls::crypto;
    auto pair = mlkem::keygen_internal<K>(d, z);
    make_public(pair.ek);
    VALGRIND_MAKE_MEM_DEFINED(pair.dk.encapsulation_key_bytes().data(), mlkem::encapsulation_key_size<K> + 32);
    auto sent = mlkem::encaps_internal(pair.ek, m);
    make_public(sent.ct);
    auto damaged = sent.ct;
    damaged[0] ^= 1;
    const auto key = mlkem::decaps(pair.dk, sent.ct), other = mlkem::decaps(pair.dk, damaged);
    auto agree = key == sent.shared_secret, rejected = !(other == sent.shared_secret);
    make_public(agree);
    make_public(rejected);
    check(agree && rejected, what);
}

void mlkem_paths()
{
    auto d = bytes32(31), z = bytes32(37), m = bytes32(41);
    mark_secret(d);
    mark_secret(z);
    mark_secret(m);
    mlkem_path<2>(d, z, m, "ML-KEM-512 keygen, encaps, decaps");
    mlkem_path<3>(d, z, m, "ML-KEM-768 keygen, encaps, decaps");
    mlkem_path<4>(d, z, m, "ML-KEM-1024 keygen, encaps, decaps");
}

// ML-KEM-768 behind the two forms of the interface (kem/kem_interface.hpp). Keys are bytes there, so every call
// parses its key: the adapters branch on lengths and on a key's validity, which the mechanism declassifies. In the
// serialised decapsulation key the encapsulation key and its hash, after the 384 K bytes of the secret vector, are
// public
void kem_interface_path()
{
    using namespace snicholls::crypto;
    using K = mlkem::ml_kem_768;
    using from_object = kem_from_interface<kem_of<K>, K::public_key_size, K::secret_key_size, K::ciphertext_size,
                                           K::shared_secret_size, K::key_seed_size, K::encapsulation_seed_size>;
    const kem_interface& kem = kem_of<K>;
    std::array<std::uint8_t, K::key_seed_size> key_seed{};
    for (std::size_t i = 0; i < key_seed.size(); ++i)
        key_seed[i] = static_cast<std::uint8_t>(43 + i);
    auto m = bytes32(47);
    mark_secret(key_seed);
    mark_secret(m);

    std::array<std::uint8_t, K::public_key_size> public_key{};
    std::array<std::uint8_t, K::secret_key_size> secret_key{};
    std::array<std::uint8_t, K::ciphertext_size> ciphertext{};
    std::array<std::uint8_t, K::shared_secret_size> sent{}, received{}, again{};
    const bool derived = kem.derive_key_pair(key_seed, public_key, secret_key).is_ok();
    make_public(public_key);
    VALGRIND_MAKE_MEM_DEFINED(secret_key.data() + 384 * 3, K::public_key_size + 32);
    const bool made = kem.encapsulate_derand(public_key, m, ciphertext, sent).is_ok();
    make_public(ciphertext);
    const bool opened = kem.decapsulate(secret_key, ciphertext, received).is_ok();

    auto parsed = from_object::parse_secret_key(secret_key);
    bool reopened = parsed.is_ok();
    if (reopened) {
        auto secret = from_object::decapsulate(parsed.unwrap(), ciphertext);
        reopened = secret.is_ok();
        if (reopened) {
            for (std::size_t i = 0; i < again.size(); ++i)
                again[i] = secret.unwrap().reveal()[i];
        }
    }
    make_public(sent);
    make_public(received);
    make_public(again);
    check(derived && made && opened && reopened && sent == received && sent == again,
          "ML-KEM-768 through kem_interface and kem_from_interface");
}

// X-Wing: the 32-byte decapsulation key and the 64-byte encapsulation seed are secret, and with them everything
// they expand to and both component shared secrets. The encapsulation key and the ciphertext are public. From
// the seed and from the expanded key, with a valid and a damaged ciphertext
void xwing_paths()
{
    using namespace snicholls::crypto;
    auto seed = bytes32(43);
    std::array<std::uint8_t, 64> eseed{};
    for (std::size_t i = 0; i < eseed.size(); ++i)
        eseed[i] = static_cast<std::uint8_t>(0x47 + 11 * i);
    mark_secret(seed);
    mark_secret(eseed);
    auto pair = xwing::generate_key_derand(seed);
    make_public(pair.ek);
    auto sent = xwing::encapsulate_derand(pair.ek, eseed);
    make_public(sent.ct);
    auto damaged = sent.ct;
    damaged[1100] ^= 1;
    const auto from_seed = xwing::decapsulate(pair.dk, sent.ct), other = xwing::decapsulate(pair.dk, damaged);
    auto agree = from_seed == sent.shared_secret, rejected = !(other == sent.shared_secret);
    make_public(agree);
    make_public(rejected);
    check(agree && rejected, "X-Wing keygen, encapsulate, decapsulate");

    // The expanded key: its encapsulation key, and the copy of ML-KEM's inside ML-KEM's decapsulation key, are public
    const auto expanded = xwing::expanded_decapsulation_key::expand(pair.dk);
    VALGRIND_MAKE_MEM_DEFINED(&expanded.public_key(), sizeof(xwing::encapsulation_key));
    VALGRIND_MAKE_MEM_DEFINED(expanded.ml_kem().encapsulation_key_bytes().data(), mlkem::encapsulation_key_size<3> + 32);
    auto again = xwing::decapsulate(expanded, sent.ct) == sent.shared_secret;
    make_public(again);
    check(again, "X-Wing decapsulate with an expanded key");
}

void jose_paths()
{
    using namespace snicholls::crypto;
    auto a = bytes32(17), b = bytes32(19);
    mark_secret(a);
    mark_secret(b);
    const auto ka = p256::private_key::from_bytes(a).unwrap(), kb = p256::private_key::from_bytes(b).unwrap();
    auto pa = ka.public_key(), pb = kb.public_key();
    make_public(pa);
    make_public(pb);
    auto za = p256::shared_secret(ka, pb).unwrap(), zb = p256::shared_secret(kb, pa).unwrap();
    auto equal = za == zb;
    make_public(equal);
    check(equal, "P-256 ECDH shared secret");

    const std::array<std::uint8_t, 5> apu{'A', 'l', 'i', 'c', 'e'};
    auto ja = jose::ecdh_es_p256<32>(ka, pb, "ECDH-ES+A256KW", apu).unwrap(), jb = jose::ecdh_es_p256<32>(kb, pa, "ECDH-ES+A256KW", apu).unwrap();
    equal = ja == jb;
    make_public(equal);
    check(equal, "JOSE ECDH-ES on P-256 (Concat KDF)");

    const secret_bytes<32> sa{std::span<const std::uint8_t, 32>(a)}, sb{std::span<const std::uint8_t, 32>(b)};
    auto xa = x25519::public_key_from_secret(sa), xb = x25519::public_key_from_secret(sb);
    make_public(xa);
    make_public(xb);
    auto ea = jose::ecdh_es_x25519<64>(sa, xb, "A256CBC-HS512").unwrap(), eb = jose::ecdh_es_x25519<64>(sb, xa, "A256CBC-HS512").unwrap();
    equal = ea == eb;
    make_public(equal);
    check(equal, "JOSE ECDH-ES on X25519, 64 bytes");
}

// HPKE: the key pairs' input, the encapsulation seed, the pre-shared key and the plaintext are secret; public keys, enc,
// info, the PSK's id, the aad and the ciphertext are not. Every mode, on both KEMs, with a KDF and an AEAD each
template <class Kem, class Kdf, class Aead>
void hpke_suite_paths(const char* what)
{
    using namespace snicholls::crypto;
    using suite = hpke::suite<Kem, Kdf, Aead>;
    auto ikm_r = bytes32(31), ikm_s = bytes32(37), seed = bytes32(41), psk = bytes32(43);
    std::array<std::uint8_t, 50> message{};
    for (std::size_t i = 0; i < message.size(); ++i)
        message[i] = static_cast<std::uint8_t>(i * 17);
    mark_secret(ikm_r);
    mark_secret(ikm_s);
    mark_secret(seed);
    mark_secret(psk);
    mark_secret(message);
    const std::array<std::uint8_t, 4> info{'i', 'n', 'f', 'o'}, psk_id{'n', 'a', 'm', 'e'}, aad{1, 2, 3, 4};
    const auto sk_r = Kem::derive_key_pair(ikm_r).unwrap(), sk_s = Kem::derive_key_pair(ikm_s).unwrap();
    auto pk_r = Kem::public_key_of(sk_r), pk_s = Kem::public_key_of(sk_s);
    make_public(pk_r);
    make_public(pk_s);
    bool ok = true;
    for (int mode = 0; mode < 4; ++mode) {
        auto sent = mode == 0   ? suite::setup_base_s(pk_r, info, seed)
                    : mode == 1 ? suite::setup_psk_s(pk_r, info, psk, psk_id, seed)
                    : mode == 2 ? suite::setup_auth_s(pk_r, info, sk_s, seed)
                                : suite::setup_auth_psk_s(pk_r, info, psk, psk_id, sk_s, seed);
        auto enc = sent.unwrap().enc;
        make_public(enc);
        auto received = mode == 0   ? suite::setup_base_r(enc, sk_r, info)
                        : mode == 1 ? suite::setup_psk_r(enc, sk_r, info, psk, psk_id)
                        : mode == 2 ? suite::setup_auth_r(enc, sk_r, info, pk_s)
                                    : suite::setup_auth_psk_r(enc, sk_r, info, psk, psk_id, pk_s);
        std::array<std::uint8_t, 50 + 16> ciphertext{};
        std::array<std::uint8_t, 50> opened{};
        for (int n = 0; n < 2; ++n) {   // two messages: the nonce of the second has the sequence number in it
            const bool sealed = public_outcome(sent->context.seal(aad, message, ciphertext));
            make_public(ciphertext);
            const bool was_opened = public_outcome(received->open(aad, ciphertext, opened));
            make_public(opened);
            auto copy = message;
            make_public(copy);
            ok = ok && sealed && was_opened && opened == copy;
        }
        auto a = sent->context.template export_secret<48>(aad).unwrap(), b = received->template export_secret<48>(aad).unwrap();
        auto equal = a == b;
        make_public(equal);
        ok = ok && equal;
    }
    // a private key written and read back
    auto at_rest = Kem::serialize_private_key(sk_s);
    auto again = Kem::public_key_of(Kem::deserialize_private_key(at_rest.reveal()).unwrap());
    make_public(again);
    check(ok && again == pk_s, what);
}

// HPKE over X-Wing: the Base and PSK modes (X-Wing does not authenticate a sender), keying material, the
// encapsulation's seed, the PSK and the message secret
void hpke_xwing_paths(const char* what)
{
    using namespace snicholls::crypto;
    using kem = hpke::xwing_kem;
    using suite = hpke::suite<kem, hpke::hkdf_sha256, hpke::chacha20_poly1305>;
    auto ikm_r = bytes32(47), psk = bytes32(53);
    std::array<std::uint8_t, 64> seed{};
    std::array<std::uint8_t, 50> message{};
    for (std::size_t i = 0; i < seed.size(); ++i)
        seed[i] = static_cast<std::uint8_t>(i * 29 + 5);
    for (std::size_t i = 0; i < message.size(); ++i)
        message[i] = static_cast<std::uint8_t>(i * 19);
    mark_secret(ikm_r);
    mark_secret(psk);
    mark_secret(seed);
    mark_secret(message);
    const std::array<std::uint8_t, 4> info{'i', 'n', 'f', 'o'}, psk_id{'n', 'a', 'm', 'e'}, aad{1, 2, 3, 4};
    const auto sk_r = kem::derive_key_pair(ikm_r).unwrap();
    auto pk_bytes = kem::serialize_public_key(kem::public_key_of(sk_r));
    make_public(pk_bytes);
    const auto pk_r = kem::deserialize_public_key(pk_bytes).unwrap();
    bool ok = true;
    for (int mode = 0; mode < 2; ++mode) {
        auto sent = mode == 0 ? suite::setup_base_s(pk_r, info, seed) : suite::setup_psk_s(pk_r, info, psk, psk_id, seed);
        auto enc = sent.unwrap().enc;
        make_public(enc);
        auto received = mode == 0 ? suite::setup_base_r(enc, sk_r, info) : suite::setup_psk_r(enc, sk_r, info, psk, psk_id);
        std::array<std::uint8_t, 50 + 16> ciphertext{};
        std::array<std::uint8_t, 50> opened{};
        const bool sealed = public_outcome(sent->context.seal(aad, message, ciphertext));
        make_public(ciphertext);
        const bool was_opened = public_outcome(received->open(aad, ciphertext, opened));
        make_public(opened);
        auto copy = message;
        make_public(copy);
        auto a = sent->context.template export_secret<48>(aad).unwrap(), b = received->template export_secret<48>(aad).unwrap();
        auto equal = a == b;
        make_public(equal);
        ok = ok && sealed && was_opened && opened == copy && equal;
    }
    auto at_rest = kem::serialize_private_key(sk_r);
    auto again = kem::serialize_public_key(kem::public_key_of(kem::deserialize_private_key(at_rest.reveal()).unwrap()));
    make_public(again);
    check(ok && again == pk_bytes, what);
}

void hpke_paths()
{
    namespace hpke = snicholls::crypto::hpke;
    hpke_suite_paths<hpke::dhkem_x25519_hkdf_sha256, hpke::hkdf_sha256, hpke::chacha20_poly1305>("HPKE, X25519, SHA-256, ChaCha20Poly1305: 4 modes");
    hpke_suite_paths<hpke::dhkem_p256_hkdf_sha256, hpke::hkdf_sha512, hpke::aes256_gcm>("HPKE, P-256, SHA-512, AES-256-GCM: 4 modes");
    hpke_suite_paths<hpke::dhkem_x25519_hkdf_sha256, hpke::hkdf_sha512, hpke::aes128_gcm>("HPKE, X25519, SHA-512, AES-128-GCM: 4 modes");
    hpke_xwing_paths("HPKE, X-Wing, SHA-256, ChaCha20Poly1305: Base and PSK");
}

// RSA signing: p, q, dP, dQ and qInv secret (Wycheproof's published 2048-bit test key); n, e and the message public.
// Reading the key runs its checks and its consistency signature, so both paths are under memcheck
void rsa_paths()
{
    namespace rsa = snicholls::crypto::rsa;
    static std::uint8_t n[] = {162, 180, 81, 160, 125, 10, 165, 249, 110, 69, 86, 113, 81, 53, 80, 81, 74, 138, 91, 70, 46, 190, 247, 23, 9, 79, 161, 254, 232, 34, 36, 230, 55, 249, 116, 109, 63, 124, 175, 211, 24, 120, 216, 3, 37, 182, 239, 90, 23, 0, 246, 89, 3, 180, 105, 66, 158, 137, 214, 234, 200, 132, 80, 151, 181, 171, 57, 49, 137, 219, 146, 81, 46, 216, 167, 113, 26, 18, 83, 250, 205, 32, 247, 156, 21, 232, 36, 127, 61, 62, 66, 228, 110, 72, 201, 142, 37, 74, 47, 233, 118, 83, 19, 160, 62, 255, 143, 23, 225, 160, 41, 57, 122, 31, 162, 106, 141, 206, 38, 244, 144, 237, 129, 41, 150, 21, 217, 129, 76, 34, 218, 97, 4, 40, 224, 156, 125, 150, 88, 89, 66, 102, 245, 192, 33, 208, 252, 236, 160, 141, 148, 90, 18, 190, 130, 222, 77, 30, 206, 107, 76, 3, 20, 91, 93, 52, 149, 212, 237, 84, 17, 235, 135, 141, 175, 5, 253, 122, 252, 62, 9, 173, 160, 241, 18, 100, 34, 245, 144, 151, 90, 25, 105, 129, 111, 72, 105, 139, 203, 186, 27, 77, 156, 174, 121, 212, 96, 216, 249, 248, 94, 121, 117, 0, 93, 155, 194, 44, 78, 90, 192, 247, 193, 164, 93, 18, 86, 154, 98, 128, 125, 59, 154, 2, 229, 165, 48, 231, 115, 6, 111, 69, 61, 31, 91, 76, 46, 156, 247, 130, 2, 131, 247, 66, 185, 213};
    static std::uint8_t e[] = {1, 0, 1};
    static std::uint8_t p[] = {220, 67, 16, 80, 247, 130, 232, 148, 251, 82, 72, 36, 125, 152, 203, 125, 88, 184, 209, 226, 79, 59, 85, 208, 65, 197, 110, 77, 224, 134, 176, 213, 187, 2, 139, 218, 66, 238, 181, 210, 52, 213, 104, 30, 88, 9, 212, 21, 230, 162, 137, 173, 76, 251, 247, 143, 151, 143, 108, 53, 129, 79, 80, 238, 191, 241, 197, 184, 10, 105, 247, 136, 232, 30, 107, 171, 93, 218, 167, 131, 105, 214, 89, 209, 67, 236, 111, 23, 231, 152, 19, 165, 117, 207, 173, 156, 86, 145, 86, 185, 1, 19, 226, 233, 17, 10, 217, 231, 180, 138, 28, 147, 72, 166, 230, 83, 50, 17, 145, 41, 14, 163, 108, 251, 58, 91, 24, 241};
    static std::uint8_t q[] = {189, 26, 129, 231, 151, 127, 152, 152, 18, 34, 115, 174, 50, 34, 181, 152, 234, 95, 177, 158, 180, 234, 188, 56, 48, 138, 94, 50, 25, 102, 3, 178, 229, 0, 255, 183, 159, 91, 136, 104, 22, 97, 29, 235, 196, 114, 250, 196, 85, 68, 7, 11, 235, 5, 124, 148, 19, 120, 166, 134, 138, 243, 183, 160, 61, 63, 152, 128, 236, 71, 213, 224, 137, 185, 79, 189, 229, 66, 171, 169, 174, 141, 114, 197, 112, 136, 215, 171, 245, 177, 49, 243, 144, 152, 247, 188, 22, 15, 144, 83, 106, 188, 148, 146, 253, 78, 6, 243, 237, 114, 153, 212, 185, 123, 176, 54, 119, 32, 125, 149, 102, 159, 20, 12, 251, 194, 15, 37};
    static std::uint8_t dp[] = {169, 75, 82, 139, 40, 242, 145, 89, 145, 33, 217, 25, 82, 255, 209, 199, 242, 29, 124, 20, 121, 217, 157, 71, 136, 133, 251, 22, 24, 112, 238, 18, 24, 191, 8, 71, 38, 18, 219, 229, 73, 126, 141, 156, 101, 6, 136, 224, 156, 120, 105, 97, 174, 62, 44, 53, 77, 196, 138, 227, 69, 20, 117, 156, 76, 35, 196, 88, 132, 136, 150, 29, 192, 107, 65, 78, 97, 192, 225, 231, 251, 189, 41, 35, 211, 21, 50, 254, 40, 159, 150, 218, 34, 7, 17, 229, 140, 20, 1, 152, 8, 224, 4, 20, 39, 105, 51, 187, 7, 228, 239, 185, 180, 169, 179, 118, 86, 145, 114, 5, 32, 159, 51, 240, 149, 21, 215, 193};
    static std::uint8_t dq[] = {58, 240, 231, 42, 147, 58, 239, 9, 255, 37, 3, 223, 120, 186, 254, 213, 49, 192, 47, 241, 162, 188, 67, 124, 84, 12, 220, 189, 74, 211, 84, 53, 207, 81, 23, 99, 89, 101, 67, 72, 6, 41, 177, 20, 202, 127, 120, 15, 247, 239, 163, 46, 160, 203, 110, 0, 13, 109, 158, 161, 242, 239, 113, 253, 156, 249, 148, 132, 34, 161, 101, 85, 126, 55, 231, 85, 237, 254, 112, 217, 11, 146, 5, 2, 235, 71, 139, 201, 138, 99, 247, 136, 206, 58, 15, 133, 109, 110, 222, 114, 81, 163, 131, 191, 168, 250, 72, 10, 129, 169, 37, 175, 123, 60, 197, 56, 196, 186, 184, 201, 247, 89, 127, 251, 104, 1, 29, 141};
    static std::uint8_t qinv[] = {38, 64, 251, 251, 207, 239, 177, 99, 238, 122, 135, 182, 72, 58, 102, 238, 65, 249, 86, 217, 15, 168, 167, 147, 155, 252, 4, 46, 224, 146, 75, 27, 121, 147, 208, 68, 95, 117, 141, 81, 147, 62, 133, 23, 156, 3, 32, 176, 201, 104, 180, 138, 145, 195, 139, 91, 233, 35, 225, 9, 124, 12, 86, 47, 136, 212, 34, 148, 182, 162, 117, 155, 175, 165, 66, 138, 116, 241, 39, 8, 116, 228, 95, 111, 204, 96, 242, 22, 2, 222, 94, 204, 209, 67, 207, 49, 36, 31, 89, 33, 181, 173, 57, 131, 251, 84, 239, 23, 190, 59, 40, 83, 103, 229, 12, 153, 156, 103, 36, 123, 85, 47, 228, 191, 206, 148, 95, 123};
    mark_secret(p);
    mark_secret(q);
    mark_secret(dp);
    mark_secret(dq);
    mark_secret(qinv);
    auto key = rsa::private_key::from_components(n, e, p, q, dp, dq, qinv);
    check(key.is_ok(), "RSA private key (checks, consistency signature)");
    if (!key.is_ok())
        return;
    const std::array<std::uint8_t, 5> msg{1, 2, 3, 4, 5};
    std::array<std::uint8_t, 256> sig{};
    const bool signed_ok = rsa::sign_pkcs1v15_sha256(*key, msg, sig).is_ok();
    check(signed_ok && rsa::verify_pkcs1v15_sha256(key->public_key(), msg, sig).is_ok(), "RSA PKCS#1 v1.5 sign (CRT, fixed window)");
}

void hd_paths()
{
    using namespace snicholls::crypto::hd;
    std::array<std::uint8_t, 64> seed{};
    for (std::size_t i = 0; i < seed.size(); ++i)
        seed[i] = static_cast<std::uint8_t>(i * 3 + 1);
    mark_secret(seed);
    const auto m = extended_private_key::from_seed(seed).unwrap();
    const auto hard = m.derive_child(hardened(44)).unwrap();
    const auto soft = hard.derive_child(0).unwrap();
    auto pub = soft.public_key();
    make_public(pub);
    auto fp = hard.fingerprint();
    make_public(fp);
    check(pub.parent == fp, "BIP-32 hardened and non-hardened CKDpriv");

    const auto s = slip10_ed25519_key::from_seed(seed).unwrap();
    const auto child = s.derive(derivation_path::parse("m/44'/501'/0'/0'").unwrap()).unwrap();
    auto spub = child.public_key();
    make_public(spub);
    check(spub.bytes != std::array<std::uint8_t, 32>{}, "SLIP-10 Ed25519 derivation");
}

void curve25519_paths()
{
    using namespace snicholls::crypto;
    auto seed = bytes32(5);
    mark_secret(seed);
    const auto kp = ed25519::key_pair::from_seed(std::span<const std::uint8_t, 32>(seed));
    const std::array<std::uint8_t, 5> msg{1, 2, 3, 4, 5};
    auto sig = kp.sign(msg);
    auto pub = kp.public_key();
    make_public(sig);
    make_public(pub);
    check(static_cast<bool>(ed25519::verify(pub, msg, sig)), "Ed25519 key pair and sign");

    auto a = bytes32(11), b = bytes32(13);
    mark_secret(a);
    mark_secret(b);
    const secret_bytes<32> sa{std::span<const std::uint8_t, 32>(a)}, sb{std::span<const std::uint8_t, 32>(b)};
    auto pa = x25519::public_key_from_secret(sa), pb = x25519::public_key_from_secret(sb);
    make_public(pa);
    make_public(pb);
    auto ka = x25519::shared_secret(sa, pb).unwrap(), kb = x25519::shared_secret(sb, pa).unwrap();
    auto equal = ka == kb;
    make_public(equal);
    check(equal, "X25519 public keys and shared secret");
}

// ML-DSA (FIPS 204): the seed, the expanded private key and rnd secret; the public key, the message, the context and
// the signature public. What the library reveals on purpose, and nothing else may be branched on: in key generation,
// which half-bytes RejBoundedPoly rejects; in signing, each attempt's challenge seed and whether the attempt is
// kept, and the accepted hint; on reading an expanded key, whether it is valid; and rho, the public key's seed
template <class P>
void mldsa_set(const char* name)
{
    namespace mldsa = snicholls::crypto::mldsa;
    auto seed = bytes32(41);
    mark_secret(seed);
    const auto pair = mldsa::keygen_internal<P>(seed);
    auto pub = pair.public_key;
    make_public(pub);

    const std::array<std::uint8_t, 5> msg{1, 2, 3, 4, 5};
    const std::array<std::uint8_t, 3> context{7, 8, 9};
    auto rnd = bytes32(43);
    mark_secret(rnd);
    auto hedged = mldsa::sign(pair.private_key, msg, context, rnd).unwrap();
    auto fixed = mldsa::sign_deterministic(pair.private_key, msg, context).unwrap();
    auto hashed = mldsa::hash_sign(pair.private_key, mldsa::pre_hash::sha512, msg, context, rnd).unwrap();
    auto internal = mldsa::sign_internal(pair.private_key, msg, rnd);
    make_public(hedged);
    make_public(fixed);
    make_public(hashed);
    make_public(internal);
    check(mldsa::verify(pub, msg, context, hedged).is_ok() && mldsa::verify(pub, msg, context, fixed).is_ok() &&
              mldsa::hash_verify(pub, mldsa::pre_hash::sha512, msg, context, hashed).is_ok() &&
              mldsa::verify_internal(pub, msg, internal).is_ok(),
          name);

    // The expanded key read back: its checks run on secret bytes, and only the verdict is revealed
    const auto read = mldsa::private_key<P>::from_bytes(pair.private_key.bytes().reveal());
    check(read.is_ok(), "  expanded private key read and checked");
    std::array<std::uint8_t, P::private_key_bytes> damaged{};
    for (std::size_t i = 0; i < damaged.size(); ++i)
        damaged[i] = pair.private_key.bytes().reveal()[i];
    damaged[200] = static_cast<std::uint8_t>(damaged[200] ^ 0x5a);   // still secret: the change is to a secret byte
    check(!mldsa::private_key<P>::from_bytes(damaged).is_ok(), "  a damaged private key refused");
}

void mldsa_paths()
{
    mldsa_set<snicholls::crypto::mldsa::ml_dsa_44>("ML-DSA-44 key generation and signing");
    mldsa_set<snicholls::crypto::mldsa::ml_dsa_65>("ML-DSA-65 key generation and signing");
    mldsa_set<snicholls::crypto::mldsa::ml_dsa_87>("ML-DSA-87 key generation and signing");
}

// Composite ML-DSA-65 with Ed25519: the 64 bytes of the private key and ML-DSA's rnd secret. Nothing is revealed but
// what ML-DSA reveals
void composite_paths()
{
    namespace hybrid = snicholls::crypto::composite::mldsa65_ed25519;
    std::array<std::uint8_t, 64> seeds{};
    for (std::size_t i = 0; i < seeds.size(); ++i)
        seeds[i] = static_cast<std::uint8_t>(0x61 + 5 * i);
    mark_secret(seeds);
    const auto key = hybrid::private_key::from_bytes(seeds).unwrap();
    auto pub = key.public_key();
    make_public(pub);
    const std::array<std::uint8_t, 5> msg{1, 2, 3, 4, 5};
    const std::array<std::uint8_t, 2> context{6, 7};
    auto rnd = bytes32(47);
    mark_secret(rnd);
    auto sig = key.sign(msg, context, rnd).unwrap();
    make_public(sig);
    check(hybrid::verify(pub, msg, context, sig).is_ok(), "composite ML-DSA-65 with Ed25519: key and sign");
}

void bip39_paths()
{
    using namespace snicholls::crypto::bip39;
    std::array<std::uint8_t, 32> entropy{};
    for (std::size_t i = 0; i < entropy.size(); ++i)
        entropy[i] = static_cast<std::uint8_t>(0x5a ^ (i * 29));
    mark_secret(entropy);
    const auto words = from_entropy(entropy).unwrap();
    std::array<char, max_text_length> text{};
    std::size_t n = words.to_text(text);
    make_public(n);   // the text's length is public (it is what a person types), as the library documents
    const auto parsed = parse(std::string_view(text.data(), n)).unwrap();
    auto same = parsed == words;
    make_public(same);
    check(same, "BIP-39 entropy to text and back");
    auto seed = to_seed(parsed, "TREZOR").unwrap();
    auto first = seed.reveal()[0];
    make_public(first);
    check(true, "BIP-39 seed (PBKDF2-HMAC-SHA512)");
}

// HQC-KEM: the seed, everything expanded from it (x, y, sigma), the message and the randomness expanded from it
// (r1, r2, e) are secret, and so is whether decapsulation accepts. Key generation's sampler declassifies, for each
// candidate position, whether it was taken; nothing else is revealed. The ciphertext is public once it is sent
template <class P>
void hqc_paths_of(const char* what)
{
    using namespace snicholls::crypto;
    auto seed = bytes32(21);
    mark_secret(seed);
    auto keys = hqc::generate_key_pair<P>(secret_bytes<32>(std::span<const std::uint8_t, 32>(seed)));
    make_public(keys.ek);
    std::array<std::uint8_t, P::k> m{};
    for (std::size_t i = 0; i < m.size(); ++i)
        m[i] = static_cast<std::uint8_t>(0xc3 ^ (i * 11));
    mark_secret(m);
    const std::array<std::uint8_t, 16> salt{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    auto sent = hqc::encapsulate(keys.ek, secret_bytes<P::k>(std::span<const std::uint8_t, P::k>(m)), salt).unwrap();
    make_public(sent.ciphertext);
    auto received = hqc::decapsulate(keys.dk, sent.ciphertext);
    auto same = received == sent.shared_secret;
    make_public(same);
    auto changed = sent.ciphertext;
    changed.bytes[3] ^= 0x10;
    auto rejected = hqc::decapsulate(keys.dk, changed);   // the implicit rejection, on the same path
    auto differs = !(rejected == sent.shared_secret);
    make_public(differs);
    check(same && differs, what);
}

void hqc_paths()
{
    hqc_paths_of<snicholls::crypto::hqc::hqc_1>("HQC-1 keys, encapsulation, decapsulation");
    hqc_paths_of<snicholls::crypto::hqc::hqc_3>("HQC-3 keys, encapsulation, decapsulation");
    hqc_paths_of<snicholls::crypto::hqc::hqc_5>("HQC-5 keys, encapsulation, decapsulation");
}

// The negative control: a table lookup and a branch on a secret, which memcheck must report
__attribute__((noinline)) int leaky(std::uint8_t secret)
{
    static const int table[256] = {1};
    if (secret > 128)
        return table[secret];
    return 0;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc > 1 && std::strcmp(argv[1], "--control") == 0) {
        std::uint8_t s = 200;
        mark_secret(s);
        const int r = leaky(s);
        std::printf("control: %d (memcheck must have reported the branch and the index above)\n", r == 0);
        return 0;
    }
    std::printf("secret marking: every secret input undefined for memcheck\n");
    secp256k1_paths();
    p256_paths();
    aead_paths();
    p384_paths();
    jose_paths();
    hpke_paths();
    sharing_paths();
    slhdsa_paths();
    mlkem_paths();
    kem_interface_path();
    xwing_paths();
    rsa_paths();
    hd_paths();
    curve25519_paths();
    mldsa_paths();
    composite_paths();
    bip39_paths();
    hqc_paths();
    std::printf("%s\n", failures == 0 ? "all paths ran" : "results wrong");
    return failures == 0 ? 0 : 2;
}
