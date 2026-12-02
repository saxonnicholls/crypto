//
//  ml_dsa_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// ML-DSA-65 (FIPS 204): a key from a seed, a signature with a context, verification, and the other layers of the
// standard (pre-hash, external mu, the internal functions), then ML-DSA-44 and ML-DSA-87 in one line each. The seed
// is Wycheproof's published test seed, and the first signature is checked against Wycheproof's; the randomness is
// snicholls-core's test source, which is reproducible and never for a real key.
#include <snicholls/crypto/mldsa/ml_dsa.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

namespace {

namespace mldsa = snicholls::crypto::mldsa;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::to_hex;

int failures = 0;

void check(bool ok, const char* what)
{
    std::printf("  %-66s %s\n", what, ok ? "ok" : "WRONG");
    failures += !ok;
}

// The deterministic signature of "Hello world" under the seed 2a...2a must be Wycheproof's (by its SHA-256)
template <class P>
void baseline(const char* name, std::string_view expected)
{
    constexpr std::array<std::uint8_t, 11> message{'H', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};
    const auto pair = mldsa::keygen_internal<P>(hex<32>("2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a"));
    const auto sig = mldsa::sign_deterministic(pair.private_key, message, {});
    const bool same = sig.is_ok() && to_hex(snicholls::crypto::detail::sha256::hash(sig->bytes)) == expected;
    std::printf("%s: public key %zu bytes, private key %zu, signature %zu\n", name, pair.public_key.bytes.size(),
                pair.private_key.bytes().reveal().size(), sig.is_ok() ? sig->bytes.size() : 0);
    check(same && mldsa::verify(pair.public_key, message, {}, *sig).is_ok(), "the signature is Wycheproof's, and verifies");
}

} // namespace

int main()
{
    using snicholls::crypto::errc;
    using snicholls::crypto::secret_bytes;
    snicholls::test_random_source random{2026};   // a real signer takes the system's source, through the same concept
    //! [ml_dsa]
    using scheme = mldsa::ml_dsa_65;   // or ml_dsa_44, ml_dsa_87: the same functions

    // The key at rest is 32 bytes: the seed. It is expanded when it is needed (4032 bytes for ML-DSA-65)
    const secret_bytes<32> seed{hex<32>("2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a")};
    const auto key = mldsa::private_key<scheme>::from_seed(seed.reveal());
    const mldsa::public_key<scheme>& pub = key.public_key();   // 1952 bytes, to publish

    // Sign: hedged with 32 random bytes, bound to a context string of the application's (at most 255 bytes)
    const std::array<std::uint8_t, 11> message{'H', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};
    const std::array<std::uint8_t, 7> context{'i', 'n', 'v', 'o', 'i', 'c', 'e'};
    const auto sig = mldsa::sign(key, message, context, random);   // result<signature<scheme>, errc>
    if (!sig)
        return 1;   // the random source failed, or the context was too long: nothing was made

    // Verify: the same message and the same context
    const auto ok = mldsa::verify(pub, message, context, *sig);        // result<void, errc>
    const auto other_context = mldsa::verify(pub, message, {}, *sig);   // errc::invalid_signature
    //! [ml_dsa]
    std::printf("ML-DSA-65, seed 2a...2a\npublic key %s...\nsignature  %s...\n", to_hex(std::span(pub.bytes).first(24)).c_str(),
                to_hex(std::span(sig->bytes).first(24)).c_str());
    check(ok.is_ok(), "a hedged signature verifies");
    check(!other_context.is_ok() && other_context.unwrap_err() == errc::invalid_signature, "and not under another context");

    // Hedged signing draws fresh randomness each time; deterministic signing (rnd = 0) repeats itself
    const auto again = mldsa::sign(key, message, context, random);
    const auto fixed = mldsa::sign_deterministic(key, message, context), fixed_again = mldsa::sign_deterministic(key, message, context);
    const std::array<std::uint8_t, 32> zero{};
    const auto by_rnd = mldsa::sign(key, message, context, zero);
    check(again.is_ok() && *again != *sig && mldsa::verify(pub, message, context, *again).is_ok(), "two hedged signatures differ, both verify");
    check(fixed.is_ok() && *fixed == *fixed_again && *fixed == *by_rnd, "the deterministic signature is rnd = 0, and repeats");

    // A context longer than 255 bytes is refused, by the signer and by the verifier
    const std::array<std::uint8_t, 256> long_context{};
    check(mldsa::sign_deterministic(key, message, long_context).unwrap_err() == errc::invalid_length &&
              mldsa::verify(pub, message, long_context, *sig).unwrap_err() == errc::invalid_length,
          "a context of 256 bytes is refused");

    // HashML-DSA: the message is hashed first (here with SHA-512). A different scheme: neither verifies the other's
    const auto hashed = mldsa::hash_sign(key, mldsa::pre_hash::sha512, message, context, random);
    const auto hashed_fixed = mldsa::hash_sign_deterministic(key, mldsa::pre_hash::sha512, message, context);
    const auto hashed_rnd = mldsa::hash_sign(key, mldsa::pre_hash::sha512, message, context, zero);
    check(hashed.is_ok() && mldsa::hash_verify(pub, mldsa::pre_hash::sha512, message, context, *hashed).is_ok(), "HashML-DSA with SHA-512 verifies");
    check(hashed_fixed.is_ok() && *hashed_fixed == *hashed_rnd, "its deterministic form is rnd = 0");
    check(!mldsa::verify(pub, message, context, *hashed).is_ok() && !mldsa::hash_verify(pub, mldsa::pre_hash::sha512, message, context, *sig).is_ok(),
          "pure and pre-hash signatures do not verify as each other");
    check(mldsa::digest_bytes(mldsa::pre_hash::sha512) == 64 && mldsa::digest_bytes(mldsa::pre_hash::shake128) == 32,
          "SHA-512 signs 64 bytes of digest, SHAKE128 32");

    // External mu: the 64-byte message representative is computed where the message is, and signed where the key is
    const auto mu = mldsa::message_representative(pub, message, context);
    const auto by_mu = mldsa::sign_mu(key, *mu, zero);
    const auto by_mu_hedged = mldsa::sign_mu(key, *mu, random);
    check(mu.is_ok() && by_mu == *fixed, "sign_mu of the message representative is the same signature");
    check(by_mu_hedged.is_ok() && mldsa::verify_mu(pub, *mu, *by_mu_hedged).is_ok() && mldsa::verify(pub, message, context, *by_mu_hedged).is_ok(),
          "a hedged sign_mu verifies, by mu and by message");
    // The same for a pre-hashed message, from the message or from its digest computed elsewhere
    const auto digest = snicholls::crypto::detail::sha512::hash(message);
    const auto hash_mu = mldsa::hash_message_representative(pub, mldsa::pre_hash::sha512, message, context);
    const auto digest_mu = mldsa::prehashed_message_representative(pub, mldsa::pre_hash::sha512, digest, context);
    check(hash_mu.is_ok() && digest_mu.is_ok() && *hash_mu == *digest_mu && mldsa::verify_mu(pub, *digest_mu, *hashed).is_ok(),
          "mu of a pre-hashed message, from the message or its digest");

    // The internal functions sign M' as it is given, with no context and no domain separator: for tests and composites
    const auto internal = mldsa::sign_internal(key, message, zero);
    check(mldsa::verify_internal(pub, message, internal).is_ok() && !mldsa::verify(pub, message, {}, internal).is_ok(),
          "sign_internal and verify_internal agree, and are not the external scheme");

    // Keys and signatures to and from bytes. An expanded private key is checked when it is read
    const auto pub_read = mldsa::public_key<scheme>::from_bytes(pub.bytes);
    const auto sig_read = mldsa::signature<scheme>::from_bytes(sig->bytes);
    const auto key_read = mldsa::private_key<scheme>::from_bytes(key.bytes().reveal());
    check(pub_read.is_ok() && *pub_read == pub && sig_read.is_ok() && *sig_read == *sig, "a public key and a signature from their bytes");
    check(key_read.is_ok() && key_read->public_key() == pub && key_read->bytes() == key.bytes(), "the expanded private key, read back and checked");
    std::array<std::uint8_t, scheme::private_key_bytes> damaged{};
    for (std::size_t i = 0; i < damaged.size(); ++i)
        damaged[i] = key.bytes().reveal()[i];
    damaged[64] ^= 1;   // tr: no longer the hash of this key's public key
    check(mldsa::private_key<scheme>::from_bytes(damaged).unwrap_err() == errc::invalid_private_key &&
              mldsa::private_key<scheme>::from_bytes(std::span(damaged).first(100)).unwrap_err() == errc::invalid_length &&
              mldsa::public_key<scheme>::from_bytes(std::span(pub.bytes).first(100)).unwrap_err() == errc::invalid_length &&
              mldsa::signature<scheme>::from_bytes(std::span(sig->bytes).first(100)).unwrap_err() == errc::invalid_length,
          "an inconsistent private key and wrong lengths are refused");
    const auto copy = key.clone();
    check(copy.bytes() == key.bytes(), "a private key is copied only by clone()");

    // A new key: the seed is drawn, and handed back to be stored
    const auto generated = mldsa::keygen<scheme>(random);
    check(generated.is_ok() && mldsa::keygen_internal<scheme>(generated->seed.reveal()).public_key == generated->public_key &&
              generated->private_key.public_key() == generated->public_key,
          "keygen draws a seed; keygen_internal of that seed is the same key");

    // The three parameter sets against Wycheproof's baseline signatures
    baseline<mldsa::ml_dsa_44>("ML-DSA-44", "8cd6fc03daa72e87210a4e721523e84c14f27733789075e65736744d4787fdd5");
    baseline<mldsa::ml_dsa_65>("ML-DSA-65", "39fbbb0d97a52c79844213b325af823a7f16a174e00a5b3daeb3e6e6d1c89681");
    baseline<mldsa::ml_dsa_87>("ML-DSA-87", "1ad45bd0419e694375bd38ec11d8e0c228ab9ffac2fce4adbe6218d9c949e293");
    return failures == 0 ? 0 : 1;
}
