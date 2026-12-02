//
//  mldsa65_ed25519_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// Composite ML-DSA, id-MLDSA65-Ed25519-SHA512 (RFC 10073): a key that is an ML-DSA-65 key and an Ed25519 key, a
// signature that is one of each, and a verifier that wants both. The private key is the RFC's published test key
// (appendix E), and its Ed25519 half of the signature is checked against the RFC's; the randomness is
// snicholls-core's test source, which is reproducible and never for a real key.
#include <snicholls/crypto/composite/mldsa65_ed25519.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>

namespace {

int failures = 0;

void check(bool ok, const char* what)
{
    std::printf("  %-70s %s\n", what, ok ? "ok" : "WRONG");
    failures += !ok;
}

} // namespace

int main()
{
    using snicholls::crypto::errc;
    using snicholls::crypto::secret_bytes;
    using snicholls::crypto::test::bytes_of;
    using snicholls::crypto::test::hex;
    using snicholls::crypto::test::to_hex;
    snicholls::test_random_source random{10073};   // a real signer takes the system's source, through the same concept
    const auto message = bytes_of("The quick brown fox jumps over the lazy dog.");
    const auto context = bytes_of("The lethargic, colorless dog sat beneath the energetic, stationary fox.");
    //! [composite]
    namespace hybrid = snicholls::crypto::composite::mldsa65_ed25519;

    // The private key at rest is 64 bytes: the ML-DSA seed, then the Ed25519 seed. Both were made for this key alone
    const auto stored = hex<64>("23a578205289555e65ddf567601cb4715fb593a7796a8f71d668c3bca876d937"
                                "60e9741f5fb8a68b3c490b93e4aa0e5d82206ef3b8e2242e1bcf4729f2e146aa");
    const auto key = hybrid::private_key::from_bytes(stored);   // result<private_key, errc>
    if (!key)
        return 1;
    const hybrid::public_key pub = key->public_key();   // 1984 bytes: ML-DSA-65's, then Ed25519's

    // One signature, 3373 bytes: an ML-DSA-65 signature and an Ed25519 signature of the same message representative
    const auto sig = key->sign(message, context, random);   // result<signature, errc>; ML-DSA's half is hedged
    if (!sig)
        return 1;

    // Valid only when both halves verify; the error does not say which one failed
    const auto ok = hybrid::verify(pub, message, context, *sig);   // result<void, errc>
    auto forged = *sig;
    forged.bytes[hybrid::signature_bytes - 1] ^= 1;                 // the Ed25519 half alone is wrong
    const auto half = hybrid::verify(pub, message, context, forged);   // errc::invalid_signature
    //! [composite]
    std::printf("id-MLDSA65-Ed25519-SHA512, RFC 10073's test key\npublic key %s... (%zu bytes)\nsignature  %s... (%zu bytes)\n",
                to_hex(std::span(pub.bytes).first(24)).c_str(), pub.bytes.size(), to_hex(std::span(sig->bytes).first(24)).c_str(),
                sig->bytes.size());
    check(to_hex(snicholls::crypto::detail::sha256::hash(pub.bytes)) == "10775911b6c3c2dbf3c98485be51c5cc2c1b9ca5d2047a7faedab1d6cd573c27",
          "the public key is the RFC's (by its SHA-256)");
    check(ok.is_ok(), "the signature verifies");
    check(!half.is_ok() && half.unwrap_err() == errc::invalid_signature, "with one half altered it does not");
    forged = *sig;
    forged.bytes[0] ^= 1;
    check(!hybrid::verify(pub, message, context, forged).is_ok(), "nor with the other half altered");
    // Ed25519 is deterministic, so that half of the signature is the RFC's sWithContext, byte for byte
    check(to_hex(std::span(sig->bytes).last(64)) == "f6ba2cfb9cc70ede2321f86c071170f4d78440f445daa176d53bb8f5b82706c2"
                                                     "d2420d4729470df46505640a5a4032f4f6a943bf7df19c7f3741816ab31d6203",
          "the Ed25519 half is the RFC's, byte for byte");

    // Deterministic signing (ML-DSA's rnd = 0), and the same with rnd given
    const auto fixed = key->sign_deterministic(message, {}), fixed_again = key->sign_deterministic(message, {});
    const std::array<std::uint8_t, 32> zero{};
    const auto by_rnd = key->sign(message, {}, zero);
    check(fixed.is_ok() && *fixed == *fixed_again && *fixed == *by_rnd && *fixed != *sig && hybrid::verify(pub, message, {}, *fixed).is_ok(),
          "the deterministic signature repeats, and verifies");
    check(to_hex(std::span(fixed->bytes).last(64)) == "4be430a76bb7184a93be676ec1f2a2a7aaac46dc75087c90f4cad5ed5dce888d"
                                                       "e46fb37df48a861072de770367ce90a16eefc48cb5b580d7a19b46d21af94a05",
          "with no context, its Ed25519 half is the RFC's s");
    check(!hybrid::verify(pub, message, context, *fixed).is_ok(), "a signature is bound to its context");

    // The message representative both components sign, and signing from SHA-512(M) computed elsewhere
    const auto m_prime = hybrid::message_representative(message, context);
    const auto digest = snicholls::crypto::detail::sha512::hash(message);
    const auto from_digest = hybrid::message_representative_of_digest(digest, context);
    check(m_prime.is_ok() && from_digest.is_ok() && to_hex(m_prime->view()) == to_hex(from_digest->view()) &&
              m_prime->size == 32 + 30 + 1 + context.size() + 64,
          "M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)");
    const auto digest_sig = key->sign_digest(digest, {}, zero);
    check(digest_sig.is_ok() && *digest_sig == *fixed && hybrid::verify_digest(pub, digest, {}, *digest_sig).is_ok(),
          "sign_digest and verify_digest are the same scheme, from the digest");
    check(hybrid::label.size() == 30 && hybrid::oid[9] == 48 && hybrid::max_context_bytes == 255,
          "the label is 30 bytes, the OID 1.3.6.1.5.5.7.6.48");

    // The halves of a public key, and keys and signatures from bytes
    const auto pub_read = hybrid::public_key::from_bytes(pub.bytes);
    const auto sig_read = hybrid::signature::from_bytes(sig->bytes);
    check(pub_read.is_ok() && *pub_read == pub && sig_read.is_ok() && *sig_read == *sig && pub.mldsa_part().bytes.size() == 1952 &&
              pub.ed25519_part().bytes.size() == 32,
          "a public key and a signature from their bytes");
    check(hybrid::public_key::from_bytes(std::span(pub.bytes).first(1952)).unwrap_err() == errc::invalid_length &&
              hybrid::signature::from_bytes(std::span(sig->bytes).first(3309)).unwrap_err() == errc::invalid_length &&
              hybrid::private_key::from_bytes(std::span(stored).first(32)).unwrap_err() == errc::invalid_length,
          "one component alone is not a composite key or signature");
    const std::array<std::uint8_t, 256> long_context{};
    check(key->sign_deterministic(message, long_context).unwrap_err() == errc::invalid_length &&
              hybrid::verify(pub, message, long_context, *sig).unwrap_err() == errc::invalid_length,
          "a context of 256 bytes is refused");

    // The private key: its 64 bytes back, a copy on purpose, the two seeds apart, and a new one
    const secret_bytes<64> at_rest = key->bytes();
    const auto copy = key->clone();
    const std::span<const std::uint8_t, 64> seeds(stored);
    const auto from_seeds = hybrid::private_key::from_seeds(seeds.first<32>(), seeds.subspan<32, 32>());
    check(to_hex(at_rest.reveal()) == to_hex(stored) && copy.public_key() == pub && from_seeds.public_key() == pub,
          "the private key is its 64 bytes: stored, copied by clone(), or made from the two seeds");
    const auto generated = hybrid::private_key::generate(random);
    check(generated.is_ok() && generated->public_key() != pub &&
              hybrid::verify(generated->public_key(), message, {}, generated->sign_deterministic(message, {}).unwrap()).is_ok(),
          "generate draws both seeds afresh");
    return failures == 0 ? 0 : 1;
}
