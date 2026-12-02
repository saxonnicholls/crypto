//
//  slh_dsa_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// SLH-DSA (FIPS 205): a key pair from seeds and from a random source, a signature with a context, deterministic
// and hedged, the pre-hash interface for a message hashed elsewhere, and the internal interface. The fast set
// SLH-DSA-SHA2-128f throughout: a small (s) set signs in about a second and is used the same way.
#include <snicholls/crypto/slhdsa/slh_dsa.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>

#include <cstdio>
#include <memory>
#include <string>

int main()
{
    using snicholls::crypto::errc;
    using snicholls::crypto::test::bytes_of;
    using snicholls::crypto::test::hex;
    using snicholls::crypto::test::to_hex;
    //! [slh_dsa]
    namespace slhdsa = snicholls::crypto::slhdsa;
    using set = slhdsa::sha2_128f;   // any of the twelve: sha2_128s ... shake_256f

    // A key pair. In an application the seeds come from generate_key and a real random source; these are the
    // seeds of NIST's ACVP key generation test 21, a published test key
    const auto sk_seed = hex<16>("e5a7e79dc46b94bde6cbffc93ecad53c"), sk_prf = hex<16>("2598a43798e5e2b37ce6554ee2e0b94a"),
               pk_seed = hex<16>("0fe9f62e3bfe273ba8e205bf8b4d8e24");
    const slhdsa::private_key<set> sk = slhdsa::keygen_internal<set>(sk_seed, sk_prf, pk_seed);
    const slhdsa::public_key<set> pk = sk.public_key();   // 32 bytes

    // A signature is 17,088 bytes for this set: it is written into the caller's buffer, here on the heap
    const auto sig = std::make_unique<slhdsa::signature<set>>();
    const auto message = bytes_of("a release manifest"), context = bytes_of("firmware v2");

    // Deterministic: the same key, message and context always give this signature
    const auto signed_ok = slhdsa::sign_deterministic(sk, message, context, *sig);   // result<void, errc>
    const auto verified = slhdsa::verify(pk, message, *sig, context);
    const auto other_context = slhdsa::verify(pk, message, *sig, bytes_of("firmware v3"));   // errc::invalid_signature

    // Hedged, the standard's default: n fresh bytes from a random source (a test source here, never in production)
    snicholls::test_random_source random{2026};
    const auto hedged_sig = std::make_unique<slhdsa::signature<set>>();
    const auto hedged_ok = slhdsa::sign(sk, message, context, random, *hedged_sig);
    const auto hedged_verified = slhdsa::verify(pk, message, *hedged_sig, context);

    // HashSLH-DSA: the message is hashed once by the caller, and its digest signed with the function's name
    const auto digest = snicholls::crypto::detail::sha512::hash(message);
    const auto prehash_ok = slhdsa::sign_hash_deterministic(sk, slhdsa::prehash::sha2_512, digest, context, *hedged_sig);
    const auto prehash_verified = slhdsa::verify_hash(pk, slhdsa::prehash::sha2_512, digest, *hedged_sig, context);

    // The internal interface: the bytes as they are, for protocols with their own framing and for test vectors
    const auto internal_ok = slhdsa::sign_internal(message, sk, *hedged_sig);
    const auto internal_verified = slhdsa::verify_internal(message, *hedged_sig, pk);

    // A new key pair from a random source, and keys read back from their encodings
    const auto generated = slhdsa::generate_key<set>(random);   // result<private_key<set>, errc>
    const auto sk_again = slhdsa::private_key<set>::from_bytes(sk.bytes().reveal());
    const auto pk_again = slhdsa::public_key<set>::from_bytes(pk.bytes);
    const auto too_short = slhdsa::public_key<set>::from_bytes(pk_seed);   // errc::invalid_length
    //! [slh_dsa]

    const std::string pk_hex = to_hex(pk.bytes);
    std::printf("SLH-DSA-SHA2-128f\npublic key  %s\nsignature   %zu bytes, %s...\n", pk_hex.c_str(), sig->size(),
                to_hex(std::span<const std::uint8_t>(*sig).first(16)).c_str());
    std::printf("deterministic %s, verified %s, another context %s\n", signed_ok.is_ok() ? "signed" : "failed", verified.is_ok() ? "yes" : "no",
                other_context.is_ok() ? "accepted" : std::string(snicholls::crypto::to_string(other_context.unwrap_err())).c_str());
    std::printf("hedged %s, pre-hash %s, internal %s\n", hedged_ok.is_ok() && hedged_verified.is_ok() ? "verified" : "failed",
                prehash_ok.is_ok() && prehash_verified.is_ok() ? "verified" : "failed",
                internal_ok.is_ok() && internal_verified.is_ok() ? "verified" : "failed");
    std::printf("digest size of SHA-512 as a pre-hash: %zu\n", slhdsa::prehash_digest_size(slhdsa::prehash::sha2_512));

    const bool keys = generated.is_ok() && !(generated.unwrap().public_key() == pk) && sk_again.is_ok() && sk_again.unwrap().bytes() == sk.bytes() &&
                      sk_again.unwrap().clone().public_key() == pk && pk_again.is_ok() && pk_again.unwrap() == pk && !too_short.is_ok() &&
                      too_short.unwrap_err() == errc::invalid_length;
    // ACVP's public key for these seeds
    const bool expected = pk_hex == "0fe9f62e3bfe273ba8e205bf8b4d8e2487bdf348ee063567c9e4f05fbd7bd7a6";
    return expected && keys && signed_ok.is_ok() && verified.is_ok() && !other_context.is_ok() && hedged_ok.is_ok() && hedged_verified.is_ok() &&
                   prehash_ok.is_ok() && prehash_verified.is_ok() && internal_ok.is_ok() && internal_verified.is_ok() &&
                   slhdsa::prehash_digest_size(slhdsa::prehash::sha2_512) == 64
               ? 0
               : 1;
}
