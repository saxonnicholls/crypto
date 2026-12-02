//
//  xwing_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// X-Wing, the hybrid of X25519 and ML-KEM-768: a receiver makes a key pair from a 32-byte seed, a sender
// encapsulates to the published key, the receiver decapsulates. The seeds are the first test vector of
// draft-connolly-cfrg-xwing-kem-11, never a key to use.
#include <snicholls/crypto/kem/xwing.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <cstdio>
#include <span>
#include <string>
#include <vector>

int main()
{
    using snicholls::crypto::errc;
    using snicholls::crypto::test::hex;
    using snicholls::crypto::test::to_hex;
    bool ok = true;

    //! [xwing]
    namespace xwing = snicholls::crypto::xwing;
    // The receiver. In production: xwing::generate_key(random), with a cryptographically secure random source.
    // Here the draft's first test vector, so the output can be checked
    const auto seed = hex<32>("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    const xwing::key_pair receiver = xwing::generate_key_derand(seed);   // .dk is the 32-byte seed, .ek is public
    const auto published = receiver.ek.bytes();                          // 1216 bytes, to send to the sender

    // The sender reads the key (FIPS 203's check of its ML-KEM part is made here) and encapsulates to it.
    // In production: xwing::encapsulate(key, random)
    const auto key = xwing::encapsulation_key::from_bytes(published);    // result<encapsulation_key, errc>
    const auto eseed = hex<64>("3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2"
                               "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2");
    const xwing::encapsulation sent = xwing::encapsulate_derand(key.unwrap(), eseed);   // .ct: 1120 bytes to send

    // The receiver decapsulates: the same 32 bytes. A key used more than once is expanded once and kept
    const auto received = xwing::decapsulate(receiver.dk, sent.ct);      // secret_bytes<32>
    const auto expanded = xwing::expanded_decapsulation_key::expand(receiver.dk);
    const auto again = xwing::decapsulate(expanded, sent.ct);
    //! [xwing]
    const bool agree = received == sent.shared_secret && again == sent.shared_secret;
    const std::string secret = to_hex(sent.shared_secret.reveal());
    std::printf("X-Wing encapsulation key: %zu bytes; decapsulation key: %zu bytes; ciphertext: %zu bytes\n", published.size(),
                receiver.dk.reveal().size(), sent.ct.size());
    std::printf("shared secret %s (both sides agree: %s)\n", secret.c_str(), agree ? "yes" : "no");
    ok = ok && agree && secret == "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384" &&
         expanded.public_key() == receiver.ek && expanded.seed() == receiver.dk &&
         expanded.public_key().ml_kem() == receiver.ek.ml_kem() && expanded.public_key().x25519() == receiver.ek.x25519() &&
         !snicholls::crypto::ct::is_zero(expanded.x25519().reveal()) && !snicholls::crypto::ct::is_zero(expanded.ml_kem().reveal()) &&
         xwing::encapsulation_key(receiver.ek.ml_kem(), receiver.ek.x25519()) == receiver.ek;

    // A damaged ciphertext is not an error: it gives another key. Wrong lengths and a bad ML-KEM key are refused
    //! [xwing_checks]
    auto damaged = sent.ct;
    damaged[1100] ^= 1;                                                                     // in the X25519 part
    const bool rejected = !(xwing::decapsulate(receiver.dk, damaged) == sent.shared_secret);
    std::vector<std::uint8_t> bad_key(published.begin(), published.end());
    bad_key[0] = 0xff;
    bad_key[1] |= 0x0f;                                                                     // an ML-KEM coefficient >= q
    const auto refused_key = xwing::encapsulation_key::from_bytes(bad_key);                 // errc::invalid_public_key
    const auto short_key = xwing::encapsulation_key::from_bytes(std::span(bad_key).first(1184));   // errc::invalid_length
    const auto stored = xwing::decapsulation_key::from_bytes(receiver.dk.reveal());         // the 32 bytes at rest
    const auto short_seed = xwing::decapsulation_key::from_bytes(std::span(bad_key).first(31));     // errc::invalid_length
    const std::span<const std::uint8_t> wire(sent.ct);
    const auto opened = xwing::decapsulate(stored.unwrap(), wire);                          // result: the length is checked
    const auto opened_again = xwing::decapsulate(expanded, wire);
    const auto short_ciphertext = xwing::decapsulate(receiver.dk, wire.first(1088));        // errc::invalid_length
    const auto short_again = xwing::decapsulate(expanded, wire.first(1088));
    //! [xwing_checks]
    const bool checks = rejected && !refused_key.is_ok() && refused_key.unwrap_err() == errc::invalid_public_key &&
                        !short_key.is_ok() && short_key.unwrap_err() == errc::invalid_length && stored.is_ok() &&
                        stored.unwrap() == receiver.dk && stored.unwrap().clone() == receiver.dk && !short_seed.is_ok() &&
                        opened.is_ok() && opened.unwrap() == sent.shared_secret && opened_again.is_ok() &&
                        opened_again.unwrap() == sent.shared_secret && !short_ciphertext.is_ok() &&
                        short_ciphertext.unwrap_err() == errc::invalid_length && !short_again.is_ok();
    std::printf("damaged ciphertext gives another key, bad keys and a short ciphertext refused: %s\n", checks ? "yes" : "no");
    ok = ok && checks;

    // With a random source (a test source here: deterministic, never for real keys)
    //! [xwing_random]
    snicholls::test_random_source random{2026};
    auto pair = xwing::generate_key(random);                       // result<key_pair, errc>
    auto to_pair = xwing::encapsulate(pair.unwrap().ek, random);   // result<encapsulation, errc>
    const bool random_agree = xwing::decapsulate(pair.unwrap().dk, to_pair.unwrap().ct) == to_pair.unwrap().shared_secret;
    snicholls::unavailable_random_source none;
    const auto no_key = xwing::generate_key(none);                 // errc::random_failed: nothing is made
    //! [xwing_random]
    ok = ok && random_agree && !no_key.is_ok() && no_key.unwrap_err() == errc::random_failed &&
         xwing::encapsulate(receiver.ek, none).unwrap_err() == errc::random_failed;
    std::printf("with a random source both sides agree: %s; a failed source makes no key: %s\n", random_agree ? "yes" : "no",
                !no_key.is_ok() ? "yes" : "no");

    // In HPKE (RFC 9180): the identifier the draft asks for, DeriveKeyPair, and the mechanism as one type
    //! [xwing_hpke]
    const std::vector<std::uint8_t> ikm(48, 0x2a);
    const xwing::key_pair derived = xwing::hpke_derive_key_pair(ikm);   // the key pair of SHAKE256(ikm, 32 bytes)
    using kem = xwing::x_wing;                                          // a kem_like: fixed names and sizes
    auto typed = kem::derive_key_pair(seed);                            // result<kem::key_pair, errc>
    auto made = kem::encapsulate_derand(typed.unwrap().public_key, eseed);
    auto got = kem::decapsulate(typed.unwrap().secret_key, made.unwrap().ciphertext);
    //! [xwing_hpke]
    auto generated = kem::generate_key(random);
    auto to_generated = kem::encapsulate(generated.unwrap().public_key, random);
    const bool typed_agree =
        typed.unwrap().public_key == receiver.ek && made.unwrap().ciphertext == sent.ct && got.unwrap() == sent.shared_secret &&
        kem::parse_public_key(kem::public_key_bytes(typed.unwrap().public_key)).unwrap() == receiver.ek &&
        kem::parse_secret_key(kem::secret_key_bytes(typed.unwrap().secret_key).reveal()).unwrap() == receiver.dk &&
        kem::decapsulate(generated.unwrap().secret_key, to_generated.unwrap().ciphertext).unwrap() == to_generated.unwrap().shared_secret &&
        !(derived.ek == receiver.ek) && xwing::hpke_kem_id == 0x647a;
    std::printf("HPKE KEM id 0x%04x; the x_wing type gives the same keys, ciphertext and secret: %s\n",
                static_cast<unsigned>(xwing::hpke_kem_id), typed_agree ? "yes" : "no");
    ok = ok && typed_agree;

    return ok ? 0 : 1;
}
