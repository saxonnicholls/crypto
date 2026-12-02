//
//  ml_kem_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// ML-KEM-768 (FIPS 203): a receiver makes a key pair, a sender encapsulates to the published key, the receiver
// decapsulates; a damaged ciphertext gives another key, never an error; keys from outside are checked as they are
// read. The seeds are NIST's published ACVP test seeds, never a key to use.
#include <snicholls/crypto/mlkem/ml_kem.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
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

    //! [ml_kem]
    namespace mlkem = snicholls::crypto::mlkem;
    // The receiver. In production: mlkem::generate_key<3>(random), with a cryptographically secure random source.
    // Here the seeds d and z of NIST's ACVP key-generation vector 26, so the output can be checked
    const auto d = hex<32>("662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb");
    const auto z = hex<32>("c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05");
    const mlkem::key_pair<3> receiver = mlkem::keygen_internal<3>(d, z);   // 3: ML-KEM-768
    const auto& published = receiver.ek.bytes();                           // 1184 bytes, to send to the sender

    // The sender reads the key (the modulus check of FIPS 203 is made here) and encapsulates to it.
    // In production: mlkem::encapsulate(key, random)
    const auto key = mlkem::encapsulation_key<3>::from_bytes(published);   // result<encapsulation_key<3>, errc>
    const auto m = hex<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const mlkem::encapsulation<3> sent = mlkem::encaps_internal(key.unwrap(), m);   // .ct to send, .shared_secret to keep

    // The receiver decapsulates: the same 32 bytes
    const auto received = mlkem::decaps(receiver.dk, sent.ct);             // secret_bytes<32>
    const bool agree = received == sent.shared_secret;

    // A damaged ciphertext is not an error: it gives a key the sender does not have (implicit rejection)
    auto damaged = sent.ct;
    damaged[0] ^= 1;
    const bool rejected = !(mlkem::decaps(receiver.dk, damaged) == sent.shared_secret);
    //! [ml_kem]

    const std::string ek_hash = to_hex(snicholls::crypto::detail::sha256::hash(published));
    std::printf("ML-KEM-768 encapsulation key: %zu bytes, SHA-256 %s\n", published.size(), ek_hash.c_str());
    std::printf("decapsulation key: %zu bytes; ciphertext: %zu bytes\n", receiver.dk.reveal().size(), sent.ct.size());
    std::printf("shared secret %s (both sides agree: %s)\n", to_hex(sent.shared_secret.reveal()).c_str(), agree ? "yes" : "no");
    std::printf("damaged ciphertext gives another key: %s\n", rejected ? "yes" : "no");
    ok = ok && agree && rejected && ek_hash == "1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165";

    // Keys from outside: a decapsulation key at rest is read back with its hash check; a wrong length, a
    // coefficient at or above q and a changed hash are refused
    //! [ml_kem_checks]
    const auto stored = mlkem::decapsulation_key<3>::from_bytes(receiver.dk.reveal());        // the hash check
    std::vector<std::uint8_t> bad_key(published.begin(), published.end());
    bad_key[0] = 0xff;
    bad_key[1] |= 0x0f;                                                                        // coefficient 0 = 4095 >= q
    const auto refused_key = mlkem::encapsulation_key<3>::from_bytes(bad_key);                 // errc::invalid_public_key
    const auto short_key = mlkem::encapsulation_key<3>::from_bytes(std::span(bad_key).first(100));   // errc::invalid_length
    std::vector<std::uint8_t> bad_dk(receiver.dk.reveal().begin(), receiver.dk.reveal().end());
    bad_dk[2400 - 64] ^= 1;                                                                    // the stored hash H(ek)
    const auto refused_dk = mlkem::decapsulation_key<3>::from_bytes(bad_dk);                   // errc::invalid_private_key
    const auto short_ciphertext = mlkem::decaps(receiver.dk, std::span<const std::uint8_t>(sent.ct).first(1087));   // errc::invalid_length
    //! [ml_kem_checks]
    const bool checks = stored.is_ok() && stored.unwrap() == receiver.dk && mlkem::decaps(stored.unwrap(), sent.ct) == sent.shared_secret &&
                        !refused_key.is_ok() && refused_key.unwrap_err() == errc::invalid_public_key &&
                        !short_key.is_ok() && short_key.unwrap_err() == errc::invalid_length &&
                        !refused_dk.is_ok() && refused_dk.unwrap_err() == errc::invalid_private_key &&
                        !short_ciphertext.is_ok() && short_ciphertext.unwrap_err() == errc::invalid_length;
    std::printf("stored key read back, bad keys and a short ciphertext refused: %s\n", checks ? "yes" : "no");
    ok = ok && checks;

    // With a random source (a test source here: deterministic, never for real keys), at each parameter set
    //! [ml_kem_random]
    snicholls::test_random_source random{2026};
    auto pair512 = mlkem::generate_key<2>(random);     // ML-KEM-512:  result<key_pair<2>, errc>
    auto pair1024 = mlkem::generate_key<4>(random);    // ML-KEM-1024
    auto sent1024 = mlkem::encapsulate(pair1024.unwrap().ek, random);   // result<encapsulation<4>, errc>
    const bool agree1024 = mlkem::decaps(pair1024.unwrap().dk, sent1024.unwrap().ct) == sent1024.unwrap().shared_secret;
    snicholls::unavailable_random_source none;
    const auto no_key = mlkem::generate_key<3>(none);  // errc::random_failed: nothing is made
    //! [ml_kem_random]
    auto sent512 = mlkem::encapsulate(pair512.unwrap().ek, random);
    const bool agree512 = mlkem::decaps(pair512.unwrap().dk, sent512.unwrap().ct) == sent512.unwrap().shared_secret;
    std::printf("ML-KEM-512 and ML-KEM-1024 with a random source agree: %s; a failed source makes no key: %s\n",
                agree512 && agree1024 ? "yes" : "no", !no_key.is_ok() ? "yes" : "no");
    ok = ok && agree512 && agree1024 && !no_key.is_ok() && no_key.unwrap_err() == errc::random_failed &&
         mlkem::encapsulate(receiver.ek, none).unwrap_err() == errc::random_failed;

    // The same mechanism as one type, for generic code: fixed names and sizes
    //! [ml_kem_type]
    using kem = mlkem::ml_kem_768;
    std::array<std::uint8_t, kem::key_seed_size> seed{};                 // d || z
    for (std::size_t i = 0; i < 32; ++i) {
        seed[i] = d[i];
        seed[32 + i] = z[i];
    }
    const kem::key_pair pair = kem::derive_key_pair(seed).unwrap();   // result<kem::key_pair, errc>
    auto made = kem::encapsulate_derand(pair.public_key, m);             // result<kem::encapsulation, errc>
    auto opened = kem::decapsulate(pair.secret_key, made.unwrap().ciphertext);
    const auto public_bytes = kem::public_key_bytes(pair.public_key);    // std::array<std::uint8_t, 1184>
    const auto secret_bytes = kem::secret_key_bytes(pair.secret_key);    // secret_bytes<2400>
    //! [ml_kem_type]
    auto generated = kem::generate_key(random);
    auto to_generated = kem::encapsulate(generated.unwrap().public_key, random);
    const bool type_agrees = pair.public_key == receiver.ek && made.unwrap().ciphertext == sent.ct &&
                             opened.unwrap() == sent.shared_secret &&
                             kem::parse_public_key(public_bytes).unwrap() == pair.public_key &&
                             kem::parse_secret_key(secret_bytes.reveal()).unwrap() == pair.secret_key &&
                             kem::decapsulate(generated.unwrap().secret_key, to_generated.unwrap().ciphertext).unwrap() ==
                                 to_generated.unwrap().shared_secret;
    std::printf("the ml_kem_768 type gives the same keys, ciphertext and secret: %s\n", type_agrees ? "yes" : "no");
    ok = ok && type_agrees;

    return ok ? 0 : 1;
}
