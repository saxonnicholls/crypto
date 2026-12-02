//
//  kem_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// kem_like: one function, written once, that agrees a key with any key-encapsulation mechanism; run with
// ML-KEM-768, ML-KEM-1024 and X-Wing. The random source is a test source: deterministic, never for real keys.
#include <snicholls/crypto/kem/kem.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>
#include <snicholls/crypto/kem/xwing.hpp>
#include <snicholls/crypto/mlkem/ml_kem.hpp>

#include <array>
#include <cstdio>
#include <span>

namespace {

//! [kem]
using snicholls::crypto::kem_like;

// A receiver publishes a key, a sender encapsulates to it, the receiver decapsulates: for any mechanism K.
// What crosses the wire is K::public_key_size bytes one way and K::ciphertext_size bytes back
template <kem_like K, snicholls::random_source_like Random>
bool agree(const char* name, Random& random)
{
    auto receiver = K::generate_key(random);                                   // result<K::key_pair, errc>
    if (!receiver.is_ok())
        return false;
    const std::array<std::uint8_t, K::public_key_size> published = K::public_key_bytes(receiver.unwrap().public_key);

    auto key = K::parse_public_key(published);                                 // the sender: checks as it reads
    if (!key.is_ok())
        return false;
    auto sent = K::encapsulate(key.unwrap(), random);                          // result<K::encapsulation, errc>
    if (!sent.is_ok())
        return false;
    const std::array<std::uint8_t, K::ciphertext_size> wire = sent.unwrap().ciphertext;

    auto received = K::decapsulate(receiver.unwrap().secret_key, wire);        // result<secret_bytes<...>, errc>
    const bool same = received.is_ok() && received.unwrap() == sent.unwrap().shared_secret;
    std::printf("%-12s public key %4zu bytes, ciphertext %4zu bytes, shared secret %zu bytes: %s\n", name, K::public_key_size,
                K::ciphertext_size, K::shared_secret_size, same ? "agreed" : "DISAGREED");
    return same;
}
//! [kem]

} // namespace

int main()
{
    namespace mlkem = snicholls::crypto::mlkem;
    namespace xwing = snicholls::crypto::xwing;
    snicholls::test_random_source random{7};
    const bool ok = agree<mlkem::ml_kem_768>("ML-KEM-768", random) && agree<mlkem::ml_kem_1024>("ML-KEM-1024", random) &&
                    agree<xwing::x_wing>("X-Wing", random);
    static_assert(kem_like<mlkem::ml_kem_512> && !kem_like<int>);
    return ok ? 0 : 1;
}
