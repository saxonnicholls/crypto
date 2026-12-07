//
//  kem_interface_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// kem/kem_interface.hpp: a mechanism chosen by name while the program runs and used through kem_interface; the
// derandomised forms giving the bytes of the concept; and a run-time object given back to a template written for
// kem_like. The random source is a test source: deterministic, never for real keys.
#include <snicholls/crypto/kem/kem_interface.hpp>

#include <snicholls/core/interfaces/random_source.hpp>
#include <snicholls/core/interfaces/random_source_reference.hpp>
#include <snicholls/crypto/kem/xwing.hpp>
#include <snicholls/crypto/mlkem/ml_kem.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string_view>
#include <vector>

namespace {

namespace mlkem = snicholls::crypto::mlkem;
namespace xwing = snicholls::crypto::xwing;
using snicholls::crypto::errc;
using snicholls::crypto::kem_from_interface;
using snicholls::crypto::kem_like;

//! [kem_interface]
using snicholls::crypto::kem_interface;
using snicholls::crypto::kem_of;

// Chosen while the program runs: by a name from a configuration file, or by what the processor can do
const kem_interface* mechanism(std::string_view name)
{
    if (name == "ML-KEM-768")
        return &kem_of<mlkem::ml_kem_768>;
    if (name == "ML-KEM-1024")
        return &kem_of<mlkem::ml_kem_1024>;
    if (name == "X-Wing")
        return &kem_of<xwing::x_wing>;
    return nullptr;
}

// Written once, for any mechanism: the sizes are asked of the object, keys and ciphertexts are bytes
bool agree(const kem_interface& kem, snicholls::random_source_interface& random)
{
    std::vector<std::uint8_t> public_key(kem.public_key_size()), secret_key(kem.secret_key_size());
    std::vector<std::uint8_t> ciphertext(kem.ciphertext_size()), sent(kem.shared_secret_size()), received(kem.shared_secret_size());
    const bool agreed = kem.generate_key(random, public_key, secret_key).is_ok() &&          // the receiver
                        kem.check_public_key(public_key).is_ok() &&                          // the sender, on receipt
                        kem.encapsulate(public_key, random, ciphertext, sent).is_ok() &&     // the sender
                        kem.decapsulate(secret_key, ciphertext, received).is_ok() &&         // the receiver
                        sent == received;
    std::fill(secret_key.begin(), secret_key.end(), std::uint8_t{0});   // the caller's buffers: the caller wipes them
    std::fill(sent.begin(), sent.end(), std::uint8_t{0});
    std::fill(received.begin(), received.end(), std::uint8_t{0});
    return agreed;
}
//! [kem_interface]

// The same from seeds, beside the concept: the interface gives the concept's bytes
template <kem_like K>
bool same_bytes_as_the_concept()
{
    const kem_interface& kem = kem_of<K>;
    std::array<std::uint8_t, K::key_seed_size> key_seed{};
    std::array<std::uint8_t, K::encapsulation_seed_size> seed{};
    key_seed[0] = 1;
    seed[0] = 2;
    std::array<std::uint8_t, K::public_key_size> public_key{};
    std::array<std::uint8_t, K::secret_key_size> secret_key{};
    std::array<std::uint8_t, K::ciphertext_size> ciphertext{};
    std::array<std::uint8_t, K::shared_secret_size> sent{};
    if (!kem.derive_key_pair(key_seed, public_key, secret_key).is_ok() || !kem.check_secret_key(secret_key).is_ok() ||
        !kem.encapsulate_derand(public_key, seed, ciphertext, sent).is_ok())
        return false;
    auto pair = K::derive_key_pair(key_seed);
    auto made = K::encapsulate_derand(pair.unwrap().public_key, seed);
    return public_key == K::public_key_bytes(pair.unwrap().public_key) && ciphertext == made.unwrap().ciphertext &&
           std::equal(sent.begin(), sent.end(), made.unwrap().shared_secret.reveal().begin());
}

// A template written for kem_like, as kem_demo.cpp's
template <kem_like K, snicholls::random_source_like Random>
bool agree_by_the_concept(Random& random)
{
    auto receiver = K::generate_key(random);
    if (!receiver.is_ok())
        return false;
    auto key = K::parse_public_key(K::public_key_bytes(receiver.unwrap().public_key));
    if (!key.is_ok())
        return false;
    auto sent = K::encapsulate(key.unwrap(), random);
    if (!sent.is_ok())
        return false;
    auto received = K::decapsulate(receiver.unwrap().secret_key, sent.unwrap().ciphertext);
    return received.is_ok() && received.unwrap() == sent.unwrap().shared_secret;
}

// The run-time object behind the concept again: the six sizes are stated, because a type's sizes are fixed
using x_wing_object = kem_from_interface<kem_of<xwing::x_wing>, xwing::x_wing::public_key_size, xwing::x_wing::secret_key_size,
                                         xwing::x_wing::ciphertext_size, xwing::x_wing::shared_secret_size,
                                         xwing::x_wing::key_seed_size, xwing::x_wing::encapsulation_seed_size>;
static_assert(kem_like<x_wing_object>);

} // namespace

int main()
{
    snicholls::test_random_source test_source{7};
    snicholls::random_source_adapter<snicholls::test_random_source&> random(test_source);

    bool ok = true;
    for (const std::string_view name : {"ML-KEM-768", "ML-KEM-1024", "X-Wing"}) {
        const kem_interface* kem = mechanism(name);
        if (kem == nullptr) {
            ok = false;
            continue;
        }
        const bool agreed = agree(*kem, random);
        std::printf("%-12.*s public key %4zu bytes, secret key %4zu, ciphertext %4zu, shared secret %zu; seeds %zu and %zu: %s\n",
                    static_cast<int>(name.size()), name.data(), kem->public_key_size(), kem->secret_key_size(), kem->ciphertext_size(),
                    kem->shared_secret_size(), kem->key_seed_size(), kem->encapsulation_seed_size(), agreed ? "agreed" : "DISAGREED");
        ok = ok && agreed;
    }
    const bool unknown = mechanism("ML-KEM-2048") == nullptr;
    std::printf("an unknown name gives no mechanism: %s\n", unknown ? "yes" : "NO");

    const bool same = same_bytes_as_the_concept<mlkem::ml_kem_768>() && same_bytes_as_the_concept<xwing::x_wing>();
    std::printf("from the same seeds the interface gives the concept's bytes: %s\n", same ? "yes" : "NO");

    // A wrong length is an error, not a crash: a public key one byte short
    const kem_interface& kem = kem_of<mlkem::ml_kem_768>;
    std::vector<std::uint8_t> short_key(kem.public_key_size() - 1), ciphertext(kem.ciphertext_size()), secret(kem.shared_secret_size());
    const auto refused = kem.encapsulate(short_key, random, ciphertext, secret);
    const bool length_refused = !refused.is_ok() && refused.unwrap_err() == errc::invalid_length;
    std::printf("a public key one byte short is refused with invalid_length: %s\n", length_refused ? "yes" : "NO");

    const bool by_concept = agree_by_the_concept<x_wing_object>(test_source);
    std::printf("kem_from_interface: X-Wing's object runs a template written for kem_like: %s\n", by_concept ? "agreed" : "DISAGREED");

    return ok && unknown && same && length_refused && by_concept ? 0 : 1;
}
