//
//  aead_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  aead/aead.hpp: one function written for "an AEAD" and used with two algorithms; the same algorithm behind the
//  virtual interface, chosen while the program runs; and a run-time object given back to the template.
//  The key is RFC 8439's published test key.
//
#include <snicholls/crypto/aead/aead.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace aead = snicholls::crypto::aead;
using snicholls::crypto::errc;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::to_hex;

//! [aead]
// Written once, for any AEAD: the sizes are part of the type, so a wrong key length does not compile
template <aead::aead_like A>
bool sealed_and_opened(std::span<const std::uint8_t, A::key_size> key, std::span<const std::uint8_t, A::nonce_size> nonce,
                       std::span<const std::uint8_t> message)
{
    std::vector<std::uint8_t> sealed(message.size()), back(message.size());
    const auto tag = A::seal(key, nonce, {}, message, sealed);                       // result<tag, errc>
    return tag.is_ok() && A::open(key, nonce, {}, sealed, tag.unwrap(), back).is_ok() &&
           std::equal(back.begin(), back.end(), message.begin());
}

// The same contract at run time: the algorithm is a value, here chosen by name
const aead::aead_interface* by_name(std::string_view name)
{
    static constexpr std::array<const aead::aead_interface*, 4> known{
        &aead::aead_of<aead::chacha20_poly1305>, &aead::aead_of<aead::xchacha20_poly1305>,
        &aead::aead_of<aead::aes128_gcm>, &aead::aead_of<aead::aes256_gcm>};
    for (const auto* a : known)
        if (a->name() == name)
            return a;
    return nullptr;
}
//! [aead]

} // namespace

int main()
{
    bool ok = true;
    constexpr auto key = hex<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    constexpr auto nonce = hex<12>("070000004041424344454647");
    constexpr std::string_view text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
                                      "sunscreen would be it.";
    const std::vector<std::uint8_t> message(text.begin(), text.end());
    const auto aad = hex<12>("50515253c0c1c2c3c4c5c6c7");

    // The template, with two algorithms
    const bool chacha = sealed_and_opened<aead::chacha20_poly1305>(key, nonce, message);
    const bool gcm = sealed_and_opened<aead::aes256_gcm>(key, nonce, message);
    std::printf("one template: ChaCha20-Poly1305 %s, AES-256-GCM %s\n", chacha ? "round-trips" : "FAILS", gcm ? "round-trips" : "FAILS");
    ok = ok && chacha && gcm;

    // The interface: RFC 8439 section 2.8.2 through an object found by name
    const aead::aead_interface* a = by_name("ChaCha20-Poly1305");
    if (a == nullptr)
        return 1;
    std::vector<std::uint8_t> sealed(message.size()), back(message.size()), tag(a->tag_size());
    const bool made = a->seal(key, nonce, aad, message, sealed, tag).is_ok();
    const bool opened = a->open(key, nonce, aad, sealed, tag, back).is_ok();
    std::printf("%.*s by name: key %zu, nonce %zu, tag %zu bytes; tag %s\n", static_cast<int>(a->name().size()), a->name().data(),
                a->key_size(), a->nonce_size(), a->tag_size(), to_hex(tag).c_str());
    ok = ok && made && opened && back == message && to_hex(tag) == "1ae10b594f09e26a7e902ecbd0600691";

    // A length is checked at run time here, since the spans have none: a 31-byte key is refused, nothing written
    const auto short_key = a->seal(std::span<const std::uint8_t>(key).first(31), nonce, aad, message, sealed, tag);
    // and a changed tag is refused, the output zeroed
    tag[0] ^= 1;
    const auto forged = a->open(key, nonce, aad, sealed, tag, back);
    std::printf("a 31-byte key: %s; a changed tag: %s\n",
                short_key.is_ok() ? "accepted" : std::string(snicholls::crypto::to_string(short_key.unwrap_err())).c_str(),
                forged.is_ok() ? "accepted" : std::string(snicholls::crypto::to_string(forged.unwrap_err())).c_str());
    ok = ok && !short_key.is_ok() && short_key.unwrap_err() == errc::invalid_length && !forged.is_ok() &&
         forged.unwrap_err() == errc::authentication_failed && back == std::vector<std::uint8_t>(message.size(), 0);

    // Unknown names are not found; every known one is
    ok = ok && by_name("ROT13") == nullptr && by_name("AES-128-GCM") != nullptr && by_name("XChaCha20-Poly1305") != nullptr;

    // And back again: an object with static storage as a type, for the template above
    //! [aead_from_interface]
    using from_object = aead::aead_from_interface<aead::aead_of<aead::chacha20_poly1305>, 32, 12, 16>;
    const bool through = sealed_and_opened<from_object>(key, nonce, message);
    //! [aead_from_interface]
    std::printf("the template over an interface object: %s\n", through ? "round-trips" : "FAILS");
    ok = ok && through;
    return ok ? 0 : 1;
}
