//
//  aead_conformance_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  aead/aead_conformance.hpp: the kit run on an algorithm, on an implementation that is wrong in a way only a
//  second implementation shows, and on the two beside each other.
//
#include <snicholls/crypto/aead/aead_conformance.hpp>

#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <vector>

namespace {

namespace aead = snicholls::crypto::aead;
using snicholls::crypto::errc;

// A second implementation of ChaCha20-Poly1305 with a mistake a wide implementation can make: the byte after a
// whole block is wrong, in seal and in open alike, so it still opens what it sealed
struct wide_with_a_wrong_tail : aead::chacha20_poly1305 {
    static snicholls::result<aead::tag, errc> seal(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 12> nonce,
                                                   std::span<const std::uint8_t> aad, std::span<const std::uint8_t> in,
                                                   std::span<std::uint8_t> out) noexcept
    {
        auto tag = aead::chacha20_poly1305_seal(key, nonce, aad, in, out);
        if (tag.is_ok() && in.size() == 65)
            out[64] ^= 1;
        return tag;
    }
    static snicholls::result<void, errc> open(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 12> nonce,
                                              std::span<const std::uint8_t> aad, std::span<const std::uint8_t> in,
                                              std::span<const std::uint8_t, 16> tag, std::span<std::uint8_t> out) noexcept
    {
        if (in.size() != 65 || out.size() != 65)
            return aead::chacha20_poly1305_open(key, nonce, aad, in, tag, out);
        std::vector<std::uint8_t> fixed(in.begin(), in.end());
        fixed[64] ^= 1;
        return aead::chacha20_poly1305_open(key, nonce, aad, fixed, tag, out);
    }
};

void print(const char* title, const std::vector<std::string>& failures)
{
    std::printf("%s: %zu failures\n", title, failures.size());
    for (const auto& f : failures)
        std::printf("  %s\n", f.c_str());
}

} // namespace

int main()
{
    //! [kit]
    // In a test: every line is a failure, and an empty list is a pass
    const std::vector<std::string> reference = aead::check_aead<aead::chacha20_poly1305>();
    // A new implementation of the same algorithm: first on its own, then beside the reference
    const std::vector<std::string> alone = aead::check_aead<wide_with_a_wrong_tail>();
    const std::vector<std::string> beside = aead::check_same_aead<aead::chacha20_poly1305, wide_with_a_wrong_tail>();
    //! [kit]
    print("ChaCha20-Poly1305", reference);
    print("an implementation with a wrong tail, alone", alone);
    print("the same, beside the reference", beside);

    bool ok = reference.empty() && alone.empty() && !beside.empty();
    for (const auto& f : beside)
        ok = ok && f.find("(65 bytes") != std::string::npos;

    // Every algorithm of the library passes, and one through the virtual interface is the same as itself
    for (const aead::aead_interface* a : {static_cast<const aead::aead_interface*>(&aead::aead_of<aead::xchacha20_poly1305>),
                                          static_cast<const aead::aead_interface*>(&aead::aead_of<aead::aes128_gcm>),
                                          static_cast<const aead::aead_interface*>(&aead::aead_of<aead::aes256_gcm>)}) {
        const auto failures = aead::check_aead(*a);
        print(std::string(a->name()).c_str(), failures);
        ok = ok && failures.empty() && aead::check_same_aead(*a, *a).empty();
    }
    return ok ? 0 : 1;
}
