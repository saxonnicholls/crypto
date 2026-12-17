//
//  kem_conformance_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// check_kem: the conformance kit run on X-Wing, which passes, and on a mechanism whose encapsulation ignores its
// random source, which is reported. check_same_kem: X-Wing beside itself behind the virtual interface, which is the
// same, and beside ML-KEM-768, which is not.
// The random source is a test source: deterministic, never for real keys.
#include <snicholls/crypto/kem/kem_conformance.hpp>

#include <snicholls/crypto/kem/kem_interface.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>
#include <snicholls/crypto/kem/xwing.hpp>
#include <snicholls/crypto/mlkem/ml_kem.hpp>

#include <array>
#include <cstdio>
#include <string>
#include <vector>

namespace {

// ML-KEM-768 with one thing wrong: every encapsulation uses the same randomness
struct repeating : snicholls::crypto::mlkem::ml_kem_768 {
    template <snicholls::random_source_like Random>
    static snicholls::result<encapsulation, snicholls::crypto::errc> encapsulate(const public_key_type& key, Random&) noexcept
    {
        const std::array<std::uint8_t, 32> m{1};
        return encapsulate_derand(key, m);
    }
};

} // namespace

int main()
{
    //! [kit]
    using snicholls::crypto::check_kem;
    snicholls::test_random_source random{2026};
    // In a test: every line is a failure, and an empty list is a pass
    const std::vector<std::string> failures = check_kem<snicholls::crypto::xwing::x_wing>(random);
    const std::vector<std::string> caught = check_kem<repeating>(random);
    //! [kit]
    std::printf("X-Wing: %zu failures\n", failures.size());
    for (const auto& f : failures)
        std::printf("  %s\n", f.c_str());
    std::printf("a mechanism that repeats its encapsulation: %zu failures\n", caught.size());
    for (const auto& f : caught)
        std::printf("  %s\n", f.c_str());

    //! [same]
    // A second implementation of a mechanism is held to the first: here X-Wing through the virtual interface
    using snicholls::crypto::check_same_kem;
    using snicholls::crypto::xwing::x_wing;
    using x_wing_object = snicholls::crypto::kem_from_interface<snicholls::crypto::kem_of<x_wing>, x_wing::public_key_size,
                                                                x_wing::secret_key_size, x_wing::ciphertext_size, x_wing::shared_secret_size,
                                                                x_wing::key_seed_size, x_wing::encapsulation_seed_size>;
    const std::vector<std::string> different = check_same_kem<x_wing, x_wing_object>(random);
    //! [same]
    std::printf("X-Wing and X-Wing behind kem_interface: %zu differences\n", different.size());
    for (const auto& f : different)
        std::printf("  %s\n", f.c_str());
    // Another mechanism is not the same one: the sizes alone say so
    const std::vector<std::string> sizes = check_same_kem<x_wing, snicholls::crypto::mlkem::ml_kem_768>(random);
    std::printf("X-Wing and ML-KEM-768: %zu difference (%s)\n", sizes.size(), sizes.empty() ? "" : sizes.front().c_str());
    return failures.empty() && caught.size() == 3 && different.empty() && sizes.size() == 1 ? 0 : 1;
}
