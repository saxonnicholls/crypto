//
//  kem_conformance_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// check_kem: the conformance kit run on X-Wing, which passes, and on a mechanism whose encapsulation ignores its
// random source, which is reported. The random source is a test source: deterministic, never for real keys.
#include <snicholls/crypto/kem/kem_conformance.hpp>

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
    return failures.empty() && caught.size() == 3 ? 0 : 1;
}
