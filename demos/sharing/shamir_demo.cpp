//
//  shamir_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// A 32-byte key split 2 of 3, rebuilt from two of the shares and from all three with the third checked, a wrong
// share caught, and too few refused. The key is RFC 8032's first test key, published; the randomness here is
// snicholls-core's test source, which is reproducible and never for a real secret.
#include <snicholls/crypto/sharing/shamir.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

int main()
{
    namespace shamir = snicholls::crypto::shamir;
    using snicholls::crypto::errc;
    using snicholls::crypto::secret_bytes;
    const std::array<std::uint8_t, 32> key_bytes{0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
                                                 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
    snicholls::test_random_source random{2026};   // a real split takes the system's source, through the same concept
    //! [shamir]
    // Three shares, any two of which rebuild the key. Each goes to its holder; the key itself is then wiped
    const secret_bytes<32> key{std::span<const std::uint8_t, 32>(key_bytes)};
    const auto shares = shamir::split<3>(key, 2, random);
    if (!shares)
        return 1;   // the random source failed: nothing was made

    // A share at rest is 33 bytes: its number, then its bytes. It is as secret as the key
    const secret_bytes<33> at_rest = (*shares)[0].to_bytes();

    // Two holders come back: the first and the third
    std::vector<shamir::share<32>> two;
    two.push_back(shamir::share<32>::from_bytes(at_rest.reveal()).unwrap());
    two.push_back((*shares)[2].clone());
    const auto rebuilt = shamir::combine<32>(two, 2);

    // All three: the third is then checked against the other two, and a share that is wrong is found
    std::vector<shamir::share<32>> three;
    for (const auto& s : *shares)
        three.push_back(s.clone());
    const auto checked = shamir::combine<32>(three, 2);
    const secret_bytes<33> second = (*shares)[1].to_bytes();
    std::array<std::uint8_t, 33> changed{};
    for (std::size_t i = 0; i < 33; ++i)
        changed[i] = second.reveal()[i];
    changed[9] ^= 0x40;
    three[1] = shamir::share<32>::from_bytes(changed).unwrap();
    const auto caught = shamir::combine<32>(three, 2);

    // One share is not enough, and says nothing about the key
    const auto too_few = shamir::combine<32>(std::span<const shamir::share<32>>(two).first(1), 2);
    //! [shamir]
    const auto same = [&](const auto& r) {
        if (!r)
            return false;
        for (std::size_t i = 0; i < 32; ++i)
            if (r->reveal()[i] != key_bytes[i])
                return false;
        return true;
    };
    std::printf("2 of 3 shares      %s\nall 3, checked     %s\na damaged share    %s\none share alone    %s\n", same(rebuilt) ? "the key" : "WRONG",
                same(checked) ? "the key" : "WRONG", caught ? "not caught" : std::string(snicholls::crypto::to_string(caught.unwrap_err())).c_str(),
                too_few ? "accepted" : std::string(snicholls::crypto::to_string(too_few.unwrap_err())).c_str());
    return same(rebuilt) && same(checked) && !caught && caught.unwrap_err() == errc::inconsistent_shares && !too_few &&
                   too_few.unwrap_err() == errc::invalid_threshold
               ? 0
               : 1;
}
