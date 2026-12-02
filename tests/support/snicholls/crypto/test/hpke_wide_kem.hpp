//
//  hpke_wide_kem.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  Test support: a KEM that models hpke::kem_like and not hpke::authenticated_kem_like, with X-Wing's identifier and
//  sizes (a 1,120-byte encapsulation, a 1,216-byte public key, 64 bytes of randomness for one encapsulation). Inside
//  it is DHKEM(X25519, HKDF-SHA256) with its keys and its encapsulation padded with zeros, so it is the shape of such
//  a KEM and nothing anybody should use: the tests of HPKE over a KEM that is not a DHKEM run on it until the real
//  one is there. Test-only; not installed, not part of the library.
//

#ifndef snicholls_crypto_test_hpke_wide_kem_hpp
#define snicholls_crypto_test_hpke_wide_kem_hpp

#include <snicholls/core/result.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/hpke/kem.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace snicholls::crypto::test {

struct wide_kem {
    static constexpr std::uint16_t kem_id = 0x647a;
    static constexpr std::size_t n_secret = 32;
    static constexpr std::size_t n_enc = 1120;
    static constexpr std::size_t n_pk = 1216;
    static constexpr std::size_t n_sk = 32;
    static constexpr std::size_t n_seed = 64;
    using public_key = std::array<std::uint8_t, n_pk>;
    using base_kem = hpke::dhkem_x25519_hkdf_sha256;
    using private_key = base_kem::private_key;

    static constexpr snicholls::result<private_key, errc> derive_key_pair(std::span<const std::uint8_t> ikm) noexcept
    {
        return base_kem::derive_key_pair(ikm);
    }
    static constexpr public_key public_key_of(const private_key& sk) noexcept
    {
        public_key pk{};
        const auto inner = base_kem::serialize_public_key(sk.public_part());
        for (std::size_t i = 0; i < 32; ++i)
            pk[i] = inner[i];
        return pk;
    }
    static constexpr std::array<std::uint8_t, n_pk> serialize_public_key(const public_key& pk) noexcept { return pk; }
    static constexpr snicholls::result<public_key, errc> deserialize_public_key(std::span<const std::uint8_t> b) noexcept
    {
        if (b.size() != n_pk)
            return snicholls::err(errc::invalid_length);
        public_key pk{};
        for (std::size_t i = 0; i < n_pk; ++i)
            pk[i] = b[i];
        return snicholls::ok(pk);
    }
    static constexpr snicholls::result<hpke::encapsulation<n_secret, n_enc>, errc> encap(const public_key& pk,
                                                                                         std::span<const std::uint8_t, n_seed> seed) noexcept
    {
        const auto inner_pk = base_kem::deserialize_public_key(std::span<const std::uint8_t>(pk).first(32));
        auto inner = base_kem::encap(*inner_pk, seed.first<32>());
        if (!inner)
            return snicholls::err(inner.unwrap_err());
        hpke::encapsulation<n_secret, n_enc> out;
        out.shared_secret = std::move(inner->shared_secret);
        for (std::size_t i = 0; i < 32; ++i)
            out.enc[i] = inner->enc[i];
        return snicholls::ok(std::move(out));
    }
    static constexpr snicholls::result<secret_bytes<n_secret>, errc> decap(std::span<const std::uint8_t, n_enc> enc,
                                                                           const private_key& sk) noexcept
    {
        return base_kem::decap(enc.first<32>(), sk);
    }
};

} // namespace snicholls::crypto::test

#endif /* snicholls_crypto_test_hpke_wide_kem_hpp */
