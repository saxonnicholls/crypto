//
//  kem_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
// HPKE's KEMs: DHKEM(X25519, HKDF-SHA256) encapsulating to a recipient and decapsulating, then DHKEM(P-256,
// HKDF-SHA256) with the sender's key bound in (AuthEncap), keys written and read back, and a key that is not on the
// curve refused; then X-Wing, the hybrid of X25519 and ML-KEM-768, through the same calls. Every key is one of RFC 9180's published test keys (appendix A.2.1 and A.4.4), and the randomness is
// the vectors' ikmE: a real sender draws its own.
#include <snicholls/crypto/hpke/kem.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <array>
#include <cstdio>
#include <string>

int main()
{
    using namespace snicholls::crypto;
    using snicholls::crypto::test::hex;
    using snicholls::crypto::test::to_hex;
    //! [hpke_kem]
    using kem = hpke::dhkem_x25519_hkdf_sha256;

    // The recipient makes a key pair from 32 secret bytes (RFC 9180's ikmR) and publishes the public key's 32 bytes
    const auto recipient = kem::derive_key_pair(hex<32>("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df")).unwrap();
    const std::array<std::uint8_t, kem::n_pk> published = kem::serialize_public_key(kem::public_key_of(recipient));

    // The sender reads it (a key is validated as it is read) and encapsulates: a shared secret, and enc to send. The
    // seed is 32 random bytes used once; here it is the vector's ikmE
    const auto pk_r = kem::deserialize_public_key(published).unwrap();
    const auto seed = hex<32>("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
    const auto sent = kem::encap(pk_r, seed).unwrap();

    // The recipient decapsulates enc to the same secret
    const secret_bytes<kem::n_secret> received = kem::decap(sent.enc, recipient).unwrap();

    // P-256, authenticated: the sender's private key is bound in, and the recipient names the sender's public key
    using p256_kem = hpke::dhkem_p256_hkdf_sha256;
    const auto p_recipient = p256_kem::derive_key_pair(hex<32>("ae64a8fd36e1ba98611029e15ce8768dd8ed535b965ffb9d2c36eceaef241d5d")).unwrap();
    const auto p_sender = p256_kem::derive_key_pair(hex<32>("43104f973f42df8449edaea18506159f92ad7b17cf60e93ddb13d1820a233654")).unwrap();
    const auto p_seed = hex<32>("f228860ce5a3c55199094bd799602113d6afcd860f9fc57ad0ba2bf90dc6b4d6");
    const auto p_sent = p256_kem::auth_encap(p_recipient.public_part(), p_sender, p_seed).unwrap();
    const auto p_received = p256_kem::auth_decap(p_sent.enc, p_recipient, p_sender.public_part()).unwrap();
    // named as from somebody else, the secret is another one: HPKE's first open then fails
    const auto p_other = p256_kem::auth_decap(p_sent.enc, p_recipient, p_recipient.public_part()).unwrap();

    // A private key at rest is n_sk secret bytes; it reads back to the same key
    const secret_bytes<p256_kem::n_sk> at_rest = p256_kem::serialize_private_key(p_sender);
    const auto read_back = p256_kem::deserialize_private_key(at_rest.reveal()).unwrap();
    const auto copy = read_back.clone();

    // A public key that is not a point on the curve is refused when it is read
    auto not_a_point = p256_kem::serialize_public_key(p_sender.public_part());
    not_a_point[64] ^= 1;
    const auto refused = p256_kem::deserialize_public_key(not_a_point);

    // X-Wing, the hybrid of X25519 and ML-KEM-768: the same calls, a 1,216-byte public key, a 1,120-byte enc and 64
    // bytes of randomness. It has no auth_encap: a suite over it has the Base and PSK modes
    using hybrid = hpke::xwing_kem;
    const auto h_recipient = hybrid::derive_key_pair(hex<32>("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df")).unwrap();
    const auto h_published = hybrid::serialize_public_key(hybrid::public_key_of(h_recipient));
    std::array<std::uint8_t, hybrid::n_seed> h_seed{};
    for (std::size_t i = 0; i < h_seed.size(); ++i)
        h_seed[i] = seed[i % seed.size()];
    const auto h_sent = hybrid::encap(hybrid::deserialize_public_key(h_published).unwrap(), h_seed).unwrap();
    const auto h_received = hybrid::decap(h_sent.enc, h_recipient).unwrap();
    const auto h_at_rest = hybrid::serialize_private_key(h_recipient);
    const auto h_read_back = hybrid::deserialize_private_key(h_at_rest.reveal()).unwrap();
    //! [hpke_kem]

    const std::string enc = to_hex(sent.enc), secret = to_hex(sent.shared_secret.reveal());
    const std::string p_enc = to_hex(p_sent.enc), p_secret = to_hex(p_sent.shared_secret.reveal());
    std::printf("DHKEM(X25519, HKDF-SHA256), kem_id 0x%04x\n  pkR           %s\n  enc           %s\n  shared secret %s\n", unsigned{kem::kem_id},
                to_hex(published).c_str(), enc.c_str(), secret.c_str());
    std::printf("DHKEM(P-256, HKDF-SHA256), kem_id 0x%04x, authenticated\n  enc           %s\n  shared secret %s\n", unsigned{p256_kem::kem_id},
                p_enc.c_str(), p_secret.c_str());
    std::printf("  another sender's key gives another secret: %s\n  a key off the curve: %s\n", p_other == p_received ? "NO" : "yes",
                refused.is_err() ? std::string(to_string(refused.unwrap_err())).c_str() : "ACCEPTED");

    std::printf("X-Wing, kem_id 0x%04x\n  public key %zu bytes, enc %zu bytes\n  shared secret %s\n", unsigned{hybrid::kem_id},
                h_published.size(), h_sent.enc.size(), to_hex(h_sent.shared_secret.reveal()).c_str());

    const bool hybrid_ok = h_received == h_sent.shared_secret && hybrid::public_key_of(h_read_back) == hybrid::public_key_of(h_recipient) &&
                           !hpke::authenticated_kem_like<hybrid> && hybrid::derive_key_pair(std::span<const std::uint8_t>(seed).first(31)).is_err();
    const bool ok = hybrid_ok && to_hex(published) == "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a" &&
                    enc == "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a" &&
                    secret == "0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7" && received == sent.shared_secret &&
                    p_enc == "04634dbc3ecb06a564d7703453b871b113f54e8343f4dcafd15759b56233291f564cc04defb5567534f2649687bb9ea92732ec4c08cadc027bb2637c3"
                             "c6d43f310" &&
                    p_secret == "7c6c091d7cfff77a14cb4b84c7601d4cdeecce18289367fd399e5740e42063a9" && p_received == p_sent.shared_secret &&
                    !(p_other == p_received) && copy.public_part() == p_sender.public_part() &&
                    p256_kem::public_key_of(read_back) == p_sender.public_part() && refused.is_err() &&
                    refused.unwrap_err() == errc::invalid_public_key;
    return ok ? 0 : 1;
}
