//
//  hpke_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
// HPKE (RFC 9180) in its four modes. Base mode reproduces the RFC's appendix A.2.1 (DHKEM(X25519, HKDF-SHA256),
// HKDF-SHA256, ChaCha20Poly1305) and AuthPSK its appendix A.4.4 (DHKEM(P-256, HKDF-SHA256), HKDF-SHA512,
// AES-256-GCM), byte for byte; the others round-trip. Every key is one of the RFC's published test keys; the
// randomness is the vectors' ikmE, or snicholls-core's test source, which is reproducible and never for a real message.
#include <snicholls/crypto/hpke/hpke.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>

#include <array>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace snicholls::crypto;
using snicholls::crypto::test::bytes_of;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::to_hex;

int failures = 0;

void check(bool ok, const char* what)
{
    std::printf("  %-66s %s\n", what, ok ? "ok" : "WRONG");
    failures += !ok;
}

std::string text_of(const std::vector<std::uint8_t>& b) { return std::string(b.begin(), b.end()); }

} // namespace

int main()
{
    constexpr std::string_view message = "Beauty is truth, truth beauty";
    const auto info = hex<20>("4f6465206f6e2061204772656369616e2055726e");   // "Ode on a Grecian Urn"
    const auto psk = hex<32>("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82");
    const auto psk_id = hex<22>("456e6e796e20447572696e206172616e204d6f726961");   // "Ennyn Durin aran Moria"
    snicholls::test_random_source random{9180};   // a real sender takes the system's source, through the same concept

    //! [hpke]
    // A suite is a KEM, a KDF and an AEAD
    using suite = hpke::suite<hpke::dhkem_x25519_hkdf_sha256, hpke::hkdf_sha256, hpke::chacha20_poly1305>;
    using kem = hpke::dhkem_x25519_hkdf_sha256;

    // The recipient has a key pair and has published the public key
    const auto sk_r = kem::derive_key_pair(hex<32>("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df")).unwrap();
    const auto pk_r = kem::public_key_of(sk_r);

    // Base mode. The sender sets up with the recipient's public key and an info both sides know: it gets the
    // encapsulated key to send, and a context that seals messages in order. A ciphertext is 16 bytes longer than its
    // plaintext. (Here the randomness is RFC 9180's ikmE, so that the bytes are the RFC's; pass a random source.)
    const auto seed = hex<32>("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
    auto sent = suite::setup_base_s(pk_r, info, seed).unwrap();
    std::vector<std::uint8_t> first(message.size() + 16), second(message.size() + 16);
    const bool sealed = sent.context.seal(bytes_of("Count-0"), bytes_of(message), first).is_ok() &&
                        sent.context.seal(bytes_of("Count-1"), bytes_of(message), second).is_ok();

    // The recipient sets up with the encapsulated key and its private key, and opens the messages in the same order
    auto received = suite::setup_base_r(sent.enc, sk_r, info).unwrap();
    std::vector<std::uint8_t> opened(message.size());
    const bool opened_first = received.open(bytes_of("Count-0"), first, opened).is_ok();
    const bool opened_second = received.open(bytes_of("Count-1"), second, opened).is_ok();

    // Both sides can export further secrets from the context, bound to a context string of their own
    const auto exported_s = sent.context.export_secret<32>(bytes_of("TestContext")).unwrap();
    std::array<std::uint8_t, 32> exported_r{};
    const bool exported = received.export_secret(bytes_of("TestContext"), exported_r).is_ok();

    // One message, one call: the single-shot forms. With the wrong key nothing opens, and the error says no more
    std::vector<std::uint8_t> ciphertext(message.size() + 16);
    const suite::encapsulated_key enc = suite::seal_base(pk_r, info, {}, bytes_of(message), ciphertext, random).unwrap();
    const bool single = suite::open_base(enc, sk_r, info, {}, ciphertext, opened).is_ok();
    const auto stranger = kem::derive_key_pair(seed).unwrap();
    const auto refused = suite::open_base(enc, stranger, info, {}, ciphertext, opened);
    //! [hpke]

    std::printf("Base mode, RFC 9180 A.2.1 (suite id %s)\n", to_hex(suite::suite_id()).c_str());
    std::printf("  enc        %s\n  ciphertext %s\n", to_hex(sent.enc).c_str(), to_hex(first).c_str());
    check(to_hex(sent.enc) == "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a", "enc is the RFC's");
    check(sealed && to_hex(first) == "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
          "the first ciphertext is the RFC's");
    check(to_hex(second) == "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
          "the second ciphertext is the RFC's");
    check(opened_first && opened_second && received.sequence() == 2 && sent.context.sequence() == 2, "both messages open, in order");
    check(exported && to_hex(exported_s.reveal()) == "5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53" &&
              to_hex(exported_r) == to_hex(exported_s.reveal()),
          "both sides export the RFC's secret");
    check(single && refused.is_err() && refused.unwrap_err() == errc::authentication_failed, "single-shot; the wrong key is refused");
    {
        auto with_source = suite::setup_base_s(pk_r, info, random).unwrap();
        auto its_recipient = suite::setup_base_r(with_source.enc, sk_r, info).unwrap();
        check(with_source.enc != sent.enc && with_source.context.export_secret<16>({}).unwrap() == its_recipient.export_secret<16>({}).unwrap(),
              "a setup from a random source: another enc, the same secrets");
        const auto deterministic = suite::seal_base(pk_r, info, bytes_of("Count-0"), bytes_of(message), ciphertext, seed).unwrap();
        check(deterministic == sent.enc && ciphertext == first, "single-shot with the RFC's ikmE: the RFC's bytes");
    }

    // PSK mode: both sides also hold a pre-shared key and its id
    std::printf("PSK mode\n");
    {
        auto s = suite::setup_psk_s(pk_r, info, psk, psk_id, random).unwrap();
        auto r = suite::setup_psk_r(s.enc, sk_r, info, psk, psk_id).unwrap();
        const bool ok = s.context.seal({}, bytes_of(message), ciphertext).is_ok() && r.open({}, ciphertext, opened).is_ok();
        check(ok && text_of(opened) == message, "contexts with a PSK");
        auto fixed = suite::setup_psk_s(pk_r, info, psk, psk_id, seed).unwrap();
        check(fixed.enc == sent.enc && !(fixed.context.export_secret<32>({}).unwrap() == sent.context.export_secret<32>({}).unwrap()),
              "the same enc as Base mode, another key schedule");
        const auto e1 = suite::seal_psk(pk_r, info, {}, bytes_of(message), ciphertext, psk, psk_id, random).unwrap();
        const bool one = suite::open_psk(e1, sk_r, info, {}, ciphertext, opened, psk, psk_id).is_ok();
        const auto e2 = suite::seal_psk(pk_r, info, {}, bytes_of(message), ciphertext, psk, psk_id, seed).unwrap();
        check(one && e2 == sent.enc && suite::open_psk(e2, sk_r, info, {}, ciphertext, opened, psk, psk_id).is_ok(), "single-shot");
        const auto without_id = suite::setup_psk_s(pk_r, info, psk, {}, seed);
        const auto wrong_psk = suite::open_psk(e2, sk_r, info, {}, ciphertext, opened, info, psk_id);   // 20 bytes: too short to be a PSK
        check(without_id.is_err() && without_id.unwrap_err() == errc::invalid_psk && wrong_psk.is_err() &&
                  wrong_psk.unwrap_err() == errc::invalid_psk,
              "a PSK without its id, and a PSK under 32 bytes, are refused");
    }

    // Auth and AuthPSK on P-256: the sender's private key is bound in, and the recipient names the sender's public key
    using p_suite = hpke::suite<hpke::dhkem_p256_hkdf_sha256, hpke::hkdf_sha512, hpke::aes256_gcm>;
    using p_kem = hpke::dhkem_p256_hkdf_sha256;
    const auto p_sk_r = p_kem::derive_key_pair(hex<32>("ae64a8fd36e1ba98611029e15ce8768dd8ed535b965ffb9d2c36eceaef241d5d")).unwrap();
    const auto p_sk_s = p_kem::derive_key_pair(hex<32>("43104f973f42df8449edaea18506159f92ad7b17cf60e93ddb13d1820a233654")).unwrap();
    const auto p_pk_r = p_sk_r.public_part(), p_pk_s = p_sk_s.public_part();
    const auto p_seed = hex<32>("f228860ce5a3c55199094bd799602113d6afcd860f9fc57ad0ba2bf90dc6b4d6");
    std::printf("Auth mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA512, AES-256-GCM\n");
    {
        auto s = p_suite::setup_auth_s(p_pk_r, info, p_sk_s, random).unwrap();
        auto r = p_suite::setup_auth_r(s.enc, p_sk_r, info, p_pk_s).unwrap();
        const bool ok = s.context.seal({}, bytes_of(message), ciphertext).is_ok() && r.open({}, ciphertext, opened).is_ok();
        check(ok && text_of(opened) == message, "contexts with the sender's key");
        auto fixed = p_suite::setup_auth_s(p_pk_r, info, p_sk_s, p_seed).unwrap();
        check(p_suite::setup_auth_r(fixed.enc, p_sk_r, info, p_pk_s).unwrap().export_secret<64>({}).unwrap() ==
                  fixed.context.export_secret<64>({}).unwrap(),
              "deterministic setup; a 64-byte export");
        const auto e1 = p_suite::seal_auth(p_pk_r, info, {}, bytes_of(message), ciphertext, p_sk_s, random).unwrap();
        const bool one = p_suite::open_auth(e1, p_sk_r, info, {}, ciphertext, opened, p_pk_s).is_ok();
        const auto named_wrong = p_suite::open_auth(e1, p_sk_r, info, {}, ciphertext, opened, p_pk_r);
        const auto e2 = p_suite::seal_auth(p_pk_r, info, {}, bytes_of(message), ciphertext, p_sk_s, p_seed).unwrap();
        check(one && e2 == fixed.enc && p_suite::open_auth(e2, p_sk_r, info, {}, ciphertext, opened, p_pk_s).is_ok(), "single-shot");
        check(named_wrong.is_err() && named_wrong.unwrap_err() == errc::authentication_failed, "another sender's key is refused");
    }
    std::printf("AuthPSK mode, RFC 9180 A.4.4\n");
    {
        const auto e = p_suite::seal_auth_psk(p_pk_r, info, bytes_of("Count-0"), bytes_of(message), ciphertext, psk, psk_id, p_sk_s, p_seed).unwrap();
        std::printf("  ciphertext %s\n", to_hex(ciphertext).c_str());
        check(to_hex(ciphertext) == "39b23f5c413932ee827c2214644439973869613c670b169d90b5d4ca304af1fd40a04dbc3cba713bf282ee748c",
              "the first ciphertext is the RFC's");
        check(p_suite::open_auth_psk(e, p_sk_r, info, bytes_of("Count-0"), ciphertext, opened, psk, psk_id, p_pk_s).is_ok() &&
                  text_of(opened) == message,
              "and opens");
        auto s = p_suite::setup_auth_psk_s(p_pk_r, info, psk, psk_id, p_sk_s, p_seed).unwrap();
        auto r = p_suite::setup_auth_psk_r(s.enc, p_sk_r, info, psk, psk_id, p_pk_s).unwrap();
        check(to_hex(s.context.export_secret<32>(bytes_of("TestContext")).unwrap().reveal()) ==
                      "67fd7c5a4cbf7d12f3f92876913a46578b9cdbca4f8031f61c11424991c20ef5" &&
                  r.export_secret<32>(bytes_of("TestContext")).unwrap() == s.context.export_secret<32>(bytes_of("TestContext")).unwrap(),
              "both contexts export the RFC's secret");
        auto with_source = p_suite::setup_auth_psk_s(p_pk_r, info, psk, psk_id, p_sk_s, random).unwrap();
        const auto e3 = p_suite::seal_auth_psk(p_pk_r, info, {}, bytes_of(message), ciphertext, psk, psk_id, p_sk_s, random).unwrap();
        check(with_source.enc != s.enc && p_suite::open_auth_psk(e3, p_sk_r, info, {}, ciphertext, opened, psk, psk_id, p_pk_s).is_ok(),
              "from a random source");
    }

    // Export-only: a context that seals nothing and only exports (it has no seal and no open at all)
    std::printf("Export-only AEAD\n");
    {
        using export_suite = hpke::suite<hpke::dhkem_x25519_hkdf_sha256, hpke::hkdf_sha256, hpke::export_only>;
        auto s = export_suite::setup_base_s(pk_r, info, random).unwrap();
        auto r = export_suite::setup_base_r(s.enc, sk_r, info).unwrap();
        check(s.context.export_secret<32>(bytes_of("a session key")).unwrap() == r.export_secret<32>(bytes_of("a session key")).unwrap(),
              "both sides export the same key");
        std::array<std::uint8_t, 8> out{};
        const std::vector<std::uint8_t> too_long(hpke::max_exporter_context + 1);
        check(s.context.export_secret(too_long, out).is_err(), "an exporter context over the limit is refused");
    }

    std::printf("%s\n", failures == 0 ? "all as documented" : "RESULTS WRONG");
    return failures == 0 ? 0 : 1;
}
