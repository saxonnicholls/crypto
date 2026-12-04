//
//  hpke_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
#include <snicholls/crypto/hpke/hpke.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/rfc9180.hpp>
#include <gtest/gtest.h>

#include <snicholls/core/interfaces/random_source_reference.hpp>

#include <array>
#include <cstdint>
#include <limits>
#include <string>
#include <system_error>
#include <vector>

using namespace snicholls::crypto;
using snicholls::crypto::test::bytes;
using snicholls::crypto::test::bytes_of;
using snicholls::crypto::test::exactly;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::to_hex;

// The tests' door into a context (hpke.hpp, detail::context_access): the key schedule's values, to compare with the
// RFC's, and the sequence number, to reach the vectors' sequences 4, 255 and 256 and the message limit
template <>
struct snicholls::crypto::hpke::detail::context_access<void> {
    template <class Kdf, class Aead>
    static const schedule<Kdf, Aead>& state(const context<Kdf, Aead>& c) noexcept
    {
        return c.state_;
    }
    template <class Kdf, class Aead>
    static void set_sequence(context<Kdf, Aead>& c, std::uint64_t n) noexcept
    {
        c.sequence_ = n;
    }
    template <class Kdf, class Aead>
    static std::array<std::uint8_t, Aead::n_n> nonce(const context<Kdf, Aead>& c) noexcept
    {
        return c.nonce();
    }
};

namespace {

using access = hpke::detail::context_access<void>;
using x25519_kem = hpke::dhkem_x25519_hkdf_sha256;
using p256_kem = hpke::dhkem_p256_hkdf_sha256;
using x_chacha = hpke::suite<x25519_kem, hpke::hkdf_sha256, hpke::chacha20_poly1305>;
using p_aes256 = hpke::suite<p256_kem, hpke::hkdf_sha512, hpke::aes256_gcm>;
using x_export = hpke::suite<x25519_kem, hpke::hkdf_sha256, hpke::export_only>;

static_assert(hpke::kdf_like<hpke::hkdf_sha256> && hpke::kdf_like<hpke::hkdf_sha512> && !hpke::kdf_like<hpke::aes128_gcm>);
static_assert(hpke::aead_like<hpke::aes128_gcm> && hpke::aead_like<hpke::aes256_gcm> && hpke::aead_like<hpke::chacha20_poly1305> &&
              hpke::aead_like<hpke::export_only> && !hpke::aead_like<hpke::hkdf_sha256>);
static_assert(hpke::sealing_aead_like<hpke::aes128_gcm> && hpke::sealing_aead_like<hpke::aes256_gcm> &&
              hpke::sealing_aead_like<hpke::chacha20_poly1305> && !hpke::sealing_aead_like<hpke::export_only>);
static_assert(hpke::hkdf_sha256::kdf_id == 1 && hpke::hkdf_sha512::kdf_id == 3 && hpke::aes128_gcm::aead_id == 1 &&
              hpke::aes256_gcm::aead_id == 2 && hpke::chacha20_poly1305::aead_id == 3 && hpke::export_only::aead_id == 0xFFFF);
static_assert(x_chacha::suite_id() == std::array<std::uint8_t, 10>{'H', 'P', 'K', 'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x03});

// An export-only context has no seal and no open
template <class Context>
concept can_seal = requires(Context c, std::span<const std::uint8_t> in, std::span<std::uint8_t> out) { c.seal(in, in, out); };
template <class Context>
concept can_open = requires(Context c, std::span<const std::uint8_t> in, std::span<std::uint8_t> out) { c.open(in, in, out); };
static_assert(can_seal<x_chacha::sender> && can_open<x_chacha::recipient>);
static_assert(!can_seal<x_export::sender> && !can_open<x_export::recipient>);
static_assert(!can_open<x_chacha::sender> && !can_seal<x_chacha::recipient>);

using wide_kem = hpke::xwing_kem;
using wide_suite = hpke::suite<wide_kem, hpke::hkdf_sha256, hpke::chacha20_poly1305>;

// The Auth modes exist only for a KEM that can authenticate
template <class Suite>
concept has_auth = requires(const typename Suite::public_key& pk, const typename Suite::private_key& sk, typename Suite::bytes_view b,
                            typename Suite::seed_view seed, typename Suite::enc_view enc) {
    Suite::setup_auth_s(pk, b, sk, seed);
    Suite::setup_auth_r(enc, sk, b, pk);
    Suite::setup_auth_psk_s(pk, b, b, b, sk, seed);
    Suite::setup_auth_psk_r(enc, sk, b, b, b, pk);
};
template <class Suite>
concept has_base_and_psk = requires(const typename Suite::public_key& pk, const typename Suite::private_key& sk, typename Suite::bytes_view b,
                                    typename Suite::seed_view seed, typename Suite::enc_view enc) {
    Suite::setup_base_s(pk, b, seed);
    Suite::setup_base_r(enc, sk, b);
    Suite::setup_psk_s(pk, b, b, b, seed);
    Suite::setup_psk_r(enc, sk, b, b, b);
};
static_assert(has_auth<x_chacha> && has_auth<p_aes256> && has_base_and_psk<x_chacha>);
static_assert(has_base_and_psk<wide_suite> && !has_auth<wide_suite>);

// RFC 9180, appendix A.2.1 (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, Base): the recipient opens the
// first message and exports, in a constant expression. 0, or the number of the first step that failed
constexpr int rfc9180_a2_first_failure()
{
    constexpr auto sk_r = hex<32>("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
    constexpr auto enc = hex<32>("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
    constexpr auto info = hex<20>("4f6465206f6e2061204772656369616e2055726e");
    constexpr auto aad = hex<7>("436f756e742d30");
    constexpr auto plaintext = hex<29>("4265617574792069732074727574682c20747275746820626561757479");
    constexpr auto ciphertext = hex<45>("1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28");
    constexpr auto exported = hex<32>("5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53");
    constexpr auto exporter_context = hex<11>("54657374436f6e74657874");
    const auto key = x25519_kem::deserialize_private_key(sk_r);
    if (!key)
        return 1;
    auto context = x_chacha::setup_base_r(enc, *key, info);
    if (!context)
        return 2;
    std::array<std::uint8_t, 29> opened{};
    if (!context->open(aad, ciphertext, opened))
        return 3;
    if (opened != plaintext || context->sequence() != 1)
        return 4;
    const auto secret = context->export_secret<32>(exporter_context);
    if (!secret.is_ok())
        return 5;
    return ct::equal(secret->reveal(), exported) ? 0 : 6;
}
// MSVC's constant evaluator fails this vector at the step that opens the message (19.5x; the cause is not yet
// known), so there the vector is checked at run time only, by the test below, which every compiler runs
#if !(defined(_MSC_VER) && !defined(__clang__))
inline constexpr int rfc9180_a2_failure = rfc9180_a2_first_failure();
static_assert(rfc9180_a2_failure != 1, "RFC 9180 A.2.1 in a constant expression: the private key is read");
static_assert(rfc9180_a2_failure != 2, "RFC 9180 A.2.1 in a constant expression: the recipient's context is set up");
static_assert(rfc9180_a2_failure != 3, "RFC 9180 A.2.1 in a constant expression: the first message opens");
static_assert(rfc9180_a2_failure != 4, "RFC 9180 A.2.1 in a constant expression: the plaintext and the sequence number");
static_assert(rfc9180_a2_failure != 5, "RFC 9180 A.2.1 in a constant expression: a secret is exported");
static_assert(rfc9180_a2_failure == 0, "RFC 9180 A.2.1 in a constant expression: the exported secret");
#endif

TEST(CryptoHpke, Rfc9180A2OpensAndExportsAtRunTimeAsInTheConstantExpression)
{
    EXPECT_EQ(rfc9180_a2_first_failure(), 0);
}

template <class Kem>
typename Kem::private_key private_key_of(const test::byte_vector& sk)
{
    return Kem::deserialize_private_key(bytes(sk)).unwrap();
}

// One vector on the suite it names: both setups, the key schedule, every encryption both ways, every export
template <class Kem, class Kdf, class Aead>
void check_vector(const test::rfc9180_vector& v)
{
    using suite = hpke::suite<Kem, Kdf, Aead>;
    SCOPED_TRACE(v.name());
    const auto pk_r = Kem::deserialize_public_key(bytes(v.pk_r)).unwrap();
    const auto sk_r = private_key_of<Kem>(v.sk_r);
    const auto seed = exactly<Kem::n_seed>(v.ikm_e);
    const auto enc = exactly<Kem::n_enc>(v.enc);
    const auto info = bytes(v.info), psk = bytes(v.psk), psk_id = bytes(v.psk_id);

    auto sent = [&]() {
        switch (v.mode) {
        case 0: return suite::setup_base_s(pk_r, info, seed);
        case 1: return suite::setup_psk_s(pk_r, info, psk, psk_id, seed);
        case 2: return suite::setup_auth_s(pk_r, info, private_key_of<Kem>(v.sk_s), seed);
        default: return suite::setup_auth_psk_s(pk_r, info, psk, psk_id, private_key_of<Kem>(v.sk_s), seed);
        }
    }();
    auto received = [&]() {
        switch (v.mode) {
        case 0: return suite::setup_base_r(enc, sk_r, info);
        case 1: return suite::setup_psk_r(enc, sk_r, info, psk, psk_id);
        case 2: return suite::setup_auth_r(enc, sk_r, info, Kem::deserialize_public_key(bytes(v.pk_s)).unwrap());
        default: return suite::setup_auth_psk_r(enc, sk_r, info, psk, psk_id, Kem::deserialize_public_key(bytes(v.pk_s)).unwrap());
        }
    }();
    ASSERT_TRUE(sent.is_ok());
    ASSERT_TRUE(received.is_ok());
    auto& sender = sent->context;
    auto& recipient = *received;
    EXPECT_EQ(to_hex(sent->enc), to_hex(v.enc));

    // the key schedule
    for (const auto* state : {&access::state<Kdf, Aead>(sender), &access::state<Kdf, Aead>(recipient)}) {
        EXPECT_EQ(to_hex(state->key.reveal()), to_hex(v.key));
        EXPECT_EQ(to_hex(state->base_nonce.reveal()), to_hex(v.base_nonce));
        EXPECT_EQ(to_hex(state->exporter_secret.reveal()), to_hex(v.exporter_secret));
        EXPECT_EQ(to_hex(state->suite_id), to_hex(suite::suite_id()));
    }

    // the encryptions: sequences 0, 1 and 2 as they come, then 4, 255 and 256 by placing both contexts there
    if constexpr (hpke::sealing_aead_like<Aead>) {
        ASSERT_EQ(v.seals.size(), 6u);
        for (const auto& e : v.seals) {
            if (e.sequence > 2) {
                access::set_sequence<Kdf, Aead>(sender, e.sequence);
                access::set_sequence<Kdf, Aead>(recipient, e.sequence);
            }
            ASSERT_EQ(sender.sequence(), e.sequence);
            ASSERT_EQ(recipient.sequence(), e.sequence);
            EXPECT_EQ(to_hex(access::nonce<Kdf, Aead>(sender)), to_hex(e.nonce));
            std::vector<std::uint8_t> ciphertext(e.plaintext.size() + Aead::n_t), plaintext(e.plaintext.size());
            ASSERT_TRUE(sender.seal(bytes(e.aad), bytes(e.plaintext), ciphertext).is_ok());
            EXPECT_EQ(to_hex(ciphertext), to_hex(e.ciphertext));
            ASSERT_TRUE(recipient.open(bytes(e.aad), bytes(e.ciphertext), plaintext).is_ok());
            EXPECT_EQ(to_hex(plaintext), to_hex(e.plaintext));
            EXPECT_EQ(sender.sequence(), e.sequence + 1);
            EXPECT_EQ(recipient.sequence(), e.sequence + 1);
        }

        // the single-shot forms, on the first message
        const auto& first = v.seals.front();
        std::vector<std::uint8_t> ciphertext(first.plaintext.size() + Aead::n_t), plaintext(first.plaintext.size());
        const auto aad = bytes(first.aad), pt = bytes(first.plaintext), ct = bytes(first.ciphertext);
        const auto one_enc = [&]() {
            switch (v.mode) {
            case 0: return suite::seal_base(pk_r, info, aad, pt, ciphertext, seed);
            case 1: return suite::seal_psk(pk_r, info, aad, pt, ciphertext, psk, psk_id, seed);
            case 2: return suite::seal_auth(pk_r, info, aad, pt, ciphertext, private_key_of<Kem>(v.sk_s), seed);
            default: return suite::seal_auth_psk(pk_r, info, aad, pt, ciphertext, psk, psk_id, private_key_of<Kem>(v.sk_s), seed);
            }
        }();
        ASSERT_TRUE(one_enc.is_ok());
        EXPECT_EQ(to_hex(*one_enc), to_hex(v.enc));
        EXPECT_EQ(to_hex(ciphertext), to_hex(first.ciphertext));
        const auto opened = [&]() {
            switch (v.mode) {
            case 0: return suite::open_base(enc, sk_r, info, aad, ct, plaintext);
            case 1: return suite::open_psk(enc, sk_r, info, aad, ct, plaintext, psk, psk_id);
            case 2: return suite::open_auth(enc, sk_r, info, aad, ct, plaintext, Kem::deserialize_public_key(bytes(v.pk_s)).unwrap());
            default:
                return suite::open_auth_psk(enc, sk_r, info, aad, ct, plaintext, psk, psk_id, Kem::deserialize_public_key(bytes(v.pk_s)).unwrap());
            }
        }();
        ASSERT_TRUE(opened.is_ok());
        EXPECT_EQ(to_hex(plaintext), to_hex(first.plaintext));
    } else {
        EXPECT_TRUE(v.seals.empty());
        EXPECT_TRUE(v.key.empty() && v.base_nonce.empty());
    }

    // the exports, from both sides, into a span and into a fixed length
    ASSERT_EQ(v.exports.size(), 3u);
    for (const auto& e : v.exports) {
        std::vector<std::uint8_t> out(e.value.size());
        ASSERT_TRUE(sender.export_secret(bytes(e.context), out).is_ok());
        EXPECT_EQ(to_hex(out), to_hex(e.value));
        ASSERT_EQ(e.value.size(), 32u);
        EXPECT_EQ(to_hex(recipient.template export_secret<32>(bytes(e.context)).unwrap().reveal()), to_hex(e.value));
    }
}

template <class Kem, class Kdf>
bool check_aeads(const test::rfc9180_vector& v)
{
    switch (v.aead_id) {
    case 0x0001: check_vector<Kem, Kdf, hpke::aes128_gcm>(v); return true;
    case 0x0002: check_vector<Kem, Kdf, hpke::aes256_gcm>(v); return true;
    case 0x0003: check_vector<Kem, Kdf, hpke::chacha20_poly1305>(v); return true;
    case 0xFFFF: check_vector<Kem, Kdf, hpke::export_only>(v); return true;
    default: return false;
    }
}

template <class Kem>
bool check_kdfs(const test::rfc9180_vector& v)
{
    switch (v.kdf_id) {
    case 0x0001: return check_aeads<Kem, hpke::hkdf_sha256>(v);
    case 0x0003: return check_aeads<Kem, hpke::hkdf_sha512>(v);
    default: return false;
    }
}

// The fixed inputs of the edge cases: RFC 9180's own (appendix A.2 and A.4)
const auto info = hex<20>("4f6465206f6e2061204772656369616e2055726e");
const auto psk = hex<32>("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82");
const auto psk_id = hex<22>("456e6e796e20447572696e206172616e204d6f726961");
const auto seed = hex<32>("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
const auto ikm_r = hex<32>("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df");
const auto ikm_s = hex<32>("43104f973f42df8449edaea18506159f92ad7b17cf60e93ddb13d1820a233654");
const std::string message = "Beauty is truth, truth beauty";
const std::string associated = "Count-0";

// A message sealed in one mode of a suite, with everything the recipient needs
template <class Suite, class Kem>
struct sealed {
    typename Kem::private_key sk_r = Kem::derive_key_pair(ikm_r).unwrap();
    typename Kem::private_key sk_s = Kem::derive_key_pair(ikm_s).unwrap();
    typename Kem::private_key other = Kem::derive_key_pair(seed).unwrap();
    typename Suite::encapsulated_key enc{};
    std::vector<std::uint8_t> ciphertext = std::vector<std::uint8_t>(message.size() + 16);
    std::vector<std::uint8_t> plaintext = std::vector<std::uint8_t>(message.size(), 0xaa);

    bool opened_is_message() const { return std::string(plaintext.begin(), plaintext.end()) == message; }
    bool plaintext_is_zero() const
    {
        for (const auto b : plaintext)
            if (b != 0)
                return false;
        return true;
    }
};

struct failing_source {
    std::errc fill(std::byte*, std::size_t) noexcept { return std::errc::io_error; }
};

} // namespace

TEST(CryptoHpke, Rfc9180VectorsForEverySuiteAndMode)
{
    std::size_t checked = 0, seals = 0, exports = 0;
    for (const auto& v : test::rfc9180_vectors()) {
        const bool known = v.kem_id == 0x0020 ? check_kdfs<x25519_kem>(v) : v.kem_id == 0x0010 ? check_kdfs<p256_kem>(v) : false;
        EXPECT_TRUE(known) << v.name();
        checked += known;
        seals += v.seals.size();
        exports += v.exports.size();
    }
    EXPECT_EQ(checked, 64u);
    EXPECT_EQ(seals, 288u);
    EXPECT_EQ(exports, 192u);
}

TEST(CryptoHpke, BaseModeRoundTripAndEveryWrongInput)
{
    for (int which = 0; which < 2; ++which) {
        SCOPED_TRACE(which);
        const auto run = [&]<class Suite, class Kem>() {
            sealed<Suite, Kem> s;
            const auto pk_r = Kem::public_key_of(s.sk_r);
            s.enc = Suite::seal_base(pk_r, info, bytes_of(associated), bytes_of(message), s.ciphertext, seed).unwrap();
            ASSERT_TRUE(Suite::open_base(s.enc, s.sk_r, info, bytes_of(associated), s.ciphertext, s.plaintext).is_ok());
            EXPECT_TRUE(s.opened_is_message());

            // the wrong private key
            s.plaintext.assign(s.plaintext.size(), 0xaa);
            EXPECT_EQ(Suite::open_base(s.enc, s.other, info, bytes_of(associated), s.ciphertext, s.plaintext).unwrap_err(),
                      errc::authentication_failed);
            EXPECT_TRUE(s.plaintext_is_zero());

            // another info, a longer one, none
            auto other_info = info;
            other_info[3] ^= 1;
            EXPECT_EQ(Suite::open_base(s.enc, s.sk_r, other_info, bytes_of(associated), s.ciphertext, s.plaintext).unwrap_err(),
                      errc::authentication_failed);
            EXPECT_EQ(Suite::open_base(s.enc, s.sk_r, {}, bytes_of(associated), s.ciphertext, s.plaintext).unwrap_err(),
                      errc::authentication_failed);

            // another aad, none
            EXPECT_EQ(Suite::open_base(s.enc, s.sk_r, info, bytes_of("Count-1"), s.ciphertext, s.plaintext).unwrap_err(),
                      errc::authentication_failed);
            EXPECT_EQ(Suite::open_base(s.enc, s.sk_r, info, {}, s.ciphertext, s.plaintext).unwrap_err(), errc::authentication_failed);

            // every byte of the ciphertext and its tag, one bit each
            for (std::size_t i = 0; i < s.ciphertext.size(); ++i) {
                auto changed = s.ciphertext;
                changed[i] ^= static_cast<std::uint8_t>(1u << (i % 8));
                s.plaintext.assign(s.plaintext.size(), 0xaa);
                EXPECT_EQ(Suite::open_base(s.enc, s.sk_r, info, bytes_of(associated), changed, s.plaintext).unwrap_err(),
                          errc::authentication_failed)
                    << i;
                EXPECT_TRUE(s.plaintext_is_zero()) << i;
            }

            // every byte of enc: another shared secret, or for P-256 not a point at all
            for (std::size_t i = 0; i < s.enc.size(); ++i) {
                auto changed = s.enc;
                changed[i] ^= 0x04;
                const auto r = Suite::open_base(changed, s.sk_r, info, bytes_of(associated), s.ciphertext, s.plaintext);
                ASSERT_FALSE(r.is_ok()) << i;
                if (Kem::kem_id == 0x0020) {
                    EXPECT_EQ(r.unwrap_err(), errc::authentication_failed) << i;
                } else {
                    EXPECT_EQ(r.unwrap_err(), errc::invalid_public_key) << i;
                }
            }

            // a message of another mode: the PSK mode's recipient, the Auth mode's
            EXPECT_EQ(Suite::open_psk(s.enc, s.sk_r, info, bytes_of(associated), s.ciphertext, s.plaintext, psk, psk_id).unwrap_err(),
                      errc::authentication_failed);
            EXPECT_EQ(Suite::open_auth(s.enc, s.sk_r, info, bytes_of(associated), s.ciphertext, s.plaintext, Kem::public_key_of(s.sk_s))
                          .unwrap_err(),
                      errc::authentication_failed);

            // and after all of that the right inputs still open it
            EXPECT_TRUE(Suite::open_base(s.enc, s.sk_r, info, bytes_of(associated), s.ciphertext, s.plaintext).is_ok());
            EXPECT_TRUE(s.opened_is_message());
        };
        if (which == 0)
            run.template operator()<x_chacha, x25519_kem>();
        else
            run.template operator()<p_aes256, p256_kem>();
    }
}

TEST(CryptoHpke, PskModesNeedTheSamePskAndId)
{
    const auto run = [&]<class Suite, class Kem>() {
        sealed<Suite, Kem> s;
        const auto pk_r = Kem::public_key_of(s.sk_r);
        const auto aad = bytes_of(associated);
        s.enc = Suite::seal_psk(pk_r, info, aad, bytes_of(message), s.ciphertext, psk, psk_id, seed).unwrap();
        ASSERT_TRUE(Suite::open_psk(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, psk, psk_id).is_ok());
        EXPECT_TRUE(s.opened_is_message());

        auto wrong_psk = psk;
        wrong_psk[31] ^= 0x80;
        EXPECT_EQ(Suite::open_psk(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, wrong_psk, psk_id).unwrap_err(),
                  errc::authentication_failed);
        EXPECT_TRUE(s.plaintext_is_zero());
        auto wrong_id = psk_id;
        wrong_id[0] ^= 0x01;
        EXPECT_EQ(Suite::open_psk(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, psk, wrong_id).unwrap_err(), errc::authentication_failed);
        // a longer PSK that starts with the right one, a shorter id
        std::vector<std::uint8_t> longer(psk.begin(), psk.end());
        longer.push_back(0);
        EXPECT_EQ(Suite::open_psk(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, longer, psk_id).unwrap_err(), errc::authentication_failed);
        EXPECT_EQ(Suite::open_psk(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, psk, std::span(psk_id).first(21)).unwrap_err(),
                  errc::authentication_failed);
        // the Base mode's recipient does not open it
        EXPECT_EQ(Suite::open_base(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext).unwrap_err(), errc::authentication_failed);
        EXPECT_TRUE(Suite::open_psk(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, psk, psk_id).is_ok());
    };
    run.template operator()<x_chacha, x25519_kem>();
    run.template operator()<p_aes256, p256_kem>();
}

// RFC 9180's VerifyPSKInputs: a PSK and its id come together
TEST(CryptoHpke, VerifyPskInputs)
{
    const auto sk_r = x25519_kem::derive_key_pair(ikm_r).unwrap();
    const auto sk_s = x25519_kem::derive_key_pair(ikm_s).unwrap();
    const auto pk_r = sk_r.public_part();
    const auto pk_s = sk_s.public_part();
    const auto enc = x_chacha::setup_base_s(pk_r, info, seed).unwrap().enc;
    const std::span<const std::uint8_t> none;
    const std::span<const std::uint8_t> short_psk = std::span(psk).first(31);
    struct inputs {
        std::span<const std::uint8_t> key, id;
        bool good;
    };
    for (const auto& in : {inputs{psk, psk_id, true}, inputs{psk, none, false}, inputs{none, psk_id, false}, inputs{none, none, false},
                           inputs{short_psk, psk_id, false}, inputs{psk, std::span(psk_id).first(1), true}}) {
        SCOPED_TRACE(std::to_string(in.key.size()) + " " + std::to_string(in.id.size()));
        const auto expect = [&](const auto& r) {
            if (in.good) {
                EXPECT_TRUE(r.is_ok());
            } else {
                EXPECT_TRUE(r.is_err() && r.unwrap_err() == errc::invalid_psk);
            }
        };
        std::array<std::uint8_t, 16 + 5> ciphertext{};
        std::array<std::uint8_t, 5> plaintext{};
        snicholls::test_random_source random{9180};
        expect(x_chacha::setup_psk_s(pk_r, info, in.key, in.id, seed));
        expect(x_chacha::setup_psk_s(pk_r, info, in.key, in.id, random));
        expect(x_chacha::setup_psk_r(enc, sk_r, info, in.key, in.id));
        expect(x_chacha::setup_auth_psk_s(pk_r, info, in.key, in.id, sk_s, seed));
        expect(x_chacha::setup_auth_psk_s(pk_r, info, in.key, in.id, sk_s, random));
        expect(x_chacha::setup_auth_psk_r(enc, sk_r, info, in.key, in.id, pk_s));
        expect(x_chacha::seal_psk(pk_r, info, {}, plaintext, ciphertext, in.key, in.id, seed));
        expect(x_chacha::seal_psk(pk_r, info, {}, plaintext, ciphertext, in.key, in.id, random));
        expect(x_chacha::seal_auth_psk(pk_r, info, {}, plaintext, ciphertext, in.key, in.id, sk_s, seed));
        expect(x_chacha::seal_auth_psk(pk_r, info, {}, plaintext, ciphertext, in.key, in.id, sk_s, random));
        if (!in.good) {
            EXPECT_EQ(x_chacha::open_psk(enc, sk_r, info, {}, ciphertext, plaintext, in.key, in.id).unwrap_err(), errc::invalid_psk);
            EXPECT_EQ(x_chacha::open_auth_psk(enc, sk_r, info, {}, ciphertext, plaintext, in.key, in.id, pk_s).unwrap_err(), errc::invalid_psk);
        }
    }
}

TEST(CryptoHpke, AuthModesNeedTheSendersKey)
{
    const auto run = [&]<class Suite, class Kem>() {
        sealed<Suite, Kem> s;
        const auto pk_r = Kem::public_key_of(s.sk_r);
        const auto pk_s = Kem::public_key_of(s.sk_s);
        const auto aad = bytes_of(associated);
        s.enc = Suite::seal_auth(pk_r, info, aad, bytes_of(message), s.ciphertext, s.sk_s, seed).unwrap();
        ASSERT_TRUE(Suite::open_auth(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, pk_s).is_ok());
        EXPECT_TRUE(s.opened_is_message());
        // another sender's key, the recipient's own, and no sender at all
        EXPECT_EQ(Suite::open_auth(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, Kem::public_key_of(s.other)).unwrap_err(),
                  errc::authentication_failed);
        EXPECT_TRUE(s.plaintext_is_zero());
        EXPECT_EQ(Suite::open_auth(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, pk_r).unwrap_err(), errc::authentication_failed);
        EXPECT_EQ(Suite::open_base(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext).unwrap_err(), errc::authentication_failed);

        // AuthPSK: the sender's key and the PSK both
        s.enc = Suite::seal_auth_psk(pk_r, info, aad, bytes_of(message), s.ciphertext, psk, psk_id, s.sk_s, seed).unwrap();
        ASSERT_TRUE(Suite::open_auth_psk(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, psk, psk_id, pk_s).is_ok());
        EXPECT_TRUE(s.opened_is_message());
        auto wrong_psk = psk;
        wrong_psk[0] ^= 1;
        EXPECT_EQ(Suite::open_auth_psk(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, wrong_psk, psk_id, pk_s).unwrap_err(),
                  errc::authentication_failed);
        EXPECT_EQ(Suite::open_auth_psk(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, psk, psk_id, Kem::public_key_of(s.other)).unwrap_err(),
                  errc::authentication_failed);
        EXPECT_EQ(Suite::open_auth(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, pk_s).unwrap_err(), errc::authentication_failed);
        EXPECT_EQ(Suite::open_psk(s.enc, s.sk_r, info, aad, s.ciphertext, s.plaintext, psk, psk_id).unwrap_err(), errc::authentication_failed);
    };
    run.template operator()<x_chacha, x25519_kem>();
    run.template operator()<p_aes256, p256_kem>();
}

TEST(CryptoHpke, SetupRefusesKeysTheKemRefuses)
{
    const auto sk = x25519_kem::derive_key_pair(ikm_r).unwrap();
    const auto small = x25519_kem::deserialize_public_key(std::array<std::uint8_t, 32>{}).unwrap();
    EXPECT_EQ(x_chacha::setup_base_s(small, info, seed).unwrap_err(), errc::small_order);
    EXPECT_EQ(x_chacha::setup_psk_s(small, info, psk, psk_id, seed).unwrap_err(), errc::small_order);
    EXPECT_EQ(x_chacha::setup_auth_s(small, info, sk, seed).unwrap_err(), errc::small_order);
    EXPECT_EQ(x_chacha::setup_base_r(std::array<std::uint8_t, 32>{}, sk, info).unwrap_err(), errc::small_order);
    EXPECT_EQ(x_chacha::setup_auth_r(x_chacha::setup_base_s(sk.public_part(), info, seed).unwrap().enc, sk, info, small).unwrap_err(),
              errc::small_order);
    std::array<std::uint8_t, 16> ciphertext{};
    EXPECT_EQ(x_chacha::seal_base(small, info, {}, {}, ciphertext, seed).unwrap_err(), errc::small_order);
    EXPECT_EQ(x_chacha::open_base(std::array<std::uint8_t, 32>{}, sk, info, {}, ciphertext, {}).unwrap_err(), errc::small_order);

    const auto p_sk = p256_kem::derive_key_pair(ikm_r).unwrap();
    std::array<std::uint8_t, 65> not_a_point{};
    not_a_point[0] = 0x04;
    EXPECT_EQ(p_aes256::setup_base_r(not_a_point, p_sk, info).unwrap_err(), errc::invalid_public_key);
    EXPECT_EQ(p_aes256::open_base(not_a_point, p_sk, info, {}, ciphertext, {}).unwrap_err(), errc::invalid_public_key);
}

TEST(CryptoHpke, MessagesAreOpenedInOrderAndAFailureDoesNotAdvance)
{
    const auto sk_r = p256_kem::derive_key_pair(ikm_r).unwrap();
    auto sent = p_aes256::setup_base_s(sk_r.public_part(), info, seed).unwrap();
    auto recipient = p_aes256::setup_base_r(sent.enc, sk_r, info).unwrap();
    const std::array<std::uint8_t, 3> first{'o', 'n', 'e'}, second{'t', 'w', 'o'};
    std::array<std::uint8_t, 19> c1{}, c2{};
    std::array<std::uint8_t, 3> out{};
    ASSERT_TRUE(sent.context.seal({}, first, c1).is_ok());
    ASSERT_TRUE(sent.context.seal({}, second, c2).is_ok());
    EXPECT_EQ(sent.context.sequence(), 2u);

    // the second message first: refused, and the context is where it was
    EXPECT_EQ(recipient.open({}, c2, out).unwrap_err(), errc::authentication_failed);
    EXPECT_EQ(recipient.sequence(), 0u);
    ASSERT_TRUE(recipient.open({}, c1, out).is_ok());
    EXPECT_EQ(out, first);
    // the first again: a replay is refused
    EXPECT_EQ(recipient.open({}, c1, out).unwrap_err(), errc::authentication_failed);
    EXPECT_EQ(recipient.sequence(), 1u);
    ASSERT_TRUE(recipient.open({}, c2, out).is_ok());
    EXPECT_EQ(out, second);
    EXPECT_EQ(recipient.sequence(), 2u);

    // the same plaintext twice is two ciphertexts
    std::array<std::uint8_t, 19> c3{}, c4{};
    ASSERT_TRUE(sent.context.seal({}, first, c3).is_ok());
    ASSERT_TRUE(sent.context.seal({}, first, c4).is_ok());
    EXPECT_NE(c3, c4);
    EXPECT_NE(c3, c1);
}

TEST(CryptoHpke, SealAndOpenInPlaceAndWithEmptyMessages)
{
    const auto sk_r = x25519_kem::derive_key_pair(ikm_r).unwrap();
    auto sent = x_chacha::setup_base_s(sk_r.public_part(), info, seed).unwrap();
    auto recipient = x_chacha::setup_base_r(sent.enc, sk_r, info).unwrap();

    // in place: the plaintext is the start of the ciphertext's buffer, both ways
    std::vector<std::uint8_t> buffer(message.begin(), message.end());
    buffer.resize(message.size() + 16);
    ASSERT_TRUE(sent.context.seal(bytes_of(associated), std::span<const std::uint8_t>(buffer).first(message.size()), buffer).is_ok());
    EXPECT_NE(std::string(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(message.size())), message);
    ASSERT_TRUE(recipient.open(bytes_of(associated), buffer, std::span(buffer).first(message.size())).is_ok());
    EXPECT_EQ(std::string(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(message.size())), message);

    // an empty message is its tag; an empty aad is no aad
    std::array<std::uint8_t, 16> tag_only{};
    ASSERT_TRUE(sent.context.seal({}, {}, tag_only).is_ok());
    ASSERT_TRUE(recipient.open({}, tag_only, {}).is_ok());
    EXPECT_EQ(recipient.sequence(), 2u);
}

TEST(CryptoHpke, LengthsAreChecked)
{
    const auto sk_r = x25519_kem::derive_key_pair(ikm_r).unwrap();
    auto sent = x_chacha::setup_base_s(sk_r.public_part(), info, seed).unwrap();
    auto recipient = x_chacha::setup_base_r(sent.enc, sk_r, info).unwrap();
    const std::array<std::uint8_t, 10> plaintext{};
    std::array<std::uint8_t, 40> buffer{};
    for (const std::size_t n : {0u, 10u, 15u, 25u, 27u, 40u})
        EXPECT_EQ(sent.context.seal({}, plaintext, std::span(buffer).first(n)).unwrap_err(), errc::invalid_length) << n;
    EXPECT_EQ(sent.context.sequence(), 0u);
    ASSERT_TRUE(sent.context.seal({}, plaintext, std::span(buffer).first(26)).is_ok());

    std::array<std::uint8_t, 40> out{};
    // a ciphertext shorter than a tag, and plaintext spans of the wrong length
    for (const std::size_t n : {0u, 1u, 15u})
        EXPECT_EQ(recipient.open({}, std::span<const std::uint8_t>(buffer).first(n), {}).unwrap_err(), errc::invalid_length) << n;
    for (const std::size_t n : {0u, 9u, 11u, 26u})
        EXPECT_EQ(recipient.open({}, std::span<const std::uint8_t>(buffer).first(26), std::span(out).first(n)).unwrap_err(), errc::invalid_length)
            << n;
    // a truncated ciphertext with a plaintext span to match: it does not authenticate
    EXPECT_EQ(recipient.open({}, std::span<const std::uint8_t>(buffer).first(25), std::span(out).first(9)).unwrap_err(),
              errc::authentication_failed);
    EXPECT_EQ(recipient.sequence(), 0u);
    EXPECT_TRUE(recipient.open({}, std::span<const std::uint8_t>(buffer).first(26), std::span(out).first(10)).is_ok());

    // the single-shot forms report the same
    EXPECT_EQ(x_chacha::seal_base(sk_r.public_part(), info, {}, plaintext, std::span(buffer).first(25), seed).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(x_chacha::open_base(sent.enc, sk_r, info, {}, std::span<const std::uint8_t>(buffer).first(26), std::span(out).first(11)).unwrap_err(),
              errc::invalid_length);
}

// MessageLimitReachedError: the last sequence number is used once, and then the context refuses
TEST(CryptoHpke, TheSequenceNumberDoesNotOverflow)
{
    static_assert(hpke::max_sequence == std::numeric_limits<std::uint64_t>::max() - 1);
    const auto sk_r = x25519_kem::derive_key_pair(ikm_r).unwrap();
    auto sent = x_chacha::setup_base_s(sk_r.public_part(), info, seed).unwrap();
    auto recipient = x_chacha::setup_base_r(sent.enc, sk_r, info).unwrap();
    auto& sender = sent.context;
    using kdf = hpke::hkdf_sha256;
    using aead = hpke::chacha20_poly1305;
    const std::array<std::uint8_t, 4> plaintext{1, 2, 3, 4};
    std::array<std::uint8_t, 20> last{}, beyond{};
    std::array<std::uint8_t, 4> out{};

    access::set_sequence<kdf, aead>(sender, hpke::max_sequence);
    // the nonce there is the base nonce with its last eight bytes XOR ff..fe
    const auto base = access::state<kdf, aead>(sender).base_nonce.reveal();
    const auto nonce = access::nonce<kdf, aead>(sender);
    for (std::size_t i = 0; i < 12; ++i)
        EXPECT_EQ(nonce[i], base[i] ^ (i < 4 ? 0x00 : i == 11 ? 0xfe : 0xff)) << i;
    ASSERT_TRUE(sender.seal({}, plaintext, last).is_ok());
    EXPECT_EQ(sender.sequence(), std::numeric_limits<std::uint64_t>::max());
    beyond.fill(0x55);
    EXPECT_EQ(sender.seal({}, plaintext, beyond).unwrap_err(), errc::message_limit_reached);
    EXPECT_EQ(sender.seal({}, plaintext, beyond).unwrap_err(), errc::message_limit_reached);
    EXPECT_EQ(sender.sequence(), std::numeric_limits<std::uint64_t>::max());
    for (const auto b : beyond)
        EXPECT_EQ(b, 0x55);   // nothing was written
    // a wrong length is reported first: it would be wrong at any sequence number
    EXPECT_EQ(sender.seal({}, plaintext, std::span(beyond).first(19)).unwrap_err(), errc::invalid_length);

    access::set_sequence<kdf, aead>(recipient, hpke::max_sequence);
    ASSERT_TRUE(recipient.open({}, last, out).is_ok());
    EXPECT_EQ(out, plaintext);
    EXPECT_EQ(recipient.sequence(), std::numeric_limits<std::uint64_t>::max());
    out.fill(0x55);
    EXPECT_EQ(recipient.open({}, last, out).unwrap_err(), errc::message_limit_reached);
    EXPECT_EQ(recipient.sequence(), std::numeric_limits<std::uint64_t>::max());
    EXPECT_EQ(out[0], 0x55);

    // exporting has no limit
    EXPECT_TRUE(sender.export_secret<16>({}).is_ok());
    EXPECT_TRUE(recipient.export_secret<16>({}).is_ok());
}

TEST(CryptoHpke, ExportsAreBoundToTheirContextAndLength)
{
    const auto sk_r = x25519_kem::derive_key_pair(ikm_r).unwrap();
    auto sent = x_export::setup_base_s(sk_r.public_part(), info, seed).unwrap();
    auto recipient = x_export::setup_base_r(sent.enc, sk_r, info).unwrap();
    const auto context = bytes_of("TestContext");

    const auto a = sent.context.export_secret<32>(context).unwrap();
    EXPECT_TRUE(a == recipient.export_secret<32>(context).unwrap());
    EXPECT_TRUE(a == sent.context.export_secret<32>(context).unwrap());   // exporting changes nothing
    EXPECT_FALSE(a == sent.context.export_secret<32>(bytes_of("TestContexu")).unwrap());
    EXPECT_FALSE(a == sent.context.export_secret<32>({}).unwrap());
    // the length is bound in: 31 bytes are not the first 31 of 32
    const auto shorter = sent.context.export_secret<31>(context).unwrap();
    EXPECT_NE(to_hex(shorter.reveal()), to_hex(a.reveal().first(31)));
    // a context made with another info exports other secrets
    auto elsewhere = x_export::setup_base_r(sent.enc, sk_r, {}).unwrap();
    EXPECT_FALSE(a == elsewhere.export_secret<32>(context).unwrap());
    // an export-only context and a sealing one of the same keys are different suites
    auto sealing = x_chacha::setup_base_r(sent.enc, sk_r, info).unwrap();
    EXPECT_FALSE(a == sealing.export_secret<32>(context).unwrap());

    // lengths: none, the most, one more; the longest context, one more
    std::vector<std::uint8_t> out(255 * 32 + 1, 0xee);
    EXPECT_TRUE(sent.context.export_secret(context, {}).is_ok());
    ASSERT_TRUE(sent.context.export_secret(context, std::span(out).first(255 * 32)).is_ok());
    std::vector<std::uint8_t> same(255 * 32);
    ASSERT_TRUE(recipient.export_secret(context, same).is_ok());
    EXPECT_TRUE(std::equal(same.begin(), same.end(), out.begin()));
    out.assign(out.size(), 0xee);
    EXPECT_EQ(sent.context.export_secret(context, out).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(out.front(), 0xee);
    const std::vector<std::uint8_t> long_context(hpke::max_exporter_context + 1, 7);
    EXPECT_TRUE(sent.context.export_secret(std::span(long_context).first(hpke::max_exporter_context), std::span(out).first(8)).is_ok());
    EXPECT_EQ(sent.context.export_secret(long_context, std::span(out).first(8)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(sent.context.export_secret<8>(long_context).unwrap_err(), errc::invalid_length);

    // HKDF-SHA512 exports up to 255 * 64 bytes
    auto wide = hpke::suite<x25519_kem, hpke::hkdf_sha512, hpke::export_only>::setup_base_s(sk_r.public_part(), info, seed).unwrap();
    std::vector<std::uint8_t> most(255 * 64 + 1);
    EXPECT_TRUE(wide.context.export_secret(context, std::span(most).first(255 * 64)).is_ok());
    EXPECT_EQ(wide.context.export_secret(context, most).unwrap_err(), errc::invalid_length);
}

// info, a PSK and its id of any length: they are hashed in a stream, so nothing limits them
TEST(CryptoHpke, LongInfoPskAndIdAreTaken)
{
    const auto sk_r = x25519_kem::derive_key_pair(ikm_r).unwrap();
    std::vector<std::uint8_t> long_info(100'000), long_psk(5'000), long_id(70'000);
    for (std::size_t i = 0; i < long_info.size(); ++i)
        long_info[i] = static_cast<std::uint8_t>(i * 7 + 1);
    for (std::size_t i = 0; i < long_psk.size(); ++i)
        long_psk[i] = static_cast<std::uint8_t>(i * 11 + 3);
    for (std::size_t i = 0; i < long_id.size(); ++i)
        long_id[i] = static_cast<std::uint8_t>(i * 13 + 5);
    std::array<std::uint8_t, 16 + 4> ciphertext{};
    std::array<std::uint8_t, 4> out{};
    const std::array<std::uint8_t, 4> plaintext{9, 8, 7, 6};
    const auto enc = x_chacha::seal_psk(sk_r.public_part(), long_info, {}, plaintext, ciphertext, long_psk, long_id, seed).unwrap();
    ASSERT_TRUE(x_chacha::open_psk(enc, sk_r, long_info, {}, ciphertext, out, long_psk, long_id).is_ok());
    EXPECT_EQ(out, plaintext);
    long_info.back() ^= 1;
    EXPECT_EQ(x_chacha::open_psk(enc, sk_r, long_info, {}, ciphertext, out, long_psk, long_id).unwrap_err(), errc::authentication_failed);
    long_info.back() ^= 1;
    long_id.back() ^= 1;
    EXPECT_EQ(x_chacha::open_psk(enc, sk_r, long_info, {}, ciphertext, out, long_psk, long_id).unwrap_err(), errc::authentication_failed);
    long_id.back() ^= 1;
    long_psk.back() ^= 1;
    EXPECT_EQ(x_chacha::open_psk(enc, sk_r, long_info, {}, ciphertext, out, long_psk, long_id).unwrap_err(), errc::authentication_failed);
}

TEST(CryptoHpke, RandomSetupsRoundTripAndDiffer)
{
    snicholls::test_random_source random{9180};
    const auto sk_r = p256_kem::derive_key_pair(ikm_r).unwrap();
    const auto sk_s = p256_kem::derive_key_pair(ikm_s).unwrap();
    const auto pk_r = sk_r.public_part();
    const auto pk_s = sk_s.public_part();
    const auto aad = bytes_of(associated);
    std::vector<std::uint8_t> c1(message.size() + 16), c2(c1.size()), out(message.size());

    const auto e1 = p_aes256::seal_base(pk_r, info, aad, bytes_of(message), c1, random).unwrap();
    const auto e2 = p_aes256::seal_base(pk_r, info, aad, bytes_of(message), c2, random).unwrap();
    EXPECT_NE(e1, e2);
    EXPECT_NE(c1, c2);
    EXPECT_TRUE(p_aes256::open_base(e1, sk_r, info, aad, c1, out).is_ok());
    EXPECT_TRUE(p_aes256::open_base(e2, sk_r, info, aad, c2, out).is_ok());

    const auto e3 = p_aes256::seal_psk(pk_r, info, aad, bytes_of(message), c1, psk, psk_id, random).unwrap();
    EXPECT_TRUE(p_aes256::open_psk(e3, sk_r, info, aad, c1, out, psk, psk_id).is_ok());
    const auto e4 = p_aes256::seal_auth(pk_r, info, aad, bytes_of(message), c1, sk_s, random).unwrap();
    EXPECT_TRUE(p_aes256::open_auth(e4, sk_r, info, aad, c1, out, pk_s).is_ok());
    const auto e5 = p_aes256::seal_auth_psk(pk_r, info, aad, bytes_of(message), c1, psk, psk_id, sk_s, random).unwrap();
    EXPECT_TRUE(p_aes256::open_auth_psk(e5, sk_r, info, aad, c1, out, psk, psk_id, pk_s).is_ok());
    EXPECT_EQ(std::string(out.begin(), out.end()), message);

    // a setup from the source is the deterministic setup with the bytes the source gave
    snicholls::test_random_source again{77}, replay{77};
    std::array<std::byte, 32> drawn{};
    ASSERT_EQ(replay.fill(drawn.data(), drawn.size()), std::errc{});
    std::array<std::uint8_t, 32> drawn_seed{};
    for (std::size_t i = 0; i < 32; ++i)
        drawn_seed[i] = std::to_integer<std::uint8_t>(drawn[i]);
    auto from_source = p_aes256::setup_auth_s(pk_r, info, sk_s, again).unwrap();
    auto from_seed = p_aes256::setup_auth_s(pk_r, info, sk_s, drawn_seed).unwrap();
    EXPECT_EQ(from_source.enc, from_seed.enc);
    EXPECT_TRUE(from_source.context.export_secret<32>({}).unwrap() == from_seed.context.export_secret<32>({}).unwrap());
}

TEST(CryptoHpke, AFailingRandomSourceMakesNothing)
{
    failing_source random;
    const auto sk = x25519_kem::derive_key_pair(ikm_r).unwrap();
    const auto pk = sk.public_part();
    std::array<std::uint8_t, 16 + 3> ciphertext{};
    ciphertext.fill(0x55);
    const std::array<std::uint8_t, 3> plaintext{1, 2, 3};
    EXPECT_EQ(x_chacha::setup_base_s(pk, info, random).unwrap_err(), errc::random_failed);
    EXPECT_EQ(x_chacha::setup_psk_s(pk, info, psk, psk_id, random).unwrap_err(), errc::random_failed);
    EXPECT_EQ(x_chacha::setup_auth_s(pk, info, sk, random).unwrap_err(), errc::random_failed);
    EXPECT_EQ(x_chacha::setup_auth_psk_s(pk, info, psk, psk_id, sk, random).unwrap_err(), errc::random_failed);
    EXPECT_EQ(x_chacha::seal_base(pk, info, {}, plaintext, ciphertext, random).unwrap_err(), errc::random_failed);
    EXPECT_EQ(x_chacha::seal_psk(pk, info, {}, plaintext, ciphertext, psk, psk_id, random).unwrap_err(), errc::random_failed);
    EXPECT_EQ(x_chacha::seal_auth(pk, info, {}, plaintext, ciphertext, sk, random).unwrap_err(), errc::random_failed);
    EXPECT_EQ(x_chacha::seal_auth_psk(pk, info, {}, plaintext, ciphertext, psk, psk_id, sk, random).unwrap_err(), errc::random_failed);
    for (const auto b : ciphertext)
        EXPECT_EQ(b, 0x55);
}

// The suite's identifiers are in every derivation: the same keys under another KDF or AEAD give other secrets
TEST(CryptoHpke, TheSuiteIsBoundIntoEveryKey)
{
    const auto sk_r = x25519_kem::derive_key_pair(ikm_r).unwrap();
    const auto pk_r = sk_r.public_part();
    auto a = hpke::suite<x25519_kem, hpke::hkdf_sha256, hpke::aes256_gcm>::setup_base_s(pk_r, info, seed).unwrap();
    auto b = x_chacha::setup_base_s(pk_r, info, seed).unwrap();
    auto c = hpke::suite<x25519_kem, hpke::hkdf_sha512, hpke::chacha20_poly1305>::setup_base_s(pk_r, info, seed).unwrap();
    EXPECT_EQ(a.enc, b.enc);   // the KEM is the same
    EXPECT_EQ(b.enc, c.enc);
    EXPECT_FALSE(a.context.export_secret<32>({}).unwrap() == b.context.export_secret<32>({}).unwrap());
    EXPECT_FALSE(b.context.export_secret<32>({}).unwrap() == c.context.export_secret<32>({}).unwrap());
    const auto& key_a = access::state<hpke::hkdf_sha256, hpke::aes256_gcm>(a.context).key;
    const auto& key_b = access::state<hpke::hkdf_sha256, hpke::chacha20_poly1305>(b.context).key;
    EXPECT_FALSE(key_a == key_b);
}

// A KEM that models kem_like alone, with a 1,120-byte encapsulation and a 1,216-byte public key: Base and PSK work
TEST(CryptoHpke, AnyKemLikeFitsWhateverItsSizes)
{
    std::array<std::uint8_t, 64> wide_seed{};
    for (std::size_t i = 0; i < wide_seed.size(); ++i)
        wide_seed[i] = static_cast<std::uint8_t>(i * 5 + 2);
    const auto sk_r = wide_kem::derive_key_pair(ikm_r).unwrap();
    const auto pk_r = wide_kem::public_key_of(sk_r);
    const auto aad = bytes_of(associated);
    std::vector<std::uint8_t> ciphertext(message.size() + 16), out(message.size());
    snicholls::test_random_source random{1};

    const wide_suite::encapsulated_key enc = wide_suite::seal_base(pk_r, info, aad, bytes_of(message), ciphertext, wide_seed).unwrap();
    EXPECT_EQ(enc.size(), 1120u);
    ASSERT_TRUE(wide_suite::open_base(enc, sk_r, info, aad, ciphertext, out).is_ok());
    EXPECT_EQ(std::string(out.begin(), out.end()), message);
    const auto enc_psk = wide_suite::seal_psk(pk_r, info, aad, bytes_of(message), ciphertext, psk, psk_id, random).unwrap();
    ASSERT_TRUE(wide_suite::open_psk(enc_psk, sk_r, info, aad, ciphertext, out, psk, psk_id).is_ok());
    EXPECT_EQ(wide_suite::open_base(enc_psk, sk_r, info, aad, ciphertext, out).unwrap_err(), errc::authentication_failed);

    // the kem_id is in the key schedule: the same X25519 keys under DHKEM's identifier give another context
    auto wide_context = wide_suite::setup_base_s(pk_r, info, wide_seed).unwrap();
    const auto inner_sk = x25519_kem::derive_key_pair(ikm_r).unwrap();
    auto plain_context = x_chacha::setup_base_s(inner_sk.public_part(), info, std::span<const std::uint8_t, 64>(wide_seed).first<32>()).unwrap();
    EXPECT_FALSE(wide_context.context.export_secret<32>({}).unwrap() == plain_context.context.export_secret<32>({}).unwrap());
}
