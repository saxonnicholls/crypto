//
//  hpke_oracles_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  HPKE against another implementation (@hpke/core with its X25519, ChaCha20-Poly1305 and X-Wing packages),
//  tests/fixtures/oracles/hpke.txt: for each row's keys, seed, mode and suite the same recipient key, the same enc,
//  the same ciphertexts in order and the same export, byte for byte, and the recipient here opens what the sender
//  there sealed. The X-Wing suites have no published vectors: this fixture is their check.
//
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/hpke/hpke.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <snicholls/crypto/test/oracles.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace hpke = snicholls::crypto::hpke;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::oracle_rows;
using snicholls::crypto::test::to_hex;

namespace {

std::string sha(std::span<const std::uint8_t> bytes) { return to_hex(snicholls::crypto::detail::sha256::hash(bytes)); }

// A column of values with commas between them; "." is an empty value
std::vector<std::vector<std::uint8_t>> list_of(const std::string& column)
{
    std::vector<std::vector<std::uint8_t>> out;
    if (column.empty())
        return out;
    for (std::size_t at = 0; at <= column.size();) {
        const std::size_t comma = std::min(column.find(',', at), column.size());
        const std::string item = column.substr(at, comma - at);
        out.push_back(item == "." ? std::vector<std::uint8_t>{} : hex_bytes(item));
        at = comma + 1;
    }
    return out;
}

// One row, when it is of this suite: false for another
template <class Kem, class Kdf, class Aead>
bool replay(const std::vector<std::string>& f, std::string_view kem, std::string_view kdf, std::string_view aead)
{
    if (f[0] != kem || f[1] != kdf || f[2] != aead)
        return false;
    using suite = hpke::suite<Kem, Kdf, Aead>;
    const std::string& mode = f[3];
    const auto ikm_r = hex_bytes(f[4]), ikm_s = hex_bytes(f[5]), info = hex_bytes(f[6]), psk = hex_bytes(f[7]), psk_id = hex_bytes(f[8]),
               seed_bytes = hex_bytes(f[9]), aad = hex_bytes(f[10]), exporter_context = hex_bytes(f[12]);
    const auto plaintexts = list_of(f[11]), ciphertexts = list_of(f[15]);
    EXPECT_EQ(seed_bytes.size(), std::size_t{Kem::n_seed});
    EXPECT_EQ(plaintexts.size(), ciphertexts.size());
    if (seed_bytes.size() != Kem::n_seed || plaintexts.size() != ciphertexts.size())
        return true;
    const typename suite::seed_view seed(seed_bytes.data(), Kem::n_seed);
    const auto sk_r = Kem::derive_key_pair(ikm_r).unwrap();
    const auto pk_r = Kem::public_key_of(sk_r);
    EXPECT_EQ(sha(Kem::serialize_public_key(pk_r)), f[13]);

    const auto exchange = [&](auto sent, auto received) {
        EXPECT_TRUE(sent.is_ok() && received.is_ok()) << mode;
        if (!sent.is_ok() || !received.is_ok())
            return;
        EXPECT_EQ(sha(sent->enc), f[14]) << mode;
        if constexpr (requires { sent->context.seal(aad, aad, std::span<std::uint8_t>()); }) {
            for (std::size_t i = 0; i < plaintexts.size(); ++i) {
                std::vector<std::uint8_t> sealed(plaintexts[i].size() + Aead::n_t), opened(plaintexts[i].size());
                EXPECT_TRUE(sent->context.seal(aad, plaintexts[i], sealed).is_ok());
                EXPECT_EQ(sealed, ciphertexts[i]) << mode << " message " << i;
                EXPECT_TRUE(received->open(aad, ciphertexts[i], opened).is_ok()) << mode << " message " << i;   // the oracle's bytes
                EXPECT_EQ(opened, plaintexts[i]);
            }
        } else {
            EXPECT_TRUE(plaintexts.empty());
        }
        EXPECT_EQ(to_hex(sent->context.template export_secret<48>(exporter_context).unwrap().reveal()), f[16]) << mode;
        EXPECT_EQ(to_hex(received->template export_secret<48>(exporter_context).unwrap().reveal()), f[16]) << mode;
    };
    // The recipient is set up from enc as this library's sender made it: the same bytes as the oracle's, or the
    // comparison of enc above has already failed
    if (mode == "base") {
        auto sent = suite::setup_base_s(pk_r, info, seed);
        const typename suite::encapsulated_key enc = sent.is_ok() ? sent->enc : typename suite::encapsulated_key{};
        exchange(std::move(sent), suite::setup_base_r(enc, sk_r, info));
        return true;
    }
    if (mode == "psk") {
        auto sent = suite::setup_psk_s(pk_r, info, psk, psk_id, seed);
        const typename suite::encapsulated_key enc = sent.is_ok() ? sent->enc : typename suite::encapsulated_key{};
        exchange(std::move(sent), suite::setup_psk_r(enc, sk_r, info, psk, psk_id));
        return true;
    }
    if constexpr (hpke::authenticated_kem_like<Kem>) {
        const auto sk_s = Kem::derive_key_pair(ikm_s).unwrap();
        const auto pk_s = Kem::public_key_of(sk_s);
        if (mode == "auth") {
            auto sent = suite::setup_auth_s(pk_r, info, sk_s, seed);
            const typename suite::encapsulated_key enc = sent.is_ok() ? sent->enc : typename suite::encapsulated_key{};
            exchange(std::move(sent), suite::setup_auth_r(enc, sk_r, info, pk_s));
            return true;
        }
        if (mode == "auth_psk") {
            auto sent = suite::setup_auth_psk_s(pk_r, info, psk, psk_id, sk_s, seed);
            const typename suite::encapsulated_key enc = sent.is_ok() ? sent->enc : typename suite::encapsulated_key{};
            exchange(std::move(sent), suite::setup_auth_psk_r(enc, sk_r, info, psk, psk_id, pk_s));
            return true;
        }
    }
    ADD_FAILURE() << "mode " << mode << " for " << kem;
    return true;
}

template <class Kem>
bool replay_kem(const std::vector<std::string>& f, std::string_view kem)
{
    return replay<Kem, hpke::hkdf_sha256, hpke::aes128_gcm>(f, kem, "sha256", "aes128") ||
           replay<Kem, hpke::hkdf_sha256, hpke::aes256_gcm>(f, kem, "sha256", "aes256") ||
           replay<Kem, hpke::hkdf_sha256, hpke::chacha20_poly1305>(f, kem, "sha256", "chacha") ||
           replay<Kem, hpke::hkdf_sha256, hpke::export_only>(f, kem, "sha256", "export") ||
           replay<Kem, hpke::hkdf_sha512, hpke::aes128_gcm>(f, kem, "sha512", "aes128") ||
           replay<Kem, hpke::hkdf_sha512, hpke::aes256_gcm>(f, kem, "sha512", "aes256") ||
           replay<Kem, hpke::hkdf_sha512, hpke::chacha20_poly1305>(f, kem, "sha512", "chacha") ||
           replay<Kem, hpke::hkdf_sha512, hpke::export_only>(f, kem, "sha512", "export");
}

} // namespace

TEST(CryptoHpkeOracles, TheSameKeysAndSeedsGiveTheExchangesOfAnotherImplementation)
{
    int rows = 0, replayed = 0, hybrid = 0;
    for (const auto& f : oracle_rows("hpke.txt")) {
        ASSERT_EQ(f.size(), 17u);
        replayed += replay_kem<hpke::dhkem_x25519_hkdf_sha256>(f, "x25519") || replay_kem<hpke::dhkem_p256_hkdf_sha256>(f, "p256") ||
                            replay_kem<hpke::xwing_kem>(f, "xwing")
                        ? 1
                        : 0;
        hybrid += f[0] == "xwing" ? 1 : 0;
        ++rows;
    }
    EXPECT_EQ(rows, 160);      // 8 suites of each KEM, two exchanges in each mode: 4 modes on the DHKEMs, 2 on X-Wing
    EXPECT_EQ(replayed, rows);
    EXPECT_EQ(hybrid, 32);
}
