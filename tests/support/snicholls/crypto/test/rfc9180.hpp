//
//  rfc9180.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  Test support: RFC 9180's test vectors as tests/fixtures/rfc9180_hpke.txt holds them
//  (scripts/generate_hpke_fixtures.py), read into one structure per suite and mode. Test-only; not installed, not
//  part of the library.
//

#ifndef snicholls_crypto_test_rfc9180_hpp
#define snicholls_crypto_test_rfc9180_hpp

#include <snicholls/crypto/test/fixtures.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace snicholls::crypto::test {

using byte_vector = std::vector<std::uint8_t>;

// One encryption of a vector: the message at a sequence number
struct rfc9180_seal {
    std::uint64_t sequence = 0;
    byte_vector aad, plaintext, nonce, ciphertext;
};

// One export of a vector
struct rfc9180_export {
    byte_vector context, value;
};

// One vector: a suite in a mode. Fields the mode or the AEAD has not are empty
struct rfc9180_vector {
    unsigned mode = 0, kem_id = 0, kdf_id = 0, aead_id = 0;
    byte_vector info, ikm_e, ikm_r, ikm_s, sk_e, sk_r, sk_s, pk_e, pk_r, pk_s, psk, psk_id, enc, shared_secret, key_schedule_context, secret,
        key, base_nonce, exporter_secret;
    std::vector<rfc9180_seal> seals;
    std::vector<rfc9180_export> exports;

    [[nodiscard]] bool has_psk() const noexcept { return mode == 1 || mode == 3; }
    [[nodiscard]] bool has_sender_key() const noexcept { return mode == 2 || mode == 3; }
    [[nodiscard]] std::string name() const
    {
        return "mode " + std::to_string(mode) + " kem " + std::to_string(kem_id) + " kdf " + std::to_string(kdf_id) + " aead " +
               std::to_string(aead_id);
    }
};

// Every vector of the fixture, in the file's order
inline std::vector<rfc9180_vector> rfc9180_vectors()
{
    std::vector<rfc9180_vector> out;
    for (const auto& row : read_fixture("rfc9180_hpke.txt")) {
        if (row.at(0) == "suite") {
            if (row.size() != 24)
                throw std::runtime_error("rfc9180_hpke.txt: a suite row without 24 fields");
            rfc9180_vector v;
            v.mode = static_cast<unsigned>(std::stoul(row[1]));
            v.kem_id = static_cast<unsigned>(std::stoul(row[2], nullptr, 16));
            v.kdf_id = static_cast<unsigned>(std::stoul(row[3], nullptr, 16));
            v.aead_id = static_cast<unsigned>(std::stoul(row[4], nullptr, 16));
            byte_vector* const fields[] = {&v.info,   &v.ikm_e,         &v.ikm_r,                &v.ikm_s,  &v.sk_e, &v.sk_r,       &v.sk_s,
                                           &v.pk_e,   &v.pk_r,          &v.pk_s,                 &v.psk,    &v.psk_id, &v.enc,      &v.shared_secret,
                                           &v.key_schedule_context, &v.secret, &v.key, &v.base_nonce, &v.exporter_secret};
            for (std::size_t i = 0; i < 19; ++i)
                *fields[i] = hex_bytes(row[5 + i]);
            out.push_back(std::move(v));
        } else if (row.at(0) == "seal" && row.size() == 6 && !out.empty()) {
            out.back().seals.push_back({std::stoull(row[1]), hex_bytes(row[2]), hex_bytes(row[3]), hex_bytes(row[4]), hex_bytes(row[5])});
        } else if (row.at(0) == "export" && row.size() == 4 && !out.empty()) {
            rfc9180_export e{hex_bytes(row[1]), hex_bytes(row[3])};
            if (e.value.size() != std::stoul(row[2]))
                throw std::runtime_error("rfc9180_hpke.txt: an export whose length is not its value's");
            out.back().exports.push_back(std::move(e));
        } else {
            throw std::runtime_error("rfc9180_hpke.txt: a row that is not a suite, a seal or an export");
        }
    }
    return out;
}

// A byte view of a vector, for the library's spans
inline std::span<const std::uint8_t> bytes(const byte_vector& v) noexcept { return {v.data(), v.size()}; }

// Exactly N bytes of a vector, for the library's fixed-size spans; a wrong length throws
template <std::size_t N>
std::span<const std::uint8_t, N> exactly(const byte_vector& v)
{
    if (v.size() != N)
        throw std::runtime_error("rfc9180: a field of the wrong length");
    return std::span<const std::uint8_t, N>(v.data(), N);
}

} // namespace snicholls::crypto::test

#endif /* snicholls_crypto_test_rfc9180_hpp */
