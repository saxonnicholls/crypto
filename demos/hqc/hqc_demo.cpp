//
//  hqc_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// HQC-KEM (specification 5.1): a key pair, a secret encapsulated to it and decapsulated, a modified ciphertext
// giving another key and no error, the reference implementation's first HQC-3 known-answer test reproduced, and
// the byte forms read back and refused. The seed, message and salt of the known-answer test are published; the
// randomness otherwise is snicholls-core's test source, which is reproducible and never for a real key.
#include <snicholls/crypto/hqc/hqc.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <utility>
#include <vector>

int main()
{
    namespace hqc = snicholls::crypto::hqc;
    using snicholls::crypto::errc;
    using snicholls::crypto::secret_bytes;
    using snicholls::crypto::test::hex;
    using snicholls::crypto::test::to_hex;
    const auto sha256 = [](std::span<const std::uint8_t> data) { return to_hex(snicholls::crypto::detail::sha256::hash(data)); };
    snicholls::test_random_source random{2026};   // a real key takes the system's source, through the same concept
    bool ok = true;

    //! [hqc]
    // The holder makes a key pair (HQC-3 unless a parameter set is named) and publishes the encapsulation key
    auto made = hqc::generate_key_pair(random);                         // result<key_pair<hqc_3>, errc>
    if (!made.is_ok())
        return 1;
    const hqc::key_pair<>& keys = made.unwrap();
    // The sender encapsulates to it: a ciphertext to send, a 32-byte secret to keep
    auto sent = hqc::encapsulate(keys.ek, random);                      // result<encapsulation<hqc_3>, errc>
    if (!sent.is_ok())
        return 1;
    // The holder decapsulates the ciphertext to the same secret
    const secret_bytes<32> received = hqc::decapsulate(keys.dk, sent.unwrap().ciphertext);
    const bool agree = received == sent.unwrap().shared_secret;
    // A ciphertext that was changed on the way gives a key too, a different one: there is no error to see
    auto changed = sent.unwrap().ciphertext;
    changed.bytes[100] ^= 1;
    const bool rejected = !(hqc::decapsulate(keys.dk, changed) == sent.unwrap().shared_secret);
    //! [hqc]
    std::printf("HQC-3: encapsulation key %zu bytes, ciphertext %zu bytes, shared secret %zu bytes\n", keys.ek.bytes.size(),
                sent.unwrap().ciphertext.bytes.size(), received.reveal().size());
    std::printf("both sides agree: %s; a modified ciphertext gives another key: %s\n", agree ? "yes" : "no", rejected ? "yes" : "no");
    ok = ok && agree && rejected;

    // The reference implementation's first known-answer test for HQC-3 (release v5.1.0, PQCkemKAT_32.rsp, count 0):
    // its seed is the decapsulation key; its message and salt are what its test generator drew next
    const secret_bytes<32> seed(hex<32>("7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d"));
    const secret_bytes<24> m(hex<24>("8626ed79d451140800e03b59b956f8210e556067407d13dc"));
    const auto salt = hex<16>("147c03f7a5bebba406c8fae1874d7f13");
    const auto kat = hqc::generate_key_pair<hqc::hqc_3>(seed);
    const auto kat_sent = hqc::encapsulate(kat.ek, m, salt);
    const bool kat_ok = kat_sent.is_ok() && sha256(kat.ek.bytes) == "56d8770b54af7deb645c83f996580dbf5c0c82793b5a79003c61885468bdb62c" &&
                        sha256(kat_sent.unwrap().ciphertext.bytes) == "1358850b9b18e841139e918642725895e769b3fa365b63d11ea624a9dc34246f" &&
                        to_hex(kat_sent.unwrap().shared_secret.reveal()) == "8b7e784fd0a71aa2ad8ba0bb603787158206af84d0c68a5334cada2f930a411f" &&
                        hqc::decapsulate(kat.dk, kat_sent.unwrap().ciphertext) == kat_sent.unwrap().shared_secret;
    std::printf("known-answer test 0 of the reference release: %s (shared secret %s)\n", kat_ok ? "reproduced" : "WRONG",
                kat_sent.is_ok() ? to_hex(kat_sent.unwrap().shared_secret.reveal()).c_str() : "-");
    ok = ok && kat_ok;

    // The other parameter sets, and the keys' byte forms
    const auto small = hqc::generate_key_pair<hqc::hqc_1>(seed);
    const auto large = hqc::generate_key_pair<hqc::hqc_5>(seed);
    std::printf("%s: key %zu bytes, ciphertext %zu; %s: key %zu bytes, ciphertext %zu\n", std::string(hqc::hqc_1::name).c_str(),
                small.ek.bytes.size(), hqc::ciphertext<hqc::hqc_1>::size_bytes, std::string(hqc::hqc_5::name).c_str(), large.ek.bytes.size(),
                hqc::ciphertext<hqc::hqc_5>::size_bytes);
    const auto large_sent = hqc::encapsulate(large.ek, random);
    ok = ok && large_sent.is_ok() && hqc::decapsulate(large.dk, large_sent.unwrap().ciphertext) == large_sent.unwrap().shared_secret;

    const auto stored = hqc::decapsulation_key<hqc::hqc_1>::from_bytes(small.dk.seed().reveal());   // 32 bytes at rest
    const auto read = hqc::encapsulation_key<hqc::hqc_1>::from_bytes(small.ek.bytes);
    ok = ok && stored.is_ok() && read.is_ok() && read.unwrap() == small.ek && read.unwrap().is_canonical() &&
         hqc::encapsulation_key_of(stored.unwrap()) == small.ek && hqc::encapsulation_key_of(small.dk.clone()) == small.ek;

    std::vector<std::uint8_t> stray(small.ek.bytes.begin(), small.ek.bytes.end());
    stray.back() |= 0x80;   // a bit above the vector's last
    const auto refused_key = hqc::encapsulation_key<hqc::hqc_1>::from_bytes(stray);
    const auto short_key = hqc::encapsulation_key<hqc::hqc_1>::from_bytes(std::span<const std::uint8_t>(stray).first(100));
    const auto short_ciphertext = hqc::ciphertext<hqc::hqc_1>::from_bytes(std::span<const std::uint8_t>(stray));
    const auto whole_ciphertext = hqc::ciphertext<hqc::hqc_3>::from_bytes(sent.unwrap().ciphertext.bytes);
    const auto name = [](const auto& r) { return r.is_ok() ? std::string("accepted") : std::string(snicholls::crypto::to_string(r.unwrap_err())); };
    std::printf("a key with a stray bit: %s; a key of 100 bytes: %s; a ciphertext of the wrong length: %s\n", name(refused_key).c_str(),
                name(short_key).c_str(), name(short_ciphertext).c_str());
    ok = ok && !refused_key.is_ok() && refused_key.unwrap_err() == errc::invalid_public_key && !short_key.is_ok() &&
         short_key.unwrap_err() == errc::invalid_length && !short_ciphertext.is_ok() && short_ciphertext.unwrap_err() == errc::invalid_length &&
         whole_ciphertext.is_ok() && whole_ciphertext.unwrap() == sent.unwrap().ciphertext;
    return ok ? 0 : 1;
}
