//
//  fn_dsa_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// FN-DSA (Falcon 1.2) verification: the first known-answer test of the round-3 submission for Falcon-512 is opened
// as the NIST API's signed message, then its signature is verified in the specification's padded, unpadded and
// fixed-width encodings; a changed message, a changed signature and malformed inputs are refused. The key and the
// signature are the submission's published test values. There is no signing here: see the header.
#include <snicholls/crypto/fndsa/fn_dsa.hpp>

#include <snicholls/crypto/test/falcon_kat.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <vector>

int main()
{
    namespace fndsa = snicholls::crypto::fndsa;
    using snicholls::crypto::errc;
    using snicholls::crypto::test::to_hex;
    using P = fndsa::fn_dsa_512;
    const std::span<const std::uint8_t> key_bytes(snicholls::crypto::test::falcon512_kat0_public_key);
    const std::span<const std::uint8_t> signed_message(snicholls::crypto::test::falcon512_kat0_signed_message);
    const auto name = [](const auto& r) { return r.is_ok() ? std::string("accepted") : std::string(snicholls::crypto::to_string(r.unwrap_err())); };
    bool ok = true;

    // The NIST API's package: signature length, nonce, message, signature
    const auto key_read = fndsa::public_key<P>::from_bytes(key_bytes);
    if (!key_read.is_ok())
        return 1;
    const auto opened = fndsa::open(key_read.unwrap(), signed_message);
    ok = ok && opened.is_ok() && to_hex(opened.unwrap()) == to_hex(snicholls::crypto::test::falcon512_kat0_message);
    std::printf("%s signed message of %zu bytes: %s, message of %zu bytes\n", std::string(P::name).c_str(), signed_message.size(),
                name(opened).c_str(), opened.is_ok() ? opened.unwrap().size() : 0);

    // Its parts, framed as the specification's signature: header 0x39, the nonce, the compressed s2, zeros to 666 bytes
    const std::size_t signature_length = (static_cast<std::size_t>(signed_message[0]) << 8) | signed_message[1];
    const auto nonce = signed_message.subspan(2, fndsa::nonce_bytes);
    const auto body = signed_message.last(signature_length - 1);
    std::vector<std::uint8_t> signature{0x39};
    signature.insert(signature.end(), nonce.begin(), nonce.end());
    signature.insert(signature.end(), body.begin(), body.end());
    const std::vector<std::uint8_t> unpadded = signature;
    signature.resize(P::signature_bytes, 0);
    const std::vector<std::uint8_t> message(opened.unwrap().begin(), opened.unwrap().end());

    //! [fn_dsa]
    // A verifier holds the signer's public key (897 bytes for Falcon-512), a message and a 666-byte signature
    const auto key = fndsa::public_key<fndsa::fn_dsa_512>::from_bytes(key_bytes);   // result<public_key, errc>
    if (!key.is_ok())
        return 1;
    const auto verdict = fndsa::verify(key.unwrap(), message, signature);           // result<void, errc>; padded encoding
    // Any other message, or any other signature, is refused with errc::invalid_signature
    std::vector<std::uint8_t> other = message;
    other[0] ^= 1;
    const auto refused = fndsa::verify(key.unwrap(), other, signature);
    //! [fn_dsa]
    std::printf("padded signature of %zu bytes: %s; for another message: %s\n", signature.size(), name(verdict).c_str(), name(refused).c_str());
    ok = ok && verdict.is_ok() && !refused.is_ok() && refused.unwrap_err() == errc::invalid_signature;

    // The other encodings, each under its own name only
    const auto as_compressed = fndsa::verify(key.unwrap(), message, unpadded, fndsa::signature_encoding::compressed);
    const auto padded_as_compressed = fndsa::verify(key.unwrap(), message, signature, fndsa::signature_encoding::compressed);
    const auto s2 = fndsa::decode_compressed<P>(body, false);
    std::vector<std::uint8_t> fixed{0x59};
    fixed.insert(fixed.end(), nonce.begin(), nonce.end());
    for (std::size_t i = 0; s2.is_ok() && i < P::n; i += 2) {   // 12 bits a coefficient, two in three bytes
        const std::uint32_t a = static_cast<std::uint32_t>(s2.unwrap()[i]) & 0xfff, b = static_cast<std::uint32_t>(s2.unwrap()[i + 1]) & 0xfff;
        fixed.push_back(static_cast<std::uint8_t>(a >> 4));
        fixed.push_back(static_cast<std::uint8_t>((a << 4) | (b >> 8)));
        fixed.push_back(static_cast<std::uint8_t>(b));
    }
    const auto as_fixed = fndsa::verify(key.unwrap(), message, fixed, fndsa::signature_encoding::fixed_width);
    const auto read_back = fndsa::decode_fixed_width<P>(std::span<const std::uint8_t>(fixed).subspan(1 + fndsa::nonce_bytes));
    std::printf("unpadded (%zu bytes): %s; the padded bytes as unpadded: %s; fixed width (%zu bytes): %s\n", unpadded.size(),
                name(as_compressed).c_str(), name(padded_as_compressed).c_str(), fixed.size(), name(as_fixed).c_str());
    ok = ok && as_compressed.is_ok() && !padded_as_compressed.is_ok() && s2.is_ok() && as_fixed.is_ok() && read_back.is_ok() &&
         read_back.unwrap() == s2.unwrap();

    // The steps on their own: the point the message hashes to, and the norm check
    const auto point = fndsa::hash_to_point<P>(nonce.first<fndsa::nonce_bytes>(), message);
    const auto by_steps = fndsa::verify_point<P>(key.unwrap(), point, s2.unwrap());
    ok = ok && by_steps.is_ok() && key.unwrap().to_bytes() == snicholls::crypto::test::falcon512_kat0_public_key &&
         key.unwrap().h()[0] < fndsa::modulus && key.unwrap().h_transformed().size() == P::n && key.unwrap() == key_read.unwrap();

    // Strictness: a key with a coefficient of q or more, a key of the wrong length, a signature of the wrong length
    std::vector<std::uint8_t> bad_key(key_bytes.begin(), key_bytes.end());
    bad_key[1] = 0xff;   // the first coefficient's top bits: 16380 or more
    const auto key_refused = fndsa::public_key<P>::from_bytes(bad_key);
    const auto key_short = fndsa::public_key<P>::from_bytes(key_bytes.first(896));
    const auto signature_short = fndsa::verify(key.unwrap(), message, std::span<const std::uint8_t>(signature).first(665));
    const auto wrong_degree = fndsa::public_key<fndsa::fn_dsa_1024>::from_bytes(key_bytes);
    std::printf("a coefficient above q: %s; a key of 896 bytes: %s; a signature of 665 bytes: %s; as a %s key: %s\n", name(key_refused).c_str(),
                name(key_short).c_str(), name(signature_short).c_str(), std::string(fndsa::fn_dsa_1024::name).c_str(), name(wrong_degree).c_str());
    ok = ok && !key_refused.is_ok() && key_refused.unwrap_err() == errc::invalid_public_key && !key_short.is_ok() &&
         key_short.unwrap_err() == errc::invalid_length && !signature_short.is_ok() && signature_short.unwrap_err() == errc::invalid_length &&
         !wrong_degree.is_ok();
    return ok ? 0 : 1;
}
