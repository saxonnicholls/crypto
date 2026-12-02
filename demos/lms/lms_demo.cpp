//
//  lms_demo.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// LMS and HSS verification: the first test case of RFC 9858 (an HSS key of one level, SHA-256/192), verified as HSS
// and as the LMS signature inside it; a changed message and a truncated signature refused; the parameter sets of
// a typecode.
#include <snicholls/crypto/lms/lms.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <cstdio>
#include <span>
#include <string>

namespace {

using snicholls::crypto::test::hex;

// RFC 9858, Appendix A.1: an HSS key of one level, LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W8, its message
// ("Test message for SHA-256/192\n") and its signature by leaf 5
constexpr auto rfc9858_key = hex<52>("000000010000000a00000008202122232425262728292a2b2c2d2e2f2c571450aed99cfb4f4ac285da14882796618314"
                                    "508b12d2");
constexpr auto rfc9858_message = hex<28>("54657374206d65737361676520666f72205348413235362d3139320a");
constexpr auto rfc9858_signature = hex<784>(
    "0000000000000005000000080b5040a18c1b5cabcbc85b047402ec6294a30dd8da8fc3dae13b9f0875f09361dc77fcc4"
    "481ea463c073716249719193614b835b4694c059f12d3aedd34f3db93f3580fb88743b8b3d0648c0537b7a50e433d7ea"
    "9d6672fffc5f42770feab4f98eb3f3b23fd2061e4d0b38f832860ae76673ad1a1a52a9005dcf1bfb56fe16ff72362761"
    "2f9a48f790f3c47a67f870b81e919d99919c8db48168838cece0abfb683da48b9209868be8ec10c63d8bf80d36498dfc"
    "205dc45d0dd870572d6d8f1d90177cf5137b8bbf7bcb67a46f86f26cfa5a44cbcaa4e18da099a98b0b3f96d5ac8ac375"
    "d8da2a7c248004ba11d7ac775b9218359cddab4cf8ccc6d54cb7e1b35a36ddc9265c087063d2fc6742a7177876476a32"
    "4b03295bfed99f2eaf1f38970583c1b2b616aad0f31cd7a4b1bb0a51e477e94a01bbb4d6f8866e2528a159df3d6ce244"
    "d2b6518d1f0212285a3c2d4a927054a1e1620b5b02aab0c8c10ed48ae518ea73cba81fcfff88bff461dac51e7ab4ca75"
    "f47a6259d24820b9995792d139f61ae2a8186ae4e3c9bfe0af2cc717f424f41aa67f03faedb0665115f2067a46843a4c"
    "bbd297d5e83bc1aafc18d1d03b3d894e8595a6526073f02ab0f08b99fd9eb208b59ff6317e5545e6f9ad5f9c183abd04"
    "3d5acd6eb2dd4da3f02dbc3167b468720a4b8b92ddfe7960998bb7a0ecf2a26a37598299413f7b2aecd39a30cec527b4"
    "d9710c4473639022451f50d01c0457125da0fa4429c07dad859c846cbbd93ab5b91b01bc770b089cfede6f651e86dd7c"
    "15989c8b5321dea9ca608c71fd862323072b827cee7a7e28e4e2b999647233c3456944bb7aef9187c96b3f5b79fb98bc"
    "76c3574dd06f0e95685e5b3aef3a54c4155fe3ad817749629c30adbe897c4f4454c86c490000000ae9ca10eaa811b22a"
    "e07fb195e3590a334ea64209942fbae338d19f152182c807d3c40b189d3fcbea942f44682439b191332d33ae0b761a2a"
    "8f984b56b2ac2fd4ab08223a69ed1f7719c7aa7e9eee96504b0e60c6bb5c942d695f0493eb25f80a5871cffd131d0e04"
    "ffe5065bc7875e82d34b40b69dd9f3c1");

} // namespace

int main()
{
    using snicholls::crypto::errc;
    //! [lms]
    namespace lms = snicholls::crypto::lms;
    // The public key a device is built with: the number of levels and the top LMS key
    const auto key = lms::hss_public_key::parse(rfc9858_key);   // result<hss_public_key, errc>
    if (!key.is_ok())
        return 1;
    // A release and its signature, as they arrive
    const auto verified = lms::verify(key.unwrap(), rfc9858_message, rfc9858_signature);   // result<void, errc>

    auto other_message = rfc9858_message;
    other_message[0] ^= 1;
    const auto changed = lms::verify(key.unwrap(), other_message, rfc9858_signature);   // errc::invalid_signature
    const auto truncated = lms::verify(key.unwrap(), rfc9858_message, std::span<const std::uint8_t>(rfc9858_signature).first(783));

    // The LMS key and signature inside: an HSS signature of one level is Nspk = 0 and one LMS signature
    const lms::public_key& top = key.unwrap().key();
    const auto as_lms = lms::verify(top, rfc9858_message, std::span<const std::uint8_t>(rfc9858_signature).subspan(4));
    const auto same_key = lms::public_key::parse(std::span<const std::uint8_t>(rfc9858_key).subspan(4));

    // What the typecodes say
    const lms::lms_parameters& tree = top.lms();        // LMS_SHA256_M24_H5: m = 24, h = 5
    const lms::lmots_parameters& ots = top.lmots();     // LMOTS_SHA256_N24_W8: n = 24, w = 8, p = 26, ls = 0
    const auto unknown = lms::lms_parameters_of(0x19);  // errc::invalid_public_key
    const auto w1 = lms::lmots_parameters_of(0x01);     // LMOTS_SHA256_N32_W1: p = 265
    //! [lms]

    std::printf("HSS key: %u level, LMS typecode 0x%02x (m = %zu, h = %u), LM-OTS typecode 0x%02x (n = %zu, w = %u, p = %u, ls = %u)\n",
                static_cast<unsigned>(key.unwrap().levels()), static_cast<unsigned>(tree.typecode), tree.m, tree.h,
                static_cast<unsigned>(ots.typecode), ots.n, ots.w, ots.p, ots.ls);
    std::printf("signature of %zu bytes (an LMS signature is %zu): %s\n", rfc9858_signature.size(), top.signature_size(),
                verified.is_ok() ? "verified" : "REFUSED");
    std::printf("changed message: %s; truncated signature: %s; as LMS: %s\n",
                changed.is_ok() ? "accepted" : std::string(snicholls::crypto::to_string(changed.unwrap_err())).c_str(),
                truncated.is_ok() ? "accepted" : std::string(snicholls::crypto::to_string(truncated.unwrap_err())).c_str(),
                as_lms.is_ok() ? "verified" : "REFUSED");

    const bool parameters = tree.typecode == 0x0a && tree.m == 24 && tree.h == 5 && tree.hash == lms::hash_function::sha256_192 &&
                            ots.typecode == 0x08 && ots.n == 24 && ots.w == 8 && ots.p == 26 && ots.ls == 0 && top.hash() == tree.hash &&
                            !unknown.is_ok() && unknown.unwrap_err() == errc::invalid_public_key && w1.is_ok() && w1.unwrap().p == 265 &&
                            lms::signature_size(tree, ots) == 780 && top.signature_size() == 780 && top.size() == 48 &&
                            top.identifier()[0] == 0x20 && top.root().size() == 24 && key.unwrap().levels() == 1;
    return verified.is_ok() && !changed.is_ok() && changed.unwrap_err() == errc::invalid_signature && !truncated.is_ok() && as_lms.is_ok() &&
                   same_key.is_ok() && same_key.unwrap() == top && parameters
               ? 0
               : 1;
}
