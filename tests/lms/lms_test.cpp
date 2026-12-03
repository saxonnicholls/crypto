//
//  lms_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// LMS and HSS verification against RFC 8554's Appendix F, RFC 9858's Appendix A and NIST's ACVP LMS sigVer vectors
// (tests/fixtures/lms/), then the edges: every typecode, every byte of a key and of a signature modified, lengths,
// level counts, parameter sets that do not belong together, and HSS levels on different hash functions (NIST
// SP 800-208, section 4), with keys and signatures made by a signer that is here for the tests only.
#include <snicholls/crypto/lms/lms.hpp>
#include <snicholls/crypto/test/fixtures.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <vector>

namespace lms = snicholls::crypto::lms;
using snicholls::crypto::errc;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::read_fixture;

namespace {

// ACVP LMS-sigVer-1.0, tcId 5: LMS_SHA256_M24_H10 with LMOTS_SHA256_N24_W2, an LMS public key, a message and its
// signature. W2 keeps the chains short: a few hundred hash calls, which a compiler can do
constexpr auto acvp_5_key = hex<48>("0000000b0000000693ad5acb4032da93e638057274a2594ec371e461e01798ed7ca9af32cae7dab1196f17bfbaa36e90");
constexpr auto acvp_5_message = hex<128>(
    "949188574dcc249a3258355fb54a73861807a4f04c9c7dc483a764bfdcb13c13982c339f5b69d88a89eda154240640e6"
    "18233c8d7d3d21c731e4c12656ad87d3ad5a66f5308caa5595222d6d64afa844cdbb6d6485ea6efe22642b06be6dacb7"
    "5a0603cd4b0ea18587c177ec3b442c5dea7f940264e2d9b027b104d21132160c");
constexpr auto acvp_5_signature = hex<2700>(
    "0000000e000000068ae786326f50651c56017f9dfe2a3b3d065f74be6e3b8a45f0a5987392e8a21413800fe93ac3a048"
    "07360279e198ac0d2e5c0603c4e6ff08f8a13968250a91e524fd2ffe331c777b3575c7f7a06a33825699c4760a11c38c"
    "fd5733ba92e6727e69cfce0918f96b8f497fcc13991dd48c337885a05870fd825869a09950c2827920e3f2ed88abe38c"
    "36d3b34932479252543df106f846470a4e99c84a164d15759602c4fa0e5f929ebebcbdd6193378dbcdc2f8812073605a"
    "e50923004c297c12200d82e526db8af1c6fdb1b9b6f01dc7c7e07843a1b56093f142a6a491afe274945c4f3d7ae0c011"
    "25b49906b2844fed82a382a87a835a36928a5799e0467726a7077fa44af7c2d8094affc08cc38b0022b2064cc0677a30"
    "4fef8fb8be82fa1476fe5a64721468708a0d9cfa7b8ff631c1275414b7d9915db057c6284bdb9602f663257059fd8aeb"
    "cde70d4dee6e90cbaf045cdbc946ccc0639c1f4d6a4d9efce13dc1868d0059c45d735c5efb636d861e9d59579f91eba0"
    "c6373452ac3e44e4b7675a24eee18b926d318107493b9339683864806e197122084f6bc9d207e119955bd2d8d27b100d"
    "dbead78e9a9b31f161bc1af9f4c0a22d17017e46e37ded41910895229091cddc02bcaecf914695595609f1f556f333a1"
    "f0d3b53badeb080f55b621816f674e4d11000fd84a4f9f8d6e846755902b1f724b44a6dc00aef583007ecfcbac911354"
    "9bcbb3c54a7e4095c9d8cf1e8c150087914f97a0be91f418b647c049b620614e100c7dfcf98bb94530317a40a60e7844"
    "3eca7ed1866d799274e910e05dfe5f6587ac08bf46b1fc8dc55d030d62fb039c0a1a73750ae0072175167f33058acfa2"
    "397ff753e24814d7e488dda73e33dd488fcf6abce8093d5a33747e154761da8bf1da0f4f9a4157921b20d10c2b2767eb"
    "093350eef1d0262f4c5a0f1242b2f59d6d0c1b33b8934f20b3c02658408c923ff2fb60e7af2243bc52da38fa9102b570"
    "8832b418c7129dd23b68eb4b010eb5c1a41d962a91ace0a110b4fdff8a0802a0839ff16b95987e5a90e0b3e6584ffb4e"
    "66ec5bb41639503ed52893fd3d45e156a7fd4bda0e4eb0abd6d130d4e90d4d0cd67f402244bd3b894f9541f677ea6213"
    "9ff5e25570ebbd315177a3e0fa76f235ff066c5d5f8135b0fd6959e0899b87613c61e459ab7ded7ca82ed167ec2c2a0a"
    "037aa9e0d61e8c24e924101449a334b780ecce37b346b70bcd71f4ec052ff33d0f422568532861dc6bb83fd8ba580409"
    "111ce6d115a136963cc45af96bcf2e9ef50692612a5d792d80eddd8a4126b24b8af0c1dcc8a7bc0c5cc45b905c6c3a6c"
    "0b79f4271b16dc02919b2f1042462dc4e5799d9ee03c319af243c73a9bef331e4d595877a99c13d7cccff4f0a89a7ecb"
    "7f40e055944e27bf4c4353f0f753ac8474dd8a6c3239e6af19876119f628056bb531b9f3985c2171dd3746febfe19ff4"
    "c92d0fa4f308cdb9b4594233153ef1da1edf5579d9a79fb41579b17856cd1c377f9ffc3e51af2aea8c62563e803dfef9"
    "3f886f0c901c1f7a39f11f3aac4ac557bf85d0adac61b7757417b1017d59918ac2800dd112f766ba3c49a08bbd09ee51"
    "b3cbceb8db6b0b46bf1fbc5e707e94dd3e18abf6b6de55219643c70d8c5e27bb046c0810de136775021120f768ea3f84"
    "a6dcbb9bbae2d7813fae225c08125054629bf96b1eee78e2c2180850f58920df5aa36966826bad029eccbd9c35ef3416"
    "786071533d2b533c48fcd253ee436124329c3ddeccd0824df356899549ae57032a4f10e556301c0ed629be7f07cd4be0"
    "9f1cebe105fe9dde82be5c5aef72b8c48e788bee12a322eb76fea397742cb4de8f1b0404ceefc587acc6078823bf1bf6"
    "8d37118914723180ee39aa58be90879f364db8be52a6c84a05b35dbe8edd93b5629518fc64ef37b403cf41e266b466b0"
    "f858a22689146251cbaf109892e9fe56c02aef87eeed09c6d161ca6a95e8506a1ae72657a884d5f1e78d9f1943b00a07"
    "992caa69e5193db3a81808e04d2918d7306c72101c9931730d76e2921b2435f6d2558546d304b07b75ac1e9158126a7b"
    "4697fb21c1abd9de00efd5a70baf1df36abf086fd08b49052fe81f49b5da37ba3b2f42c5ade06a3e8896923fa5411df6"
    "35a0d9cf77d10bbeea7bcf1dbc46f10f29cecf976566d182202b8555e0f9bfa1f9a226e12788695596566935870731d7"
    "8c3436c7efdddbce29a29255a8cb01ed23397d353b7c26b8411de19234bf976c5af9a6e44154095a9c961991f36e2c45"
    "6527c18cbfff4ba61a4d5eb392c2bf7db5e76524e39907f59e4025d8bda6f1cd383359cd17b121e68cd7c22c076c8890"
    "1e06f2d13a2c951c9c33bee447db3c671fd99ac35c88b3e3578398f9a0227d001452470746f1dcf99b9222356c148189"
    "d301988bed1bd4fed2cc17874740267a370243739193adc31022ff9941a4315915d28c27ac9dbefa649698272e54dae0"
    "8d4f50d5f1d56a0d4eea8555c6b923c2e2b7a6eef41448868b21a18fb94df0e598351aa173678786cb5a8a98e1810695"
    "76c733f4cc2d23faca0240464a894e5dfdaf929f3dcdbcbf17d6c3808be8036022399d91a840c1da6872893fc6c3321f"
    "0b4a609a692f0808bfcbc7b554ae4762cdbbf80d8a8496b2102ed79e87ffcad5f3f368f691f0f6c075fd157c97c46c1c"
    "6bef4651c3f3774bd5b8b45a2419310db6e5c68ec1f6bbc48ebaa93fd6472096e92b096ae1bfb6152b251f744d8862f9"
    "c3190fd9fb942a69984882ba0b997432d4636f373435c6cd98048ed74ceb34ed19faaee4837a31c0c2a08062a8cf2839"
    "f0624d47e232a4c95faff1d398f48f12877a7ae74b56c13292706c0ecf6df63e66a2440ec56bf369d695e07a518f840b"
    "baada3d3e0baf5d24daea6ab572183a1458af2196888f0118f21ca850e0d3cbcb36b119416abf9246e7f1e8f644e5d82"
    "89d87408e4b13499441dbb1bf794e7f217f7d86df114319651d1e953ea1d95810893a66c54db750876d1cde06fcae58f"
    "6186092bb607136bb456ab27933ed05748899f0aea3c30db14983edf54b29e136f005b7010ad5fa9ef792ecf8c51b261"
    "62bb32fbc8ce8bd9db1fbb11b70cced57a98a8c27e3b1621c46378d90ffde2c91e62926b61c9b3662ce772f876fc4d75"
    "2e2e88839a934e16c2ed3cee639d0b5bff4cf832dc26791cd18e6a4d6431aa8b8bb1d07e24efaec33b4c52f584dd8e63"
    "bb54b21614a98bdadab523df4a267c490c8d736861670fd97eb9c7371c19fa0e8352a0e50d48684bf9dcd343f39bea55"
    "6cb1a7fc9c6e28535b0d4bc147e7a108da60367429ab94c9fea22fd1346c50fb002ff67ca95db6dea7627e096f89b48d"
    "d64bfc8359695317f7f9d60621a8824e1e7811e5c6b1053310407ade4193542e6175d850a44807458393798b41309b17"
    "807fd53d3712de3a0000000b51ea643b4235b86a907bc63204a0e45b2a360d7bf5a2cfeebc12e116f40824cd579d31c6"
    "0d36b86a906f3646c06a3a5b40e9f0c5464328eceb5709f251c9e427b92146000a13b1dabe165aed0bd66759f680c342"
    "318c90accb5ba0502e2c42c439463d75e963c746927fb02841bce068808822a26ee0b2463a9058a399923bb72898626e"
    "285a5ba809f80613faf562dfa772e00fc16a2c9a3a194049c72b265a15e84751fa72aa551b6e6c8ee984968a92f2feb7"
    "4fd4bd31707e8911f390dee6ecd5e9ad8cc9a3b88eeb294b920b827c23e9fce7ccab3312a5c65afdb0e75d522ac9a42f"
    "1cd82a275dd668f5967756d4");

// The parameter sets by the compiler: RFC 8554's Tables 1 and 2, RFC 9858's Tables 1 and 2
constexpr bool lmots_is(std::uint32_t typecode, lms::hash_function hash, std::size_t n, unsigned w, unsigned p, unsigned ls)
{
    const auto r = lms::lmots_parameters_of(typecode);
    return r.is_ok() && r.unwrap() == lms::lmots_parameters{typecode, hash, n, w, p, ls};
}
constexpr bool lms_is(std::uint32_t typecode, lms::hash_function hash, std::size_t m, unsigned h)
{
    const auto r = lms::lms_parameters_of(typecode);
    return r.is_ok() && r.unwrap() == lms::lms_parameters{typecode, hash, m, h};
}
using lms::hash_function;
static_assert(lmots_is(0x01, hash_function::sha256, 32, 1, 265, 7) && lmots_is(0x02, hash_function::sha256, 32, 2, 133, 6) &&
              lmots_is(0x03, hash_function::sha256, 32, 4, 67, 4) && lmots_is(0x04, hash_function::sha256, 32, 8, 34, 0));
static_assert(lmots_is(0x05, hash_function::sha256_192, 24, 1, 200, 8) && lmots_is(0x06, hash_function::sha256_192, 24, 2, 101, 6) &&
              lmots_is(0x07, hash_function::sha256_192, 24, 4, 51, 4) && lmots_is(0x08, hash_function::sha256_192, 24, 8, 26, 0));
static_assert(lmots_is(0x09, hash_function::shake256, 32, 1, 265, 7) && lmots_is(0x0a, hash_function::shake256, 32, 2, 133, 6) &&
              lmots_is(0x0b, hash_function::shake256, 32, 4, 67, 4) && lmots_is(0x0c, hash_function::shake256, 32, 8, 34, 0));
static_assert(lmots_is(0x0d, hash_function::shake256_192, 24, 1, 200, 8) && lmots_is(0x0e, hash_function::shake256_192, 24, 2, 101, 6) &&
              lmots_is(0x0f, hash_function::shake256_192, 24, 4, 51, 4) && lmots_is(0x10, hash_function::shake256_192, 24, 8, 26, 0));
static_assert(lms_is(0x05, hash_function::sha256, 32, 5) && lms_is(0x06, hash_function::sha256, 32, 10) && lms_is(0x07, hash_function::sha256, 32, 15) &&
              lms_is(0x08, hash_function::sha256, 32, 20) && lms_is(0x09, hash_function::sha256, 32, 25));
static_assert(lms_is(0x0a, hash_function::sha256_192, 24, 5) && lms_is(0x0e, hash_function::sha256_192, 24, 25) &&
              lms_is(0x0f, hash_function::shake256, 32, 5) && lms_is(0x13, hash_function::shake256, 32, 25) &&
              lms_is(0x14, hash_function::shake256_192, 24, 5) && lms_is(0x16, hash_function::shake256_192, 24, 15) &&
              lms_is(0x18, hash_function::shake256_192, 24, 25));
static_assert(!lms::lms_parameters_of(0).is_ok() && !lms::lms_parameters_of(4).is_ok() && !lms::lms_parameters_of(0x19).is_ok() &&
              !lms::lmots_parameters_of(0).is_ok() && !lms::lmots_parameters_of(0x11).is_ok() && !lms::lmots_parameters_of(0xffffffff).is_ok());
// RFC 8554, section 5.4 and Appendix F: the signature lengths of its two test cases' parameter sets
static_assert(lms::signature_size(lms::lms_parameters_of(5).unwrap(), lms::lmots_parameters_of(4).unwrap()) == 1292);
static_assert(lms::signature_size(lms::lms_parameters_of(6).unwrap(), lms::lmots_parameters_of(3).unwrap()) == 2508);

// ACVP's signature verified by the compiler, and refused by it with one bit of the message changed
constexpr bool acvp_5_verifies(bool modified)
{
    auto message = acvp_5_message;
    if (modified)
        message[0] ^= 1;
    const auto key = lms::public_key::parse(acvp_5_key);
    return key.is_ok() && lms::verify(key.unwrap(), message, acvp_5_signature).is_ok();
}
static_assert(acvp_5_verifies(false));
static_assert(!acvp_5_verifies(true));

struct test_case {
    std::vector<std::uint8_t> key, message, signature;
};

test_case rfc_case(const std::string& fixture, std::size_t index)
{
    const auto rows = read_fixture(fixture);
    return {hex_bytes(rows.at(index)[1]), hex_bytes(rows.at(index)[2]), hex_bytes(rows.at(index)[3])};
}

bool verifies(const test_case& c)
{
    const auto key = lms::hss_public_key::parse(c.key);
    return key.is_ok() && lms::verify(key.unwrap(), c.message, c.signature).is_ok();
}

void put_u32(std::vector<std::uint8_t>& bytes, std::size_t at, std::uint32_t value)
{
    for (std::size_t i = 0; i < 4; ++i)
        bytes[at + i] = static_cast<std::uint8_t>(value >> (24 - 8 * i));
}

} // namespace

TEST(CryptoLms, Rfc8554AppendixF)
{
    const auto rows = read_fixture("lms/rfc8554.txt");
    ASSERT_EQ(rows.size(), 2u);
    // Test Case 1: two levels of LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8
    // Test Case 2: LMS_SHA256_M32_H10 with LMOTS_SHA256_N32_W4, over LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8
    const std::array<std::uint32_t, 2> top_lms{5, 6}, top_lmots{4, 3};
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto key_bytes = hex_bytes(rows[i][1]), message = hex_bytes(rows[i][2]), signature = hex_bytes(rows[i][3]);
        const auto key = lms::hss_public_key::parse(key_bytes);
        ASSERT_TRUE(key.is_ok()) << "test case " << rows[i][0];
        EXPECT_EQ(key.unwrap().levels(), 2u);
        EXPECT_EQ(key.unwrap().key().lms().typecode, top_lms[i]);
        EXPECT_EQ(key.unwrap().key().lmots().typecode, top_lmots[i]);
        EXPECT_EQ(key.unwrap().key().hash(), lms::hash_function::sha256);
        EXPECT_TRUE(lms::verify(key.unwrap(), message, signature).is_ok()) << "test case " << rows[i][0];
        // The first signature in it is an LMS signature, by the top key, of the second level's public key
        const std::size_t first = key.unwrap().key().signature_size();
        const std::span<const std::uint8_t> all(signature);
        EXPECT_TRUE(lms::verify(key.unwrap().key(), all.subspan(4 + first, 56), all.subspan(4, first)).is_ok());
        const auto second = lms::public_key::parse(all.subspan(4 + first, 56));
        ASSERT_TRUE(second.is_ok());
        EXPECT_TRUE(lms::verify(second.unwrap(), message, all.subspan(4 + first + 56)).is_ok());
        EXPECT_FALSE(lms::verify(key.unwrap().key(), message, all.subspan(4 + first + 56)).is_ok());
    }
    std::printf("RFC 8554 Appendix F: both HSS test cases verify, and each of their two LMS signatures alone\n");
}

TEST(CryptoLms, Rfc9858AppendixA)
{
    const auto rows = read_fixture("lms/rfc9858.txt");
    ASSERT_EQ(rows.size(), 4u);
    // SHA-256/192 H5 W8; SHAKE256/192 H5 W8; SHAKE256/256 H5 W8; SHA-256/192 H20 W4
    const std::array<std::uint32_t, 4> lms_types{0x0a, 0x14, 0x0f, 0x0d}, lmots_types{0x08, 0x10, 0x0c, 0x07};
    const std::array<lms::hash_function, 4> hash_functions{lms::hash_function::sha256_192, lms::hash_function::shake256_192,
                                                           lms::hash_function::shake256, lms::hash_function::sha256_192};
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto key_bytes = hex_bytes(rows[i][1]), message = hex_bytes(rows[i][2]), signature = hex_bytes(rows[i][3]);
        const auto key = lms::hss_public_key::parse(key_bytes);
        ASSERT_TRUE(key.is_ok()) << "test case " << rows[i][0];
        EXPECT_EQ(key.unwrap().levels(), 1u);
        EXPECT_EQ(key.unwrap().key().lms().typecode, lms_types[i]);
        EXPECT_EQ(key.unwrap().key().lmots().typecode, lmots_types[i]);
        EXPECT_EQ(key.unwrap().key().hash(), hash_functions[i]);
        EXPECT_EQ(key.unwrap().key().size() + 4, key_bytes.size());
        EXPECT_EQ(key.unwrap().key().signature_size() + 4, signature.size());
        EXPECT_TRUE(lms::verify(key.unwrap(), message, signature).is_ok()) << "test case " << rows[i][0];
        // One level: the HSS signature is Nspk = 0 and the LMS signature
        const std::span<const std::uint8_t> all(signature);
        EXPECT_TRUE(lms::verify(key.unwrap().key(), message, all.subspan(4)).is_ok());
    }
    std::printf("RFC 9858 Appendix A: all four test cases verify (SHA-256/192, SHAKE256/192, SHAKE256/256)\n");
}

TEST(CryptoLms, AcvpSigVer)
{
    const auto rows = read_fixture("lms/acvp_sigver.txt");
    ASSERT_EQ(rows.size(), 8u);
    int valid = 0;
    for (const auto& r : rows) {
        const auto key = lms::public_key::parse(hex_bytes(r[3]));
        ASSERT_TRUE(key.is_ok()) << "tcId " << r[0];
        EXPECT_EQ(key.unwrap().hash(), lms::hash_function::sha256_192);
        const auto checked = lms::verify(key.unwrap(), hex_bytes(r[4]), hex_bytes(r[5]));
        if (r[6] == "valid") {
            EXPECT_TRUE(checked.is_ok()) << "tcId " << r[0];
            ++valid;
        } else {
            ASSERT_FALSE(checked.is_ok()) << "tcId " << r[0] << " " << r[7];
            EXPECT_EQ(checked.unwrap_err(), errc::invalid_signature);
        }
    }
    EXPECT_EQ(valid, 2);
    std::printf("ACVP LMS sigVer: 2 valid signatures accepted, 6 refused (modified signature, header, message)\n");
}

TEST(CryptoLms, EveryByteOfASignatureAndOfAKeyIsChecked)
{
    // One level, SHA-256/192 and SHAKE256/192: 784 bytes of signature, every one of them
    for (const std::size_t index : {std::size_t{0}, std::size_t{1}}) {
        auto c = rfc_case("lms/rfc9858.txt", index);
        ASSERT_TRUE(verifies(c));
        const auto key = lms::hss_public_key::parse(c.key).unwrap();
        for (std::size_t at = 0; at < c.signature.size(); ++at) {
            c.signature[at] ^= 0x04;
            const auto r = lms::verify(key, c.message, c.signature);
            ASSERT_FALSE(r.is_ok()) << "signature byte " << at;
            ASSERT_EQ(r.unwrap_err(), errc::invalid_signature);
            c.signature[at] ^= 0x04;
        }
        // Every byte of the key: it does not parse, or it is another key
        for (std::size_t at = 0; at < c.key.size(); ++at) {
            c.key[at] ^= 0x04;
            EXPECT_FALSE(verifies(c)) << "key byte " << at;
            c.key[at] ^= 0x04;
        }
        for (std::size_t at = 0; at < c.message.size(); ++at) {
            c.message[at] ^= 0x80;
            EXPECT_FALSE(verifies(c)) << "message byte " << at;
            c.message[at] ^= 0x80;
        }
        ASSERT_TRUE(verifies(c));
    }
}

TEST(CryptoLms, EveryFieldOfATwoLevelSignatureIsChecked)
{
    for (const std::size_t index : {std::size_t{0}, std::size_t{1}}) {
        auto c = rfc_case("lms/rfc8554.txt", index);
        ASSERT_TRUE(verifies(c));
        const auto key = lms::hss_public_key::parse(c.key).unwrap();
        const std::size_t first = key.key().signature_size(), second_key = 4 + first, second = second_key + 56;
        const auto& top = key.key();
        const auto bottom = lms::public_key::parse(std::span<const std::uint8_t>(c.signature).subspan(second_key, 56)).unwrap();
        std::vector<std::size_t> positions{0, 1, 2, 3};   // Nspk
        const auto lms_signature = [&](std::size_t at, const lms::public_key& k) {
            const std::size_t n = k.lmots().n, p = k.lmots().p, path = 12 + n * (p + 1);
            for (std::size_t i = 0; i < 8; ++i)
                positions.push_back(at + i);   // q, the LM-OTS typecode
            for (const std::size_t element : {std::size_t{0}, std::size_t{1}, p / 2, p - 1, p})   // C, y[0], ..., y[p-1]
                positions.push_back(at + 8 + element * n + element % n);
            for (std::size_t i = 0; i < 4; ++i)
                positions.push_back(at + path - 4 + i);   // the LMS typecode
            for (std::size_t level = 0; level < k.lms().h; ++level)
                positions.push_back(at + path + level * k.lms().m + level);
            positions.push_back(at + k.signature_size() - 1);
        };
        lms_signature(4, top);
        for (std::size_t i = 0; i < 56; i += (i < 24 ? 1 : 5))
            positions.push_back(second_key + i);   // the signed public key: typecodes, I, the root
        lms_signature(second, bottom);
        ASSERT_EQ(second + bottom.signature_size(), c.signature.size());
        for (const std::size_t at : positions) {
            ASSERT_LT(at, c.signature.size());
            for (const std::uint8_t flip : {std::uint8_t{0x01}, std::uint8_t{0x80}}) {
                c.signature[at] ^= flip;
                const auto r = lms::verify(key, c.message, c.signature);
                ASSERT_FALSE(r.is_ok()) << "test case " << index + 1 << ", signature byte " << at;
                ASSERT_EQ(r.unwrap_err(), errc::invalid_signature);
                c.signature[at] ^= flip;
            }
        }
        ASSERT_TRUE(verifies(c));
    }
}

TEST(CryptoLms, LengthsAndLevelCountsAreExact)
{
    const auto c = rfc_case("lms/rfc8554.txt", 0);
    const auto key = lms::hss_public_key::parse(c.key).unwrap();
    const std::span<const std::uint8_t> sig(c.signature);
    const std::size_t first = key.key().signature_size();

    // Truncated anywhere, extended, empty
    for (const std::size_t length : {std::size_t{0}, std::size_t{3}, std::size_t{4}, std::size_t{11}, 4 + first - 1, 4 + first, 4 + first + 3,
                                     4 + first + 8, 4 + first + 55, 4 + first + 56, 4 + first + 56 + 12, sig.size() - 32, sig.size() - 1})
        EXPECT_EQ(lms::verify(key, c.message, sig.first(length)).unwrap_err(), errc::invalid_signature) << length << " bytes";
    auto longer = c.signature;
    longer.push_back(0);
    EXPECT_EQ(lms::verify(key, c.message, longer).unwrap_err(), errc::invalid_signature);

    // Nspk must be L - 1: a two-level signature under a key that says one level or three, and the reverse
    for (const std::uint32_t levels : {1u, 3u, 8u}) {
        auto other = c.key;
        put_u32(other, 0, levels);
        const auto other_key = lms::hss_public_key::parse(other);
        ASSERT_TRUE(other_key.is_ok());
        EXPECT_EQ(lms::verify(other_key.unwrap(), c.message, c.signature).unwrap_err(), errc::invalid_signature) << levels << " levels";
    }
    for (const std::uint32_t nspk : {0u, 2u, 7u, 0xffffffffu}) {
        auto other = c.signature;
        put_u32(other, 0, nspk);
        EXPECT_EQ(lms::verify(key, c.message, other).unwrap_err(), errc::invalid_signature) << "Nspk " << nspk;
    }
    // The last LMS signature alone, as a one-level HSS signature under the second level's key, does verify: the
    // levels are what the top key signs, nothing else binds them
    std::vector<std::uint8_t> one_level_key{0, 0, 0, 1}, one_level_signature{0, 0, 0, 0};
    one_level_key.insert(one_level_key.end(), sig.begin() + static_cast<std::ptrdiff_t>(4 + first), sig.begin() + static_cast<std::ptrdiff_t>(4 + first + 56));
    one_level_signature.insert(one_level_signature.end(), sig.begin() + static_cast<std::ptrdiff_t>(4 + first + 56), sig.end());
    EXPECT_TRUE(lms::verify(lms::hss_public_key::parse(one_level_key).unwrap(), c.message, one_level_signature).is_ok());
    // and the same bytes under the top key do not
    EXPECT_FALSE(lms::verify(key.key(), c.message, std::span<const std::uint8_t>(one_level_signature).subspan(4)).is_ok());

    // An LMS signature: one byte short, one long, empty
    const auto lms_signature = sig.subspan(4, first);
    const auto signed_key = sig.subspan(4 + first, 56);
    ASSERT_TRUE(lms::verify(key.key(), signed_key, lms_signature).is_ok());
    EXPECT_EQ(lms::verify(key.key(), signed_key, lms_signature.first(first - 1)).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(lms::verify(key.key(), signed_key, sig.subspan(4, first + 1)).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(lms::verify(key.key(), signed_key, {}).unwrap_err(), errc::invalid_signature);
}

TEST(CryptoLms, LeafNumbersAndTypecodesAreTheKeys)
{
    auto c = rfc_case("lms/rfc9858.txt", 2);   // SHAKE256/256, H5, W8: LMS 0x0f, LM-OTS 0x0c
    ASSERT_TRUE(verifies(c));
    const auto key = lms::hss_public_key::parse(c.key).unwrap();
    const std::size_t lms_type_at = 4 + 8 + 32 * 35;
    const auto with = [&](std::size_t at, std::uint32_t value) {
        auto s = c.signature;
        put_u32(s, at, value);
        return lms::verify(key, c.message, s);
    };
    // q: the tree has 32 leaves
    for (const std::uint32_t q : {32u, 33u, 0x80000000u, 0xffffffffu})
        EXPECT_EQ(with(4, q).unwrap_err(), errc::invalid_signature) << "q " << q;
    // The LM-OTS typecode of SHA-256 with the same lengths, another Winternitz parameter, none at all
    for (const std::uint32_t type : {0x04u, 0x0bu, 0x10u, 0u, 0x11u})
        EXPECT_EQ(with(8, type).unwrap_err(), errc::invalid_signature) << "LM-OTS typecode " << type;
    // The LMS typecode of SHA-256 with the same lengths, another height, none at all
    for (const std::uint32_t type : {0x05u, 0x10u, 0x14u, 0u, 0x19u})
        EXPECT_EQ(with(lms_type_at, type).unwrap_err(), errc::invalid_signature) << "LMS typecode " << type;
    // The same signature under the key with SHA-256's typecodes: the same lengths, another hash function
    auto sha_key = c.key;
    put_u32(sha_key, 4, 0x05);
    put_u32(sha_key, 8, 0x04);
    auto sha_signature = c.signature;
    put_u32(sha_signature, 8, 0x04);
    put_u32(sha_signature, lms_type_at, 0x05);
    const auto parsed = lms::hss_public_key::parse(sha_key);
    ASSERT_TRUE(parsed.is_ok());
    EXPECT_EQ(lms::verify(parsed.unwrap(), c.message, sha_signature).unwrap_err(), errc::invalid_signature);
}

TEST(CryptoLms, PublicKeysAreParsedStrictly)
{
    const auto c = rfc_case("lms/rfc8554.txt", 0);
    const std::span<const std::uint8_t> hss(c.key);
    const auto lms_key = hss.subspan(4);
    ASSERT_TRUE(lms::public_key::parse(lms_key).is_ok());
    const auto key = lms::public_key::parse(lms_key).unwrap();
    EXPECT_EQ(key.size(), 56u);
    EXPECT_EQ(key.signature_size(), 1292u);
    EXPECT_TRUE(std::equal(key.identifier().begin(), key.identifier().end(), lms_key.begin() + 8));
    EXPECT_TRUE(std::equal(key.root().begin(), key.root().end(), lms_key.begin() + 24));
    EXPECT_EQ(key.root().size(), 32u);
    EXPECT_TRUE(key == lms::hss_public_key::parse(hss).unwrap().key());
    EXPECT_TRUE(lms::hss_public_key::parse(hss).unwrap() == lms::hss_public_key::parse(hss).unwrap());

    // Lengths
    for (const std::size_t length : {std::size_t{0}, std::size_t{3}, std::size_t{7}, std::size_t{8}, std::size_t{24}, std::size_t{48}, std::size_t{55}})
        EXPECT_EQ(lms::public_key::parse(lms_key.first(length)).unwrap_err(), errc::invalid_public_key) << length << " bytes";
    auto longer = std::vector<std::uint8_t>(lms_key.begin(), lms_key.end());
    longer.push_back(0);
    EXPECT_EQ(lms::public_key::parse(longer).unwrap_err(), errc::invalid_public_key);
    EXPECT_EQ(lms::hss_public_key::parse(hss.first(59)).unwrap_err(), errc::invalid_public_key);
    EXPECT_EQ(lms::hss_public_key::parse(hss.first(3)).unwrap_err(), errc::invalid_public_key);
    EXPECT_EQ(lms::hss_public_key::parse({}).unwrap_err(), errc::invalid_public_key);
    EXPECT_EQ(lms::hss_public_key::parse(lms_key).unwrap_err(), errc::invalid_public_key);   // an LMS key is not an HSS key
    EXPECT_EQ(lms::public_key::parse(hss).unwrap_err(), errc::invalid_public_key);           // nor the reverse

    // Typecodes: every LMS typecode with every LM-OTS typecode. It parses exactly when both are known, they are
    // of one hash function, and the key is the length the LMS typecode gives
    int accepted = 0;
    for (std::uint32_t lms_type = 0; lms_type <= 0x1a; ++lms_type) {
        for (std::uint32_t lmots_type = 0; lmots_type <= 0x12; ++lmots_type) {
            for (const std::size_t m : {std::size_t{24}, std::size_t{32}}) {
                std::vector<std::uint8_t> bytes(24 + m, 0x5c);
                put_u32(bytes, 0, lms_type);
                put_u32(bytes, 4, lmots_type);
                const auto a = lms::lms_parameters_of(lms_type);
                const auto b = lms::lmots_parameters_of(lmots_type);
                const bool expected = a.is_ok() && b.is_ok() && a.unwrap().hash == b.unwrap().hash && a.unwrap().m == m;
                const auto parsed = lms::public_key::parse(bytes);
                ASSERT_EQ(parsed.is_ok(), expected) << "LMS " << lms_type << ", LM-OTS " << lmots_type << ", m " << m;
                if (expected) {
                    EXPECT_EQ(parsed.unwrap().lms().typecode, lms_type);
                    EXPECT_EQ(parsed.unwrap().lmots().typecode, lmots_type);
                    ++accepted;
                } else {
                    EXPECT_EQ(parsed.unwrap_err(), errc::invalid_public_key);
                }
            }
        }
    }
    EXPECT_EQ(accepted, 4 * 5 * 4);   // four hash functions, five heights, four Winternitz parameters
    // A typecode is 32 bits: a known one in the low byte under anything above it is not known
    auto high = std::vector<std::uint8_t>(lms_key.begin(), lms_key.end());
    high[0] = 1;
    EXPECT_EQ(lms::public_key::parse(high).unwrap_err(), errc::invalid_public_key);
    high[0] = 0;
    high[4] = 0x80;
    EXPECT_EQ(lms::public_key::parse(high).unwrap_err(), errc::invalid_public_key);

    // Levels: 1 to 8
    for (std::uint32_t levels = 0; levels <= 10; ++levels) {
        auto bytes = c.key;
        put_u32(bytes, 0, levels);
        const auto parsed = lms::hss_public_key::parse(bytes);
        ASSERT_EQ(parsed.is_ok(), levels >= 1 && levels <= 8) << levels << " levels";
        if (parsed.is_ok()) {
            EXPECT_EQ(parsed.unwrap().levels(), levels);
        }
    }
    auto many = c.key;
    put_u32(many, 0, 0x01000002);
    EXPECT_EQ(lms::hss_public_key::parse(many).unwrap_err(), errc::invalid_public_key);
}

TEST(CryptoLms, ASignedPublicKeyThatDoesNotParseIsRefused)
{
    const auto c = rfc_case("lms/rfc8554.txt", 0);
    const auto key = lms::hss_public_key::parse(c.key).unwrap();
    const std::size_t signed_key = 4 + key.key().signature_size();
    // The second level's key with an LMS typecode not known, one of another length, an LM-OTS typecode of another
    // hash function: each is refused before or by the top signature, which was made over the true bytes
    for (const std::uint32_t type : {0u, 0x19u, 0x0au, 0x14u, 0x06u}) {
        auto s = c.signature;
        put_u32(s, signed_key, type);
        EXPECT_EQ(lms::verify(key, c.message, s).unwrap_err(), errc::invalid_signature) << "LMS typecode " << type;
    }
    for (const std::uint32_t type : {0u, 0x0cu, 0x08u, 0x03u}) {
        auto s = c.signature;
        put_u32(s, signed_key + 4, type);
        EXPECT_EQ(lms::verify(key, c.message, s).unwrap_err(), errc::invalid_signature) << "LM-OTS typecode " << type;
    }
}

namespace {

// A signer, for these tests only: RFC 8554's Algorithms 1, 3 and 5, with the private values of Appendix A from a
// fixed seed. It keeps no state and signs with the leaf it is told, which is what a signer must never do; the
// library has none. The trees are of height 5 with W4, a thousand hash calls a leaf.
struct test_tree {
    lms::lms_parameters lms;
    lms::lmots_parameters ots;
    std::array<std::uint8_t, 16> identifier{};
    std::array<std::uint8_t, 32> seed{};
    std::vector<std::vector<std::uint8_t>> nodes;   // T[1] to T[2^(h+1) - 1]

    test_tree(lms::hash_function hash, std::uint8_t tag)
    {
        const std::uint32_t family = static_cast<std::uint32_t>(hash);
        lms = lms::lms_parameters_of(5 + 5 * family).unwrap();       // the height 5 set of the family
        ots = lms::lmots_parameters_of(3 + 4 * family).unwrap();     // its W4 set
        for (std::size_t i = 0; i < identifier.size(); ++i)
            identifier[i] = static_cast<std::uint8_t>(tag + 3 * i);
        for (std::size_t i = 0; i < seed.size(); ++i)
            seed[i] = static_cast<std::uint8_t>(tag * 7 + i);
        const std::uint32_t leaves = std::uint32_t{1} << lms.h;
        nodes.assign(2 * leaves, {});
        for (std::uint32_t q = 0; q < leaves; ++q) {
            lms::detail::hasher key(ots.hash);
            key.update(lms::detail::prefix(identifier, q, lms::detail::d_pblc));
            for (std::uint32_t i = 0; i < ots.p; ++i)
                key.update(chain(q, i, (1u << ots.w) - 1));
            std::vector<std::uint8_t> k(ots.n);
            key.finish(k);
            nodes[leaves + q] = hashed(lms::detail::prefix(identifier, leaves + q, lms::detail::d_leaf), k, {});
        }
        for (std::uint32_t r = leaves - 1; r >= 1; --r)
            nodes[r] = hashed(lms::detail::prefix(identifier, r, lms::detail::d_intr), nodes[2 * r], nodes[2 * r + 1]);
    }

    [[nodiscard]] std::vector<std::uint8_t> hashed(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b,
                                                   std::span<const std::uint8_t> c) const
    {
        lms::detail::hasher hash(lms.hash);
        hash.update(a);
        hash.update(b);
        hash.update(c);
        std::vector<std::uint8_t> out(lms.m);
        hash.finish(out);
        return out;
    }

    // x[i] of leaf q (Appendix A), taken `steps` along its chain
    [[nodiscard]] std::vector<std::uint8_t> chain(std::uint32_t q, std::uint32_t i, std::uint32_t steps) const
    {
        const std::array<std::uint8_t, 1> ff{0xff};
        std::vector<std::uint8_t> value = hashed(lms::detail::prefix(identifier, q, i), ff, seed);
        for (std::uint32_t j = 0; j < steps; ++j) {
            const std::array<std::uint8_t, 1> step{static_cast<std::uint8_t>(j)};
            value = hashed(lms::detail::prefix(identifier, q, i), step, value);
        }
        return value;
    }

    [[nodiscard]] std::vector<std::uint8_t> public_key() const
    {
        std::vector<std::uint8_t> out(8);
        put_u32(out, 0, lms.typecode);
        put_u32(out, 4, ots.typecode);
        out.insert(out.end(), identifier.begin(), identifier.end());
        out.insert(out.end(), nodes[1].begin(), nodes[1].end());
        return out;
    }

    [[nodiscard]] std::vector<std::uint8_t> sign(std::uint32_t q, std::span<const std::uint8_t> message) const
    {
        const std::array<std::uint8_t, 1> ff{0xff};
        const std::vector<std::uint8_t> c = hashed(lms::detail::prefix(identifier, q, 0xfffd), ff, seed);
        std::vector<std::uint8_t> digits(ots.n + 2);
        {
            lms::detail::hasher hash(ots.hash);
            hash.update(lms::detail::prefix(identifier, q, lms::detail::d_mesg));
            hash.update(c);
            hash.update(message);
            hash.finish(std::span<std::uint8_t>(digits).first(ots.n));
        }
        const std::uint32_t top = (1u << ots.w) - 1;
        const auto digit = [&](std::size_t i) {
            const std::size_t bit = i * ots.w;
            return static_cast<std::uint32_t>(digits[bit / 8] >> (8 - ots.w - bit % 8)) & top;
        };
        std::uint32_t checksum = 0;
        for (std::size_t i = 0; i < 8 * ots.n / ots.w; ++i)
            checksum += top - digit(i);
        checksum <<= ots.ls;
        digits[ots.n] = static_cast<std::uint8_t>(checksum >> 8);
        digits[ots.n + 1] = static_cast<std::uint8_t>(checksum);

        std::vector<std::uint8_t> out(8);
        put_u32(out, 0, q);
        put_u32(out, 4, ots.typecode);
        out.insert(out.end(), c.begin(), c.end());
        for (std::uint32_t i = 0; i < ots.p; ++i) {
            const auto y = chain(q, i, digit(i));
            out.insert(out.end(), y.begin(), y.end());
        }
        out.resize(out.size() + 4);
        put_u32(out, out.size() - 4, lms.typecode);
        for (std::uint32_t node = (std::uint32_t{1} << lms.h) + q; node > 1; node >>= 1)
            out.insert(out.end(), nodes[node ^ 1].begin(), nodes[node ^ 1].end());
        return out;
    }
};

// An HSS key of these trees, top first, and its signature of a message: each tree signs the next one's public key
struct test_hss {
    std::vector<std::uint8_t> key, signature;

    test_hss(const std::vector<const test_tree*>& levels, std::span<const std::uint8_t> message)
    {
        key.resize(4);
        put_u32(key, 0, static_cast<std::uint32_t>(levels.size()));
        const auto top = levels[0]->public_key();
        key.insert(key.end(), top.begin(), top.end());
        signature.resize(4);
        put_u32(signature, 0, static_cast<std::uint32_t>(levels.size() - 1));
        for (std::size_t i = 0; i + 1 < levels.size(); ++i) {
            const auto next = levels[i + 1]->public_key();
            const auto s = levels[i]->sign(static_cast<std::uint32_t>(3 + i), next);
            signature.insert(signature.end(), s.begin(), s.end());
            signature.insert(signature.end(), next.begin(), next.end());
        }
        const auto s = levels.back()->sign(17, message);
        signature.insert(signature.end(), s.begin(), s.end());
    }
};

} // namespace

TEST(CryptoLms, EveryLevelOfAnHssKeyIsOnTheHashFunctionOfTheTop)
{
    // NIST SP 800-208, section 4: "the hash function used for the tree at level 0 shall be used for every LMS tree
    // at every other level". Two trees on each of the four hash functions; every pair as a two-level key, each
    // signature well made: the sixteen verify exactly where the two hash functions are one
    constexpr std::array<hash_function, 4> functions{hash_function::sha256, hash_function::sha256_192, hash_function::shake256,
                                                     hash_function::shake256_192};
    const std::array<std::uint8_t, 5> message{'h', 'e', 'l', 'l', 'o'};
    std::vector<test_tree> upper, lower;
    for (std::size_t i = 0; i < functions.size(); ++i) {
        upper.emplace_back(functions[i], static_cast<std::uint8_t>(10 + i));
        lower.emplace_back(functions[i], static_cast<std::uint8_t>(20 + i));
    }
    for (std::size_t a = 0; a < functions.size(); ++a) {
        // each tree alone is a one-level key, whatever its hash function: the signer is right for all four
        const test_hss alone({&lower[a]}, message);
        ASSERT_TRUE(lms::verify(lms::hss_public_key::parse(alone.key).unwrap(), message, alone.signature).is_ok()) << a;
        for (std::size_t b = 0; b < functions.size(); ++b) {
            const test_hss two({&upper[a], &lower[b]}, message);
            const auto key = lms::hss_public_key::parse(two.key);
            ASSERT_TRUE(key.is_ok());
            const auto verified = lms::verify(key.unwrap(), message, two.signature);
            EXPECT_EQ(verified.is_ok(), a == b) << "level 0 on function " << a << ", level 1 on " << b;
            if (a != b) {
                EXPECT_EQ(verified.unwrap_err(), errc::invalid_signature);
            }
        }
    }
    // Three levels: the third is compared with the top, not only with the one above it
    const test_tree middle(hash_function::sha256, 30);
    const test_hss same({&upper[0], &middle, &lower[0]}, message);
    EXPECT_TRUE(lms::verify(lms::hss_public_key::parse(same.key).unwrap(), message, same.signature).is_ok());
    const test_hss last_differs({&upper[0], &middle, &lower[2]}, message);
    EXPECT_EQ(lms::verify(lms::hss_public_key::parse(last_differs.key).unwrap(), message, last_differs.signature).unwrap_err(),
              errc::invalid_signature);
    // Heights and Winternitz parameters may differ between levels (RFC 8554's second test case: H10 W4 over H5 W8)
    const auto c = rfc_case("lms/rfc8554.txt", 1);
    EXPECT_TRUE(lms::verify(lms::hss_public_key::parse(c.key).unwrap(), c.message, c.signature).is_ok());
}
