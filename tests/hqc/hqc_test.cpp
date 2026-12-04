//
//  hqc_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

#include <snicholls/crypto/detail/aes.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/hqc/hqc.hpp>
#include <snicholls/crypto/test/fixtures.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace hqc = snicholls::crypto::hqc;
using snicholls::crypto::errc;
using snicholls::crypto::secret_bytes;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::read_fixture;
using snicholls::crypto::test::to_hex;

// ---------------------------------------------------------------------------------------------------------------
// At compile time: the parameters against the specification's tables, the field, both codes, the multiplication.
// A whole key generation is not computed by the compiler: one multiplication modulo X^n - 1 is millions of word
// operations, hundreds of millions of constant-evaluation steps
// ---------------------------------------------------------------------------------------------------------------

// Specification 5.1, table 9 (sizes), table 4 (rejection thresholds), and the reference's Barrett constants
static_assert(hqc::hqc_1::encapsulation_key_bytes == 2241 && hqc::hqc_1::ciphertext_bytes == 4433);
static_assert(hqc::hqc_3::encapsulation_key_bytes == 4514 && hqc::hqc_3::ciphertext_bytes == 8978);
static_assert(hqc::hqc_5::encapsulation_key_bytes == 7237 && hqc::hqc_5::ciphertext_bytes == 14421);
static_assert(hqc::hqc_1::rejection_threshold == 16767881 && hqc::hqc_1::barrett_mu == 243079);
static_assert(hqc::hqc_3::rejection_threshold == 16742417 && hqc::hqc_3::barrett_mu == 119800);
static_assert(hqc::hqc_5::rejection_threshold == 16772367 && hqc::hqc_5::barrett_mu == 74517);
static_assert(hqc::hqc_1::delta == 15 && hqc::hqc_3::delta == 16 && hqc::hqc_5::delta == 29);
static_assert(hqc::hqc_1::multiplicity == 3 && hqc::hqc_3::multiplicity == 5 && hqc::hqc_5::multiplicity == 5);
static_assert(hqc::encapsulation_key<>::size_bytes == 4514, "HQC-3 is the default");

namespace {

namespace detail = hqc::detail;
using detail::u8;
using detail::u64;

// The Reed-Solomon generator polynomials as the reference prints them (src/ref/hqc-N/parameters.h, RS_POLY_COEFS)
constexpr std::array<u8, 31> generator_1{74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242,
                                         97, 199, 87, 113, 104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1};
constexpr std::array<u8, 33> generator_3{56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153, 231, 112,
                                         11, 231, 1, 144, 201, 71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1};
constexpr std::array<u8, 59> generator_5{35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98, 51, 188, 230, 82,
                                         164, 117, 103, 184, 209, 218, 244, 181, 122, 10, 25, 138, 216, 182, 225, 145, 100, 244, 5, 142,
                                         213, 238, 15, 150, 59, 28, 244, 222, 252, 85, 125, 59, 52, 215, 180, 34, 173, 208, 1};
static_assert(detail::reed_solomon<hqc::hqc_1>.generator == generator_1);
static_assert(detail::reed_solomon<hqc::hqc_3>.generator == generator_3);
static_assert(detail::reed_solomon<hqc::hqc_5>.generator == generator_5);

// The reference's tables (src/ref/hqc-3/reed_solomon.h): the first and last rows of alpha_ij_pow, the first and last
// of eval_alpha_pow, and gf_exp's start
static_assert(detail::alpha_powers[0] == 1 && detail::alpha_powers[1] == 3 && detail::alpha_powers[7] == 255 &&
              detail::alpha_powers[8] == 26 && detail::alpha_powers[254] == 246);
static_assert(detail::reed_solomon<hqc::hqc_3>.syndrome[0][0] == 3 && detail::reed_solomon<hqc::hqc_3>.syndrome[0][54] == 204 &&
              detail::reed_solomon<hqc::hqc_3>.syndrome[31][0] == 229 && detail::reed_solomon<hqc::hqc_3>.syndrome[31][54] == 141);
static_assert(detail::reed_solomon<hqc::hqc_3>.evaluation[0] ==
              std::array<u8, 16>{0x0E, 0x54, 0x75, 0xA0, 0x9A, 0xCD, 0xAA, 0xF6, 0xF3, 0xC5, 0xDA, 0x60, 0x76, 0xB2, 0x66, 0x52});
static_assert(detail::reed_solomon<hqc::hqc_3>.evaluation[23] ==
              std::array<u8, 16>{0x1B, 0x5E, 0xB3, 0xE4, 0x94, 0xE8, 0x20, 0x4D, 0x35, 0x91, 0x9F, 0x1D, 0x04, 0x6C, 0x63, 0xFA});

// The field: the AES polynomial; inverses
static_assert(detail::gf256_mul(0x57, 0x83) == 0xc1, "FIPS 197, section 4.2");
static_assert(detail::gf256_inverse(0) == 0 && detail::gf256_inverse(1) == 1 && detail::gf256_mul(0x53, detail::gf256_inverse(0x53)) == 1);

// Reed-Solomon: a message survives delta byte errors anywhere, in the message and in the parity
template <class P>
constexpr bool reed_solomon_corrects()
{
    std::array<u8, P::k> message{}, decoded{};
    for (std::size_t i = 0; i < P::k; ++i)
        message[i] = static_cast<u8>(17 * i + 3);
    std::array<u8, P::n1> word{};
    detail::reed_solomon_encode<P>(word, message);
    for (std::size_t e = 0; e < P::delta; ++e)   // delta distinct positions, spread over the word
        word[(e * P::n1) / P::delta] ^= static_cast<u8>(e + 1);
    detail::reed_solomon_decode<P>(decoded, word);
    return decoded == message;
}
static_assert(reed_solomon_corrects<hqc::hqc_1>());
static_assert(reed_solomon_corrects<hqc::hqc_3>());
static_assert(reed_solomon_corrects<hqc::hqc_5>());

// Reed-Muller: the generator matrix's rows as the specification prints them (3.5.3), and every byte back from its
// code words with a third of one copy's bits flipped
static_assert(detail::reed_muller_encode_byte(0x80) == std::array<std::uint32_t, 4>{0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff});
static_assert(detail::reed_muller_encode_byte(0x40) == std::array<std::uint32_t, 4>{0, 0, 0xffffffff, 0xffffffff});
static_assert(detail::reed_muller_encode_byte(0x20) == std::array<std::uint32_t, 4>{0, 0xffffffff, 0, 0xffffffff});
static_assert(detail::reed_muller_encode_byte(0x10) == std::array<std::uint32_t, 4>{0xffff0000, 0xffff0000, 0xffff0000, 0xffff0000});
static_assert(detail::reed_muller_encode_byte(0x01) == std::array<std::uint32_t, 4>{0x55555555, 0x55555555, 0x55555555, 0x55555555});

template <class P>
constexpr bool reed_muller_corrects()
{
    std::array<u8, P::n1> message{}, decoded{};
    for (std::size_t i = 0; i < P::n1; ++i)
        message[i] = static_cast<u8>(i * 37 + 200);
    detail::code_vec<P> word{};
    detail::reed_muller_encode<P>(word, message);
    for (std::size_t i = 0; i < P::code_words; i += 2 * P::multiplicity)   // the first copy of each byte's word
        word[i] ^= 0x0000a5a5f00f1234u;
    detail::reed_muller_decode<P>(decoded, word);
    return decoded == message;
}
static_assert(reed_muller_corrects<hqc::hqc_1>());
static_assert(reed_muller_corrects<hqc::hqc_3>());

// The multiplication over GF(2): Karatsuba agrees with the schoolbook product (20 words: two levels of recursion)
constexpr bool karatsuba_agrees()
{
    constexpr std::size_t n = 20;
    std::array<u64, n> a{}, b{};
    u64 x = 0x9e3779b97f4a7c15u;
    for (std::size_t i = 0; i < n; ++i) {
        x ^= x << 13, x ^= x >> 7, x ^= x << 17;
        a[i] = x;
        x ^= x << 13, x ^= x >> 7, x ^= x << 17;
        b[i] = x;
    }
    std::array<u64, 2 * n> plain{}, fast{};
    std::array<u64, 4 * (n + 16)> scratch{};
    detail::multiply_schoolbook(plain.data(), a.data(), b.data(), n);
    detail::multiply_karatsuba(fast.data(), a.data(), b.data(), n, scratch.data());
    return plain == fast;
}
static_assert(karatsuba_agrees());

// ---------------------------------------------------------------------------------------------------------------
// The generator of the reference's known-answer tests (lib/nist-rng/rng.c): NIST's AES-256 counter-mode DRBG as the
// PQC submissions' test harness wrote it, no derivation function, reseeded never. Test only
// ---------------------------------------------------------------------------------------------------------------

class nist_kat_drbg {
public:
    explicit nist_kat_drbg(std::span<const std::uint8_t, 48> entropy) noexcept { update(entropy.data()); }

    // randombytes(): whole blocks of AES-256(key, ++v), then an update with no data
    std::errc fill(std::byte* data, std::size_t size) noexcept
    {
        const snicholls::crypto::detail::aes_cipher<32> aes{std::span<const std::uint8_t, 32>(key_)};
        for (std::size_t done = 0; done < size;) {
            increment();
            const auto block = aes.encrypt(v_);
            for (std::size_t i = 0; i < 16 && done < size; ++i)
                data[done++] = static_cast<std::byte>(block[i]);
        }
        update(nullptr);
        return {};
    }

private:
    void increment() noexcept
    {
        for (std::size_t j = 16; j-- > 0;)
            if (++v_[j] != 0)
                break;
    }

    void update(const std::uint8_t* provided) noexcept
    {
        const snicholls::crypto::detail::aes_cipher<32> aes{std::span<const std::uint8_t, 32>(key_)};
        std::array<std::uint8_t, 48> temp{};
        for (std::size_t i = 0; i < 3; ++i) {
            increment();
            const auto block = aes.encrypt(v_);
            for (std::size_t j = 0; j < 16; ++j)
                temp[16 * i + j] = block[j];
        }
        for (std::size_t i = 0; i < 48 && provided != nullptr; ++i)
            temp[i] ^= provided[i];
        for (std::size_t i = 0; i < 32; ++i)
            key_[i] = temp[i];
        for (std::size_t i = 0; i < 16; ++i)
            v_[i] = temp[32 + i];
    }

    std::array<std::uint8_t, 32> key_{};
    std::array<std::uint8_t, 16> v_{};
};

// A source that fails at its n-th call
struct failing_source {
    int calls_until_failure;
    std::errc fill(std::byte* data, std::size_t size) noexcept
    {
        if (calls_until_failure-- == 0)
            return std::errc::io_error;
        for (std::size_t i = 0; i < size; ++i)
            data[i] = static_cast<std::byte>(i * 7 + 1);
        return {};
    }
};

std::string sha256_hex(std::span<const std::uint8_t> data)
{
    return to_hex(snicholls::crypto::detail::sha256::hash(data));
}

// Unoptimised builds run the first ten of each hundred: a multiplication there is tens of milliseconds
#if defined(__OPTIMIZE__) || (defined(_MSC_VER) && defined(NDEBUG))
constexpr std::size_t kat_rows = 100;
#else
constexpr std::size_t kat_rows = 10;
#endif

template <class P>
void known_answer_tests(const std::string& fixture)
{
    const auto rows = read_fixture(fixture);
    ASSERT_EQ(rows.size(), 100u);
    for (std::size_t r = 0; r < kat_rows; ++r) {
        const auto& row = rows[r];
        ASSERT_EQ(row.size(), 6u);
        SCOPED_TRACE(std::string(P::name) + " count " + row[0]);
        nist_kat_drbg random(hex<48>(row[1]));
        auto pair = hqc::generate_key_pair<P>(random);
        ASSERT_TRUE(pair.is_ok());
        const auto& keys = pair.unwrap();
        EXPECT_EQ(sha256_hex(keys.ek.bytes), row[2]);
        EXPECT_EQ(to_hex(keys.dk.seed().reveal()), row[3]);
        auto sent = hqc::encapsulate(keys.ek, random);
        ASSERT_TRUE(sent.is_ok());
        EXPECT_EQ(sha256_hex(sent.unwrap().ciphertext.bytes), row[4]);
        EXPECT_EQ(to_hex(sent.unwrap().shared_secret.reveal()), row[5]);
        EXPECT_EQ(to_hex(hqc::decapsulate(keys.dk, sent.unwrap().ciphertext).reveal()), row[5]);
    }
}

template <class P>
void reed_solomon_vectors(const std::string& fixture)
{
    const auto rows = read_fixture(fixture);
    ASSERT_EQ(rows.size(), 200u);
    for (const auto& row : rows) {
        ASSERT_EQ(row.size(), 8u);
        SCOPED_TRACE(row[0] + " " + row[1]);
        const auto message = hex<P::k>(row[1]);
        std::array<u8, P::n1> word{};
        detail::reed_solomon_encode<P>(word, message);
        EXPECT_EQ(to_hex(word), row[2]);
        const auto corrupted = hex<P::n1>(row[3]);
        std::array<u8, P::k> decoded{};
        detail::reed_solomon_trace<P> trace;
        detail::reed_solomon_decode<P>(decoded, corrupted, &trace);
        EXPECT_EQ(to_hex(trace.syndromes), row[4]);
        EXPECT_EQ(to_hex(trace.sigma), row[5]);
        EXPECT_EQ(to_hex(trace.error_positions), row[6]);
        EXPECT_EQ(to_hex(decoded), row[7]);
        if (row[0].rfind("exceeds", 0) != 0 && row[0].rfind("full", 0) != 0) {   // within the code's capacity
            EXPECT_EQ(decoded, message);
        }
    }
}

template <class P>
std::size_t weight(const detail::vec<P>& v)
{
    std::size_t w = 0;
    for (std::size_t i = 0; i < P::n; ++i)
        w += (v[i / 64] >> (i % 64)) & 1;
    for (std::size_t i = P::n; i < 64 * P::words; ++i)
        w += 1000000 * ((v[i / 64] >> (i % 64)) & 1);   // a bit at or above n is an error
    return w;
}

// a b mod X^n - 1 the plain way: b rotated to every set bit of a. Variable time; the test's own
template <class P>
detail::vec<P> multiply_plainly(const detail::vec<P>& a, const detail::vec<P>& b)
{
    detail::vec<P> out{};
    for (std::size_t i = 0; i < P::n; ++i) {
        if (((a[i / 64] >> (i % 64)) & 1) == 0)
            continue;
        for (std::size_t j = 0; j < P::n; ++j)
            if ((b[j / 64] >> (j % 64)) & 1) {
                const std::size_t at = (i + j) % P::n;
                out[at / 64] ^= u64{1} << (at % 64);
            }
    }
    return out;
}

template <class P>
secret_bytes<32> seed_of(std::uint8_t first)
{
    std::array<std::uint8_t, 32> s{};
    for (std::size_t i = 0; i < 32; ++i)
        s[i] = static_cast<std::uint8_t>(first + 3 * i);
    return secret_bytes<32>(std::move(s));
}

template <class P>
secret_bytes<P::k> message_of(std::uint8_t first)
{
    std::array<std::uint8_t, P::k> m{};
    for (std::size_t i = 0; i < P::k; ++i)
        m[i] = static_cast<std::uint8_t>(first ^ (i * 29));
    return secret_bytes<P::k>(std::move(m));
}

constexpr std::array<std::uint8_t, 16> a_salt{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};

// The rejection key, from the specification's definition and nothing of the library's but its hashes:
// sigma = SHAKE256(seed || k)[32, 32 + k), K = SHA3-256(SHA3-256(ek || 1) || sigma || c || 3)
template <class P>
std::string rejection_key(const hqc::key_pair<P>& keys, const hqc::ciphertext<P>& c)
{
    using namespace snicholls::crypto::detail;
    shake256 x;
    x.update(keys.dk.seed().reveal());
    const std::uint8_t k = static_cast<std::uint8_t>(P::k), one = 1, three = 3;
    x.update(std::span<const std::uint8_t>(&k, 1));
    std::array<std::uint8_t, 32 + P::k> expanded{};
    x.squeeze(expanded);
    sha3_256 h;
    h.update(keys.ek.bytes);
    h.update(std::span<const std::uint8_t>(&one, 1));
    const auto h_ek = h.finish();
    sha3_256 j;
    j.update(h_ek);
    j.update(std::span<const std::uint8_t>(expanded).subspan(32));
    j.update(c.bytes);
    j.update(std::span<const std::uint8_t>(&three, 1));
    return to_hex(j.finish());
}

template <class P>
void modified_ciphertexts_give_the_rejection_key()
{
    const auto keys = hqc::generate_key_pair<P>(seed_of<P>(41));
    const auto sent = hqc::encapsulate(keys.ek, message_of<P>(9), a_salt).unwrap();
    const std::string shared = to_hex(sent.shared_secret.reveal());
    ASSERT_EQ(to_hex(hqc::decapsulate(keys.dk, sent.ciphertext).reveal()), shared);
    EXPECT_NE(rejection_key(keys, sent.ciphertext), shared);

    // One bit of u, of v and of the salt; the first and the last byte; and a bit of u above bit n - 1
    const std::size_t u_last = P::vector_bytes - 1, v_first = P::vector_bytes, salt_first = P::vector_bytes + P::code_bytes;
    struct change {
        std::size_t at;
        std::uint8_t bit;
    };
    const change changes[] = {{0, 0x01},         {u_last / 2, 0x10},     {u_last, 0x01},
                                                           {u_last, 0x80},    {v_first, 0x01},        {v_first + P::code_bytes / 2, 0x40},
                                                           {salt_first, 0x01}, {P::ciphertext_bytes - 1, 0x80}};
    for (const auto& [at, bit] : changes) {
        SCOPED_TRACE("byte " + std::to_string(at));
        auto modified = sent.ciphertext;
        modified.bytes[at] ^= bit;
        const std::string got = to_hex(hqc::decapsulate(keys.dk, modified).reveal());
        EXPECT_NE(got, shared);
        EXPECT_EQ(got, rejection_key(keys, modified));
    }
    // A ciphertext for another key, and one of zeros
    const auto other = hqc::generate_key_pair<P>(seed_of<P>(42));
    EXPECT_EQ(to_hex(hqc::decapsulate(other.dk, sent.ciphertext).reveal()), rejection_key(other, sent.ciphertext));
    const hqc::ciphertext<P> zeros{};
    EXPECT_EQ(to_hex(hqc::decapsulate(keys.dk, zeros).reveal()), rejection_key(keys, zeros));
}

} // namespace

TEST(CryptoHqcKnownAnswers, Hqc1ReferenceRelease510) { known_answer_tests<hqc::hqc_1>("hqc/hqc_1_kat.txt"); }
TEST(CryptoHqcKnownAnswers, Hqc3ReferenceRelease510) { known_answer_tests<hqc::hqc_3>("hqc/hqc_3_kat.txt"); }
TEST(CryptoHqcKnownAnswers, Hqc5ReferenceRelease510) { known_answer_tests<hqc::hqc_5>("hqc/hqc_5_kat.txt"); }

// The generator itself: the first seed of the request file is the first 48 bytes from entropy 00 01 .. 2f
TEST(CryptoHqcKnownAnswers, TheTestGeneratorGivesTheFirstSeedOfTheRequestFile)
{
    std::array<std::uint8_t, 48> entropy{};
    for (std::size_t i = 0; i < 48; ++i)
        entropy[i] = static_cast<std::uint8_t>(i);
    nist_kat_drbg random(entropy);
    std::array<std::byte, 48> seed{};
    ASSERT_EQ(random.fill(seed.data(), seed.size()), std::errc{});
    std::array<std::uint8_t, 48> bytes{};
    for (std::size_t i = 0; i < 48; ++i)
        bytes[i] = std::to_integer<std::uint8_t>(seed[i]);
    EXPECT_EQ(to_hex(bytes), read_fixture("hqc/hqc_3_kat.txt")[0][1]);
    EXPECT_EQ(to_hex(bytes), "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7056a8c266f9ef97ed08541dbd2e1ffa1");
}

TEST(CryptoHqcReedSolomon, Hqc1ReferenceVectors) { reed_solomon_vectors<hqc::hqc_1>("hqc/hqc_1_rs.txt"); }
TEST(CryptoHqcReedSolomon, Hqc3ReferenceVectors) { reed_solomon_vectors<hqc::hqc_3>("hqc/hqc_3_rs.txt"); }
TEST(CryptoHqcReedSolomon, Hqc5ReferenceVectors) { reed_solomon_vectors<hqc::hqc_5>("hqc/hqc_5_rs.txt"); }

TEST(CryptoHqcDecapsulation, AModifiedCiphertextGivesTheRejectionKeyHqc1) { modified_ciphertexts_give_the_rejection_key<hqc::hqc_1>(); }
TEST(CryptoHqcDecapsulation, AModifiedCiphertextGivesTheRejectionKeyHqc3) { modified_ciphertexts_give_the_rejection_key<hqc::hqc_3>(); }
TEST(CryptoHqcDecapsulation, AModifiedCiphertextGivesTheRejectionKeyHqc5) { modified_ciphertexts_give_the_rejection_key<hqc::hqc_5>(); }

TEST(CryptoHqcKeys, TheSameSeedGivesTheSameKeyAndADifferentOneForEachParameterSet)
{
    const auto a = hqc::generate_key_pair<hqc::hqc_1>(seed_of<hqc::hqc_1>(1));
    const auto b = hqc::generate_key_pair<hqc::hqc_1>(seed_of<hqc::hqc_1>(1));
    const auto c = hqc::generate_key_pair<hqc::hqc_1>(seed_of<hqc::hqc_1>(2));
    EXPECT_EQ(a.ek, b.ek);
    EXPECT_NE(a.ek, c.ek);
    EXPECT_EQ(hqc::encapsulation_key_of(a.dk), a.ek);
    EXPECT_EQ(hqc::encapsulation_key_of(a.dk.clone()), a.ek);
    EXPECT_TRUE(a.dk.seed() == seed_of<hqc::hqc_1>(1));
    // The seed is hashed with the set's k: the first 32 bytes (seed_ek) differ between sets
    const auto d = hqc::generate_key_pair<hqc::hqc_3>(seed_of<hqc::hqc_3>(1));
    EXPECT_NE(to_hex(std::span<const std::uint8_t>(a.ek.bytes).first(32)), to_hex(std::span<const std::uint8_t>(d.ek.bytes).first(32)));
    // The default parameter set is HQC-3
    const auto e = hqc::generate_key_pair(seed_of<hqc::hqc_3>(1));
    EXPECT_EQ(e.ek, d.ek);
}

TEST(CryptoHqcKeys, FromBytesRefusesWrongLengthsAndNonCanonicalKeys)
{
    using P = hqc::hqc_1;
    const auto keys = hqc::generate_key_pair<P>(seed_of<P>(5));
    std::vector<std::uint8_t> bytes(keys.ek.bytes.begin(), keys.ek.bytes.end());
    ASSERT_TRUE(hqc::encapsulation_key<P>::from_bytes(bytes).is_ok());
    EXPECT_EQ(hqc::encapsulation_key<P>::from_bytes(bytes).unwrap(), keys.ek);
    bytes.push_back(0);
    EXPECT_EQ(hqc::encapsulation_key<P>::from_bytes(bytes).unwrap_err(), errc::invalid_length);
    bytes.pop_back();
    bytes.pop_back();
    EXPECT_EQ(hqc::encapsulation_key<P>::from_bytes(bytes).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(hqc::encapsulation_key<P>::from_bytes({}).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(hqc::encapsulation_key<hqc::hqc_3>::from_bytes(keys.ek.bytes).unwrap_err(), errc::invalid_length);

    // n = 17669 = 8 * 2208 + 5: bits 5, 6 and 7 of the last byte are not part of s
    for (const std::uint8_t stray : std::array<std::uint8_t, 4>{0x20, 0x40, 0x80, 0xe0}) {
        auto key = keys.ek;
        key.bytes.back() |= stray;
        EXPECT_FALSE(key.is_canonical());
        EXPECT_EQ(hqc::encapsulation_key<P>::from_bytes(key.bytes).unwrap_err(), errc::invalid_public_key);
        EXPECT_EQ(hqc::encapsulate(key, message_of<P>(1), a_salt).unwrap_err(), errc::invalid_public_key);
        failing_source never_asked{0};
        EXPECT_EQ(hqc::encapsulate(key, never_asked).unwrap_err(), errc::invalid_public_key);
        EXPECT_EQ(never_asked.calls_until_failure, 0);
    }
    auto top = keys.ek;   // bit n - 1 itself is part of s
    top.bytes.back() ^= 0x10;
    EXPECT_TRUE(top.is_canonical());
    EXPECT_TRUE(hqc::encapsulate(top, message_of<P>(1), a_salt).is_ok());

    EXPECT_TRUE(hqc::ciphertext<P>::from_bytes(std::vector<std::uint8_t>(P::ciphertext_bytes)).is_ok());
    EXPECT_EQ(hqc::ciphertext<P>::from_bytes(std::vector<std::uint8_t>(P::ciphertext_bytes - 1)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(hqc::ciphertext<P>::from_bytes(std::vector<std::uint8_t>(P::ciphertext_bytes + 1)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(hqc::ciphertext<P>::from_bytes({}).unwrap_err(), errc::invalid_length);

    const std::vector<std::uint8_t> seed(32, 7);
    ASSERT_TRUE(hqc::decapsulation_key<P>::from_bytes(seed).is_ok());
    EXPECT_EQ(to_hex(hqc::decapsulation_key<P>::from_bytes(seed).unwrap().seed().reveal()), to_hex(seed));
    EXPECT_EQ(hqc::decapsulation_key<P>::from_bytes(std::vector<std::uint8_t>(31)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(hqc::decapsulation_key<P>::from_bytes(std::vector<std::uint8_t>(33)).unwrap_err(), errc::invalid_length);
}

TEST(CryptoHqcEncapsulation, IsDeterministicInItsRandomnessAndTheSaltIsSent)
{
    using P = hqc::hqc_1;
    const auto keys = hqc::generate_key_pair<P>(seed_of<P>(77));
    const auto a = hqc::encapsulate(keys.ek, message_of<P>(1), a_salt).unwrap();
    const auto b = hqc::encapsulate(keys.ek, message_of<P>(1), a_salt).unwrap();
    const auto c = hqc::encapsulate(keys.ek, message_of<P>(2), a_salt).unwrap();
    auto salt = a_salt;
    salt[0] ^= 1;
    const auto d = hqc::encapsulate(keys.ek, message_of<P>(1), salt).unwrap();
    EXPECT_EQ(a.ciphertext, b.ciphertext);
    EXPECT_TRUE(a.shared_secret == b.shared_secret);
    EXPECT_NE(a.ciphertext, c.ciphertext);
    EXPECT_FALSE(a.shared_secret == c.shared_secret);
    EXPECT_NE(a.ciphertext, d.ciphertext);
    EXPECT_FALSE(a.shared_secret == d.shared_secret);
    EXPECT_EQ(to_hex(std::span<const std::uint8_t>(a.ciphertext.bytes).last(16)), to_hex(a_salt));
    for (const auto* sent : {&a, &c, &d})
        EXPECT_TRUE(hqc::decapsulate(keys.dk, sent->ciphertext) == sent->shared_secret);
    // v has no bits beyond the code's length, and u none at or above n
    EXPECT_EQ(a.ciphertext.bytes[P::vector_bytes - 1] >> (P::n % 8), 0);
}

TEST(CryptoHqcRandomSource, AFailingSourceGivesNothing)
{
    using P = hqc::hqc_1;
    failing_source at_once{0};
    EXPECT_EQ(hqc::generate_key_pair<P>(at_once).unwrap_err(), errc::random_failed);
    failing_source good{100};
    auto keys = hqc::generate_key_pair<P>(good);
    ASSERT_TRUE(keys.is_ok());
    failing_source for_m{0}, for_salt{1}, fine{2};
    EXPECT_EQ(hqc::encapsulate(keys.unwrap().ek, for_m).unwrap_err(), errc::random_failed);
    EXPECT_EQ(hqc::encapsulate(keys.unwrap().ek, for_salt).unwrap_err(), errc::random_failed);
    auto sent = hqc::encapsulate(keys.unwrap().ek, fine);
    ASSERT_TRUE(sent.is_ok());
    EXPECT_TRUE(hqc::decapsulate(keys.unwrap().dk, sent.unwrap().ciphertext) == sent.unwrap().shared_secret);
}

TEST(CryptoHqcVectors, SampledVectorsHaveExactlyTheirWeight)
{
    using P = hqc::hqc_3;
    for (std::uint8_t seed = 0; seed < 20; ++seed) {
        detail::xof ctx;
        ctx.update(std::span<const std::uint8_t>(&seed, 1));
        detail::vec<P> uniform{}, biased{}, dense{};
        detail::sample_fixed_weight_uniform<P>(ctx, uniform, P::omega);
        detail::sample_fixed_weight_biased<P>(ctx, biased, P::omega_r);
        detail::sample_vector<P>(ctx, dense);
        EXPECT_EQ(weight<P>(uniform), P::omega);
        EXPECT_EQ(weight<P>(biased), P::omega_r);
        EXPECT_LT(weight<P>(dense), P::n);   // no bit at or above n
        EXPECT_GT(weight<P>(dense), P::n / 3);
    }
}

TEST(CryptoHqcVectors, ReductionModuloNIsExactBelowTwoToTheTwentyFour)
{
    std::size_t wrong = 0;
    for (std::uint32_t x = 0; x < (1u << 24); ++x) {
        wrong += detail::reduce_mod_n<hqc::hqc_1>(x) != x % hqc::hqc_1::n;
        wrong += detail::reduce_mod_n<hqc::hqc_3>(x) != x % hqc::hqc_3::n;
        wrong += detail::reduce_mod_n<hqc::hqc_5>(x) != x % hqc::hqc_5::n;
    }
    EXPECT_EQ(wrong, 0u);
}

TEST(CryptoHqcVectors, MultiplicationAgreesWithRotatingAndAdding)
{
    using P = hqc::hqc_1;
    const std::uint8_t seed = 99;
    detail::xof ctx;
    ctx.update(std::span<const std::uint8_t>(&seed, 1));
    detail::vec<P> sparse{}, dense{}, other{}, product{}, swapped{}, one{}, top{};
    detail::sample_fixed_weight_biased<P>(ctx, sparse, P::omega);
    detail::sample_vector<P>(ctx, dense);
    detail::sample_vector<P>(ctx, other);
    detail::multiply<P>(product, sparse, dense);
    detail::multiply<P>(swapped, dense, sparse);
    EXPECT_EQ(product, multiply_plainly<P>(sparse, dense));
    EXPECT_EQ(product, swapped);
    // 1 is the identity, and X^(n-1) X = 1
    one[0] = 1;
    detail::multiply<P>(product, dense, one);
    EXPECT_EQ(product, dense);
    top[(P::n - 1) / 64] = u64{1} << ((P::n - 1) % 64);
    detail::vec<P> x{};
    x[0] = 2;
    detail::multiply<P>(product, top, x);
    EXPECT_EQ(product, one);
    // (a + b) c = a c + b c
    detail::vec<P> sum{}, left{}, ac{}, bc{};
    for (std::size_t i = 0; i < P::words; ++i)
        sum[i] = dense[i] ^ other[i];
    detail::multiply<P>(left, sum, sparse);
    detail::multiply<P>(ac, dense, sparse);
    detail::multiply<P>(bc, other, sparse);
    for (std::size_t i = 0; i < P::words; ++i)
        ac[i] ^= bc[i];
    EXPECT_EQ(left, ac);
}

TEST(CryptoHqcCode, TheConcatenatedCodeCorrectsTheNoiseOfADecryption)
{
    using P = hqc::hqc_3;
    std::array<u8, P::k> message{}, decoded{};
    for (std::size_t i = 0; i < P::k; ++i)
        message[i] = static_cast<u8>(251 * i + 7);
    detail::code_vec<P> word{};
    detail::code_encode<P>(word, message);
    // Sixteen whole Reed-Muller blocks destroyed (the Reed-Solomon code's capacity), and bits flipped in the rest
    for (std::size_t block = 0; block < P::delta; ++block)
        for (std::size_t w = 0; w < P::n2 / 64; ++w)
            word[(3 * block) * (P::n2 / 64) + w] ^= 0x5a5a5a5a5a5a5a5au ^ (w * 0x0123456789abcdefu);
    for (std::size_t w = 0; w < P::code_words; w += 3)
        word[w] ^= u64{1} << (w % 64);
    detail::code_decode<P>(decoded, word);
    EXPECT_EQ(decoded, message);
}
