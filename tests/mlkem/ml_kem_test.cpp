//
//  ml_kem_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// ML-KEM (FIPS 203). Official vectors first: NIST's ACVP keyGen and encapDecap vectors (every group of the three
// parameter sets), Wycheproof's ML-KEM files, C2SP CCTV's "unlucky" vectors and the accumulated vectors of the Go
// standard library; then the standard's input checks, implicit rejection, the random-source forms, and the
// arithmetic's identities. Provenance of the fixtures: tests/fixtures/README.md.
#include <snicholls/crypto/mlkem/ml_kem.hpp>

#include <snicholls/core/interfaces/random_source_reference.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/test/fixtures.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

namespace mlkem = snicholls::crypto::mlkem;
namespace d = snicholls::crypto::mlkem::detail;
using snicholls::crypto::errc;
using snicholls::crypto::secret_bytes;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::read_fixture;
using snicholls::crypto::test::to_hex;

// FIPS 203, table 3
static_assert(mlkem::encapsulation_key_size<2> == 800 && mlkem::decapsulation_key_size<2> == 1632 && mlkem::ciphertext_size<2> == 768);
static_assert(mlkem::encapsulation_key_size<3> == 1184 && mlkem::decapsulation_key_size<3> == 2400 && mlkem::ciphertext_size<3> == 1088);
static_assert(mlkem::encapsulation_key_size<4> == 1568 && mlkem::decapsulation_key_size<4> == 3168 && mlkem::ciphertext_size<4> == 1568);
static_assert(mlkem::ml_kem_768::public_key_size == 1184 && mlkem::ml_kem_768::secret_key_size == 2400 &&
              mlkem::ml_kem_768::ciphertext_size == 1088 && mlkem::ml_kem_768::shared_secret_size == 32 &&
              mlkem::ml_kem_768::key_seed_size == 64 && mlkem::ml_kem_768::encapsulation_seed_size == 32);

// A decapsulation key is secret: it moves, it does not copy
static_assert(!std::is_copy_constructible_v<mlkem::decapsulation_key<3>>);
static_assert(!std::is_copy_assignable_v<mlkem::decapsulation_key<3>>);
static_assert(std::is_nothrow_move_constructible_v<mlkem::decapsulation_key<3>>);
// and neither key can be made from nothing, or from bytes without the checks
static_assert(!std::is_default_constructible_v<mlkem::encapsulation_key<3>>);
static_assert(!std::is_default_constructible_v<mlkem::decapsulation_key<3>>);
static_assert(!std::is_constructible_v<mlkem::encapsulation_key<3>, std::array<std::uint8_t, 1184>>);

// FIPS 203 appendix A: the first entries of the two tables, and 128^-1
static_assert(d::zetas[0] == 1 && d::zetas[1] == 1729 && d::zetas[2] == 2580 && d::zetas[3] == 3289);
static_assert(d::gammas[0] == 17 && d::gammas[1] == 3329 - 17 && d::gammas[2] == 2761 && d::gammas[3] == 3329 - 2761);
static_assert(d::multiply(128, 3303) == 1);

namespace {

// The NTT and its inverse undo each other, and the transform of 1 is 1 in every slot's constant term
constexpr bool ntt_round_trip()
{
    d::poly f{};
    for (std::size_t i = 0; i < 256; ++i)
        f[i] = static_cast<std::uint16_t>((i * i * 7 + 13 * i + 5) % 3329);
    d::poly g = f;
    d::ntt(g);
    d::inverse_ntt(g);
    return g == f;
}
static_assert(ntt_round_trip());

// Compress_d and Decompress_d over every input, against the definition written with a division (public here)
template <std::size_t D>
constexpr bool compression_is_the_definition()
{
    for (std::uint32_t x = 0; x < 3329; ++x) {
        const std::uint32_t expected = (((x << D) + 1664) / 3329) & ((1u << D) - 1);
        if (std::uint32_t{d::compress<D>(static_cast<std::uint16_t>(x))} != expected)
            return false;
    }
    for (std::uint32_t y = 0; y < (1u << D); ++y) {
        const std::uint32_t expected = (y * 3329 + (1u << (D - 1))) >> D;
        if (std::uint32_t{d::decompress<D>(static_cast<std::uint16_t>(y))} != expected)
            return false;
        // section 4.2.1: Compress_d(Decompress_d(y)) = y for d < 12
        if (std::uint32_t{d::compress<D>(d::decompress<D>(static_cast<std::uint16_t>(y)))} != y)
            return false;
    }
    return true;
}
static_assert(compression_is_the_definition<1>());
static_assert(compression_is_the_definition<4>());
static_assert(compression_is_the_definition<5>());
static_assert(compression_is_the_definition<10>());
static_assert(compression_is_the_definition<11>());

// NIST ACVP ML-KEM-keyGen-FIPS203, tcId 26 (ML-KEM-768), computed by the compiler: the keys by their SHA-256, as
// the fixture holds them; then an encapsulation to that key and both decapsulations
constexpr auto acvp_d = hex<32>("662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb");
constexpr auto acvp_z = hex<32>("c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05");

constexpr bool acvp_key_generation_at_compile_time()
{
    const auto pair = mlkem::keygen_internal<3>(acvp_d, acvp_z);
    return snicholls::crypto::detail::sha256::hash(pair.ek.bytes()) ==
               hex<32>("1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165") &&
           snicholls::crypto::detail::sha256::hash(pair.dk.reveal()) ==
               hex<32>("c9080ab64d442e821563837d4212f611ee0f7cdeca271e7f9623a4c7dd2c5a6a");
}
static_assert(acvp_key_generation_at_compile_time());

constexpr bool round_trip_at_compile_time()
{
    const auto pair = mlkem::keygen_internal<3>(acvp_d, acvp_z);
    const auto sent = mlkem::encaps_internal(pair.ek, acvp_z);
    if (!(mlkem::decaps(pair.dk, sent.ct) == sent.shared_secret))
        return false;
    auto damaged = sent.ct;
    damaged[5] ^= 1;
    return !(mlkem::decaps(pair.dk, damaged) == sent.shared_secret);
}
static_assert(round_trip_at_compile_time());

template <std::size_t N>
std::array<std::uint8_t, N> fixed(const std::string& text)
{
    return hex<N>(text);
}

std::string sha256_hex(std::span<const std::uint8_t> bytes)
{
    return to_hex(snicholls::crypto::detail::sha256::hash(bytes));
}

// A source that hands out the bytes it was given, in order, and fails when they run out
struct scripted_source {
    std::span<const std::uint8_t> bytes;
    std::size_t at = 0;

    constexpr std::errc fill(std::byte* data, std::size_t size) noexcept
    {
        if (size > bytes.size() - at)
            return std::errc::resource_unavailable_try_again;
        for (std::size_t i = 0; i < size; ++i)
            data[i] = std::byte{bytes[at++]};
        return std::errc{};
    }
};

// SHAKE128 as a stream of test inputs (the accumulated vectors)
struct shake_stream {
    snicholls::crypto::detail::shake128 xof;

    template <std::size_t N>
    std::array<std::uint8_t, N> next()
    {
        return xof.squeeze<N>();
    }
};

const char* fixture_number(std::size_t k)
{
    return k == 2 ? "512" : k == 3 ? "768" : "1024";
}

// NIST's ACVP vectors of one parameter set: every test of every group
template <std::size_t K>
void acvp()
{
    const auto rows = read_fixture(std::string("acvp/ml_kem_") + fixture_number(K) + ".txt");
    int keygen = 0, encap = 0, decap = 0, rejected = 0, dkcheck = 0, dk_refused = 0, ekcheck = 0, ek_refused = 0;
    for (const auto& r : rows) {
        const std::string& kind = r[0];
        const std::string id = "tcId " + r[1];
        if (kind == "keygen") {
            const auto pair = mlkem::keygen_internal<K>(fixed<32>(r[2]), fixed<32>(r[3]));
            EXPECT_EQ(sha256_hex(pair.ek.bytes()), r[4]) << id;
            EXPECT_EQ(sha256_hex(pair.dk.reveal()), r[5]) << id;
            ++keygen;
        } else if (kind == "encap") {
            const auto ek = mlkem::encapsulation_key<K>::from_bytes(hex_bytes(r[2]));
            ASSERT_TRUE(ek.is_ok()) << id;
            const auto sent = mlkem::encaps_internal(ek.unwrap(), fixed<32>(r[3]));
            EXPECT_EQ(to_hex(sent.ct), r[4]) << id;
            EXPECT_EQ(to_hex(sent.shared_secret.reveal()), r[5]) << id;
            ++encap;
        } else if (kind == "decap") {
            const auto dk = mlkem::decapsulation_key<K>::from_bytes(hex_bytes(r[3]));
            ASSERT_TRUE(dk.is_ok()) << id;
            const auto c = hex_bytes(r[4]);
            const auto key = mlkem::decaps(dk.unwrap(), std::span<const std::uint8_t>(c));
            ASSERT_TRUE(key.is_ok()) << id;
            // a modified ciphertext ("failed") is not refused: the vector's k is the implicit-rejection key
            EXPECT_EQ(to_hex(key.unwrap().reveal()), r[5]) << id;
            ++decap;
            rejected += r[2] == "failed";
        } else if (kind == "dkcheck") {
            const auto dk = mlkem::decapsulation_key<K>::from_bytes(hex_bytes(r[3]));
            EXPECT_EQ(dk.is_ok(), r[2] == "passed") << id;
            if (!dk.is_ok()) {
                EXPECT_EQ(dk.unwrap_err(), errc::invalid_private_key) << id;
                ++dk_refused;
            }
            ++dkcheck;
        } else if (kind == "ekcheck") {
            const auto ek = mlkem::encapsulation_key<K>::from_bytes(hex_bytes(r[3]));
            EXPECT_EQ(ek.is_ok(), r[2] == "passed") << id;
            if (!ek.is_ok()) {
                EXPECT_EQ(ek.unwrap_err(), errc::invalid_public_key) << id;
                ++ek_refused;
            }
            ++ekcheck;
        } else {
            ADD_FAILURE() << "unknown line " << kind;
        }
    }
    EXPECT_EQ(keygen, 25);
    EXPECT_EQ(encap, 25);
    EXPECT_EQ(decap, 10);
    EXPECT_EQ(rejected, 5);
    EXPECT_EQ(dkcheck, 10);
    EXPECT_EQ(dk_refused, 5);
    EXPECT_EQ(ekcheck, 10);
    EXPECT_EQ(ek_refused, 5);
    std::printf("ACVP ML-KEM-%s: %d keyGen, %d encapsulation, %d decapsulation (%d implicit rejections), "
                "%d decapsulation-key checks (%d refused), %d encapsulation-key checks (%d refused)\n",
                fixture_number(K), keygen, encap, decap, rejected, dkcheck, dk_refused, ekcheck, ek_refused);
}

// Wycheproof's vectors of one parameter set (the subset scripts/generate_kem_fixtures.py keeps)
template <std::size_t K>
void wycheproof(int expected_tests)
{
    const auto rows = read_fixture(std::string("wycheproof/mlkem_") + fixture_number(K) + ".txt");
    int keygen = 0, valid = 0, bad_length = 0, bad_key = 0;
    for (const auto& r : rows) {
        const std::string& kind = r[0];
        const std::string id = kind + " tcId " + r[1];
        const bool is_valid = r[2] == "valid";
        ASSERT_TRUE(is_valid || r[2] == "invalid") << id;
        if (kind == "keygen") {
            ASSERT_TRUE(is_valid) << id;
            const auto seed = fixed<64>(r[3]);
            const auto pair = mlkem::ml_kem<K>::derive_key_pair(seed).unwrap();
            EXPECT_EQ(sha256_hex(pair.public_key.bytes()), r[4]) << id;
            EXPECT_EQ(sha256_hex(pair.secret_key.reveal()), r[5]) << id;
            ++keygen;
        } else if (kind == "seed") {
            // decapsulation with the key of a seed. A seed that is not 64 bytes cannot be given at all: the
            // function takes exactly 64, which is FIPS 203's check of that input
            const auto seed = hex_bytes(r[3]);
            const auto c = hex_bytes(r[4]);
            if (seed.size() != 64) {
                EXPECT_FALSE(is_valid) << id;
                ++bad_length;
                continue;
            }
            const auto pair = mlkem::keygen_internal<K>(std::span<const std::uint8_t>(seed).first<32>(),
                                                        std::span<const std::uint8_t>(seed).last<32>());
            const auto key = mlkem::decaps(pair.dk, std::span<const std::uint8_t>(c));
            if (is_valid) {
                ASSERT_TRUE(key.is_ok()) << id;
                EXPECT_EQ(to_hex(key.unwrap().reveal()), r[5]) << id;
                ++valid;
            } else {
                ASSERT_FALSE(key.is_ok()) << id;
                EXPECT_EQ(key.unwrap_err(), errc::invalid_length) << id;
                EXPECT_NE(c.size(), mlkem::ciphertext_size<K>) << id;
                ++bad_length;
            }
        } else if (kind == "encaps") {
            const auto bytes = hex_bytes(r[3]);
            const auto ek = mlkem::encapsulation_key<K>::from_bytes(bytes);
            if (is_valid) {
                ASSERT_TRUE(ek.is_ok()) << id;
                const auto sent = mlkem::encaps_internal(ek.unwrap(), fixed<32>(r[4]));
                EXPECT_EQ(to_hex(sent.ct), r[5]) << id;
                EXPECT_EQ(to_hex(sent.shared_secret.reveal()), r[6]) << id;
                ++valid;
            } else {
                ASSERT_FALSE(ek.is_ok()) << id;
                if (bytes.size() != mlkem::encapsulation_key_size<K>) {
                    EXPECT_EQ(ek.unwrap_err(), errc::invalid_length) << id;
                    ++bad_length;
                } else {
                    EXPECT_EQ(ek.unwrap_err(), errc::invalid_public_key) << id;
                    ++bad_key;
                }
            }
        } else if (kind == "dk") {
            const auto bytes = hex_bytes(r[3]);
            const auto c = hex_bytes(r[4]);
            const auto dk = mlkem::decapsulation_key<K>::from_bytes(bytes);
            if (bytes.size() != mlkem::decapsulation_key_size<K>) {
                EXPECT_FALSE(is_valid) << id;
                ASSERT_FALSE(dk.is_ok()) << id;
                EXPECT_EQ(dk.unwrap_err(), errc::invalid_length) << id;
                ++bad_length;
            } else if (!dk.is_ok()) {
                EXPECT_FALSE(is_valid) << id;
                EXPECT_EQ(dk.unwrap_err(), errc::invalid_private_key) << id;
                ++bad_key;
            } else {
                const auto key = mlkem::decaps(dk.unwrap(), std::span<const std::uint8_t>(c));
                if (is_valid) {
                    ASSERT_TRUE(key.is_ok()) << id;
                    EXPECT_EQ(to_hex(key.unwrap().reveal()), r[5]) << id;
                    ++valid;
                } else {
                    ASSERT_FALSE(key.is_ok()) << id;
                    EXPECT_EQ(key.unwrap_err(), errc::invalid_length) << id;
                    ++bad_length;
                }
            }
        } else {
            ADD_FAILURE() << "unknown line " << kind;
        }
    }
    EXPECT_EQ(keygen, 100);
    EXPECT_EQ(static_cast<int>(rows.size()), expected_tests);
    EXPECT_EQ(keygen + valid + bad_length + bad_key, expected_tests);
    std::printf("Wycheproof ML-KEM-%s: %d key generations, %d valid encapsulations and decapsulations reproduced, "
                "%d wrong lengths and %d bad keys refused\n",
                fixture_number(K), keygen, valid, bad_length, bad_key);
}

// The accumulated vectors of the Go standard library (crypto/mlkem, mlkem_test.go, TestAccumulated, Go 1.24.0):
// a SHAKE128 stream of nothing gives, for each test, d || z, then m, then a random ciphertext; ek, the
// ciphertext, the shared secret and the implicit-rejection key of the random ciphertext are hashed into a second
// SHAKE128, whose first 32 bytes are the answer. (The scheme is C2SP CCTV's, for the final standard.)
std::string accumulated_768(int tests)
{
    shake_stream in;
    snicholls::crypto::detail::shake128 out;
    for (int i = 0; i < tests; ++i) {
        const auto seed = in.next<64>();
        const auto pair = mlkem::ml_kem_768::derive_key_pair(seed).unwrap();
        out.update(pair.public_key.bytes());
        const auto m = in.next<32>();
        const auto sent = mlkem::encaps_internal(pair.public_key, m);
        out.update(sent.ct);
        out.update(sent.shared_secret.reveal());
        EXPECT_TRUE(mlkem::decaps(pair.secret_key, sent.ct) == sent.shared_secret) << i;
        const auto random_ciphertext = in.next<1088>();
        out.update(mlkem::decaps(pair.secret_key, random_ciphertext).reveal());
    }
    return to_hex(out.squeeze<32>());
}

// The implicit-rejection key, by its definition: J(z || c) = SHAKE256(z || c, 32)
template <std::size_t K>
std::string rejection_key(const mlkem::decapsulation_key<K>& dk, std::span<const std::uint8_t> c)
{
    snicholls::crypto::detail::shake256 j;
    j.update(dk.reveal().template last<32>());
    j.update(c);
    return to_hex(j.squeeze<32>());
}

template <std::size_t K>
mlkem::key_pair<K> test_pair(std::uint8_t tag)
{
    std::array<std::uint8_t, 32> dd{}, zz{};
    for (std::size_t i = 0; i < 32; ++i) {
        dd[i] = static_cast<std::uint8_t>(tag + 3 * i);
        zz[i] = static_cast<std::uint8_t>(tag ^ (0xa5 + 5 * i));
    }
    return mlkem::keygen_internal<K>(dd, zz);
}

// Writes the 12-bit value v as coefficient i of an encoded vector (ByteEncode12's layout)
void set_coefficient(std::span<std::uint8_t> bytes, std::size_t i, std::uint32_t v)
{
    const std::size_t at = 3 * (i / 2);
    if (i % 2 == 0) {
        bytes[at] = static_cast<std::uint8_t>(v);
        bytes[at + 1] = static_cast<std::uint8_t>((bytes[at + 1] & 0xf0) | (v >> 8));
    } else {
        bytes[at + 1] = static_cast<std::uint8_t>((bytes[at + 1] & 0x0f) | ((v & 0x0f) << 4));
        bytes[at + 2] = static_cast<std::uint8_t>(v >> 4);
    }
}

template <std::size_t K>
void input_checks()
{
    const auto pair = test_pair<K>(static_cast<std::uint8_t>(K));
    using ek_type = mlkem::encapsulation_key<K>;
    using dk_type = mlkem::decapsulation_key<K>;

    // The keys key generation makes pass their own checks and come back the same
    std::vector<std::uint8_t> ek(pair.ek.bytes().begin(), pair.ek.bytes().end());
    std::vector<std::uint8_t> dk(pair.dk.reveal().begin(), pair.dk.reveal().end());
    ASSERT_TRUE(ek_type::from_bytes(ek).is_ok());
    EXPECT_TRUE(ek_type::from_bytes(ek).unwrap() == pair.ek);
    ASSERT_TRUE(dk_type::from_bytes(dk).is_ok());
    EXPECT_TRUE(dk_type::from_bytes(dk).unwrap() == pair.dk);
    EXPECT_EQ(to_hex(pair.dk.encapsulation_key_bytes()), to_hex(ek));

    // Lengths: empty, one short, one long
    for (const std::size_t n : {std::size_t{0}, ek.size() - 1, ek.size() + 1, dk.size()}) {
        const std::vector<std::uint8_t> wrong(n, 0);
        EXPECT_EQ(ek_type::from_bytes(wrong).unwrap_err(), errc::invalid_length) << n;
    }
    for (const std::size_t n : {std::size_t{0}, dk.size() - 1, dk.size() + 1, ek.size()}) {
        const std::vector<std::uint8_t> wrong(n, 0);
        EXPECT_EQ(dk_type::from_bytes(wrong).unwrap_err(), errc::invalid_length) << n;
    }

    // The modulus check: q - 1 is a coefficient, q and everything up to 4095 is not, at the first, an odd and the
    // last position of the vector; the seed rho is any 32 bytes
    for (const std::size_t i : {std::size_t{0}, std::size_t{1}, std::size_t{255}, std::size_t{256}, 256 * K - 1}) {
        auto changed = ek;
        set_coefficient(changed, i, 3328);
        EXPECT_TRUE(ek_type::from_bytes(changed).is_ok()) << i;
        for (const std::uint32_t v : {3329u, 3330u, 4095u}) {
            set_coefficient(changed, i, v);
            EXPECT_EQ(ek_type::from_bytes(changed).unwrap_err(), errc::invalid_public_key) << i << " " << v;
        }
    }
    {
        auto changed = ek;
        for (std::size_t i = 0; i < 32; ++i)
            changed[384 * K + i] = 0xff;
        EXPECT_TRUE(ek_type::from_bytes(changed).is_ok());
    }

    // The hash check: any change to the encapsulation key inside, or to the hash, is refused; the secret vector
    // and z are not covered by it
    for (const std::size_t at : {384 * K, 384 * K + 100, 768 * K + 31, 768 * K + 32, 768 * K + 63}) {
        auto changed = dk;
        changed[at] ^= 0x01;
        EXPECT_EQ(dk_type::from_bytes(changed).unwrap_err(), errc::invalid_private_key) << at;
    }
    for (const std::size_t at : {std::size_t{0}, 384 * K - 1, 768 * K + 64, 768 * K + 95}) {
        auto changed = dk;
        changed[at] ^= 0x01;
        EXPECT_TRUE(dk_type::from_bytes(changed).is_ok()) << at;
    }

    // The ciphertext's length
    const auto key = dk_type::from_bytes(dk).unwrap();
    for (const std::size_t n : {std::size_t{0}, mlkem::ciphertext_size<K> - 1, mlkem::ciphertext_size<K> + 1}) {
        const std::vector<std::uint8_t> wrong(n, 0);
        EXPECT_EQ(mlkem::decaps(key, std::span<const std::uint8_t>(wrong)).unwrap_err(), errc::invalid_length) << n;
    }
}

template <std::size_t K>
void implicit_rejection()
{
    const auto pair = test_pair<K>(static_cast<std::uint8_t>(40 + K));
    std::array<std::uint8_t, 32> m{};
    m[0] = 9;
    const auto sent = mlkem::encaps_internal(pair.ek, m);
    EXPECT_TRUE(mlkem::decaps(pair.dk, sent.ct) == sent.shared_secret);
    EXPECT_NE(to_hex(sent.shared_secret.reveal()), rejection_key(pair.dk, sent.ct));

    // One bit changed anywhere, in every polynomial of u and in v: the key is J(z || c), and never the real one
    const std::size_t size = mlkem::ciphertext_size<K>;
    for (const std::size_t at : {std::size_t{0}, std::size_t{1}, size / 3, size / 2, size - 160, size - 2, size - 1}) {
        for (const std::uint8_t bit : {std::uint8_t{0x01}, std::uint8_t{0x80}}) {
            auto c = sent.ct;
            c[at] ^= bit;
            const auto key = mlkem::decaps(pair.dk, c);
            EXPECT_EQ(to_hex(key.reveal()), rejection_key(pair.dk, c)) << at;
            EXPECT_FALSE(key == sent.shared_secret) << at;
        }
    }
    // Ciphertexts that are nobody's: all zero, all ones
    for (const std::uint8_t fill : {std::uint8_t{0x00}, std::uint8_t{0xff}}) {
        mlkem::ciphertext<K> c{};
        c.fill(fill);
        EXPECT_EQ(to_hex(mlkem::decaps(pair.dk, c).reveal()), rejection_key(pair.dk, c));
    }
    // Another key's ciphertext is rejected too, and differently by each key
    const auto other = test_pair<K>(static_cast<std::uint8_t>(80 + K));
    EXPECT_EQ(to_hex(mlkem::decaps(other.dk, sent.ct).reveal()), rejection_key(other.dk, sent.ct));
    // A different m gives a different ciphertext and secret
    m[0] = 10;
    const auto second = mlkem::encaps_internal(pair.ek, m);
    EXPECT_NE(to_hex(second.ct), to_hex(sent.ct));
    EXPECT_FALSE(second.shared_secret == sent.shared_secret);
}

template <std::size_t K>
void random_source_forms()
{
    // generate_key draws d, then z; encapsulate draws m
    std::array<std::uint8_t, 96> script{};
    for (std::size_t i = 0; i < script.size(); ++i)
        script[i] = static_cast<std::uint8_t>(17 * i + K);
    scripted_source source{script};
    auto pair = mlkem::generate_key<K>(source);
    ASSERT_TRUE(pair.is_ok());
    EXPECT_EQ(source.at, 64u);
    const auto expected = mlkem::keygen_internal<K>(std::span<const std::uint8_t>(script).first<32>(),
                                                    std::span<const std::uint8_t>(script).subspan<32, 32>());
    EXPECT_TRUE(pair.unwrap().ek == expected.ek);
    EXPECT_TRUE(pair.unwrap().dk == expected.dk);
    auto sent = mlkem::encapsulate(pair.unwrap().ek, source);
    ASSERT_TRUE(sent.is_ok());
    EXPECT_EQ(source.at, 96u);
    const auto expected_sent = mlkem::encaps_internal(expected.ek, std::span<const std::uint8_t>(script).last<32>());
    EXPECT_EQ(sent.unwrap().ct, expected_sent.ct);
    EXPECT_TRUE(sent.unwrap().shared_secret == expected_sent.shared_secret);

    // The source is dry now: nothing is made
    EXPECT_EQ(mlkem::encapsulate(expected.ek, source).unwrap_err(), errc::random_failed);
    EXPECT_EQ(mlkem::generate_key<K>(source).unwrap_err(), errc::random_failed);
    // and a source that gives d but not z makes no key
    scripted_source half{std::span<const std::uint8_t>(script).first(40)};
    EXPECT_EQ(mlkem::generate_key<K>(half).unwrap_err(), errc::random_failed);
    snicholls::unavailable_random_source none;
    EXPECT_EQ(mlkem::generate_key<K>(none).unwrap_err(), errc::random_failed);
    EXPECT_EQ(mlkem::encapsulate(expected.ek, none).unwrap_err(), errc::random_failed);

    // A test source: two key pairs differ, and each round trip agrees
    snicholls::test_random_source random{K};
    auto first = mlkem::generate_key<K>(random).unwrap();
    auto second = mlkem::generate_key<K>(random).unwrap();
    EXPECT_FALSE(first.ek == second.ek);
    auto to_first = mlkem::encapsulate(first.ek, random).unwrap();
    EXPECT_TRUE(mlkem::decaps(first.dk, to_first.ct) == to_first.shared_secret);
    EXPECT_FALSE(mlkem::decaps(second.dk, to_first.ct) == to_first.shared_secret);
}

// The same operations through the type generic code uses
template <std::size_t K>
void scheme_type()
{
    using kem = mlkem::ml_kem<K>;
    std::array<std::uint8_t, 64> seed{};
    for (std::size_t i = 0; i < 64; ++i)
        seed[i] = static_cast<std::uint8_t>(i * 11 + K);
    const auto pair = kem::derive_key_pair(seed).unwrap();
    const auto direct = mlkem::keygen_internal<K>(std::span<const std::uint8_t, 64>(seed).template first<32>(),
                                                  std::span<const std::uint8_t, 64>(seed).template last<32>());
    EXPECT_TRUE(pair.public_key == direct.ek);
    EXPECT_TRUE(pair.secret_key == direct.dk);

    const std::array<std::uint8_t, 32> m{1, 2, 3};
    auto sent = kem::encapsulate_derand(pair.public_key, m).unwrap();
    const auto direct_sent = mlkem::encaps_internal(direct.ek, m);
    EXPECT_EQ(sent.ciphertext, direct_sent.ct);
    EXPECT_TRUE(sent.shared_secret == direct_sent.shared_secret);
    EXPECT_TRUE(kem::decapsulate(pair.secret_key, sent.ciphertext).unwrap() == sent.shared_secret);

    const auto public_bytes = kem::public_key_bytes(pair.public_key);
    EXPECT_TRUE(kem::parse_public_key(public_bytes).unwrap() == pair.public_key);
    const auto secret_bytes_ = kem::secret_key_bytes(pair.secret_key);
    EXPECT_TRUE(kem::parse_secret_key(secret_bytes_.reveal()).unwrap() == pair.secret_key);
    EXPECT_EQ(kem::parse_public_key(std::span<const std::uint8_t>(public_bytes).first(10)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(kem::parse_secret_key(std::span<const std::uint8_t>(public_bytes)).unwrap_err(), errc::invalid_length);

    snicholls::test_random_source random{100 + K};
    auto made = kem::generate_key(random).unwrap();
    auto to_made = kem::encapsulate(made.public_key, random).unwrap();
    EXPECT_TRUE(kem::decapsulate(made.secret_key, to_made.ciphertext).unwrap() == to_made.shared_secret);
    snicholls::unavailable_random_source none;
    EXPECT_EQ(kem::generate_key(none).unwrap_err(), errc::random_failed);
    EXPECT_EQ(kem::encapsulate(made.public_key, none).unwrap_err(), errc::random_failed);
}

} // namespace

TEST(CryptoMlKemAcvp, MlKem512EveryGroup) { acvp<2>(); }
TEST(CryptoMlKemAcvp, MlKem768EveryGroup) { acvp<3>(); }
TEST(CryptoMlKemAcvp, MlKem1024EveryGroup) { acvp<4>(); }

TEST(CryptoMlKemWycheproof, MlKem512) { wycheproof<2>(233); }
TEST(CryptoMlKemWycheproof, MlKem768) { wycheproof<3>(238); }
TEST(CryptoMlKemWycheproof, MlKem1024) { wycheproof<4>(243); }

// CCTV's unlucky vectors: a matrix entry that needs more than 575 bytes of SHAKE128 (a fourth block), which an
// implementation that draws a fixed amount gets wrong. Encapsulation and decapsulation, which the standard did
// not change from the draft the vectors were made for
TEST(CryptoMlKemUnlucky, CctvVectorsThatNeedAFourthBlockOfShake128)
{
    const auto rows = read_fixture("cctv/ml_kem_unlucky.txt");
    ASSERT_EQ(rows.size(), 3u);
    const auto run = [](const std::vector<std::string>& r, auto rank) {
        constexpr std::size_t K = decltype(rank)::value;
        const auto ek = mlkem::encapsulation_key<K>::from_bytes(hex_bytes(r[2])).unwrap();
        const auto dk = mlkem::decapsulation_key<K>::from_bytes(hex_bytes(r[3])).unwrap();
        const auto sent = mlkem::encaps_internal(ek, hex<32>(r[4]));
        EXPECT_EQ(to_hex(sent.ct), r[5]);
        EXPECT_EQ(to_hex(sent.shared_secret.reveal()), r[6]);
        EXPECT_EQ(to_hex(mlkem::decaps(dk, sent.ct).reveal()), r[6]);

        // The vector is what it says: entry (0, 0) of the matrix, SampleNTT(rho || 0 || 0), takes more than 575
        // bytes to find 256 coefficients below q
        snicholls::crypto::detail::shake128 xof;
        xof.update(std::span<const std::uint8_t>(ek.bytes()).last(32));
        const std::array<std::uint8_t, 2> indices{0, 0};
        xof.update(indices);
        std::size_t accepted = 0, bytes = 0;
        while (accepted < 256) {
            const auto t = xof.squeeze<3>();
            bytes += 3;
            accepted += (t[0] | ((t[1] & 0x0fu) << 8)) < 3329u;
            if (accepted < 256)
                accepted += ((t[1] >> 4) | (t[2] << 4)) < 3329;
        }
        EXPECT_GT(bytes, 575u);
    };
    for (const auto& r : rows) {
        ASSERT_EQ(r[0], "unlucky");
        if (r[1] == "512") {
            run(r, std::integral_constant<std::size_t, 2>{});
        } else if (r[1] == "768") {
            run(r, std::integral_constant<std::size_t, 3>{});
        } else {
            ASSERT_EQ(r[1], "1024");
            run(r, std::integral_constant<std::size_t, 4>{});
        }
    }
}

TEST(CryptoMlKemAccumulated, GoStandardLibraryHundredTests)
{
    EXPECT_EQ(accumulated_768(100), "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415");
}

TEST(CryptoMlKemAccumulated, GoStandardLibraryTenThousandTests)
{
    EXPECT_EQ(accumulated_768(10000), "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc");
}

// A million key pairs: minutes. Run with --gtest_also_run_disabled_tests.
TEST(CryptoMlKemAccumulated, DISABLED_GoStandardLibraryMillionTests)
{
    EXPECT_EQ(accumulated_768(1000000), "424bf8f0e8ae99b78d788a6e2e8e9cdaf9773fc0c08a6f433507cb559edfd0f0");
}

TEST(CryptoMlKemInputChecks, MlKem512) { input_checks<2>(); }
TEST(CryptoMlKemInputChecks, MlKem768) { input_checks<3>(); }
TEST(CryptoMlKemInputChecks, MlKem1024) { input_checks<4>(); }

TEST(CryptoMlKemImplicitRejection, MlKem512) { implicit_rejection<2>(); }
TEST(CryptoMlKemImplicitRejection, MlKem768) { implicit_rejection<3>(); }
TEST(CryptoMlKemImplicitRejection, MlKem1024) { implicit_rejection<4>(); }

TEST(CryptoMlKemRandomSource, MlKem512) { random_source_forms<2>(); }
TEST(CryptoMlKemRandomSource, MlKem768) { random_source_forms<3>(); }
TEST(CryptoMlKemRandomSource, MlKem1024) { random_source_forms<4>(); }

TEST(CryptoMlKemSchemeType, MlKem512) { scheme_type<2>(); }
TEST(CryptoMlKemSchemeType, MlKem768) { scheme_type<3>(); }
TEST(CryptoMlKemSchemeType, MlKem1024) { scheme_type<4>(); }

// A decapsulation key from outside whose embedded encapsulation key has a coefficient at or above q, with the hash
// made to match: FIPS 203's check is the hash alone, so the key is read. Nobody can encapsulate to it: the embedded
// key is refused as an encapsulation key, and a ciphertext for the honest key is rejected, because the shared
// secret is bound to the hash of the key's bytes, which differ. Decapsulation computes with the reduced
// coefficient and stays in range
TEST(CryptoMlKemInputChecks, UnreducedKeyInsideADecapsulationKeyIsReadAndOpensNothing)
{
    const auto pair = test_pair<3>(7);
    std::vector<std::uint8_t> dk(pair.dk.reveal().begin(), pair.dk.reveal().end());
    const auto ek_part = std::span<std::uint8_t>(dk).subspan(384 * 3, 1184);
    // coefficient 0 of t becomes t + q when that still fits in 12 bits; find one that does
    std::size_t at = 0;
    std::uint32_t value = 0;
    for (;; ++at) {
        const auto t = d::byte_decode<12>(std::span<const std::uint8_t>(ek_part).first<384>());
        value = t[at];
        if (value + 3329 < 4096)
            break;
        ASSERT_LT(at, 255u);
    }
    set_coefficient(ek_part, at, value + 3329);
    const auto h = snicholls::crypto::detail::sha3_256::hash(ek_part);
    for (std::size_t i = 0; i < 32; ++i)
        dk[768 * 3 + 32 + i] = h[i];
    const auto read = mlkem::decapsulation_key<3>::from_bytes(dk);
    ASSERT_TRUE(read.is_ok());
    EXPECT_EQ(mlkem::encapsulation_key<3>::from_bytes(read.unwrap().encapsulation_key_bytes()).unwrap_err(), errc::invalid_public_key);
    const std::array<std::uint8_t, 32> m{4, 2};
    const auto sent = mlkem::encaps_internal(pair.ek, m);
    EXPECT_TRUE(mlkem::decaps(pair.dk, sent.ct) == sent.shared_secret);
    EXPECT_EQ(to_hex(mlkem::decaps(read.unwrap(), sent.ct).reveal()), rejection_key(read.unwrap(), sent.ct));
}

TEST(CryptoMlKemKeys, CloneMoveAndEquality)
{
    auto pair = test_pair<3>(1);
    const auto other = test_pair<3>(2);
    auto copy = pair.dk.clone();
    EXPECT_TRUE(copy == pair.dk);
    EXPECT_FALSE(copy == other.dk);
    EXPECT_FALSE(pair.ek == other.ek);
    const auto moved = std::move(pair.dk);
    EXPECT_TRUE(moved == copy);
    // the source of a move is wiped
    EXPECT_TRUE(snicholls::crypto::ct::is_zero(pair.dk.reveal()));   // NOLINT(bugprone-use-after-move)
    const auto ek_copy = pair.ek;
    EXPECT_TRUE(ek_copy == pair.ek);
}

TEST(CryptoMlKemArithmetic, ReductionOverItsWholeRange)
{
    for (std::uint32_t x = 0; x < 2 * 3329; ++x)
        ASSERT_EQ(std::uint32_t{d::reduce_once(x)}, x % 3329) << x;
    for (std::uint32_t x = 0; x <= 2 * 3329 * 3329; x += 97)
        ASSERT_EQ(std::uint32_t{d::reduce(x)}, x % 3329) << x;
    for (std::uint32_t x = 2 * 3329 * 3329 - 4000; x <= 2 * 3329 * 3329; ++x)
        ASSERT_EQ(std::uint32_t{d::reduce(x)}, x % 3329) << x;
    for (std::uint32_t a = 0; a < 3329; a += 7) {
        for (std::uint32_t b = 0; b < 3329; b += 11) {
            const auto x = static_cast<std::uint16_t>(a), y = static_cast<std::uint16_t>(b);
            ASSERT_EQ(std::uint32_t{d::multiply(x, y)}, a * b % 3329);
            ASSERT_EQ(std::uint32_t{d::add(x, y)}, (a + b) % 3329);
            ASSERT_EQ(std::uint32_t{d::subtract(x, y)}, (a + 3329 - b) % 3329);
        }
    }
}

// The product in the NTT domain is the product in Z_q[X] / (X^256 + 1), multiplied out by hand
TEST(CryptoMlKemArithmetic, NttProductIsTheNegacyclicProduct)
{
    d::poly a{}, b{};
    for (std::size_t i = 0; i < 256; ++i) {
        a[i] = static_cast<std::uint16_t>((i * 37 + 11) % 3329);
        b[i] = static_cast<std::uint16_t>((i * i * 5 + 3 * i + 3000) % 3329);
    }
    std::array<std::uint32_t, 256> expected{};
    for (std::size_t i = 0; i < 256; ++i) {
        for (std::size_t j = 0; j < 256; ++j) {
            const std::uint32_t p = std::uint32_t{a[i]} * b[j] % 3329;
            if (i + j < 256)
                expected[i + j] = (expected[i + j] + p) % 3329;
            else
                expected[i + j - 256] = (expected[i + j - 256] + 3329 - p) % 3329;
        }
    }
    d::ntt(a);
    d::ntt(b);
    d::poly c{};
    d::multiply_add(c, a, b);
    d::inverse_ntt(c);
    for (std::size_t i = 0; i < 256; ++i)
        EXPECT_EQ(std::uint32_t{c[i]}, expected[i]) << i;
}

TEST(CryptoMlKemArithmetic, ByteEncodeAndDecodeAtEveryWidth)
{
    const auto round_trip = [](auto width) {
        constexpr std::size_t D = decltype(width)::value;
        d::poly f{};
        for (std::size_t i = 0; i < 256; ++i)
            f[i] = static_cast<std::uint16_t>((i * 2749 + 5) % (D == 12 ? 3329u : 1u << D));
        f[0] = 0;
        f[255] = static_cast<std::uint16_t>(D == 12 ? 3328u : (1u << D) - 1);
        std::array<std::uint8_t, 32 * D> bytes{};
        d::byte_encode<D>(bytes, f);
        EXPECT_EQ(d::byte_decode<D>(bytes), f) << D;
    };
    round_trip(std::integral_constant<std::size_t, 1>{});
    round_trip(std::integral_constant<std::size_t, 4>{});
    round_trip(std::integral_constant<std::size_t, 5>{});
    round_trip(std::integral_constant<std::size_t, 10>{});
    round_trip(std::integral_constant<std::size_t, 11>{});
    round_trip(std::integral_constant<std::size_t, 12>{});

    // ByteDecode12 reduces: 12 bits of ones is 4095 mod q
    std::array<std::uint8_t, 384> ones{};
    ones.fill(0xff);
    const auto f = d::byte_decode<12>(ones);
    for (const auto c : f)
        EXPECT_EQ(c, 4095 - 3329);
    // and one bit a coefficient is the bit string itself
    std::array<std::uint8_t, 32> bits{0x01, 0x80};
    const auto g = d::byte_decode<1>(bits);
    EXPECT_EQ(g[0], 1);
    EXPECT_EQ(g[1], 0);
    EXPECT_EQ(g[15], 1);
}

TEST(CryptoMlKemArithmetic, CenteredBinomialSamplesAreSmall)
{
    const std::array<std::uint8_t, 32> seed{1, 2, 3};
    for (std::uint8_t nonce = 0; nonce < 8; ++nonce) {
        const auto two = d::sample_cbd<2>(seed, nonce);
        const auto three = d::sample_cbd<3>(seed, nonce);
        for (std::size_t i = 0; i < 256; ++i) {
            EXPECT_TRUE(two[i] <= 2 || two[i] >= 3329 - 2) << two[i];
            EXPECT_TRUE(three[i] <= 3 || three[i] >= 3329 - 3) << three[i];
        }
        // a different nonce is a different polynomial
        EXPECT_NE(two, d::sample_cbd<2>(seed, static_cast<std::uint8_t>(nonce + 8)));
    }
}

TEST(CryptoMlKemArithmetic, SampledMatrixEntriesAreReducedAndDependOnBothIndices)
{
    const std::array<std::uint8_t, 32> rho{9, 9, 9};
    const auto a = d::sample_ntt(rho, 0, 1), b = d::sample_ntt(rho, 1, 0);
    EXPECT_NE(a, b);
    for (const auto c : a)
        EXPECT_LT(c, 3329);
}
