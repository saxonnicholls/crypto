//
//  fn_dsa_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

#include <snicholls/crypto/fndsa/fn_dsa.hpp>
#include <snicholls/crypto/test/falcon_kat.hpp>
#include <snicholls/crypto/test/fixtures.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <vector>

namespace fndsa = snicholls::crypto::fndsa;
using snicholls::crypto::errc;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::read_fixture;
using snicholls::crypto::test::to_hex;
using fndsa::signature_encoding;

// Falcon specification 1.2, table 3.3 and section 3.11
static_assert(fndsa::fn_dsa_512::n == 512 && fndsa::fn_dsa_512::public_key_bytes == 897 && fndsa::fn_dsa_512::signature_bytes == 666);
static_assert(fndsa::fn_dsa_1024::n == 1024 && fndsa::fn_dsa_1024::public_key_bytes == 1793 && fndsa::fn_dsa_1024::signature_bytes == 1280);
static_assert(fndsa::fn_dsa_512::beta_squared == 34034726 && fndsa::fn_dsa_1024::beta_squared == 70265242);
static_assert(fndsa::fn_dsa_512::fixed_width_signature_bytes == 809 && fndsa::fn_dsa_1024::fixed_width_signature_bytes == 1577);
static_assert(fndsa::modulus == 12289 && fndsa::nonce_bytes == 40);

namespace {

namespace detail = fndsa::detail;

// The transform's roots: psi^n = -1 for the first, and the inverse table inverts it
template <unsigned LogN>
constexpr bool roots_are_roots()
{
    const auto& r = detail::roots_of<LogN>;
    const std::uint32_t psi = r.forward[std::size_t{1} << (LogN - 1)];   // bit-reversed index of 1
    return detail::power(psi, std::uint32_t{1} << LogN) == fndsa::modulus - 1 && r.forward[0] == 1 &&
           psi * r.inverse[std::size_t{1} << (LogN - 1)] % fndsa::modulus == 1 && (r.inverse_n << LogN) % fndsa::modulus == 1;
}
static_assert(roots_are_roots<9>() && roots_are_roots<10>() && roots_are_roots<4>());

// a b modulo x^n + 1 and q, by the transform and by the schoolbook method
template <unsigned LogN>
constexpr bool transform_multiplies()
{
    constexpr std::size_t n = std::size_t{1} << LogN;
    std::array<std::uint16_t, n> a{}, b{}, plain{};
    std::uint32_t x = 12345;
    for (std::size_t i = 0; i < n; ++i) {
        x = x * 1103515245u + 12345u;
        a[i] = static_cast<std::uint16_t>((x >> 8) % fndsa::modulus);
        x = x * 1103515245u + 12345u;
        b[i] = static_cast<std::uint16_t>((x >> 8) % fndsa::modulus);
    }
    for (std::size_t i = 0; i < n; ++i)
        for (std::size_t j = 0; j < n; ++j) {
            const std::uint32_t p = static_cast<std::uint32_t>(a[i]) * b[j] % fndsa::modulus;
            const std::size_t k = (i + j) % n;
            plain[k] = static_cast<std::uint16_t>((plain[k] + (i + j < n ? p : fndsa::modulus - p)) % fndsa::modulus);
        }
    auto fa = a, fb = b;
    detail::ntt<LogN>(fa);
    detail::ntt<LogN>(fb);
    for (std::size_t i = 0; i < n; ++i)
        fa[i] = static_cast<std::uint16_t>(static_cast<std::uint32_t>(fa[i]) * fb[i] % fndsa::modulus);
    detail::inverse_ntt<LogN>(fa);
    auto back = a;
    detail::ntt<LogN>(back);
    detail::inverse_ntt<LogN>(back);
    return fa == plain && back == a;
}
static_assert(transform_multiplies<1>() && transform_multiplies<4>() && transform_multiplies<6>());

// The first known-answer test of falcon512-KAT.rsp (count 0; test/falcon_kat.hpp), verified by the compiler: its
// public key and its signed message, and the same with one bit of the message changed
constexpr bool opens(bool change_the_message)
{
    auto sm = snicholls::crypto::test::falcon512_kat0_signed_message;
    if (change_the_message)
        sm[2 + fndsa::nonce_bytes] ^= 1;
    const auto key = fndsa::public_key<fndsa::fn_dsa_512>::from_bytes(snicholls::crypto::test::falcon512_kat0_public_key);
    if (!key.is_ok())
        return false;
    const auto message = fndsa::open(key.unwrap(), sm);
    return message.is_ok() && message.unwrap().size() == 33;
}
static_assert(opens(false));
static_assert(!opens(true));

// The compressed encoding (Algorithm 17), with the ways to break its rules one at a time. Test only
struct bit_writer {
    std::vector<std::uint8_t> bytes;
    unsigned used = 0;   // bits used in the last byte
    void put(unsigned bit)
    {
        if (used == 0)
            bytes.push_back(0);
        bytes.back() = static_cast<std::uint8_t>(bytes.back() | (bit << (7 - used)));
        used = (used + 1) % 8;
    }
    void put_bits(std::uint32_t value, unsigned count)
    {
        for (unsigned i = count; i-- > 0;)
            put((value >> i) & 1);
    }
};

void put_coefficient(bit_writer& w, bool negative, std::uint32_t magnitude)
{
    w.put(negative ? 1 : 0);
    w.put_bits(magnitude & 127, 7);
    for (std::uint32_t k = magnitude >> 7; k > 0; --k)
        w.put(0);
    w.put(1);
}

template <class P>
std::vector<std::uint8_t> compress(const fndsa::signature_polynomial<P>& s)
{
    bit_writer w;
    for (const std::int16_t x : s)
        put_coefficient(w, x < 0, static_cast<std::uint32_t>(x < 0 ? -x : x));
    return w.bytes;
}

template <class P>
std::vector<std::uint8_t> fixed_width(const fndsa::signature_polynomial<P>& s)
{
    bit_writer w;
    for (const std::int16_t x : s)
        w.put_bits(static_cast<std::uint32_t>(x) & 0xfff, 12);
    return w.bytes;
}

template <class P>
std::vector<std::uint8_t> encode_public_key(const fndsa::point<P>& h, std::uint8_t header)
{
    bit_writer w;
    w.put_bits(header, 8);
    for (const std::uint16_t x : h)
        w.put_bits(x, 14);
    return w.bytes;
}

// The parts of a signed message of the NIST API
template <class P>
struct parts {
    std::vector<std::uint8_t> nonce, message, compressed;   // compressed: the signature without its header byte

    explicit parts(const std::vector<std::uint8_t>& sm)
    {
        const std::size_t signature_length = (static_cast<std::size_t>(sm[0]) << 8) | sm[1];
        const std::size_t message_length = sm.size() - 2 - fndsa::nonce_bytes - signature_length;
        nonce.assign(sm.begin() + 2, sm.begin() + 2 + fndsa::nonce_bytes);
        message.assign(sm.begin() + 2 + fndsa::nonce_bytes, sm.begin() + 2 + fndsa::nonce_bytes + static_cast<std::ptrdiff_t>(message_length));
        compressed.assign(sm.end() - static_cast<std::ptrdiff_t>(signature_length) + 1, sm.end());
    }

    // The specification's encoding (3.11.3): header, nonce, body, zero bytes up to `length` if that is longer
    std::vector<std::uint8_t> framed(std::uint8_t header, const std::vector<std::uint8_t>& body, std::size_t length = 0) const
    {
        std::vector<std::uint8_t> out{header};
        out.insert(out.end(), nonce.begin(), nonce.end());
        out.insert(out.end(), body.begin(), body.end());
        if (out.size() < length)
            out.resize(length, 0);
        return out;
    }
};

template <class P>
void known_answer_tests(const std::string& fixture)
{
    const auto rows = read_fixture(fixture);
    ASSERT_EQ(rows.size(), 25u);
    const std::uint8_t compressed_header = static_cast<std::uint8_t>(0x30 | P::logn), fixed_header = static_cast<std::uint8_t>(0x50 | P::logn);
    std::size_t padded = 0;
    for (std::size_t r = 0; r < rows.size(); ++r) {
        const auto& row = rows[r];
        ASSERT_EQ(row.size(), 4u);
        SCOPED_TRACE(std::string(P::name) + " count " + row[0]);
        const auto pk = hex_bytes(row[1]);
        const auto sm = hex_bytes(row[3]);
        const auto key = fndsa::public_key<P>::from_bytes(pk);
        ASSERT_TRUE(key.is_ok());
        EXPECT_EQ(to_hex(key.unwrap().to_bytes()), row[1]);

        // The signed message as the reference made it
        const auto opened = fndsa::open(key.unwrap(), sm);
        ASSERT_TRUE(opened.is_ok());
        EXPECT_EQ(to_hex(opened.unwrap()), row[2]);

        // The same nonce and s2 in the specification's three encodings
        const parts<P> p(sm);
        ASSERT_EQ(to_hex(p.message), row[2]);
        const auto s2 = fndsa::decode_compressed<P>(p.compressed, false);
        ASSERT_TRUE(s2.is_ok());
        EXPECT_EQ(compress<P>(s2.unwrap()), p.compressed);
        const auto compressed = p.framed(compressed_header, p.compressed);
        EXPECT_TRUE(fndsa::verify(key.unwrap(), p.message, compressed, signature_encoding::compressed).is_ok());
        if (compressed.size() <= P::signature_bytes) {   // the NIST API does not bound the length; all of these fit
            const auto in_full = p.framed(compressed_header, p.compressed, P::signature_bytes);
            EXPECT_TRUE(fndsa::verify(key.unwrap(), p.message, in_full).is_ok());
            EXPECT_TRUE(fndsa::verify(key.unwrap(), p.message, in_full, signature_encoding::padded).is_ok());
            if (compressed.size() < P::signature_bytes) {   // each encoding is refused under the other's name
                EXPECT_EQ(fndsa::verify(key.unwrap(), p.message, in_full, signature_encoding::compressed).unwrap_err(), errc::invalid_signature);
                EXPECT_EQ(fndsa::verify(key.unwrap(), p.message, compressed, signature_encoding::padded).unwrap_err(), errc::invalid_length);
            }
            ++padded;
        }
        const auto fixed = p.framed(fixed_header, fixed_width<P>(s2.unwrap()));
        ASSERT_EQ(fixed.size(), P::fixed_width_signature_bytes);
        EXPECT_TRUE(fndsa::verify(key.unwrap(), p.message, fixed, signature_encoding::fixed_width).is_ok());

        // Another message, another nonce, another signature, another key
        auto other_message = p.message;
        other_message[r % other_message.size()] ^= static_cast<std::uint8_t>(1u << (r % 8));
        EXPECT_EQ(fndsa::verify(key.unwrap(), other_message, compressed, signature_encoding::compressed).unwrap_err(), errc::invalid_signature);
        std::vector<std::uint8_t> longer = p.message, empty;
        longer.push_back(0);
        EXPECT_EQ(fndsa::verify(key.unwrap(), longer, compressed, signature_encoding::compressed).unwrap_err(), errc::invalid_signature);
        EXPECT_EQ(fndsa::verify(key.unwrap(), empty, compressed, signature_encoding::compressed).unwrap_err(), errc::invalid_signature);
        for (const std::size_t at : {std::size_t{2}, std::size_t{2 + r % 40}, 2 + fndsa::nonce_bytes + r % p.message.size(), sm.size() - 1 - r, sm.size() - 300}) {
            auto changed = sm;
            changed[at] ^= static_cast<std::uint8_t>(0x80u >> (r % 8));
            EXPECT_EQ(fndsa::open(key.unwrap(), changed).unwrap_err(), errc::invalid_signature) << "byte " << at;
        }
        const auto other_key = fndsa::public_key<P>::from_bytes(hex_bytes(rows[(r + 1) % rows.size()][1]));
        ASSERT_TRUE(other_key.is_ok());
        EXPECT_FALSE(other_key.unwrap() == key.unwrap());
        EXPECT_EQ(fndsa::open(other_key.unwrap(), sm).unwrap_err(), errc::invalid_signature);
    }
    EXPECT_EQ(padded, rows.size());
}

// The first row of a fixture: a key and a signature to break
template <class P>
struct sample {
    fndsa::public_key<P> key;
    std::vector<std::uint8_t> pk, sm;
    parts<P> p;
    fndsa::signature_polynomial<P> s2;

    explicit sample(const std::vector<std::string>& row)
        : key(fndsa::public_key<P>::from_bytes(hex_bytes(row[1])).unwrap()), pk(hex_bytes(row[1])), sm(hex_bytes(row[3])), p(sm),
          s2(fndsa::decode_compressed<P>(p.compressed, false).unwrap())
    {
    }
};

template <class P>
void public_keys_are_decoded_strictly(const std::string& fixture)
{
    const sample<P> s(read_fixture(fixture)[0]);
    using key_type = fndsa::public_key<P>;
    auto bytes = s.pk;
    bytes.push_back(0);
    EXPECT_EQ(key_type::from_bytes(bytes).unwrap_err(), errc::invalid_length);
    bytes.pop_back();
    bytes.pop_back();
    EXPECT_EQ(key_type::from_bytes(bytes).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(key_type::from_bytes({}).unwrap_err(), errc::invalid_length);
    // The header byte is 0000nnnn for this degree and nothing else
    for (const unsigned header : std::initializer_list<unsigned>{0x00, 0x01, 0x08, 0x09, 0x0a, 0x0b, 0x80 | P::logn, 0x10 | P::logn, 0x50 | P::logn, 0x30 | P::logn, 0xff}) {
        if (header == P::logn)
            continue;
        bytes = s.pk;
        bytes[0] = static_cast<std::uint8_t>(header);
        EXPECT_EQ(key_type::from_bytes(bytes).unwrap_err(), errc::invalid_public_key) << header;
    }
    // A coefficient of q or more, in the first place, the last and one between; q - 1 is a coefficient
    for (const std::size_t at : {std::size_t{0}, P::n / 3, P::n - 1}) {
        for (const std::uint16_t value : {std::uint16_t{12289}, std::uint16_t{12290}, std::uint16_t{16383}}) {
            auto h = s.key.h();
            h[at] = value;
            EXPECT_EQ(key_type::from_bytes(encode_public_key<P>(h, static_cast<std::uint8_t>(P::logn))).unwrap_err(), errc::invalid_public_key);
        }
        auto h = s.key.h();
        h[at] = 12288;
        const auto largest = key_type::from_bytes(encode_public_key<P>(h, static_cast<std::uint8_t>(P::logn)));
        ASSERT_TRUE(largest.is_ok());
        EXPECT_EQ(largest.unwrap().h()[at], 12288);
        EXPECT_FALSE(largest.unwrap() == s.key);
    }
    EXPECT_EQ(encode_public_key<P>(s.key.h(), static_cast<std::uint8_t>(P::logn)), s.pk);
    // The key of the other degree is another length
    EXPECT_EQ((P::logn == 9 ? fndsa::public_key<fndsa::fn_dsa_1024>::from_bytes(s.pk).is_ok() : fndsa::public_key<fndsa::fn_dsa_512>::from_bytes(s.pk).is_ok()), false);
}

template <class P>
void signatures_are_decoded_strictly(const std::string& fixture)
{
    const sample<P> s(read_fixture(fixture)[0]);
    const std::uint8_t header = static_cast<std::uint8_t>(0x30 | P::logn);
    const auto verify = [&](const std::vector<std::uint8_t>& signature, signature_encoding encoding) {
        return fndsa::verify(s.key, s.p.message, signature, encoding);
    };
    const auto good = s.p.framed(header, s.p.compressed);
    const auto good_padded = s.p.framed(header, s.p.compressed, P::signature_bytes);
    ASSERT_TRUE(verify(good, signature_encoding::compressed).is_ok());
    ASSERT_TRUE(verify(good_padded, signature_encoding::padded).is_ok());

    // The header byte: 0011nnnn for this degree. Not the NIST API's 0010nnnn, not the fixed-width 0101nnnn, not
    // another degree's, not with the top bit
    for (const unsigned wrong : std::initializer_list<unsigned>{0x20 | P::logn, 0x50 | P::logn, 0x30 | (P::logn ^ 3), 0xb0 | P::logn, 0x10 | P::logn, 0x70 | P::logn, P::logn, 0x00}) {
        auto signature = good_padded;
        signature[0] = static_cast<std::uint8_t>(wrong);
        EXPECT_EQ(verify(signature, signature_encoding::padded).unwrap_err(), errc::invalid_signature) << wrong;
        signature = good;
        signature[0] = static_cast<std::uint8_t>(wrong);
        EXPECT_EQ(verify(signature, signature_encoding::compressed).unwrap_err(), errc::invalid_signature) << wrong;
    }

    // Lengths: a padded signature is exactly the set's length; anything holds at least a header and a nonce
    auto signature = good_padded;
    signature.push_back(0);
    EXPECT_EQ(verify(signature, signature_encoding::padded).unwrap_err(), errc::invalid_length);
    signature.resize(P::signature_bytes - 1);
    EXPECT_EQ(verify(signature, signature_encoding::padded).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(verify({}, signature_encoding::compressed).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(verify(std::vector<std::uint8_t>(40, header), signature_encoding::compressed).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(verify(std::vector<std::uint8_t>(41, header), signature_encoding::compressed).unwrap_err(), errc::invalid_signature);

    // Padding: every byte zero (padded); no byte at all (compressed); cut short
    signature = good_padded;
    ASSERT_LT(good.size(), P::signature_bytes);
    signature.back() = 1;
    EXPECT_EQ(verify(signature, signature_encoding::padded).unwrap_err(), errc::invalid_signature);
    signature = good_padded;
    signature[good.size()] = 0x80;
    EXPECT_EQ(verify(signature, signature_encoding::padded).unwrap_err(), errc::invalid_signature);
    signature = good;
    signature.push_back(0);
    EXPECT_EQ(verify(signature, signature_encoding::compressed).unwrap_err(), errc::invalid_signature);
    signature = good;
    signature.pop_back();
    EXPECT_EQ(verify(signature, signature_encoding::compressed).unwrap_err(), errc::invalid_signature);
    signature.resize(1 + fndsa::nonce_bytes + 10);
    EXPECT_EQ(verify(signature, signature_encoding::compressed).unwrap_err(), errc::invalid_signature);

    // The bits after the last coefficient, in its byte, are zero. The polynomial is the same, so only this rule fails
    {
        bit_writer w;
        for (const std::int16_t x : s.s2)
            put_coefficient(w, x < 0, static_cast<std::uint32_t>(x < 0 ? -x : x));
        const unsigned spare = w.used == 0 ? 0 : 8 - w.used;
        auto body = w.bytes;
        if (spare == 0)
            body.push_back(0);   // a whole byte follows; set a bit of it
        body.back() |= 1;
        EXPECT_FALSE(fndsa::decode_compressed<P>(body, true).is_ok());
        EXPECT_FALSE(fndsa::decode_compressed<P>(body, false).is_ok());
        EXPECT_EQ(verify(s.p.framed(header, body), signature_encoding::compressed).unwrap_err(), errc::invalid_signature);
        EXPECT_EQ(verify(s.p.framed(header, body, P::signature_bytes), signature_encoding::padded).unwrap_err(), errc::invalid_signature);
    }

    // "Minus zero": a zero coefficient with its sign bit set. Zero itself decodes
    {
        fndsa::signature_polynomial<P> zeros{};
        ASSERT_TRUE(fndsa::decode_compressed<P>(compress<P>(zeros), false).is_ok());
        for (const std::size_t at : {std::size_t{0}, P::n / 2, P::n - 1}) {
            bit_writer w;
            for (std::size_t i = 0; i < P::n; ++i)
                put_coefficient(w, i == at, 0);
            EXPECT_EQ(fndsa::decode_compressed<P>(w.bytes, false).unwrap_err(), errc::invalid_signature) << at;
        }
        // In the signature itself: the first zero coefficient of s2, if it has one
        for (std::size_t at = 0; at < P::n; ++at)
            if (s.s2[at] == 0) {
                bit_writer w;
                for (std::size_t i = 0; i < P::n; ++i)
                    put_coefficient(w, s.s2[i] < 0 || i == at, static_cast<std::uint32_t>(s.s2[i] < 0 ? -s.s2[i] : s.s2[i]));
                EXPECT_EQ(verify(s.p.framed(header, w.bytes), signature_encoding::compressed).unwrap_err(), errc::invalid_signature);
                break;
            }
    }

    // A coefficient beyond 2047 in absolute value is refused; 2047 and -2047 are decoded
    for (const bool negative : {false, true}) {
        fndsa::signature_polynomial<P> edge{};
        edge[5] = static_cast<std::int16_t>(negative ? -2047 : 2047);
        const auto decoded = fndsa::decode_compressed<P>(compress<P>(edge), false);
        ASSERT_TRUE(decoded.is_ok());
        EXPECT_EQ(decoded.unwrap(), edge);
        for (const std::uint32_t magnitude : {2048u, 2049u, 2175u, 4095u}) {
            bit_writer w;
            for (std::size_t i = 0; i < P::n; ++i)
                put_coefficient(w, negative && i == 5, i == 5 ? magnitude : 0);
            EXPECT_EQ(fndsa::decode_compressed<P>(w.bytes, false).unwrap_err(), errc::invalid_signature) << magnitude;
        }
    }

    // The fixed-width encoding: 12 bits, -2048 forbidden, exactly its length
    const std::uint8_t fixed_header = static_cast<std::uint8_t>(0x50 | P::logn);
    const auto fixed = s.p.framed(fixed_header, fixed_width<P>(s.s2));
    ASSERT_TRUE(verify(fixed, signature_encoding::fixed_width).is_ok());
    EXPECT_EQ(fndsa::decode_fixed_width<P>(fixed_width<P>(s.s2)).unwrap(), s.s2);
    signature = fixed;
    signature[0] = header;
    EXPECT_EQ(verify(signature, signature_encoding::fixed_width).unwrap_err(), errc::invalid_signature);
    EXPECT_EQ(verify(fixed, signature_encoding::compressed).unwrap_err(), errc::invalid_signature);
    signature = fixed;
    signature.push_back(0);
    EXPECT_EQ(verify(signature, signature_encoding::fixed_width).unwrap_err(), errc::invalid_length);
    signature.resize(fixed.size() - 1);
    EXPECT_EQ(verify(signature, signature_encoding::fixed_width).unwrap_err(), errc::invalid_length);
    for (const std::size_t at : {std::size_t{0}, std::size_t{1}, P::n - 2, P::n - 1}) {
        auto with_minimum = s.s2;
        with_minimum[at] = -2048;
        EXPECT_EQ(fndsa::decode_fixed_width<P>(fixed_width<P>(with_minimum)).unwrap_err(), errc::invalid_signature) << at;
        with_minimum[at] = -2047;
        EXPECT_EQ(fndsa::decode_fixed_width<P>(fixed_width<P>(with_minimum)).unwrap(), with_minimum);
        with_minimum[at] = 2047;
        EXPECT_EQ(fndsa::decode_fixed_width<P>(fixed_width<P>(with_minimum)).unwrap(), with_minimum);
    }
    EXPECT_EQ(fndsa::decode_fixed_width<P>(std::vector<std::uint8_t>(3 * P::n / 2 - 1)).unwrap_err(), errc::invalid_signature);

    // The NIST API's package: its own header byte, its length field, its minimum size
    ASSERT_TRUE(fndsa::open(s.key, s.sm).is_ok());
    const std::size_t header_at = s.sm.size() - s.p.compressed.size() - 1;
    ASSERT_EQ(unsigned{s.sm[header_at]}, 0x20 | P::logn);
    for (const unsigned wrong : std::initializer_list<unsigned>{0x30 | P::logn, 0x50 | P::logn, 0x20 | (P::logn ^ 3), 0xa0 | P::logn}) {
        auto package = s.sm;
        package[header_at] = static_cast<std::uint8_t>(wrong);
        EXPECT_EQ(fndsa::open(s.key, package).unwrap_err(), errc::invalid_signature) << wrong;
    }
    auto package = s.sm;
    package.push_back(0);   // a byte after the signature: the message is then one byte longer and the signature moves
    EXPECT_EQ(fndsa::open(s.key, package).unwrap_err(), errc::invalid_signature);
    package = s.sm;
    package[1] = static_cast<std::uint8_t>(package[1] + 1);   // a signature said to be one byte longer
    EXPECT_EQ(fndsa::open(s.key, package).unwrap_err(), errc::invalid_signature);
    package = s.sm;
    package[0] = 0xff;   // a signature said to be longer than the package
    EXPECT_EQ(fndsa::open(s.key, package).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(fndsa::open(s.key, {}).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(fndsa::open(s.key, std::vector<std::uint8_t>(41)).unwrap_err(), errc::invalid_length);
    EXPECT_EQ(fndsa::open(s.key, std::vector<std::uint8_t>(42)).unwrap_err(), errc::invalid_signature);   // no signature at all
}

// The norm's bound is inclusive: with s2 = 0, s1 = c, so a c of squared norm exactly the bound is accepted and one
// more is refused. Both are sums of four squares, two of them placed as negative coefficients (q - x), so the
// check also sees that s1 is taken between -q/2 and q/2
template <class P>
void the_bound_is_inclusive(const std::string& fixture)
{
    const sample<P> s(read_fixture(fixture)[0]);
    const auto root = [](std::uint32_t x) {   // the integer square root
        std::uint32_t r = 0;
        for (std::uint32_t bit = 1u << 15; bit != 0; bit >>= 1)
            if ((r | bit) * (r | bit) <= x)
                r |= bit;
        return r;
    };
    const auto four_squares = [&](std::uint32_t target) {
        fndsa::point<P> c{};
        const auto place = [](std::uint32_t magnitude, bool negative) {
            return static_cast<std::uint16_t>(negative && magnitude != 0 ? fndsa::modulus - magnitude : magnitude);
        };
        const std::uint32_t a = root(target) < 6144 ? root(target) : 6144;   // the largest coefficient s1 can hold, or less
        for (std::uint32_t b = 0; b <= 6144 && a * a + b * b <= target; ++b)
            for (std::uint32_t d = 0; d <= 6144 && a * a + b * b + d * d <= target; ++d) {
                const std::uint32_t rest = target - a * a - b * b - d * d, e = root(rest);
                if (e * e == rest && e <= 6144) {
                    c[0] = place(a, false);
                    c[1] = place(b, true);
                    c[P::n / 2] = place(d, false);
                    c[P::n - 1] = place(e, true);
                    return c;
                }
            }
        ADD_FAILURE() << "no four squares found";
        return c;
    };
    const fndsa::signature_polynomial<P> zero{};
    EXPECT_TRUE(fndsa::verify_point<P>(s.key, four_squares(P::beta_squared), zero).is_ok());
    EXPECT_EQ(fndsa::verify_point<P>(s.key, four_squares(P::beta_squared + 1), zero).unwrap_err(), errc::invalid_signature);
    EXPECT_TRUE(fndsa::verify_point<P>(s.key, fndsa::point<P>{}, zero).is_ok());
    // The signature's own point and polynomial, and the polynomial alone moved by one
    const std::span<const std::uint8_t, fndsa::nonce_bytes> nonce(s.p.nonce.data(), fndsa::nonce_bytes);
    const auto point = fndsa::hash_to_point<P>(nonce, s.p.message);
    EXPECT_TRUE(fndsa::verify_point<P>(s.key, point, s.s2).is_ok());
    auto moved = s.s2;
    moved[7] = static_cast<std::int16_t>(moved[7] + 1);
    EXPECT_FALSE(fndsa::verify_point<P>(s.key, point, moved).is_ok());
}

} // namespace

TEST(CryptoFnDsaKnownAnswers, Falcon512Round3) { known_answer_tests<fndsa::fn_dsa_512>("fndsa/falcon512_kat.txt"); }
TEST(CryptoFnDsaKnownAnswers, Falcon1024Round3) { known_answer_tests<fndsa::fn_dsa_1024>("fndsa/falcon1024_kat.txt"); }

// The constants the compile-time check, the demo and the benchmark use are the fixture's first row
TEST(CryptoFnDsaKnownAnswers, TheCompiledInVectorIsTheFixturesFirstRow)
{
    const auto row = read_fixture("fndsa/falcon512_kat.txt")[0];
    EXPECT_EQ(to_hex(snicholls::crypto::test::falcon512_kat0_public_key), row[1]);
    EXPECT_EQ(to_hex(snicholls::crypto::test::falcon512_kat0_message), row[2]);
    EXPECT_EQ(to_hex(snicholls::crypto::test::falcon512_kat0_signed_message), row[3]);
}

TEST(CryptoFnDsaPublicKey, IsDecodedStrictlyFalcon512) { public_keys_are_decoded_strictly<fndsa::fn_dsa_512>("fndsa/falcon512_kat.txt"); }
TEST(CryptoFnDsaPublicKey, IsDecodedStrictlyFalcon1024) { public_keys_are_decoded_strictly<fndsa::fn_dsa_1024>("fndsa/falcon1024_kat.txt"); }

TEST(CryptoFnDsaSignature, IsDecodedStrictlyFalcon512) { signatures_are_decoded_strictly<fndsa::fn_dsa_512>("fndsa/falcon512_kat.txt"); }
TEST(CryptoFnDsaSignature, IsDecodedStrictlyFalcon1024) { signatures_are_decoded_strictly<fndsa::fn_dsa_1024>("fndsa/falcon1024_kat.txt"); }

TEST(CryptoFnDsaNorm, TheBoundIsInclusiveFalcon512) { the_bound_is_inclusive<fndsa::fn_dsa_512>("fndsa/falcon512_kat.txt"); }
TEST(CryptoFnDsaNorm, TheBoundIsInclusiveFalcon1024) { the_bound_is_inclusive<fndsa::fn_dsa_1024>("fndsa/falcon1024_kat.txt"); }

TEST(CryptoFnDsaHashToPoint, GivesCoefficientsBelowTheModulusAndDependsOnEveryInput)
{
    using P = fndsa::fn_dsa_1024;
    std::array<std::uint8_t, fndsa::nonce_bytes> nonce{};
    const std::array<std::uint8_t, 3> message{1, 2, 3};
    const auto a = fndsa::hash_to_point<P>(nonce, message);
    for (const std::uint16_t x : a)
        ASSERT_LT(x, fndsa::modulus);
    EXPECT_EQ(a, fndsa::hash_to_point<P>(nonce, message));
    nonce[39] = 1;
    EXPECT_NE(a, fndsa::hash_to_point<P>(nonce, message));
    nonce[39] = 0;
    EXPECT_NE(a, fndsa::hash_to_point<P>(nonce, std::span<const std::uint8_t>(message).first(2)));
    // The nonce and the message are one string: moving a byte from one to the other is the same point only if the
    // bytes are the same, and the degree does not change the stream (the smaller point is the larger's start)
    const auto small = fndsa::hash_to_point<fndsa::fn_dsa_512>(nonce, message);
    for (std::size_t i = 0; i < small.size(); ++i)
        ASSERT_EQ(small[i], a[i]);
}

TEST(CryptoFnDsaTransform, MultipliesAsTheSchoolbookMethodAtBothDegrees)
{
    EXPECT_TRUE(transform_multiplies<9>());
    EXPECT_TRUE(transform_multiplies<10>());
}
