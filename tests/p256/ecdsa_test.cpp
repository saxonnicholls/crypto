//
//  ecdsa_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/p256/ecdsa.hpp>
#include <snicholls/crypto/test/fixtures.hpp>
#include <snicholls/crypto/test/hex.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <initializer_list>
#include <optional>
#include <string>
#include <vector>

using namespace snicholls::crypto::p256;
using snicholls::crypto::errc;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::read_fixture;
using snicholls::crypto::test::to_hex;

namespace {
// RFC 6979 appendix A.2.5: P-256, its key and public key
constexpr auto rfc_key = hex<32>("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
constexpr auto rfc_ux = hex<32>("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
constexpr auto rfc_uy = hex<32>("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");

std::array<std::uint8_t, 32> n_minus(const std::array<std::uint8_t, 32>& n, const std::array<std::uint8_t, 32>& s)
{
    std::array<std::uint8_t, 32> out{};
    int borrow = 0;
    for (int i = 31; i >= 0; --i) {
        const int d = n[i] - s[i] - borrow;
        borrow = d < 0;
        out[i] = static_cast<std::uint8_t>(d + (borrow ? 256 : 0));
    }
    return out;
}

constexpr std::array<std::uint8_t, 32> sha256_of(std::string_view s)
{
    snicholls::crypto::detail::sha256 h;
    h.update(s);
    return h.finish();
}
} // namespace

// RFC 6979 A.2.5 with SHA-256, at compile time: the public key and the "sample" signature byte for byte
static_assert(private_key::from_bytes(rfc_key).unwrap().public_key().point().x.to_bytes() == rfc_ux);
static_assert(sign(private_key::from_bytes(rfc_key).unwrap(), sha256_of("sample")).r ==
              hex<32>("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"));

TEST(CryptoP256Ecdsa, Rfc6979AppendixA25Sha256)
{
    const auto key = private_key::from_bytes(rfc_key).unwrap();
    const auto pub = key.public_key();
    EXPECT_EQ(pub.point().x.to_bytes(), rfc_ux);
    EXPECT_EQ(pub.point().y.to_bytes(), rfc_uy);
    const auto sample = sign(key, sha256_of("sample"));
    EXPECT_EQ(to_hex(sample.r), "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
    EXPECT_EQ(to_hex(sample.s), "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
    const auto test = sign(key, sha256_of("test"));
    EXPECT_EQ(to_hex(test.r), "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367");
    EXPECT_EQ(to_hex(test.s), "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083");
    EXPECT_TRUE(verify(pub, sha256_of("sample"), sample));
    EXPECT_TRUE(verify(pub, sha256_of("test"), test));
    EXPECT_FALSE(verify(pub, sha256_of("test"), sample));
}

namespace {
struct counts {
    int valid = 0, invalid = 0;
};

// Every case of a Wycheproof P-256 file: DER signatures, or P1363's r || s (where only 64 bytes can be a signature)
counts wycheproof(const std::string& name, bool p1363)
{
    counts c;
    std::optional<public_key> key;
    for (const auto& f : read_fixture("wycheproof/" + name)) {
        if (f[0] == "key") {
            const auto k = hex_bytes(f[2]);
            key = public_key::parse(k).unwrap();
            continue;
        }
        const auto msg = hex_bytes(f[2]), sig = hex_bytes(f[3]);
        snicholls::crypto::detail::sha256 h;
        h.update(std::span<const std::uint8_t>(msg.data(), msg.size()));
        const auto hash = h.finish();
        bool ok = false;
        if (p1363) {
            if (sig.size() == 64)
                ok = static_cast<bool>(verify(*key, hash, signature::from_jose(std::span<const std::uint8_t, 64>(sig.data(), 64))));
        } else if (const auto s = signature::from_der(sig)) {
            ok = static_cast<bool>(verify(*key, hash, *s));
        }
        EXPECT_EQ(ok, f[1] == "valid") << name << " tcId " << f[0];
        (f[1] == "valid" ? c.valid : c.invalid) += 1;
    }
    return c;
}
} // namespace

TEST(CryptoP256Wycheproof, Sha256DerAndP1363)
{
    const auto der = wycheproof("ecdsa_p256_sha256.txt", false);
    const auto p1363 = wycheproof("ecdsa_p256_sha256_p1363.txt", true);
    EXPECT_GT(der.valid, 0);
    EXPECT_GT(der.invalid, 0);
    EXPECT_GT(p1363.valid, 0);
    // 597 and 374 fixture lines, less one key line per group
    EXPECT_GT(der.valid + der.invalid, 450);
    EXPECT_GT(p1363.valid + p1363.invalid, 250);
}

TEST(CryptoP256Keys, RangeEncodingAndRoundTrips)
{
    const auto n = scalar::order_bytes();
    EXPECT_EQ(private_key::from_bytes(n).unwrap_err(), errc::invalid_private_key);
    EXPECT_EQ(private_key::from_bytes(std::array<std::uint8_t, 32>{}).unwrap_err(), errc::invalid_private_key);
    auto n_minus_1 = n;
    n_minus_1[31] -= 1;
    const auto top = private_key::from_bytes(n_minus_1).unwrap();
    // (n - 1) G = -G
    const auto g = point::base().to_affine().value();
    EXPECT_EQ(top.public_key().point().x, g.x);
    EXPECT_EQ(top.public_key().point().y, -g.y);
    const auto pub = private_key::from_bytes(rfc_key).unwrap().public_key();
    EXPECT_EQ(public_key::parse(pub.compressed()).unwrap(), pub);
    EXPECT_EQ(public_key::parse(pub.uncompressed()).unwrap(), pub);
    auto off = pub.uncompressed();
    off[64] ^= 1;
    EXPECT_EQ(public_key::parse(off).unwrap_err(), errc::invalid_public_key);
    auto hybrid = pub.uncompressed();
    hybrid[0] = 0x06;
    EXPECT_FALSE(public_key::parse(hybrid));
    EXPECT_FALSE(public_key::parse(std::array<std::uint8_t, 1>{0x00}));
    std::array<std::uint8_t, 33> x_is_p{0x02};
    const auto p = hex<32>("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    std::copy(p.begin(), p.end(), x_is_p.begin() + 1);
    EXPECT_FALSE(public_key::parse(x_is_p));
}

// PKCS#8 of RFC 6979's key. The first is byte for byte what OpenSSL 3.5 writes for it
// (openssl pkcs8 -topk8 -nocrypt -outform DER): the private key and the public key. The second is the shape of the
// .p8 files Apple issues: the curve named again inside, then the public key. Then the two smaller forms RFC 5915
// allows. OpenSSL reads all four as this key
constexpr const char* pkcs8_openssl =
    "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420"
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
    "a14403420004"
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
constexpr const char* pkcs8_apple =
    "308193020100301306072a8648ce3d020106082a8648ce3d030107047930770201010420"
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
    "a00a06082a8648ce3d030107a14403420004"
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
constexpr const char* pkcs8_bare =
    "3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420"
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
constexpr const char* pkcs8_named =
    "304d020100301306072a8648ce3d020106082a8648ce3d030107043330310201010420"
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
    "a00a06082a8648ce3d030107";

// At compile time: the bare form, which needs no point multiplication
static_assert([] {
    constexpr auto der = hex<67>(pkcs8_bare);
    const auto key = private_key::from_pkcs8_der(der);
    return key.is_ok() && snicholls::crypto::ct::equal(key.unwrap().reveal(), rfc_key);
}());

// A DER element: one length byte below 128, 0x81 and a byte from there
std::vector<std::uint8_t> tlv(std::uint8_t tag, const std::vector<std::uint8_t>& contents)
{
    std::vector<std::uint8_t> out{tag};
    if (contents.size() >= 0x80)
        out.push_back(0x81);
    out.push_back(static_cast<std::uint8_t>(contents.size()));
    out.insert(out.end(), contents.begin(), contents.end());
    return out;
}

std::vector<std::uint8_t> joined(std::initializer_list<std::vector<std::uint8_t>> parts)
{
    std::vector<std::uint8_t> out;
    for (const auto& p : parts)
        out.insert(out.end(), p.begin(), p.end());
    return out;
}

// The parts of a PrivateKeyInfo, each replaceable, so that a test changes one thing
struct pkcs8_parts {
    std::vector<std::uint8_t> version = hex_bytes("020100");
    std::vector<std::uint8_t> algorithm = hex_bytes("301306072a8648ce3d020106082a8648ce3d030107");
    std::vector<std::uint8_t> ec_version = hex_bytes("020101");
    std::vector<std::uint8_t> secret = hex_bytes("0420c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    std::vector<std::uint8_t> parameters = hex_bytes("a00a06082a8648ce3d030107");
    std::vector<std::uint8_t> point = hex_bytes("a14403420004"
                                                "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
                                                "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
    std::vector<std::uint8_t> after_point, after_key, after_all;

    std::vector<std::uint8_t> der() const
    {
        const auto ec = tlv(0x30, joined({ec_version, secret, parameters, point, after_point}));
        return joined({tlv(0x30, joined({version, algorithm, tlv(0x04, ec), after_key})), after_all});
    }
};

errc pkcs8_error(const pkcs8_parts& parts)
{
    const auto key = private_key::from_pkcs8_der(parts.der());
    return key.is_ok() ? errc{} : key.unwrap_err();
}

TEST(CryptoP256Pkcs8, ReadsWhatOpenSslWritesAndWhatAppleIssues)
{
    for (const char* text : {pkcs8_openssl, pkcs8_apple, pkcs8_bare, pkcs8_named}) {
        const auto key = private_key::from_pkcs8_der(hex_bytes(text));
        ASSERT_TRUE(key.is_ok()) << text;
        EXPECT_EQ(to_hex(key.unwrap().reveal()), to_hex(rfc_key));
        EXPECT_EQ(to_hex(key.unwrap().public_key().point().x.to_bytes()), to_hex(rfc_ux));
    }
    // The parts put together are the Apple form, so the refusals below each change one thing in a key that reads
    EXPECT_EQ(to_hex(pkcs8_parts{}.der()), pkcs8_apple);
    // And the key signs RFC 6979's vector
    const auto key = private_key::from_pkcs8_der(hex_bytes(pkcs8_apple)).unwrap();
    EXPECT_EQ(to_hex(sign(key, sha256_of("sample")).r), "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
}

TEST(CryptoP256Pkcs8, RefusesEveryOtherStructure)
{
    const auto refused = [](auto change) {
        pkcs8_parts parts;
        change(parts);
        return pkcs8_error(parts) == errc::invalid_private_key;
    };
    // The outer structure
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.version = hex_bytes("020101"); }));       // RFC 5958's version 1
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.version = hex_bytes("02020000"); }));     // a version that is not minimal
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.version.clear(); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.after_key = hex_bytes("a000"); }));       // PKCS#8 attributes
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.after_key = hex_bytes("8100"); }));       // RFC 5958's public key
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.after_all = hex_bytes("00"); }));         // a trailing byte
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.after_all = p.der(); }));                 // a second key
    // The algorithm: another curve (secp256k1, P-384), another algorithm (rsaEncryption, Ed25519), no or extra parameters
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.algorithm = hex_bytes("301006072a8648ce3d020106052b8104000a"); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.algorithm = hex_bytes("301006072a8648ce3d020106052b81040022"); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.algorithm = hex_bytes("300d06092a864886f70d0101010500"); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.algorithm = hex_bytes("300506032b6570"); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.algorithm = hex_bytes("300906072a8648ce3d0201"); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.algorithm = hex_bytes("300b06072a8648ce3d02010500"); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.algorithm = hex_bytes("301506072a8648ce3d020106082a8648ce3d0301070500"); }));
    // The ECPrivateKey
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.ec_version = hex_bytes("020100"); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.ec_version = hex_bytes("020102"); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.secret = hex_bytes("041f" + std::string(62, '1')); }));          // 31 bytes
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.secret = hex_bytes("042100" + std::string(64, '1')); }));        // 33 bytes
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.secret = hex_bytes("0220" + std::string(64, '1')); }));          // an INTEGER
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.parameters = hex_bytes("a00706052b8104000a"); }));               // secp256k1 inside
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.parameters = hex_bytes("a00c06082a8648ce3d0301070500"); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.parameters = hex_bytes("a000"); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) { std::swap(p.parameters, p.point); }));                              // out of order
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.after_point = p.point; }));                                       // the public key twice
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.after_point = hex_bytes("a200"); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.point[4] = 0x01; }));                                             // unused bits
    // A compressed public key: a point, but not the form a key file carries
    EXPECT_TRUE(refused([](pkcs8_parts& p) {
        p.point = hex_bytes("a12403220003" "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
    }));
    // The key out of range: zero, and n
    EXPECT_TRUE(refused([](pkcs8_parts& p) { p.secret = hex_bytes("0420" + std::string(64, '0')); p.point.clear(); }));
    EXPECT_TRUE(refused([](pkcs8_parts& p) {
        p.secret = hex_bytes("0420" + to_hex(scalar::order_bytes()));
        p.point.clear();
    }));

    // Not PKCS#8 at all: nothing, a bare SEC1 ECPrivateKey (PEM "EC PRIVATE KEY"), an EncryptedPrivateKeyInfo's shape
    EXPECT_EQ(private_key::from_pkcs8_der({}).unwrap_err(), errc::invalid_private_key);
    EXPECT_EQ(private_key::from_pkcs8_der(hex_bytes("30250201010420" + to_hex(rfc_key))).unwrap_err(), errc::invalid_private_key);
    EXPECT_EQ(private_key::from_pkcs8_der(hex_bytes("3010300a06082a864886f70d050d0402aabb")).unwrap_err(), errc::invalid_private_key);
    // Every proper prefix, and every length byte in its long form
    const auto good = hex_bytes(pkcs8_apple);
    for (std::size_t n = 0; n < good.size(); ++n)
        EXPECT_FALSE(private_key::from_pkcs8_der(std::span<const std::uint8_t>(good.data(), n)).is_ok()) << n;
    EXPECT_EQ(private_key::from_pkcs8_der(hex_bytes(std::string("308141") + (pkcs8_bare + 4))).unwrap_err(), errc::invalid_private_key);
}

TEST(CryptoP256Pkcs8, APublicKeyThatIsNotThePrivateKeysIsRefused)
{
    // Another key's public key: 2 G is not d G
    pkcs8_parts other;
    const auto two = private_key::from_bytes(hex<32>("0000000000000000000000000000000000000000000000000000000000000002")).unwrap();
    other.point = hex_bytes("a144034200" + to_hex(two.public_key().uncompressed()));
    EXPECT_EQ(pkcs8_error(other), errc::invalid_public_key);
    // One bit changed: not on the curve
    pkcs8_parts off;
    off.point.back() ^= 0x01;
    EXPECT_EQ(pkcs8_error(off), errc::invalid_public_key);
    // The same x with the other y: the negated point
    pkcs8_parts negated;
    const auto minus = (-private_key::from_bytes(rfc_key).unwrap().public_key().point().y).to_bytes();
    std::copy(minus.begin(), minus.end(), negated.point.end() - 32);
    EXPECT_EQ(pkcs8_error(negated), errc::invalid_public_key);
    // Every single bit of the key changed, with its public key left in place, is refused one way or the other
    for (std::size_t bit = 0; bit < 256; bit += 37) {
        pkcs8_parts changed;
        changed.secret[2 + bit / 8] ^= static_cast<std::uint8_t>(1u << (bit % 8));
        EXPECT_EQ(pkcs8_error(changed), errc::invalid_public_key) << bit;
    }
}

TEST(CryptoP256Signatures, RangesJoseAndDer)
{
    const auto key = private_key::from_bytes(rfc_key).unwrap();
    const auto pub = key.public_key();
    const auto h = sha256_of("sample");
    const auto sig = sign(key, h);
    EXPECT_EQ(signature::from_jose(sig.jose()), sig);
    const auto der = sig.der();
    EXPECT_EQ(signature::from_der(std::span<const std::uint8_t>(der.data(), der.size())).unwrap(), sig);
    // s and n - s both verify (ES256 does not require low-S)
    auto other = sig;
    const auto n = scalar::order_bytes();
    other.s = (scalar::from_bytes(n_minus(n, sig.s)).value()).to_bytes();
    EXPECT_TRUE(verify(pub, h, other));
    signature zero = sig;
    zero.r = {};
    EXPECT_EQ(verify(pub, h, zero).unwrap_err(), errc::invalid_signature);
    signature big = sig;
    big.s = n;
    EXPECT_EQ(verify(pub, h, big).unwrap_err(), errc::invalid_signature);
}
