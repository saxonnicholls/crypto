//
//  taproot_test.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  BIP-341's wallet test vectors (tests/fixtures/bip341.txt): leaf hashes, merkle roots through each control
//  block, tweaks, output keys, tweaked private keys and the signatures made with them; BIP-86's vectors.
//

#include <snicholls/crypto/secp256k1/taproot.hpp>

#include <snicholls/crypto/address/bitcoin.hpp>
#include <snicholls/crypto/hd/bip32.hpp>
#include <snicholls/crypto/test/fixtures.hpp>
#include <snicholls/crypto/test/hex.hpp>

#include <gtest/gtest.h>

#include <map>
#include <string>
#include <string_view>
#include <vector>

using namespace snicholls::crypto::secp256k1;
namespace address = snicholls::crypto::address;
namespace hd = snicholls::crypto::hd;
using snicholls::crypto::errc;
using snicholls::crypto::test::hex;
using snicholls::crypto::test::hex_bytes;
using snicholls::crypto::test::read_fixture;
using snicholls::crypto::test::to_hex;

namespace {

// BIP-86's first receiving address, m/86'/0'/0'/0/0 of the mnemonic "abandon ... about"
constexpr xonly_public_key bip86_internal{hex<32>("cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115")};
constexpr xonly_public_key bip86_output{hex<32>("a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c")};

constexpr bool same(const auto& text, std::string_view expected) { return std::string_view(text.data(), text.size()) == expected; }

// BIP-341's first scriptPubKey vector: no script tree
constexpr xonly_public_key first_internal{hex<32>("d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d")};

}

// The whole of the public path is a constant expression
static_assert(taproot_tweak(first_internal) == hex<32>("b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70"));
static_assert(taproot_output_key(first_internal).unwrap_unchecked().key.bytes ==
              hex<32>("53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343"));
static_assert(taproot_output_key(bip86_internal).unwrap_unchecked().key == bip86_output);
static_assert(same(address::p2tr_output_address(bip86_output).unwrap_unchecked(), "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"));
// BIP-341's fourth vector: two leaves, one of them not tapscript
static_assert(tapleaf_hash(hex<34>("20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac")) ==
              hex<32>("8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7"));
static_assert(tapleaf_hash(hex<7>("06424950333431"), 0xfa) == hex<32>("f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a"));
static_assert(tapbranch_hash(hex<32>("8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7"),
                             hex<32>("f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a")) ==
              hex<32>("6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef"));
// and the private path: BIP-341's first key-path vector
static_assert(taproot_tweaked_key(private_key::from_bytes(hex<32>("6b973d88838f27366ed61c9ad6367663045cb456e28335c109e30717ae0c6baa")).unwrap_unchecked())
                      .unwrap_unchecked()
                      .reveal()[0] == 0x24);

TEST(CryptoSecp256k1Taproot, Bip341ScriptPubKeyVectors)
{
    struct output_case {
        xonly_public_key internal;
        std::string root;
        taproot_output output;
    };
    std::map<std::string, output_case> outputs;
    int spk_rows = 0, leaf_rows = 0;
    for (const auto& f : read_fixture("bip341.txt")) {
        if (f[0] == "spk") {
            const xonly_public_key internal{hex<32>(f[2])};
            const auto tweak = f[3].empty() ? taproot_tweak(internal) : taproot_tweak(internal, hex<32>(f[3]));
            EXPECT_EQ(to_hex(tweak), f[4]) << "spk " << f[1];
            const auto output = f[3].empty() ? taproot_output_key(internal) : taproot_output_key(internal, hex<32>(f[3]));
            ASSERT_TRUE(output) << "spk " << f[1];
            EXPECT_EQ(to_hex(output->key.bytes), f[5]) << "spk " << f[1];
            EXPECT_EQ("5120" + to_hex(output->key.bytes), f[6]) << "spk " << f[1];
            const auto text = address::p2tr_output_address(output->key).unwrap();
            EXPECT_EQ(std::string(text.data(), text.size()), f[7]) << "spk " << f[1];
            outputs[f[1]] = {internal, f[3], *output};
            ++spk_rows;
        } else if (f[0] == "leaf") {
            const auto& of = outputs.at(f[1]);
            const auto version = hex_bytes(f[3]);
            const auto script = hex_bytes(f[4]);
            const auto leaf = tapleaf_hash(script, version[0]);
            EXPECT_EQ(to_hex(leaf), f[5]) << "leaf " << f[1] << " " << f[2];
            // A control block: the leaf version with the output key's parity, the internal key, then the path
            const auto block = hex_bytes(f[6]);
            ASSERT_GE(block.size(), 33u);
            ASSERT_EQ((block.size() - 33) % 32, 0u);
            EXPECT_EQ(block[0] & 0xfe, version[0]);
            EXPECT_EQ(block[0] & 0x01, of.output.parity) << "leaf " << f[1] << " " << f[2];
            EXPECT_EQ(to_hex(std::span<const std::uint8_t>(block).subspan(1, 32)), to_hex(of.internal.bytes));
            std::vector<taproot_hash> path;
            for (std::size_t at = 33; at < block.size(); at += 32) {
                taproot_hash sibling{};
                std::copy_n(block.begin() + static_cast<std::ptrdiff_t>(at), 32, sibling.begin());
                path.push_back(sibling);
            }
            EXPECT_EQ(to_hex(taproot_merkle_root(leaf, path)), of.root) << "leaf " << f[1] << " " << f[2];
            ++leaf_rows;
        }
    }
    EXPECT_EQ(spk_rows, 7);
    EXPECT_EQ(leaf_rows, 12);
}

TEST(CryptoSecp256k1Taproot, Bip341KeyPathVectors)
{
    int rows = 0;
    for (const auto& f : read_fixture("bip341.txt")) {
        if (f[0] != "key")
            continue;
        const auto key = private_key::from_bytes(hex<32>(f[1])).unwrap();
        const auto internal = xonly_public_key_of(key);
        EXPECT_EQ(to_hex(internal.bytes), f[3]);
        const auto tweaked = f[2].empty() ? taproot_tweaked_key(key) : taproot_tweaked_key(key, hex<32>(f[2]));
        ASSERT_TRUE(tweaked);
        EXPECT_EQ(to_hex(tweaked->reveal()), f[5]);
        // the tweaked key's public key is the output key
        const auto output = f[2].empty() ? taproot_output_key(internal) : taproot_output_key(internal, hex<32>(f[2]));
        ASSERT_TRUE(output);
        EXPECT_EQ(xonly_public_key_of(*tweaked), output->key);
        // BIP-341's signatures were made with auxiliary data of zeros: 64 bytes, then the hash type when it is not 0
        const auto sighash = hex<32>(f[6]);
        const auto witness = hex_bytes(f[7]);
        ASSERT_TRUE(witness.size() == 64 || witness.size() == 65);
        const std::array<std::uint8_t, 32> aux{};
        const auto sig = schnorr_sign(*tweaked, sighash, aux);
        EXPECT_EQ(to_hex(sig.bytes), f[7].substr(0, 128));
        EXPECT_TRUE(schnorr_verify(output->key, sighash, sig));
        ++rows;
    }
    EXPECT_EQ(rows, 7);
}

TEST(CryptoSecp256k1Taproot, Bip86VectorsFromTheAccountKey)
{
    // BIP-86's account m/86'/0'/0' and the three addresses it lists
    const auto account = hd::extended_private_key::parse(
                                 "xprv9xgqHN7yz9MwCkxsBPN5qetuNdQSUttZNKw1dcYTV4mkaAFiBVGQziHs3NRSWMkCzvgjEe3n9xV8oYywvM8at9yRqyaZVz6TYYhX98VjsUk")
                                 .unwrap();
    struct row {
        const char* path;
        const char* internal;
        const char* output;
        const char* address;
    };
    for (const row& r : {row{"m/0/0", "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115",
                             "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c",
                             "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"},
                         row{"m/0/1", "83dfe85a3151d2517290da461fe2815591ef69f2b18a2ce63f01697a8b313145",
                             "a82f29944d65b86ae6b5e5cc75e294ead6c59391a1edc5e016e3498c67fc7bbb",
                             "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh"},
                         row{"m/1/0", "399f1b2f4393f29a18c937859c5dd8a77350103157eb880f02e8c08214277cef",
                             "882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc",
                             "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7"}}) {
        const auto child = account.derive(hd::derivation_path::parse(r.path).unwrap()).unwrap();
        const auto& key = child.private_key();
        EXPECT_EQ(to_hex(xonly_public_key_of(key).bytes), r.internal) << r.path;
        const auto tweaked = taproot_tweaked_key(key).unwrap();
        EXPECT_EQ(to_hex(xonly_public_key_of(tweaked).bytes), r.output) << r.path;
        const auto text = address::p2tr_address(key.public_key()).unwrap();
        EXPECT_EQ(std::string(text.data(), text.size()), r.address) << r.path;
        // a signature by the tweaked key is the output key's; one by the untweaked key is not
        const std::array<std::uint8_t, 32> message{1, 2, 3};
        const std::array<std::uint8_t, 32> aux{};
        const xonly_public_key output{hex<32>(r.output)};
        EXPECT_TRUE(schnorr_verify(output, message, schnorr_sign(tweaked, message, aux)));
        EXPECT_FALSE(schnorr_verify(output, message, schnorr_sign(key, message, aux)));
    }
}

TEST(CryptoSecp256k1Taproot, TheTweakedKeyIsTheOutputKeysWhicheverWayTheInternalKeyLies)
{
    // Keys 1 to 40: about half have a public key with odd y, which the private path must negate first
    int odd = 0;
    for (std::uint8_t n = 1; n <= 40; ++n) {
        std::array<std::uint8_t, 32> bytes{};
        bytes[31] = n;
        const auto key = private_key::from_bytes(bytes).unwrap();
        odd += key.public_key().compressed()[0] == 0x03;
        taproot_hash root{};
        root[0] = n;
        const auto internal = xonly_public_key_of(key);
        EXPECT_EQ(xonly_public_key_of(taproot_tweaked_key(key).unwrap()), taproot_output_key(internal).unwrap().key) << int(n);
        EXPECT_EQ(xonly_public_key_of(taproot_tweaked_key(key, root).unwrap()), taproot_output_key(internal, root).unwrap().key) << int(n);
        EXPECT_NE(taproot_output_key(internal).unwrap().key, taproot_output_key(internal, root).unwrap().key);
        EXPECT_NE(taproot_output_key(internal).unwrap().key, internal);   // BIP-86: tweaked even with no scripts
    }
    EXPECT_GT(odd, 5);
    EXPECT_LT(odd, 35);
}

TEST(CryptoSecp256k1Taproot, TheTreesHashes)
{
    const auto a = hex<32>("8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7");
    const auto b = hex<32>("f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a");
    EXPECT_EQ(tapbranch_hash(a, b), tapbranch_hash(b, a));   // a branch does not say which child is left
    EXPECT_NE(tapbranch_hash(a, a), a);
    EXPECT_EQ(taproot_merkle_root(a, {}), a);                // one leaf is its own root
    const std::array<taproot_hash, 2> path{b, a};
    EXPECT_EQ(taproot_merkle_root(a, path), tapbranch_hash(tapbranch_hash(a, b), a));
    // the leaf's version and length are in its hash
    const std::vector<std::uint8_t> script{0x51};
    EXPECT_NE(tapleaf_hash(script), tapleaf_hash(script, 0xc2));
    EXPECT_NE(tapleaf_hash(script), tapleaf_hash(std::vector<std::uint8_t>{0x51, 0x00}));
    // a script of 253 bytes and more takes the three-byte length: hash_TapLeaf(c0 fd fd 00 script)
    const std::vector<std::uint8_t> long_script(253, 0x61);
    std::vector<std::uint8_t> preimage{0xc0, 0xfd, 0xfd, 0x00};
    preimage.insert(preimage.end(), long_script.begin(), long_script.end());
    auto h = detail::tagged("TapLeaf");
    h.update(preimage);
    EXPECT_EQ(tapleaf_hash(long_script), h.finish());
    const std::vector<std::uint8_t> short_script(252, 0x61);
    std::vector<std::uint8_t> short_preimage{0xc0, 0xfc};
    short_preimage.insert(short_preimage.end(), short_script.begin(), short_script.end());
    auto hs = detail::tagged("TapLeaf");
    hs.update(short_preimage);
    EXPECT_EQ(tapleaf_hash(short_script), hs.finish());
}

TEST(CryptoSecp256k1Taproot, AnInternalKeyThatIsNoPointIsRefused)
{
    // x = 5 is not on the curve (y^2 = 132 has no root); x at or above p is not a field element
    xonly_public_key off_curve{};
    off_curve.bytes[31] = 5;
    EXPECT_EQ(taproot_output_key(off_curve).unwrap_err(), errc::invalid_public_key);
    const xonly_public_key above_p{hex<32>("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")};
    EXPECT_EQ(taproot_output_key(above_p).unwrap_err(), errc::invalid_public_key);
    EXPECT_EQ(taproot_output_key(above_p, taproot_hash{}).unwrap_err(), errc::invalid_public_key);
    EXPECT_EQ(snicholls::crypto::to_string(errc::invalid_tweak), "invalid_tweak");
}

TEST(CryptoSecp256k1Taproot, AddressesOnTheTestNetworks)
{
    const auto key = private_key::from_bytes(hex<32>("0000000000000000000000000000000000000000000000000000000000000001")).unwrap();
    const auto main = address::p2tr_address(key.public_key()).unwrap();
    const auto test = address::p2tr_address(key.public_key(), address::bitcoin_testnet).unwrap();
    const auto reg = address::p2tr_address(key.public_key(), address::bitcoin_regtest).unwrap();
    // the generator as internal key: the address every taproot wallet gives private key 1
    EXPECT_EQ(std::string(main.data(), main.size()), "bc1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9");
    EXPECT_EQ(std::string(test.data(), test.size()).substr(0, 4), "tb1p");
    EXPECT_EQ(std::string(reg.data(), reg.size()).substr(0, 6), "bcrt1p");
    const auto decoded = address::segwit_decode("bc", std::string_view(main.data(), main.size())).unwrap();
    EXPECT_EQ(decoded.version, 1);
}
