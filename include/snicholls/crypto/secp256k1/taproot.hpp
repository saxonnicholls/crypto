//
//  taproot.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief BIP-341 taproot keys: the tweak that commits a key to a script tree, the output key and the private key
/// that signs for it, and the hashes of the tree.
/// \ingroup secp256k1
///
/// \overview
/// A taproot output pays to one x-only key Q, made from an internal key P and the root of a tree of scripts:
///
///     t = hash_TapTweak(P || root)          root left out when there are no scripts (BIP-86)
///     Q = P + t G                           the output key: the 32 bytes after `OP_1` in the scriptPubKey
///     d' = d + t   (d negated first when P's y is odd)      the key that signs for Q with BIP-340
///
/// Spending by the key path is one BIP-340 signature by d' (`schnorr_sign(taproot_tweaked_key(d), sighash, aux)`).
/// Spending by a script reveals the script, P and the sibling hashes up to the root; `tapleaf_hash`,
/// `tapbranch_hash` and `taproot_merkle_root` are that tree, and `taproot_output::parity` is the bit a control block
/// carries.
///
/// \relations
/// - `secp256k1/schnorr.hpp`: the x-only keys and the signatures; this header's tagged hashes are BIP-340's.
/// - `address/bitcoin.hpp`: `p2tr_address`, the text of an output key. `hd/path.hpp`: `bip86_path`.
/// - Group: \ref secp256k1.
///
/// \impls
/// One, following BIP-341's `taproot_tweak_pubkey` and `taproot_tweak_seckey`.
///
/// \contracts
/// - `taproot_tweaked_key` is constant time in the private key: the negation that makes P's y even is a masked
///   selection, the public key is the fixed-window `mul_base`, and the sum is checked by mask. What it reveals, on
///   purpose (`ct::declassify`), is whether the result is a valid key, which fails with probability about 2^-128.
///   Secret intermediates are wiped. The merkle root is public.
/// - Everything else is **variable time; public data only**: keys, scripts and hashes that appear on the chain.
/// - `constexpr`, `noexcept`, no allocation; a script is hashed in a stream.
///
/// \errors
/// `errc::invalid_public_key`: an internal key that is not the x of a curve point. `errc::invalid_tweak`: the tweak
/// is at or above the group order, or the output key is the point at infinity, or the tweaked private key is zero
/// (each of probability about 2^-128: BIP-341 fails here, and so does this library).
///
/// \examples
/// \snippet secp256k1/taproot_demo.cpp taproot
///
/// \perf
/// `benchmarks/secp256k1/taproot_benchmark.cpp`: the output key is one variable-time multiplication, the tweaked
/// private key one constant-time one.
///
/// \testing
/// `tests/secp256k1/taproot_test.cpp`: all of BIP-341's `wallet-test-vectors.json` (leaf hashes, merkle roots,
/// tweaks, output keys, control blocks, tweaked private keys and the signatures made with them) and BIP-86's
/// vectors from the mnemonic down. `tests/secp256k1/taproot_oracles_test.cpp`: bitcoinjs and tiny-secp256k1.
/// `demos/secp256k1/taproot_demo.cpp`. The private path is in the Valgrind check (`tests/ct/secret_marking.cpp`).
///
/// \deps
/// `secp256k1/schnorr.hpp`.
///
/// \gotchas
/// - An output key made with no root still has a tweak (BIP-86): a key used untweaked as an output key could hide a
///   script path its owner cannot see. `taproot_output_key(P)` is that form.
/// - The private key that signs is not the wallet's derived key: it is `taproot_tweaked_key` of it. Signing with
///   the untweaked key gives a signature the network refuses.
/// - A leaf version's lowest bit is not its own: a control block uses it for the output key's parity. Tapscript is
///   `0xc0`.
///
/// \status
/// Experimental (0.8).

#ifndef snicholls_crypto_secp256k1_taproot_hpp
#define snicholls_crypto_secp256k1_taproot_hpp

#include <snicholls/core/result.hpp>
#include <snicholls/crypto/constant_time.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/secp256k1/keys.hpp>
#include <snicholls/crypto/secp256k1/schnorr.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace snicholls::crypto::secp256k1 {

/// \brief A taproot hash: a leaf's, a branch's, a merkle root, or a tweak. Public data.
/// \ingroup secp256k1
using taproot_hash = std::array<std::uint8_t, 32>;

/// \brief The leaf version of tapscript (BIP-342).
/// \ingroup secp256k1
inline constexpr std::uint8_t tapscript_leaf_version = 0xc0;

/// \brief An output key and which of the two points with its x it is.
/// \ingroup secp256k1
struct taproot_output {
    xonly_public_key key;      ///< Q's x: the witness program of the output.
    std::uint8_t parity = 0;   ///< 1 when Q's y is odd: the lowest bit of a control block's first byte.

    /// \brief Equality.
    /// \param a An output key.
    /// \param b Another.
    /// \return Whether the key and the parity agree.
    [[nodiscard]] friend constexpr bool operator==(const taproot_output& a, const taproot_output& b) noexcept = default;
};

/// \brief The hash of one script in the tree. Variable time; public data only.
/// \ingroup secp256k1
/// \param script The script's bytes.
/// \param leaf_version The leaf's version; `tapscript_leaf_version` for tapscript.
/// \return hash_TapLeaf(version || compact_size(length) || script).
[[nodiscard]] constexpr taproot_hash tapleaf_hash(std::span<const std::uint8_t> script,
                                                  std::uint8_t leaf_version = tapscript_leaf_version) noexcept
{
    auto h = detail::tagged("TapLeaf");
    h.update(std::span<const std::uint8_t>(&leaf_version, 1));
    // Bitcoin's compact size: one byte below 0xfd, else a marker and 2, 4 or 8 little-endian bytes
    std::array<std::uint8_t, 9> size{};
    std::size_t used = 1;
    const std::uint64_t n = script.size();
    if (n < 0xfd) {
        size[0] = static_cast<std::uint8_t>(n);
    } else {
        const std::size_t width = n <= 0xffff ? 2 : n <= 0xffffffffULL ? 4 : 8;
        size[0] = static_cast<std::uint8_t>(width == 2 ? 0xfd : width == 4 ? 0xfe : 0xff);
        for (std::size_t i = 0; i < width; ++i)
            size[1 + i] = static_cast<std::uint8_t>(n >> (8 * i));
        used = 1 + width;
    }
    h.update(std::span<const std::uint8_t>(size).first(used));
    h.update(script);
    return h.finish();
}

/// \brief The hash of two nodes of the tree, in either order. Variable time; public data only.
/// \ingroup secp256k1
/// \param a A leaf's or a branch's hash.
/// \param b Its sibling's.
/// \return hash_TapBranch(the smaller of the two as bytes || the larger).
[[nodiscard]] constexpr taproot_hash tapbranch_hash(const taproot_hash& a, const taproot_hash& b) noexcept
{
    bool a_first = true;
    for (std::size_t i = 0; i < 32; ++i) {
        if (a[i] != b[i]) {
            a_first = a[i] < b[i];
            break;
        }
    }
    auto h = detail::tagged("TapBranch");
    h.update(a_first ? a : b);
    h.update(a_first ? b : a);
    return h.finish();
}

/// \brief The root a leaf reaches through the sibling hashes of a control block. Variable time; public data only.
/// \ingroup secp256k1
/// \param leaf The leaf's hash (`tapleaf_hash`).
/// \param path The sibling at each level, from the leaf's own up to the root's children; empty when the leaf is the
/// whole tree.
/// \return The merkle root.
[[nodiscard]] constexpr taproot_hash taproot_merkle_root(const taproot_hash& leaf, std::span<const taproot_hash> path) noexcept
{
    taproot_hash node = leaf;
    for (const taproot_hash& sibling : path)
        node = tapbranch_hash(node, sibling);
    return node;
}

/// \cond
namespace detail {
constexpr taproot_hash tap_tweak(std::span<const std::uint8_t, 32> internal_x, const taproot_hash* merkle_root) noexcept
{
    auto h = tagged("TapTweak");
    h.update(internal_x);
    if (merkle_root != nullptr)
        h.update(*merkle_root);
    return h.finish();
}

constexpr result<taproot_output, errc> output_key(const xonly_public_key& internal, const taproot_hash* merkle_root) noexcept
{
    const auto px = field_element::from_bytes(internal.bytes);
    if (!px)
        return err(errc::invalid_public_key);
    const auto p = decompress(*px, 0);
    if (!p)
        return err(errc::invalid_public_key);
    const auto t = scalar::from_bytes(tap_tweak(internal.bytes, merkle_root));
    if (!t)
        return err(errc::invalid_tweak);
    const auto q = point::mul_add_public(*t, scalar::from_u64(1), point(*p)).to_affine();   // t G + P
    if (!q)
        return err(errc::invalid_tweak);
    return ok(taproot_output{xonly_public_key{q->x.to_bytes()}, static_cast<std::uint8_t>(q->y.is_odd() ? 1 : 0)});
}

constexpr result<private_key, errc> tweaked_key(const private_key& key, const taproot_hash* merkle_root) noexcept
{
    affine_point p;
    scalar d = even_y_key(key, p);
    // P's x is the public key; the tweak is a hash of public data, though it is computed here from the secret
    const auto tweak = tap_tweak(p.x.to_bytes(), merkle_root);
    std::uint64_t below = 0;
    const scalar t = scalar::from_bytes_ct(tweak, below);
    scalar sum = d + t;
    const std::uint64_t valid = below & ~sum.is_zero_mask();
    auto bytes = sum.to_bytes();
    secure_wipe(d);
    secure_wipe(sum);
    if (!ct::declassify(valid)) {   // probability about 2^-128; BIP-341 fails here
        secure_wipe(bytes);
        return err(errc::invalid_tweak);
    }
    auto out = private_key::from_secret(secret_bytes<32>(std::move(bytes)));
    if (!out)
        return err(errc::invalid_tweak);
    return ok(std::move(*out));
}
} // namespace detail
/// \endcond

/// \brief The tweak of an internal key with no script tree (BIP-86). Variable time; public data only.
/// \ingroup secp256k1
/// \param internal The internal key P.
/// \return hash_TapTweak(P).
[[nodiscard]] constexpr taproot_hash taproot_tweak(const xonly_public_key& internal) noexcept
{
    return detail::tap_tweak(internal.bytes, nullptr);
}

/// \brief The tweak of an internal key that commits to a script tree. Variable time; public data only.
/// \ingroup secp256k1
/// \param internal The internal key P.
/// \param merkle_root The tree's root.
/// \return hash_TapTweak(P || root).
[[nodiscard]] constexpr taproot_hash taproot_tweak(const xonly_public_key& internal, const taproot_hash& merkle_root) noexcept
{
    return detail::tap_tweak(internal.bytes, &merkle_root);
}

/// \brief The output key of an internal key with no script tree (BIP-86). Variable time; public data only.
/// \ingroup secp256k1
/// \param internal The internal key P.
/// \return Q = P + hash_TapTweak(P) G and its parity; `errc::invalid_public_key` or `errc::invalid_tweak`.
[[nodiscard]] constexpr result<taproot_output, errc> taproot_output_key(const xonly_public_key& internal) noexcept
{
    return detail::output_key(internal, nullptr);
}

/// \brief The output key of an internal key and a script tree. Variable time; public data only.
/// \ingroup secp256k1
/// \param internal The internal key P.
/// \param merkle_root The tree's root.
/// \return Q = P + hash_TapTweak(P || root) G and its parity; `errc::invalid_public_key` or `errc::invalid_tweak`.
[[nodiscard]] constexpr result<taproot_output, errc> taproot_output_key(const xonly_public_key& internal,
                                                                        const taproot_hash& merkle_root) noexcept
{
    return detail::output_key(internal, &merkle_root);
}

/// \brief The private key that signs for the output key of a key with no script tree (BIP-86). Constant time in
/// the key.
/// \ingroup secp256k1
/// \param key The internal private key (secret): the wallet's derived key.
/// \return The key d' with `xonly_public_key_of(d') == taproot_output_key(xonly_public_key_of(key))->key`, or
/// `errc::invalid_tweak`.
[[nodiscard]] constexpr result<private_key, errc> taproot_tweaked_key(const private_key& key) noexcept
{
    return detail::tweaked_key(key, nullptr);
}

/// \brief The private key that signs for the output key of a key and a script tree. Constant time in the key.
/// \ingroup secp256k1
/// \param key The internal private key (secret).
/// \param merkle_root The tree's root (public).
/// \return The key d' whose x-only public key is the output key, or `errc::invalid_tweak`.
[[nodiscard]] constexpr result<private_key, errc> taproot_tweaked_key(const private_key& key, const taproot_hash& merkle_root) noexcept
{
    return detail::tweaked_key(key, &merkle_root);
}

} // namespace snicholls::crypto::secp256k1

#endif /* snicholls_crypto_secp256k1_taproot_hpp */
