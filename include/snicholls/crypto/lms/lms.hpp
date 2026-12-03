//
//  lms.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief LMS and HSS (RFC 8554, NIST SP 800-208): verification of the stateful hash-based signatures.
/// \ingroup lms
///
/// \overview
/// The Leighton-Micali signature and its hierarchical form are what firmware, boot loaders and software releases
/// are signed with where the signature must outlive today's public-key cryptography: their security is that of a
/// hash function, their verifier is a few hundred lines, and CNSA 2.0 names them for exactly that use. This header
/// **verifies** them:
///
/// - `public_key::parse` and `verify(key, message, signature)`: an LMS public key and signature (RFC 8554, sections
///   5.3 and 5.4; Algorithm 6a).
/// - `hss_public_key::parse` and `verify(key, message, signature)`: an HSS public key and signature of 1 to 8 levels
///   (section 6; Algorithm 6c). This is the form deployed: an RFC 8554 "HSS/LMS" key is an HSS key, even with one
///   level.
/// - Every parameter set of RFC 8554 (SHA-256, 32 bytes: `LMS_SHA256_M32_H5` to `H25` with `LMOTS_SHA256_N32_W1`
///   to `W8`) and of NIST SP 800-208 and RFC 9858 (SHA-256/192, SHAKE256/256 and SHAKE256/192, the same heights and
///   Winternitz parameters), by their IANA typecodes: `lms_parameters_of`, `lmots_parameters_of`.
///
/// **Signing is deliberately not provided.** An LMS private key is a counter and a seed: each one-time key may
/// sign once, and a counter that goes backwards (a restored backup, a cloned virtual machine, two processes with
/// one key file, a crash between signing and saving) signs twice with one key and gives a forger the scheme. The
/// state must be kept by something that cannot be copied or rolled back, which is a hardware security module and
/// not a library of pure functions; NIST SP 800-208 requires as much. A stateless signer is `slhdsa/slh_dsa.hpp`.
///
/// \relations
/// - Hashes are snicholls-core's, through `detail/hashes.hpp`: SHA-256 and SHAKE256. Nothing here is a hash.
/// - `slhdsa/slh_dsa.hpp`: the stateless hash-based signature, signing and verifying.
/// - Group: \ref lms.
///
/// \impls
/// One, streaming: the Winternitz chains are hashed into the one-time public key as they finish, so verification
/// keeps no table and its stack is a few hundred bytes whatever the parameter set.
///
/// \contracts
/// - **Guarantees: variable time; public data only.** A public key, a message and a signature are public; there
///   is no secret in this header, nothing to wipe and nothing declassified.
/// - Strict parsing, nothing repaired. A public key must be exactly its length, with typecodes this header knows,
///   and its LMS and LM-OTS parameter sets must use the same hash function and output length. A signature must be
///   exactly the length its key's parameter sets give; its LM-OTS and LMS typecodes must be the key's own; its leaf
///   number q must be below 2^h. An HSS signature must carry exactly one signed public key for each level below
///   the first (Nspk = L - 1), each well formed, and nothing after the last signature.
/// - One hash function for a whole HSS key (NIST SP 800-208, section 4): every level's tree uses the hash function
///   of the top level's, and a signature with a signed public key on another one is refused, however well it is
///   signed. The four of `hash_function` are four functions: SHA-256 and SHA-256/192 do not mix either. Levels may
///   differ in height and in Winternitz parameter, as SP 800-208 allows.
/// - `constexpr`, `noexcept`, no allocation. Verifying at compile time is practical where the chains are short
///   (the tests verify an ACVP signature with W2 in a `static_assert`, a few hundred hash calls); with W8, some
///   4,000 hash calls, it takes a compiler tens of seconds.
/// - Complexity: about `p * (2^w - 1) / 2` hash calls for the chains and `h` for the path, for each level: some
///   4,000 for W8, 500 for W4, 270 for W1.
///
/// \errors
/// - `errc::invalid_public_key`: a public key that does not parse (length, typecode, mixed hash functions, an HSS
///   level count outside 1 to 8).
/// - `errc::invalid_signature`: every reason a signature is wrong, one value for all: length, typecodes, q, the
///   level count, a signed public key that does not parse or is on another hash function than the top level's, a
///   hash that does not come out.
///
/// \examples
/// \snippet lms/lms_demo.cpp lms
///
/// \perf
/// See BENCHMARKS.md, `benchmarks/lms/lms_benchmark.cpp`.
///
/// \testing
/// `tests/lms/lms_test.cpp`: RFC 8554 Appendix F (both test cases, two-level HSS), RFC 9858 Appendix A (SHA-256/192,
/// SHAKE256/192, SHAKE256/256), NIST ACVP's LMS sigVer vectors, every typecode, and every field of a key and of a
/// signature modified, truncated and extended (`tests/fixtures/lms/`). `demos/lms/lms_demo.cpp`.
///
/// \deps
/// `detail/hashes.hpp` (core's SHA-256 and SHAKE256), `error.hpp`; core's `result`.
///
/// \gotchas
/// - A valid signature says the key's holder signed the message. It does not say the holder kept its state: a
///   verifier cannot see a reused one-time key unless it is shown both signatures.
/// - RFC 8554 lets each HSS level have any parameter sets; NIST SP 800-208 (section 4) requires the hash function
///   of the level 0 tree at every level, and this verifier follows SP 800-208: a signature RFC 8554 alone would
///   accept, with SHA-256 above and SHAKE256 below, is refused here. The weakest level would otherwise decide the
///   strength of the whole key without the top key saying so.
/// - SHA-256/192 and SHAKE256/192 are 192-bit hashes: about 96 bits against a quantum collision search are not what
///   their security rests on (it rests on second preimages), but they are category 3 and not 5; see RFC 9858,
///   section 6.
/// - The typecodes are IANA's ("Leighton-Micali Signatures (LMS)" and "LM-OTS Signatures" registries). A typecode
///   outside those this header lists is refused, private-use ones included.
///
/// \status
/// Experimental (0.8).

#ifndef snicholls_crypto_lms_lms_hpp
#define snicholls_crypto_lms_lms_hpp

#include <snicholls/core/result.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/error.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

/// \brief LMS and HSS, the stateful hash-based signatures (RFC 8554, NIST SP 800-208): verification.
namespace snicholls::crypto::lms {

/// \brief The hash function of a parameter set, with its output length.
/// \ingroup lms
enum class hash_function : std::uint8_t {
    sha256,         ///< SHA-256, 32 bytes (RFC 8554).
    sha256_192,     ///< SHA-256/192: the first 24 bytes of SHA-256 (SP 800-208, RFC 9858).
    shake256,       ///< SHAKE256/256: 32 bytes of SHAKE256.
    shake256_192,   ///< SHAKE256/192: 24 bytes of SHAKE256.
};

/// \brief An LMS parameter set (RFC 8554, section 5.1; RFC 9858, section 4).
/// \ingroup lms
struct lms_parameters {
    std::uint32_t typecode = 0;                  ///< The IANA typecode, as in keys and signatures.
    hash_function hash = hash_function::sha256;  ///< The hash function.
    std::size_t m = 0;                           ///< The length of a tree node in bytes: 32 or 24.
    unsigned h = 0;                              ///< The height of the tree: 5, 10, 15, 20 or 25.

    /// \brief Equality of every member.
    /// \param a A parameter set.
    /// \param b Another.
    /// \return Whether they are the same set.
    [[nodiscard]] friend constexpr bool operator==(const lms_parameters& a, const lms_parameters& b) noexcept = default;
};

/// \brief An LM-OTS parameter set (RFC 8554, section 4.1; RFC 9858, section 3).
/// \ingroup lms
struct lmots_parameters {
    std::uint32_t typecode = 0;                  ///< The IANA typecode, as in keys and signatures.
    hash_function hash = hash_function::sha256;  ///< The hash function.
    std::size_t n = 0;                           ///< The length of a hash in bytes: 32 or 24.
    unsigned w = 0;                              ///< The Winternitz parameter: 1, 2, 4 or 8 bits a digit.
    unsigned p = 0;                              ///< The number of n-byte elements in a signature.
    unsigned ls = 0;                             ///< The left shift of the checksum.

    /// \brief Equality of every member.
    /// \param a A parameter set.
    /// \param b Another.
    /// \return Whether they are the same set.
    [[nodiscard]] friend constexpr bool operator==(const lmots_parameters& a, const lmots_parameters& b) noexcept = default;
};

/// \cond
namespace detail {

namespace hashes = snicholls::crypto::detail;

constexpr std::size_t output_size(hash_function f) noexcept
{
    return f == hash_function::sha256 || f == hash_function::shake256 ? 32 : 24;
}

// The four families of typecodes, five heights or four Winternitz parameters each, in IANA's order
constexpr hash_function family(std::uint32_t index) noexcept
{
    constexpr std::array<hash_function, 4> families{hash_function::sha256, hash_function::sha256_192, hash_function::shake256,
                                                    hash_function::shake256_192};
    return families[index];
}

constexpr std::uint32_t read_u32(std::span<const std::uint8_t> bytes, std::size_t at) noexcept
{
    return (std::uint32_t{bytes[at]} << 24) | (std::uint32_t{bytes[at + 1]} << 16) | (std::uint32_t{bytes[at + 2]} << 8) | bytes[at + 3];
}

// One of the four hash functions, streaming; finish writes the function's n bytes
class hasher {
public:
    constexpr explicit hasher(hash_function f) noexcept : sha_(f == hash_function::sha256 || f == hash_function::sha256_192) {}

    constexpr void update(std::span<const std::uint8_t> data) noexcept
    {
        if (sha_)
            sha256_.update(data);
        else
            shake256_.update(data);
    }

    constexpr void finish(std::span<std::uint8_t> out) noexcept
    {
        if (sha_) {
            const auto digest = sha256_.finish();
            for (std::size_t i = 0; i < out.size(); ++i)
                out[i] = digest[i];
        } else {
            shake256_.squeeze(out);
        }
    }

private:
    bool sha_;
    hashes::sha256 sha256_{};
    hashes::shake256 shake256_{};
};

// The first bytes of every hash: I, a 32-bit number (q, or a node's number) and a 16-bit one (a chain's index, or
// one of the domain separators D_PBLC, D_MESG, D_LEAF, D_INTR)
constexpr std::array<std::uint8_t, 22> prefix(std::span<const std::uint8_t, 16> identifier, std::uint32_t number, std::uint32_t tag) noexcept
{
    std::array<std::uint8_t, 22> out{};
    for (std::size_t i = 0; i < 16; ++i)
        out[i] = identifier[i];
    for (std::size_t i = 0; i < 4; ++i)
        out[16 + i] = static_cast<std::uint8_t>(number >> (24 - 8 * i));
    out[20] = static_cast<std::uint8_t>(tag >> 8);
    out[21] = static_cast<std::uint8_t>(tag);
    return out;
}

inline constexpr std::uint32_t d_pblc = 0x8080, d_mesg = 0x8181, d_leaf = 0x8282, d_intr = 0x8383;

} // namespace detail
/// \endcond

/// \brief The LMS parameter set of a typecode.
/// \ingroup lms
/// \param typecode An IANA LMS typecode: 0x05 to 0x09 (SHA-256), 0x0a to 0x0e (SHA-256/192), 0x0f to 0x13
/// (SHAKE256/256), 0x14 to 0x18 (SHAKE256/192); the five of each are the heights 5 to 25.
/// \return The parameter set, or `errc::invalid_public_key` for any other typecode.
[[nodiscard]] constexpr result<lms_parameters, errc> lms_parameters_of(std::uint32_t typecode) noexcept
{
    if (typecode < 0x05 || typecode > 0x18)
        return err(errc::invalid_public_key);
    const std::uint32_t index = typecode - 0x05;
    const hash_function hash = detail::family(index / 5);
    return ok(lms_parameters{typecode, hash, detail::output_size(hash), 5 * (index % 5 + 1)});
}

/// \brief The LM-OTS parameter set of a typecode.
/// \ingroup lms
/// \param typecode An IANA LM-OTS typecode: 0x01 to 0x04 (SHA-256), 0x05 to 0x08 (SHA-256/192), 0x09 to 0x0c
/// (SHAKE256/256), 0x0d to 0x10 (SHAKE256/192); the four of each are W1, W2, W4 and W8.
/// \return The parameter set, or `errc::invalid_public_key` for any other typecode.
[[nodiscard]] constexpr result<lmots_parameters, errc> lmots_parameters_of(std::uint32_t typecode) noexcept
{
    if (typecode < 0x01 || typecode > 0x10)
        return err(errc::invalid_public_key);
    const std::uint32_t index = typecode - 0x01;
    const hash_function hash = detail::family(index / 4);
    const std::size_t n = detail::output_size(hash);
    const unsigned w = 1u << (index % 4);
    // RFC 8554, Appendix B: u digits of the hash, v of the checksum, which is shifted to the top of 16 bits
    const unsigned u = static_cast<unsigned>(8 * n / w);
    unsigned sum_bits = 0;
    for (unsigned max_sum = ((1u << w) - 1) * u; max_sum != 0; max_sum >>= 1)
        ++sum_bits;
    const unsigned v = (sum_bits + w - 1) / w;
    return ok(lmots_parameters{typecode, hash, n, w, u + v, 16 - v * w});
}

/// \brief The length of an LMS signature for a pair of parameter sets: q, the LM-OTS signature, the LMS typecode
/// and the path.
/// \ingroup lms
/// \param lms The LMS parameter set.
/// \param lmots The LM-OTS parameter set.
/// \return `12 + n * (p + 1) + m * h` bytes.
[[nodiscard]] constexpr std::size_t signature_size(const lms_parameters& lms, const lmots_parameters& lmots) noexcept
{
    return 12 + lmots.n * (lmots.p + 1) + lms.m * lms.h;
}

/// \brief An LMS public key (RFC 8554, section 5.3): the two typecodes, the identifier I and the root T[1].
/// \ingroup lms
class public_key {
public:
    /// \brief A public key from its encoding. Variable time; public data only.
    /// \param encoded The LMS typecode, the LM-OTS typecode, I (16 bytes) and the root (m bytes): exactly
    /// `24 + m` bytes.
    /// \return The key, or `errc::invalid_public_key`: a typecode not known, the two parameter sets on different
    /// hash functions, or any other length.
    [[nodiscard]] static constexpr result<public_key, errc> parse(std::span<const std::uint8_t> encoded) noexcept
    {
        if (encoded.size() < 8)
            return err(errc::invalid_public_key);
        const auto lms = lms_parameters_of(detail::read_u32(encoded, 0));
        const auto lmots = lmots_parameters_of(detail::read_u32(encoded, 4));
        if (!lms.is_ok() || !lmots.is_ok())
            return err(errc::invalid_public_key);
        public_key key;
        key.lms_ = lms.unwrap();
        key.lmots_ = lmots.unwrap();
        if (key.lms_.hash != key.lmots_.hash || encoded.size() != 24 + key.lms_.m)
            return err(errc::invalid_public_key);
        for (std::size_t i = 0; i < 16; ++i)
            key.identifier_[i] = encoded[8 + i];
        for (std::size_t i = 0; i < key.lms_.m; ++i)
            key.root_[i] = encoded[24 + i];
        return ok(key);
    }

    /// \brief The LMS parameter set.
    /// \return It.
    [[nodiscard]] constexpr const lms_parameters& lms() const noexcept { return lms_; }

    /// \brief The LM-OTS parameter set.
    /// \return It.
    [[nodiscard]] constexpr const lmots_parameters& lmots() const noexcept { return lmots_; }

    /// \brief The hash function of both parameter sets.
    /// \return It.
    [[nodiscard]] constexpr hash_function hash() const noexcept { return lms_.hash; }

    /// \brief The key pair's identifier, I.
    /// \return 16 bytes.
    [[nodiscard]] constexpr std::span<const std::uint8_t, 16> identifier() const noexcept { return identifier_; }

    /// \brief The root of the tree, T[1].
    /// \return m bytes, valid while this key lives.
    [[nodiscard]] constexpr std::span<const std::uint8_t> root() const noexcept { return std::span<const std::uint8_t>(root_).first(lms_.m); }

    /// \brief The length of the key's encoding.
    /// \return `24 + m`.
    [[nodiscard]] constexpr std::size_t size() const noexcept { return 24 + lms_.m; }

    /// \brief The length of a signature under this key.
    /// \return `signature_size(lms(), lmots())`.
    [[nodiscard]] constexpr std::size_t signature_size() const noexcept { return lms::signature_size(lms_, lmots_); }

    /// \brief Equality of the parameter sets, the identifier and the root.
    /// \param a A key.
    /// \param b Another.
    /// \return Whether they are the same key.
    [[nodiscard]] friend constexpr bool operator==(const public_key& a, const public_key& b) noexcept = default;

private:
    constexpr public_key() noexcept = default;

    lms_parameters lms_{};
    lmots_parameters lmots_{};
    std::array<std::uint8_t, 16> identifier_{};
    std::array<std::uint8_t, 32> root_{};   // the first m bytes; the rest zero
};

/// \brief An HSS public key (RFC 8554, section 6.1): the number of levels and the top level's LMS public key.
/// \ingroup lms
class hss_public_key {
public:
    /// \brief The most levels an HSS key may have (RFC 8554, section 6).
    static constexpr std::uint32_t max_levels = 8;

    /// \brief An HSS public key from its encoding. Variable time; public data only.
    /// \param encoded The number of levels L (4 bytes, 1 to 8), then an LMS public key: exactly `28 + m` bytes.
    /// \return The key, or `errc::invalid_public_key`.
    [[nodiscard]] static constexpr result<hss_public_key, errc> parse(std::span<const std::uint8_t> encoded) noexcept
    {
        if (encoded.size() < 4)
            return err(errc::invalid_public_key);
        const std::uint32_t levels = detail::read_u32(encoded, 0);
        const auto key = public_key::parse(encoded.subspan(4));
        if (levels < 1 || levels > max_levels || !key.is_ok())
            return err(errc::invalid_public_key);
        return ok(hss_public_key(levels, key.unwrap()));
    }

    /// \brief The number of levels, L.
    /// \return 1 to 8.
    [[nodiscard]] constexpr std::uint32_t levels() const noexcept { return levels_; }

    /// \brief The top level's LMS public key.
    /// \return It.
    [[nodiscard]] constexpr const public_key& key() const noexcept { return key_; }

    /// \brief Equality of the levels and the key.
    /// \param a A key.
    /// \param b Another.
    /// \return Whether they are the same key.
    [[nodiscard]] friend constexpr bool operator==(const hss_public_key& a, const hss_public_key& b) noexcept = default;

private:
    constexpr hss_public_key(std::uint32_t levels, const public_key& key) noexcept : levels_(levels), key_(key) {}

    std::uint32_t levels_;
    public_key key_;
};

/// \brief Verifies an LMS signature (RFC 8554, Algorithm 6a). Variable time; public data only.
/// \ingroup lms
/// \param key The LMS public key.
/// \param message The message.
/// \param signature The signature: q, the LM-OTS signature (its typecode, C, y[0] to y[p-1]), the LMS typecode and
/// the path, exactly `key.signature_size()` bytes, with the key's typecodes and q below 2^h.
/// \return Nothing, or `errc::invalid_signature`.
[[nodiscard]] constexpr result<void, errc> verify(const public_key& key, std::span<const std::uint8_t> message,
                                                  std::span<const std::uint8_t> signature) noexcept
{
    const lms_parameters& lms = key.lms();
    const lmots_parameters& ots = key.lmots();
    const std::size_t n = ots.n, m = lms.m;
    const std::size_t path_at = 12 + n * (ots.p + 1);
    if (signature.size() != path_at + m * lms.h)
        return err(errc::invalid_signature);
    const std::uint32_t q = detail::read_u32(signature, 0);
    if (detail::read_u32(signature, 4) != ots.typecode || detail::read_u32(signature, path_at - 4) != lms.typecode)
        return err(errc::invalid_signature);
    if (q >= (std::uint32_t{1} << lms.h))
        return err(errc::invalid_signature);
    const auto identifier = key.identifier();

    // Algorithm 4b: the one-time public key the signature implies. Q is the hash of the message under C, with its
    // checksum appended
    std::array<std::uint8_t, 34> digits{};
    {
        detail::hasher hash(ots.hash);
        hash.update(detail::prefix(identifier, q, detail::d_mesg));
        hash.update(signature.subspan(8, n));
        hash.update(message);
        hash.finish(std::span<std::uint8_t>(digits).first(n));
    }
    const std::uint32_t top = (std::uint32_t{1} << ots.w) - 1;   // the largest digit, 2^w - 1
    const auto digit = [&](std::size_t i) {
        const std::size_t bit = i * ots.w;
        return static_cast<std::uint32_t>(digits[bit / 8] >> (8 - ots.w - bit % 8)) & top;
    };
    std::uint32_t checksum = 0;
    for (std::size_t i = 0; i < 8 * n / ots.w; ++i)
        checksum += top - digit(i);
    checksum <<= ots.ls;
    digits[n] = static_cast<std::uint8_t>(checksum >> 8);
    digits[n + 1] = static_cast<std::uint8_t>(checksum);

    std::array<std::uint8_t, 32> node{};
    const auto value = std::span<std::uint8_t>(node).first(n);
    detail::hasher one_time_key(ots.hash);
    one_time_key.update(detail::prefix(identifier, q, detail::d_pblc));
    for (std::uint32_t i = 0; i < ots.p; ++i) {
        const auto chain = detail::prefix(identifier, q, i);
        for (std::size_t b = 0; b < n; ++b)
            value[b] = signature[8 + n * (i + 1) + b];
        for (std::uint32_t j = digit(i); j < top; ++j) {
            const std::array<std::uint8_t, 1> step{static_cast<std::uint8_t>(j)};
            detail::hasher hash(ots.hash);
            hash.update(chain);
            hash.update(step);
            hash.update(value);
            hash.finish(value);
        }
        one_time_key.update(value);
    }
    one_time_key.finish(value);

    // Algorithm 6a: the leaf, then up the path to the root
    std::uint32_t node_number = (std::uint32_t{1} << lms.h) + q;
    {
        detail::hasher hash(lms.hash);
        hash.update(detail::prefix(identifier, node_number, detail::d_leaf));
        hash.update(value);
        hash.finish(value);
    }
    for (unsigned level = 0; level < lms.h; ++level) {
        const auto sibling = signature.subspan(path_at + level * m, m);
        const bool right = (node_number & 1) != 0;
        node_number >>= 1;
        detail::hasher hash(lms.hash);
        hash.update(detail::prefix(identifier, node_number, detail::d_intr));
        hash.update(right ? sibling : std::span<const std::uint8_t>(value));
        hash.update(right ? std::span<const std::uint8_t>(value) : sibling);
        hash.finish(value);
    }
    const auto root = key.root();
    bool same = true;
    for (std::size_t i = 0; i < m; ++i)
        same = same && node[i] == root[i];
    if (!same)
        return err(errc::invalid_signature);
    return ok();
}

/// \brief Verifies an HSS signature (RFC 8554, Algorithm 6c). Variable time; public data only.
/// \ingroup lms
/// \param key The HSS public key.
/// \param message The message.
/// \param signature The signature: Nspk, which must be the key's levels less one; for each level but the last an
/// LMS signature of the next level's LMS public key, and that key, on the hash function of the top level's key
/// (NIST SP 800-208, section 4); then the LMS signature of the message, and nothing after it.
/// \return Nothing, or `errc::invalid_signature`.
[[nodiscard]] constexpr result<void, errc> verify(const hss_public_key& key, std::span<const std::uint8_t> message,
                                                  std::span<const std::uint8_t> signature) noexcept
{
    if (signature.size() < 4 || detail::read_u32(signature, 0) != key.levels() - 1)
        return err(errc::invalid_signature);
    auto rest = signature.subspan(4);
    public_key level = key.key();
    for (std::uint32_t i = 0; i + 1 < key.levels(); ++i) {
        // This level's signature has the length its key says; the key it signs has the length its typecode says
        const std::size_t signature_length = level.signature_size();
        if (rest.size() < signature_length + 4)
            return err(errc::invalid_signature);
        const auto next_type = lms_parameters_of(detail::read_u32(rest, signature_length));
        if (!next_type.is_ok() || rest.size() < signature_length + 24 + next_type.unwrap().m)
            return err(errc::invalid_signature);
        const auto next_bytes = rest.subspan(signature_length, 24 + next_type.unwrap().m);
        const auto next = public_key::parse(next_bytes);
        // SP 800-208, section 4: the hash function of the level 0 tree at every level
        if (!next.is_ok() || next.unwrap().hash() != key.key().hash() || !verify(level, next_bytes, rest.first(signature_length)).is_ok())
            return err(errc::invalid_signature);
        level = next.unwrap();
        rest = rest.subspan(signature_length + next_bytes.size());
    }
    return verify(level, message, rest);
}

} // namespace snicholls::crypto::lms

#endif /* snicholls_crypto_lms_lms_hpp */
