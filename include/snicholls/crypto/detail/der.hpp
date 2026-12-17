//
//  der.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//
//  A strict reader of DER (X.690) for keys: one element at a time, a single-byte tag, a definite length in its
//  shortest form, of at most 65535 bytes. `der_reader::next(tag)` gives the contents of the next element when it
//  has that tag, and `done()` says nothing is left; `der_unsigned` checks an INTEGER's contents and gives its
//  magnitude. Used by RSA's public keys and P-256's PKCS#8 private keys.
//
//  Variable time in the tags and the lengths, which are a key's structure and are public; the reader never looks
//  at the contents of an element, so a secret inside one decides nothing here. constexpr, no allocation.
//

#ifndef snicholls_crypto_detail_der_hpp
#define snicholls_crypto_detail_der_hpp

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace snicholls::crypto::detail {

// A strict DER reader over one buffer: a tag, a minimal definite length, then that many bytes
class der_reader {
public:
    constexpr explicit der_reader(std::span<const std::uint8_t> b) noexcept : b_(b) {}

    [[nodiscard]] constexpr bool done() const noexcept { return i_ == b_.size(); }

    // Whether the next element has the tag: for an OPTIONAL element, before next()
    [[nodiscard]] constexpr bool at(std::uint8_t tag) const noexcept { return i_ < b_.size() && b_[i_] == tag; }

    // The contents of the next element if it has the tag; std::nullopt otherwise
    constexpr std::optional<std::span<const std::uint8_t>> next(std::uint8_t tag) noexcept
    {
        if (b_.size() - i_ < 2 || b_[i_] != tag)
            return std::nullopt;
        std::size_t j = i_ + 1;
        std::size_t len = b_[j++];
        if (len & 0x80) {
            const std::size_t n = len & 0x7f;
            if (n == 0 || n > 2 || b_.size() - j < n || b_[j] == 0)
                return std::nullopt;   // indefinite, too long for a key, or not minimal
            len = 0;
            for (std::size_t k = 0; k < n; ++k)
                len = len << 8 | b_[j++];
            if (len < 0x80)
                return std::nullopt;   // the long form where the short one fits
        }
        if (b_.size() - j < len)
            return std::nullopt;
        i_ = j + len;
        return b_.subspan(j, len);
    }

private:
    std::span<const std::uint8_t> b_;
    std::size_t i_ = 0;
};

// A DER INTEGER's contents as an unsigned big-endian magnitude: non-negative and minimal
constexpr std::optional<std::span<const std::uint8_t>> der_unsigned(std::span<const std::uint8_t> v) noexcept
{
    if (v.empty() || (v[0] & 0x80))
        return std::nullopt;
    if (v.size() > 1 && v[0] == 0 && !(v[1] & 0x80))
        return std::nullopt;
    return v[0] == 0 && v.size() > 1 ? v.subspan(1) : v;
}

// Whether an element's contents are exactly these bytes: an object identifier, a version. Public data only
template <std::size_t N>
[[nodiscard]] constexpr bool der_is(std::span<const std::uint8_t> contents, const std::uint8_t (&bytes)[N]) noexcept
{
    if (contents.size() != N)
        return false;
    for (std::size_t i = 0; i < N; ++i)
        if (contents[i] != bytes[i])
            return false;
    return true;
}

} // namespace snicholls::crypto::detail

#endif /* snicholls_crypto_detail_der_hpp */
