//
//  aead_conformance.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief `check_aead` and `check_same_aead`: the conformance kit of the AEAD contract, for one implementation and
/// for two implementations of one algorithm.
/// \ingroup aead
///
/// \overview
/// `check_aead` drives any AEAD through what the concept cannot express and returns the failures as text, so any
/// test framework can report them (an empty list is a pass). The checks:
///
/// - the sizes are not zero and the algorithm has a name;
/// - over message lengths around every block boundary (0, 1, 15 to 17, 63 to 65, 127 to 129, 255 to 257, 1000),
///   with and without associated data: `seal` succeeds, is a function of its inputs, and `open` gives the message
///   back; both work in place, with the same result;
/// - nothing is written outside the output or the tag, and the inputs are not changed;
/// - `open` refuses, with `errc::authentication_failed` and a zeroed output, one bit changed in the ciphertext
///   (first, middle and last byte), the tag (first and last byte), the associated data, the nonce and the key, and
///   associated data that was added or removed;
/// - a key, a nonce or a tag one byte short or long, and an output of another length than its input, are
///   `errc::invalid_length`, and `seal` then writes nothing.
///
/// `check_same_aead` holds two implementations to the same answers: the same sizes, the same ciphertext and tag
/// byte for byte over the same lengths, and each opens what the other sealed. It is the acceptance test of a
/// second implementation of an algorithm (a vectorised one beside the portable one): pass `check_aead` on its own,
/// then `check_same_aead` against the reference.
///
/// Neither tests an algorithm's known answers (each has its own vectors) or its timing.
///
/// \relations
/// - `aead/aead.hpp`: the concept `aead_like`, the interface `aead_interface`, and the models.
/// - Group: \ref aead.
///
/// \impls
/// One kit for every implementation, taken through `aead_interface`; the templates wrap an `aead_like` type in
/// `aead_of` first.
///
/// \contracts
/// - A test kit: it allocates (its buffers and its report) and is not `constexpr`; only `std::bad_alloc` can
///   escape it. The implementations it drives do not allocate.
/// - Variable time; its keys are a fixed public pattern, never a real key.
///
/// \errors
/// Failures are data: one line each, starting with the algorithm's name.
///
/// \examples
/// \snippet aead/aead_conformance_demo.cpp kit
///
/// \perf
/// Not benchmarked: a test kit. About 150 seals and 200 opens of at most 1000 bytes.
///
/// \testing
/// `tests/aead/aead_conformance_test.cpp`: the four models pass; implementations broken on purpose in each way
/// the kit looks for are caught; two different algorithms are not "the same".
/// `demos/aead/aead_conformance_demo.cpp`.
///
/// \deps
/// `aead/aead.hpp`; `<string>`, `<vector>`.
///
/// \gotchas
/// - Passing the kit is necessary, not sufficient: an implementation that passes may still be wrong on a known
///   answer or leak through timing. Run the vectors and the secret-marking check as well.
/// - `check_same_aead` says nothing about either implementation being right, only that they agree.
///
/// \status
/// Experimental (0.9).

#ifndef snicholls_crypto_aead_aead_conformance_hpp
#define snicholls_crypto_aead_aead_conformance_hpp

#include <snicholls/crypto/aead/aead.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace snicholls::crypto::aead {

/// \cond
namespace detail {

inline constexpr std::array<std::size_t, 16> conformance_lengths{0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256, 257, 999, 1000};
inline constexpr std::size_t conformance_guard = 8;
inline constexpr std::uint8_t conformance_canary = 0xA5;

// A fixed public pattern: byte i of stream `stream`
inline std::vector<std::uint8_t> conformance_bytes(std::size_t n, std::uint32_t stream)
{
    std::vector<std::uint8_t> out(n);
    std::uint32_t x = 0x9E3779B9u * (stream + 1);
    for (auto& b : out) {
        x = x * 1664525u + 1013904223u;
        b = static_cast<std::uint8_t>(x >> 24);
    }
    return out;
}

// An output buffer with canaries on both sides
struct guarded {
    std::vector<std::uint8_t> storage;
    std::size_t n;

    explicit guarded(std::size_t size) : storage(size + 2 * conformance_guard, conformance_canary), n(size) {}
    [[nodiscard]] std::span<std::uint8_t> span() noexcept { return std::span<std::uint8_t>(storage).subspan(conformance_guard, n); }
    [[nodiscard]] std::vector<std::uint8_t> bytes() const
    {
        return {storage.begin() + static_cast<std::ptrdiff_t>(conformance_guard),
                storage.begin() + static_cast<std::ptrdiff_t>(conformance_guard + n)};
    }
    [[nodiscard]] bool intact() const noexcept
    {
        const auto canary = [](std::uint8_t b) { return b == conformance_canary; };
        return std::all_of(storage.begin(), storage.begin() + static_cast<std::ptrdiff_t>(conformance_guard), canary) &&
               std::all_of(storage.end() - static_cast<std::ptrdiff_t>(conformance_guard), storage.end(), canary);
    }
    [[nodiscard]] bool untouched() const noexcept
    {
        return std::all_of(storage.begin(), storage.end(), [](std::uint8_t b) { return b == conformance_canary; });
    }
};

inline bool refused(const aead_interface& a, std::span<const std::uint8_t> key, std::span<const std::uint8_t> nonce,
                    std::span<const std::uint8_t> aad, std::span<const std::uint8_t> ciphertext, std::span<const std::uint8_t> tag)
{
    std::vector<std::uint8_t> out(ciphertext.size(), 0xEE);
    const auto opened = a.open(key, nonce, aad, ciphertext, tag, out);
    return !opened.is_ok() && opened.unwrap_err() == errc::authentication_failed &&
           std::all_of(out.begin(), out.end(), [](std::uint8_t b) { return b == 0; });
}

} // namespace detail
/// \endcond

/// \brief Checks one AEAD implementation against the contract. Variable time; test keys only.
/// \ingroup aead
/// \param a The implementation.
/// \return The failures, one line each; empty when it conforms.
[[nodiscard]] inline std::vector<std::string> check_aead(const aead_interface& a)
{
    std::vector<std::string> failures;
    const std::string name(a.name());
    const auto fail = [&](const std::string& what) { failures.push_back(name + ": " + what); };
    const auto at = [](std::size_t n, std::size_t aad) { return " (" + std::to_string(n) + " bytes, " + std::to_string(aad) + " of associated data)"; };

    if (a.name().empty())
        failures.emplace_back("the algorithm has no name");
    if (a.key_size() == 0 || a.nonce_size() == 0 || a.tag_size() == 0) {
        fail("a size is zero");
        return failures;
    }
    const auto key = detail::conformance_bytes(a.key_size(), 1);
    const auto nonce = detail::conformance_bytes(a.nonce_size(), 2);

    for (const std::size_t n : detail::conformance_lengths) {
        for (const std::size_t aad_size : {std::size_t{0}, std::size_t{13}}) {
            const auto message = detail::conformance_bytes(n, 3);
            const auto aad = detail::conformance_bytes(aad_size, 4);
            const auto key_before = key, nonce_before = nonce, message_before = message, aad_before = aad;
            detail::guarded ciphertext(n), tag(a.tag_size());
            if (!a.seal(key, nonce, aad, message, ciphertext.span(), tag.span()).is_ok()) {
                fail("seal failed" + at(n, aad_size));
                continue;
            }
            if (!ciphertext.intact() || !tag.intact())
                fail("seal wrote outside the ciphertext or the tag" + at(n, aad_size));
            if (key != key_before || nonce != nonce_before || message != message_before || aad != aad_before)
                fail("seal changed an input" + at(n, aad_size));
            if (n >= 16 && ciphertext.bytes() == message)
                fail("the ciphertext is the plaintext" + at(n, aad_size));

            detail::guarded again(n), tag_again(a.tag_size());
            if (!a.seal(key, nonce, aad, message, again.span(), tag_again.span()).is_ok() || again.bytes() != ciphertext.bytes() ||
                tag_again.bytes() != tag.bytes())
                fail("seal is not a function of its inputs" + at(n, aad_size));

            detail::guarded in_place(n), tag_in_place(a.tag_size());
            std::copy(message.begin(), message.end(), in_place.span().begin());
            if (!a.seal(key, nonce, aad, in_place.span(), in_place.span(), tag_in_place.span()).is_ok() ||
                in_place.bytes() != ciphertext.bytes() || tag_in_place.bytes() != tag.bytes())
                fail("seal in place gives another result" + at(n, aad_size));

            const auto sealed = ciphertext.bytes(), sealed_tag = tag.bytes();
            detail::guarded opened(n);
            if (!a.open(key, nonce, aad, sealed, sealed_tag, opened.span()).is_ok() || opened.bytes() != message)
                fail("open does not give the message back" + at(n, aad_size));
            if (!opened.intact())
                fail("open wrote outside the plaintext" + at(n, aad_size));
            if (!a.open(key, nonce, aad, in_place.span(), sealed_tag, in_place.span()).is_ok() || in_place.bytes() != message)
                fail("open in place does not give the message back" + at(n, aad_size));
            if (!in_place.intact() || !tag_in_place.intact())
                fail("seal or open in place wrote outside its buffer" + at(n, aad_size));

            // The tag covers the associated data even when there is no message
            auto other_aad = aad;
            other_aad.push_back(0);
            if (!detail::refused(a, key, nonce, other_aad, sealed, sealed_tag))
                fail("open accepted associated data with a byte added" + at(n, aad_size));
        }
    }

    // What open refuses: one bit anywhere
    {
        const std::size_t n = 64;
        const auto message = detail::conformance_bytes(n, 5), aad = detail::conformance_bytes(13, 6);
        detail::guarded sealed_buffer(n), tag_buffer(a.tag_size());
        if (!a.seal(key, nonce, aad, message, sealed_buffer.span(), tag_buffer.span()).is_ok()) {
            fail("seal failed (64 bytes)");
            return failures;
        }
        const auto sealed = sealed_buffer.bytes(), tag = tag_buffer.bytes();
        for (const std::size_t i : {std::size_t{0}, n / 2, n - 1}) {
            auto changed = sealed;
            changed[i] ^= 0x01;
            if (!detail::refused(a, key, nonce, aad, changed, tag))
                fail("open accepted a ciphertext with a bit changed in byte " + std::to_string(i) + ", or did not zero its output");
        }
        for (const std::size_t i : {std::size_t{0}, a.tag_size() - 1}) {
            auto changed = tag;
            changed[i] ^= 0x80;
            if (!detail::refused(a, key, nonce, aad, sealed, changed))
                fail("open accepted a tag with a bit changed in byte " + std::to_string(i) + ", or did not zero its output");
        }
        auto changed_aad = aad;
        changed_aad[0] ^= 0x01;
        if (!detail::refused(a, key, nonce, changed_aad, sealed, tag))
            fail("open accepted other associated data, or did not zero its output");
        if (!detail::refused(a, key, nonce, {}, sealed, tag))
            fail("open accepted the ciphertext without its associated data, or did not zero its output");
        auto changed_nonce = nonce;
        changed_nonce[a.nonce_size() - 1] ^= 0x01;
        if (!detail::refused(a, key, changed_nonce, aad, sealed, tag))
            fail("open accepted another nonce, or did not zero its output");
        auto changed_key = key;
        changed_key[0] ^= 0x01;
        if (!detail::refused(a, changed_key, nonce, aad, sealed, tag))
            fail("open accepted another key, or did not zero its output");

        // Lengths: one byte short and one byte long, and an output that is not as long as its input
        const auto invalid = [](const result<void, errc>& r) { return !r.is_ok() && r.unwrap_err() == errc::invalid_length; };
        for (const int delta : {-1, 1}) {
            const auto resized = [&](const std::vector<std::uint8_t>& v) {
                auto out = v;
                out.resize(delta < 0 ? v.size() - 1 : v.size() + 1);
                return out;
            };
            const std::string which = delta < 0 ? "short" : "long";
            const auto bad_key = resized(key), bad_nonce = resized(nonce), bad_tag = resized(tag);
            detail::guarded out(n), tag_out(a.tag_size()), bad_tag_out(bad_tag.size()), bad_out(delta < 0 ? n - 1 : n + 1);
            if (!invalid(a.seal(bad_key, nonce, aad, message, out.span(), tag_out.span())) ||
                !invalid(a.open(bad_key, nonce, aad, sealed, tag, out.span())))
                fail("a key one byte " + which + " was not errc::invalid_length");
            if (!invalid(a.seal(key, bad_nonce, aad, message, out.span(), tag_out.span())) ||
                !invalid(a.open(key, bad_nonce, aad, sealed, tag, out.span())))
                fail("a nonce one byte " + which + " was not errc::invalid_length");
            if (!invalid(a.seal(key, nonce, aad, message, out.span(), bad_tag_out.span())) ||
                !invalid(a.open(key, nonce, aad, sealed, bad_tag, out.span())))
                fail("a tag one byte " + which + " was not errc::invalid_length");
            if (!invalid(a.seal(key, nonce, aad, message, bad_out.span(), tag_out.span())) ||
                !invalid(a.open(key, nonce, aad, sealed, tag, bad_out.span())))
                fail("an output one byte " + which + " was not errc::invalid_length");
            if (!tag_out.untouched() || !bad_tag_out.untouched() || !bad_out.intact())
                fail("seal wrote something although a length was wrong (one byte " + which + ")");
        }
    }
    return failures;
}

/// \brief `check_aead` for an `aead_like` type.
/// \ingroup aead
/// \tparam A The implementation.
/// \return The failures, one line each; empty when it conforms.
template <aead_like A>
[[nodiscard]] std::vector<std::string> check_aead()
{
    return check_aead(aead_of<A>);
}

/// \brief Checks that two implementations of one algorithm give the same bytes. Variable time; test keys only.
/// \ingroup aead
/// \param a One implementation: usually the reference.
/// \param b The other.
/// \return The failures, one line each; empty when they agree everywhere the kit looks.
[[nodiscard]] inline std::vector<std::string> check_same_aead(const aead_interface& a, const aead_interface& b)
{
    std::vector<std::string> failures;
    const std::string names = std::string(a.name()) + " and " + std::string(b.name());
    if (a.key_size() != b.key_size() || a.nonce_size() != b.nonce_size() || a.tag_size() != b.tag_size()) {
        failures.push_back(names + ": the sizes differ");
        return failures;
    }
    const auto key = detail::conformance_bytes(a.key_size(), 7);
    const auto nonce = detail::conformance_bytes(a.nonce_size(), 8);
    for (const std::size_t n : detail::conformance_lengths) {
        for (const std::size_t aad_size : {std::size_t{0}, std::size_t{13}}) {
            const std::string where = " (" + std::to_string(n) + " bytes, " + std::to_string(aad_size) + " of associated data)";
            const auto message = detail::conformance_bytes(n, 9);
            const auto aad = detail::conformance_bytes(aad_size, 10);
            std::vector<std::uint8_t> ca(n), cb(n), ta(a.tag_size()), tb(b.tag_size()), back(n);
            if (!a.seal(key, nonce, aad, message, ca, ta).is_ok() || !b.seal(key, nonce, aad, message, cb, tb).is_ok()) {
                failures.push_back(names + ": seal failed" + where);
                continue;
            }
            if (ca != cb)
                failures.push_back(names + ": the ciphertexts differ" + where);
            if (ta != tb)
                failures.push_back(names + ": the tags differ" + where);
            if (!b.open(key, nonce, aad, ca, ta, back).is_ok() || back != message)
                failures.push_back(names + ": the second does not open what the first sealed" + where);
            if (!a.open(key, nonce, aad, cb, tb, back).is_ok() || back != message)
                failures.push_back(names + ": the first does not open what the second sealed" + where);
        }
    }
    return failures;
}

/// \brief `check_same_aead` for two `aead_like` types.
/// \ingroup aead
/// \tparam A One implementation: usually the reference.
/// \tparam B The other.
/// \return The failures, one line each; empty when they agree everywhere the kit looks.
template <aead_like A, aead_like B>
[[nodiscard]] std::vector<std::string> check_same_aead()
{
    return check_same_aead(aead_of<A>, aead_of<B>);
}

} // namespace snicholls::crypto::aead

#endif /* snicholls_crypto_aead_aead_conformance_hpp */
