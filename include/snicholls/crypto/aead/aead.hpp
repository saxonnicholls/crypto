//
//  aead.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief An AEAD as an interface, twice: the concept `aead_like` and its pure virtual twin `aead_interface`, with
/// adapters both ways, so that one algorithm can have several implementations.
/// \ingroup aead
///
/// \overview
/// The library's AEADs are free functions (`chacha20_poly1305_seal`, `aes256_gcm_open`, ...). This header gives
/// them one shape, so that code can be written against "an AEAD" and so that an algorithm can have more than one
/// implementation: the portable `constexpr` one that is here today, and others beside it (wider words, a
/// processor's AES instructions) that must give the same bytes.
///
/// - `aead_like` is the compile-time form: a type with the three sizes, a name, and static `seal` and `open` over
///   spans of exactly those sizes. A wrong key length does not compile. It costs nothing and stays `constexpr`.
/// - `aead_interface` is the run-time form: the same operations as pure virtual functions over spans of any
///   length, for code that chooses an implementation while it runs (by configuration, or by what the processor
///   can do). A wrong length is `errc::invalid_length`.
/// - `aead_adapter<A>` makes an `aead_interface` from an `aead_like` type. `aead_from_interface<Object, K, N, T>`
///   goes the other way: an `aead_like` type from an `aead_interface` object with static storage, so a template
///   written for the concept runs over an implementation chosen at run time.
///
/// The four algorithms are models: `chacha20_poly1305`, `xchacha20_poly1305`, `aes128_gcm`, `aes256_gcm`.
///
/// \relations
/// - `aead/chacha20_poly1305.hpp`, `aead/aes128_gcm.hpp`, `aead/aes256_gcm.hpp`: the algorithms the models call.
///   The free functions stay: the models add a shape, they replace nothing.
/// - `aead/aead_conformance.hpp`: the kit every implementation passes, and `check_same_aead`, which holds two
///   implementations of one algorithm to the same bytes.
/// - `hpke/hpke.hpp` has its own `aead_like`, RFC 9180's (an identifier and the sizes under the RFC's names Nk,
///   Nn, Nt); the two are separate on purpose.
/// - Group: \ref aead.
///
/// \impls
/// One implementation of each algorithm today, portable and `constexpr`. A second implementation is another
/// `aead_like` type with the same sizes; `check_same_aead` is its acceptance test.
///
/// \contracts
/// - Thread safety: the models are stateless; an `aead_adapter` has no state, and its functions are `const`.
/// - Exception safety: nothing throws.
/// - Complexity: the algorithm's; an adapter adds three length comparisons, the interface a virtual call.
/// - Secrets: the key and the plaintext are secret; the nonce, the associated data, the ciphertext, the tag and
///   every length are public. The adapters branch on lengths only, and are constant time wherever the
///   implementation they wrap is.
/// - No allocation. `aead_adapter` and the models are `constexpr`; a call through `aead_interface` is `constexpr`
///   too where the object is.
///
/// \errors
/// `errc::invalid_length`: through the interface, a key, nonce or tag of another length than the algorithm's;
/// through either form, an output that is not as long as its input, or a message beyond the algorithm's limit.
/// `errc::authentication_failed`: `open` given a tag that does not match; the plaintext is then zeroed.
///
/// \examples
/// \snippet aead/aead_demo.cpp aead
///
/// \perf
/// The adapters add nothing measurable: `benchmarks/aead/aead_benchmark.cpp` times ChaCha20-Poly1305 called
/// directly, through the model and through the interface.
///
/// \testing
/// `tests/aead/aead_test.cpp`: the models are `aead_like` at compile time and reproduce RFC 8439's and NIST's
/// vectors in a constant expression; the interface gives the same bytes and refuses every wrong length;
/// `aead_from_interface` round-trips through a run-time object. `demos/aead/aead_demo.cpp`.
///
/// \deps
/// The three algorithm headers; `<string_view>`.
///
/// \gotchas
/// - The interface cannot stop a nonce being used twice with one key, and neither can the concept: that is the
///   caller's to prevent, as with the free functions.
/// - `aead_from_interface` takes the sizes as template arguments, because a type's sizes are fixed when it is
///   compiled and an object's are not. If they are not the object's, every call returns `errc::invalid_length`.
/// - `aead_like` is not HPKE's concept of the same name (`hpke::aead_like`).
///
/// \status
/// Experimental (0.9).

#ifndef snicholls_crypto_aead_aead_hpp
#define snicholls_crypto_aead_aead_hpp

#include <snicholls/crypto/aead/aes128_gcm.hpp>
#include <snicholls/crypto/aead/aes256_gcm.hpp>
#include <snicholls/crypto/aead/chacha20_poly1305.hpp>
#include <snicholls/crypto/error.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>

namespace snicholls::crypto::aead {

/// \brief An AEAD at compile time: three sizes, a name, and static `seal` and `open` over spans of those sizes.
/// \ingroup aead
/// \tparam A The algorithm, or one implementation of it.
template <class A>
concept aead_like =
    requires {
        { A::key_size } -> std::convertible_to<std::size_t>;
        { A::nonce_size } -> std::convertible_to<std::size_t>;
        { A::tag_size } -> std::convertible_to<std::size_t>;
        { A::name() } noexcept -> std::same_as<std::string_view>;
    } &&
    A::key_size >= 1 && A::nonce_size >= 1 && A::tag_size >= 1 &&
    requires(std::span<const std::uint8_t, A::key_size> key, std::span<const std::uint8_t, A::nonce_size> nonce,
             std::span<const std::uint8_t> in, std::span<const std::uint8_t, A::tag_size> tag, std::span<std::uint8_t> out) {
        { A::seal(key, nonce, in, in, out) } noexcept -> std::same_as<result<std::array<std::uint8_t, A::tag_size>, errc>>;
        { A::open(key, nonce, in, in, tag, out) } noexcept -> std::same_as<result<void, errc>>;
    };

/// \brief ChaCha20-Poly1305 (RFC 8439) as an `aead_like` type: `chacha20_poly1305_seal` and `_open`.
/// \ingroup aead
struct chacha20_poly1305 {
    static constexpr std::size_t key_size = 32;     ///< The key: 32 bytes.
    static constexpr std::size_t nonce_size = 12;   ///< The nonce: 12 bytes.
    static constexpr std::size_t tag_size = 16;     ///< The tag: 16 bytes.

    /// \brief The algorithm's name.
    /// \return "ChaCha20-Poly1305".
    [[nodiscard]] static constexpr std::string_view name() noexcept { return "ChaCha20-Poly1305"; }

    /// \brief Encrypts and authenticates. Constant time in the key and the plaintext.
    /// \param key The key.
    /// \param nonce The nonce: never twice with one key.
    /// \param aad The associated data: authenticated, not encrypted.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext goes: exactly as long as the plaintext (may be the same span).
    /// \return The tag, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<tag, errc> seal(std::span<const std::uint8_t, key_size> key,
                                                          std::span<const std::uint8_t, nonce_size> nonce, std::span<const std::uint8_t> aad,
                                                          std::span<const std::uint8_t> plaintext, std::span<std::uint8_t> ciphertext) noexcept
    {
        return chacha20_poly1305_seal(key, nonce, aad, plaintext, ciphertext);
    }

    /// \brief Checks the tag and decrypts. Constant time in the key, the plaintext and the tag.
    /// \param key The key.
    /// \param nonce The nonce used to seal.
    /// \param aad The associated data used to seal.
    /// \param ciphertext The ciphertext.
    /// \param received The tag.
    /// \param plaintext Where the plaintext goes: exactly as long as the ciphertext; zeroed on a mismatch.
    /// \return Success, `errc::authentication_failed` or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<void, errc> open(std::span<const std::uint8_t, key_size> key,
                                                           std::span<const std::uint8_t, nonce_size> nonce, std::span<const std::uint8_t> aad,
                                                           std::span<const std::uint8_t> ciphertext,
                                                           std::span<const std::uint8_t, tag_size> received,
                                                           std::span<std::uint8_t> plaintext) noexcept
    {
        return chacha20_poly1305_open(key, nonce, aad, ciphertext, received, plaintext);
    }
};

/// \brief XChaCha20-Poly1305 (a 24-byte nonce) as an `aead_like` type: `xchacha20_poly1305_seal` and `_open`.
/// \ingroup aead
struct xchacha20_poly1305 {
    static constexpr std::size_t key_size = 32;     ///< The key: 32 bytes.
    static constexpr std::size_t nonce_size = 24;   ///< The nonce: 24 bytes, safe to choose at random.
    static constexpr std::size_t tag_size = 16;     ///< The tag: 16 bytes.

    /// \brief The algorithm's name.
    /// \return "XChaCha20-Poly1305".
    [[nodiscard]] static constexpr std::string_view name() noexcept { return "XChaCha20-Poly1305"; }

    /// \brief Encrypts and authenticates. Constant time in the key and the plaintext.
    /// \param key The key.
    /// \param nonce The nonce: never twice with one key.
    /// \param aad The associated data: authenticated, not encrypted.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext goes: exactly as long as the plaintext (may be the same span).
    /// \return The tag, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<tag, errc> seal(std::span<const std::uint8_t, key_size> key,
                                                          std::span<const std::uint8_t, nonce_size> nonce, std::span<const std::uint8_t> aad,
                                                          std::span<const std::uint8_t> plaintext, std::span<std::uint8_t> ciphertext) noexcept
    {
        return xchacha20_poly1305_seal(key, nonce, aad, plaintext, ciphertext);
    }

    /// \brief Checks the tag and decrypts. Constant time in the key, the plaintext and the tag.
    /// \param key The key.
    /// \param nonce The nonce used to seal.
    /// \param aad The associated data used to seal.
    /// \param ciphertext The ciphertext.
    /// \param received The tag.
    /// \param plaintext Where the plaintext goes: exactly as long as the ciphertext; zeroed on a mismatch.
    /// \return Success, `errc::authentication_failed` or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<void, errc> open(std::span<const std::uint8_t, key_size> key,
                                                           std::span<const std::uint8_t, nonce_size> nonce, std::span<const std::uint8_t> aad,
                                                           std::span<const std::uint8_t> ciphertext,
                                                           std::span<const std::uint8_t, tag_size> received,
                                                           std::span<std::uint8_t> plaintext) noexcept
    {
        return xchacha20_poly1305_open(key, nonce, aad, ciphertext, received, plaintext);
    }
};

/// \brief AES-128-GCM (NIST SP 800-38D) as an `aead_like` type: `aes128_gcm_seal` and `_open`.
/// \ingroup aead
struct aes128_gcm {
    static constexpr std::size_t key_size = 16;     ///< The key: 16 bytes.
    static constexpr std::size_t nonce_size = 12;   ///< The nonce: 12 bytes.
    static constexpr std::size_t tag_size = 16;     ///< The tag: 16 bytes.

    /// \brief The algorithm's name.
    /// \return "AES-128-GCM".
    [[nodiscard]] static constexpr std::string_view name() noexcept { return "AES-128-GCM"; }

    /// \brief Encrypts and authenticates. Constant time in the key and the plaintext.
    /// \param key The key.
    /// \param nonce The nonce: never twice with one key.
    /// \param aad The associated data: authenticated, not encrypted.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext goes: exactly as long as the plaintext (may be the same span).
    /// \return The tag, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<tag, errc> seal(std::span<const std::uint8_t, key_size> key,
                                                          std::span<const std::uint8_t, nonce_size> nonce, std::span<const std::uint8_t> aad,
                                                          std::span<const std::uint8_t> plaintext, std::span<std::uint8_t> ciphertext) noexcept
    {
        return aes128_gcm_seal(key, nonce, aad, plaintext, ciphertext);
    }

    /// \brief Checks the tag and decrypts. Constant time in the key, the plaintext and the tag.
    /// \param key The key.
    /// \param nonce The nonce used to seal.
    /// \param aad The associated data used to seal.
    /// \param ciphertext The ciphertext.
    /// \param received The tag.
    /// \param plaintext Where the plaintext goes: exactly as long as the ciphertext; zeroed on a mismatch.
    /// \return Success, `errc::authentication_failed` or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<void, errc> open(std::span<const std::uint8_t, key_size> key,
                                                           std::span<const std::uint8_t, nonce_size> nonce, std::span<const std::uint8_t> aad,
                                                           std::span<const std::uint8_t> ciphertext,
                                                           std::span<const std::uint8_t, tag_size> received,
                                                           std::span<std::uint8_t> plaintext) noexcept
    {
        return aes128_gcm_open(key, nonce, aad, ciphertext, received, plaintext);
    }
};

/// \brief AES-256-GCM (NIST SP 800-38D) as an `aead_like` type: `aes256_gcm_seal` and `_open`.
/// \ingroup aead
struct aes256_gcm {
    static constexpr std::size_t key_size = 32;     ///< The key: 32 bytes.
    static constexpr std::size_t nonce_size = 12;   ///< The nonce: 12 bytes.
    static constexpr std::size_t tag_size = 16;     ///< The tag: 16 bytes.

    /// \brief The algorithm's name.
    /// \return "AES-256-GCM".
    [[nodiscard]] static constexpr std::string_view name() noexcept { return "AES-256-GCM"; }

    /// \brief Encrypts and authenticates. Constant time in the key and the plaintext.
    /// \param key The key.
    /// \param nonce The nonce: never twice with one key.
    /// \param aad The associated data: authenticated, not encrypted.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext goes: exactly as long as the plaintext (may be the same span).
    /// \return The tag, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<tag, errc> seal(std::span<const std::uint8_t, key_size> key,
                                                          std::span<const std::uint8_t, nonce_size> nonce, std::span<const std::uint8_t> aad,
                                                          std::span<const std::uint8_t> plaintext, std::span<std::uint8_t> ciphertext) noexcept
    {
        return aes256_gcm_seal(key, nonce, aad, plaintext, ciphertext);
    }

    /// \brief Checks the tag and decrypts. Constant time in the key, the plaintext and the tag.
    /// \param key The key.
    /// \param nonce The nonce used to seal.
    /// \param aad The associated data used to seal.
    /// \param ciphertext The ciphertext.
    /// \param received The tag.
    /// \param plaintext Where the plaintext goes: exactly as long as the ciphertext; zeroed on a mismatch.
    /// \return Success, `errc::authentication_failed` or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<void, errc> open(std::span<const std::uint8_t, key_size> key,
                                                           std::span<const std::uint8_t, nonce_size> nonce, std::span<const std::uint8_t> aad,
                                                           std::span<const std::uint8_t> ciphertext,
                                                           std::span<const std::uint8_t, tag_size> received,
                                                           std::span<std::uint8_t> plaintext) noexcept
    {
        return aes256_gcm_open(key, nonce, aad, ciphertext, received, plaintext);
    }
};

static_assert(aead_like<chacha20_poly1305> && aead_like<xchacha20_poly1305> && aead_like<aes128_gcm> && aead_like<aes256_gcm>);

/// \brief An AEAD at run time: the pure virtual twin of `aead_like`. Sizes are asked of the object, and spans are
/// of any length.
/// \ingroup aead
class aead_interface {
public:
    constexpr virtual ~aead_interface() = default;

    /// \brief The algorithm's name.
    /// \return The name, for logs and for choosing: implementations of one algorithm share it.
    [[nodiscard]] constexpr virtual std::string_view name() const noexcept = 0;
    /// \brief The key's length.
    /// \return Bytes.
    [[nodiscard]] constexpr virtual std::size_t key_size() const noexcept = 0;
    /// \brief The nonce's length.
    /// \return Bytes.
    [[nodiscard]] constexpr virtual std::size_t nonce_size() const noexcept = 0;
    /// \brief The tag's length.
    /// \return Bytes.
    [[nodiscard]] constexpr virtual std::size_t tag_size() const noexcept = 0;

    /// \brief Encrypts and authenticates. Constant time in the key and the plaintext.
    /// \param key The key: `key_size()` bytes.
    /// \param nonce The nonce: `nonce_size()` bytes, never twice with one key.
    /// \param aad The associated data: authenticated, not encrypted.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext goes: exactly as long as the plaintext (may be the same span).
    /// \param tag Where the tag goes: `tag_size()` bytes.
    /// \return Success, or `errc::invalid_length`; nothing is written then.
    [[nodiscard]] constexpr virtual result<void, errc> seal(std::span<const std::uint8_t> key, std::span<const std::uint8_t> nonce,
                                                            std::span<const std::uint8_t> aad, std::span<const std::uint8_t> plaintext,
                                                            std::span<std::uint8_t> ciphertext, std::span<std::uint8_t> tag) const noexcept = 0;

    /// \brief Checks the tag and decrypts. Constant time in the key, the plaintext and the tag.
    /// \param key The key: `key_size()` bytes.
    /// \param nonce The nonce used to seal.
    /// \param aad The associated data used to seal.
    /// \param ciphertext The ciphertext.
    /// \param tag The tag: `tag_size()` bytes.
    /// \param plaintext Where the plaintext goes: exactly as long as the ciphertext; zeroed on a mismatch.
    /// \return Success, `errc::authentication_failed` or `errc::invalid_length`.
    [[nodiscard]] constexpr virtual result<void, errc> open(std::span<const std::uint8_t> key, std::span<const std::uint8_t> nonce,
                                                            std::span<const std::uint8_t> aad, std::span<const std::uint8_t> ciphertext,
                                                            std::span<const std::uint8_t> tag, std::span<std::uint8_t> plaintext) const noexcept = 0;

protected:
    /// \cond
    constexpr aead_interface() = default;
    constexpr aead_interface(const aead_interface&) = default;
    constexpr aead_interface& operator=(const aead_interface&) = default;
    /// \endcond
};

/// \brief An `aead_interface` from an `aead_like` type: the concept's model behind the virtual interface.
/// \ingroup aead
/// \tparam A The algorithm.
template <aead_like A>
class aead_adapter final : public aead_interface {
public:
    constexpr aead_adapter() = default;

    /// \brief The algorithm's name.
    /// \return `A::name()`.
    [[nodiscard]] constexpr std::string_view name() const noexcept override { return A::name(); }
    /// \brief The key's length.
    /// \return `A::key_size`.
    [[nodiscard]] constexpr std::size_t key_size() const noexcept override { return A::key_size; }
    /// \brief The nonce's length.
    /// \return `A::nonce_size`.
    [[nodiscard]] constexpr std::size_t nonce_size() const noexcept override { return A::nonce_size; }
    /// \brief The tag's length.
    /// \return `A::tag_size`.
    [[nodiscard]] constexpr std::size_t tag_size() const noexcept override { return A::tag_size; }

    /// \brief `A::seal`, after the lengths are checked. Constant time in the key and the plaintext, as `A` is.
    /// \param key The key.
    /// \param nonce The nonce.
    /// \param aad The associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext goes.
    /// \param tag Where the tag goes.
    /// \return Success, or `errc::invalid_length`.
    [[nodiscard]] constexpr result<void, errc> seal(std::span<const std::uint8_t> key, std::span<const std::uint8_t> nonce,
                                                    std::span<const std::uint8_t> aad, std::span<const std::uint8_t> plaintext,
                                                    std::span<std::uint8_t> ciphertext, std::span<std::uint8_t> tag) const noexcept override
    {
        if (key.size() != A::key_size || nonce.size() != A::nonce_size || tag.size() != A::tag_size)
            return err(errc::invalid_length);
        auto made = A::seal(key.template first<A::key_size>(), nonce.template first<A::nonce_size>(), aad, plaintext, ciphertext);
        if (!made.is_ok())
            return err(made.unwrap_err());
        for (std::size_t i = 0; i < A::tag_size; ++i)
            tag[i] = made.unwrap()[i];
        return ok();
    }

    /// \brief `A::open`, after the lengths are checked. Constant time in the key, the plaintext and the tag, as `A` is.
    /// \param key The key.
    /// \param nonce The nonce.
    /// \param aad The associated data.
    /// \param ciphertext The ciphertext.
    /// \param tag The tag.
    /// \param plaintext Where the plaintext goes.
    /// \return Success, `errc::authentication_failed` or `errc::invalid_length`.
    [[nodiscard]] constexpr result<void, errc> open(std::span<const std::uint8_t> key, std::span<const std::uint8_t> nonce,
                                                    std::span<const std::uint8_t> aad, std::span<const std::uint8_t> ciphertext,
                                                    std::span<const std::uint8_t> tag, std::span<std::uint8_t> plaintext) const noexcept override
    {
        if (key.size() != A::key_size || nonce.size() != A::nonce_size || tag.size() != A::tag_size)
            return err(errc::invalid_length);
        return A::open(key.template first<A::key_size>(), nonce.template first<A::nonce_size>(), aad, ciphertext,
                       tag.template first<A::tag_size>(), plaintext);
    }
};

/// \brief The one `aead_adapter<A>` a program needs: the adapter has no state.
/// \ingroup aead
/// \tparam A The algorithm.
template <aead_like A>
inline constexpr aead_adapter<A> aead_of{};

/// \brief An `aead_like` type from an `aead_interface` object: the virtual interface behind the concept.
/// \ingroup aead
///
/// The object has static storage (a template argument is fixed when the program is compiled); what it does when
/// called may still be decided while the program runs, which is how an implementation chosen for the processor is
/// given to a template written for `aead_like`.
/// \tparam Object The implementation: an object of a class derived from `aead_interface`.
/// \tparam KeySize Its key's length. If it is not the object's, every call returns `errc::invalid_length`.
/// \tparam NonceSize Its nonce's length, likewise.
/// \tparam TagSize Its tag's length, likewise.
template <const auto& Object, std::size_t KeySize, std::size_t NonceSize, std::size_t TagSize>
    requires std::derived_from<std::remove_cvref_t<decltype(Object)>, aead_interface>
struct aead_from_interface {
    static constexpr std::size_t key_size = KeySize;       ///< The key's length.
    static constexpr std::size_t nonce_size = NonceSize;   ///< The nonce's length.
    static constexpr std::size_t tag_size = TagSize;       ///< The tag's length.

    /// \brief The object's name.
    /// \return `Object.name()`.
    [[nodiscard]] static constexpr std::string_view name() noexcept { return Object.name(); }

    /// \brief The object's `seal`. Constant time in the key and the plaintext, as the object is.
    /// \param key The key.
    /// \param nonce The nonce.
    /// \param aad The associated data.
    /// \param plaintext The message.
    /// \param ciphertext Where the ciphertext goes.
    /// \return The tag, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<std::array<std::uint8_t, TagSize>, errc>
    seal(std::span<const std::uint8_t, KeySize> key, std::span<const std::uint8_t, NonceSize> nonce, std::span<const std::uint8_t> aad,
         std::span<const std::uint8_t> plaintext, std::span<std::uint8_t> ciphertext) noexcept
    {
        std::array<std::uint8_t, TagSize> made{};
        const aead_interface& object = Object;
        const auto sealed = object.seal(key, nonce, aad, plaintext, ciphertext, made);
        if (!sealed.is_ok())
            return err(sealed.unwrap_err());
        return ok(made);
    }

    /// \brief The object's `open`. Constant time in the key, the plaintext and the tag, as the object is.
    /// \param key The key.
    /// \param nonce The nonce.
    /// \param aad The associated data.
    /// \param ciphertext The ciphertext.
    /// \param received The tag.
    /// \param plaintext Where the plaintext goes.
    /// \return Success, `errc::authentication_failed` or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<void, errc> open(std::span<const std::uint8_t, KeySize> key,
                                                           std::span<const std::uint8_t, NonceSize> nonce, std::span<const std::uint8_t> aad,
                                                           std::span<const std::uint8_t> ciphertext,
                                                           std::span<const std::uint8_t, TagSize> received,
                                                           std::span<std::uint8_t> plaintext) noexcept
    {
        const aead_interface& object = Object;
        return object.open(key, nonce, aad, ciphertext, received, plaintext);
    }
};

static_assert(aead_like<aead_from_interface<aead_of<chacha20_poly1305>, 32, 12, 16>>);

} // namespace snicholls::crypto::aead

#endif /* snicholls_crypto_aead_aead_hpp */
