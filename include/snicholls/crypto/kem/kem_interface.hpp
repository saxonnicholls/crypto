//
//  kem_interface.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief `kem_interface`: the pure virtual twin of `kem_like`, with adapters both ways, so that one mechanism can
/// have several implementations and one of them can be chosen while the program runs.
/// \ingroup kem
///
/// \overview
/// `kem_like` (`kem/kem.hpp`) is a mechanism at compile time: its sizes are constants and its keys are types.
/// This header is the same mechanism at run time:
///
/// - `kem_interface` has the operations as pure virtual functions over bytes. Keys, ciphertexts and shared secrets
///   are spans, in their serialised form; the sizes are asked of the object; a wrong length is
///   `errc::invalid_length`. Randomness is a snicholls-core `random_source_interface`.
/// - `kem_adapter<K>` makes a `kem_interface` from a `kem_like` type, and `kem_of<K>` is the one object of it a
///   program needs.
/// - `kem_from_interface<Object, ...>` goes the other way: a `kem_like` type from a `kem_interface` object with
///   static storage, so a template written for the concept (HPKE, `check_kem`) runs over an implementation chosen
///   at run time.
///
/// It exists for the second implementation of a mechanism: the portable `constexpr` ML-KEM that is here today,
/// and one beside it for a processor's vector instructions, which must give the same bytes
/// (`check_same_kem`, `kem/kem_conformance.hpp`) and is chosen by what the processor can do.
///
/// \relations
/// - `kem/kem.hpp`: the concept. This header adds a shape to it and replaces nothing.
/// - `kem/kem_conformance.hpp`: `check_kem` runs over `kem_from_interface`, which is how an implementation of the
///   interface is held to the contract; `check_same_kem` holds two implementations to the same bytes.
/// - `aead/aead.hpp`: the same pair for an AEAD.
/// - snicholls-core's `interfaces/random_source.hpp`: `random_source_interface` and `random_source_adapter`.
/// - Group: \ref kem.
///
/// \impls
/// `kem_adapter<K>` for every `kem_like` type: the three ML-KEM parameter sets and X-Wing today.
///
/// \contracts
/// - Thread safety: an adapter has no state and its functions are `const`; a random source is the caller's to
///   share or not.
/// - Exception safety: nothing throws.
/// - Complexity: the mechanism's. Through the interface a key is bytes, so every call parses it and runs the
///   mechanism's checks again; code that makes many calls with one key and knows its mechanism when it is compiled
///   uses the concept.
/// - Secrets: the secret key, the shared secret and both seeds are secret; the public key, the ciphertext and
///   every length are public. The adapters branch on lengths and on what the mechanism itself reveals (whether a
///   key is valid, and that a call succeeded: `ct::declassify` in `kem_adapter`), and are constant time
///   wherever the mechanism they wrap is. A secret key or a shared secret is written to the caller's span: the
///   caller wipes it. The adapters wipe their own copies.
/// - No allocation. The derandomised forms, `decapsulate` and the checks are `constexpr`; the forms that take a
///   random source are not, because `random_source_interface::fill` is not.
///
/// \errors
/// `errc::invalid_length`: a key, seed, ciphertext or output of another length than the mechanism's.
/// `errc::invalid_public_key`, `errc::invalid_private_key`: bytes of the right length that the mechanism refuses.
/// `errc::random_failed`: the random source failed. Whatever else the mechanism returns passes through. On any
/// error nothing is written to an output.
///
/// \examples
/// \snippet kem/kem_interface_demo.cpp kem_interface
///
/// \perf
/// A virtual call and the parsing of the key, each call: `benchmarks/kem/kem_interface_benchmark.cpp` times
/// ML-KEM-768 through the concept and through the interface.
///
/// \testing
/// `tests/kem/kem_interface_test.cpp`: the interface gives the bytes of the concept for every mechanism, in a
/// constant expression too; every wrong length is refused and nothing is written; `kem_from_interface` is
/// `kem_like` and passes `check_kem`. `demos/kem/kem_interface_demo.cpp`.
///
/// \deps
/// `kem/kem.hpp`; snicholls-core's `interfaces/random_source.hpp`.
///
/// \gotchas
/// - `kem_from_interface` takes the six sizes as template arguments, because a type's sizes are fixed when it is
///   compiled and an object's are not. If they are not the object's, every call returns `errc::invalid_length`.
/// - A key of `kem_from_interface` is its bytes: `parse_public_key` and `parse_secret_key` run the mechanism's
///   checks, and so does every later call.
/// - The interface has no name: mechanisms are told apart by the protocol that carries them (HPKE's identifiers).
///
/// \status
/// Experimental (0.9).

#ifndef snicholls_crypto_kem_kem_interface_hpp
#define snicholls_crypto_kem_kem_interface_hpp

#include <snicholls/core/concepts/random_source.hpp>
#include <snicholls/core/interfaces/random_source.hpp>
#include <snicholls/core/result.hpp>
#include <snicholls/crypto/constant_time.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/kem/kem.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>
#include <utility>

namespace snicholls::crypto {

/// \brief A key-encapsulation mechanism at run time: the pure virtual twin of `kem_like`. Sizes are asked of the
/// object; keys, ciphertexts and shared secrets are bytes.
/// \ingroup kem
class kem_interface {
public:
    constexpr virtual ~kem_interface() = default;

    /// \brief The serialised public key's length.
    /// \return Bytes.
    [[nodiscard]] constexpr virtual std::size_t public_key_size() const noexcept = 0;
    /// \brief The serialised secret key's length.
    /// \return Bytes.
    [[nodiscard]] constexpr virtual std::size_t secret_key_size() const noexcept = 0;
    /// \brief The ciphertext's length.
    /// \return Bytes.
    [[nodiscard]] constexpr virtual std::size_t ciphertext_size() const noexcept = 0;
    /// \brief The shared secret's length.
    /// \return Bytes.
    [[nodiscard]] constexpr virtual std::size_t shared_secret_size() const noexcept = 0;
    /// \brief The length of the seed of `derive_key_pair`.
    /// \return Bytes.
    [[nodiscard]] constexpr virtual std::size_t key_seed_size() const noexcept = 0;
    /// \brief The length of the seed of `encapsulate_derand`.
    /// \return Bytes.
    [[nodiscard]] constexpr virtual std::size_t encapsulation_seed_size() const noexcept = 0;

    /// \brief A new key pair. Constant time in what is drawn.
    /// \param random The source of the key.
    /// \param public_key Where the public key goes: `public_key_size()` bytes.
    /// \param secret_key Where the secret key goes: `secret_key_size()` bytes. The caller wipes it.
    /// \return Success, `errc::random_failed` or `errc::invalid_length`.
    [[nodiscard]] virtual result<void, errc> generate_key(random_source_interface& random, std::span<std::uint8_t> public_key,
                                                          std::span<std::uint8_t> secret_key) const noexcept = 0;

    /// \brief The key pair of a seed. Constant time in the seed.
    /// \param seed The seed: `key_seed_size()` secret bytes.
    /// \param public_key Where the public key goes: `public_key_size()` bytes.
    /// \param secret_key Where the secret key goes: `secret_key_size()` bytes. The caller wipes it.
    /// \return Success, or `errc::invalid_length`.
    [[nodiscard]] constexpr virtual result<void, errc> derive_key_pair(std::span<const std::uint8_t> seed, std::span<std::uint8_t> public_key,
                                                                       std::span<std::uint8_t> secret_key) const noexcept = 0;

    /// \brief A ciphertext and its shared secret. Constant time in what is drawn and in the shared secret.
    /// \param public_key The receiver's public key: `public_key_size()` bytes, checked.
    /// \param random The source of the encapsulation.
    /// \param ciphertext Where the ciphertext goes: `ciphertext_size()` bytes.
    /// \param shared_secret Where the shared secret goes: `shared_secret_size()` bytes. The caller wipes it.
    /// \return Success, `errc::random_failed`, `errc::invalid_length` or the mechanism's refusal of the key.
    [[nodiscard]] virtual result<void, errc> encapsulate(std::span<const std::uint8_t> public_key, random_source_interface& random,
                                                         std::span<std::uint8_t> ciphertext,
                                                         std::span<std::uint8_t> shared_secret) const noexcept = 0;

    /// \brief The ciphertext and shared secret of a seed. Constant time in the seed and the shared secret.
    /// \param public_key The receiver's public key: `public_key_size()` bytes, checked.
    /// \param seed The seed: `encapsulation_seed_size()` secret bytes.
    /// \param ciphertext Where the ciphertext goes: `ciphertext_size()` bytes.
    /// \param shared_secret Where the shared secret goes: `shared_secret_size()` bytes. The caller wipes it.
    /// \return Success, `errc::invalid_length` or the mechanism's refusal of the key.
    [[nodiscard]] constexpr virtual result<void, errc> encapsulate_derand(std::span<const std::uint8_t> public_key,
                                                                          std::span<const std::uint8_t> seed,
                                                                          std::span<std::uint8_t> ciphertext,
                                                                          std::span<std::uint8_t> shared_secret) const noexcept = 0;

    /// \brief The shared secret of a ciphertext. Constant time in the secret key and the shared secret.
    /// \param secret_key The secret key: `secret_key_size()` bytes, checked.
    /// \param ciphertext The ciphertext: `ciphertext_size()` bytes.
    /// \param shared_secret Where the shared secret goes: `shared_secret_size()` bytes. The caller wipes it.
    /// \return Success, `errc::invalid_length` or the mechanism's refusal of the key or the ciphertext.
    [[nodiscard]] constexpr virtual result<void, errc> decapsulate(std::span<const std::uint8_t> secret_key,
                                                                   std::span<const std::uint8_t> ciphertext,
                                                                   std::span<std::uint8_t> shared_secret) const noexcept = 0;

    /// \brief Whether bytes are a public key of the mechanism. Variable time; public data only.
    /// \param public_key The bytes.
    /// \return Success, or the mechanism's refusal.
    [[nodiscard]] constexpr virtual result<void, errc> check_public_key(std::span<const std::uint8_t> public_key) const noexcept = 0;

    /// \brief Whether bytes are a secret key of the mechanism. Constant time in the bytes; the answer is revealed.
    /// \param secret_key The bytes.
    /// \return Success, or the mechanism's refusal.
    [[nodiscard]] constexpr virtual result<void, errc> check_secret_key(std::span<const std::uint8_t> secret_key) const noexcept = 0;

protected:
    /// \cond
    constexpr kem_interface() = default;
    constexpr kem_interface(const kem_interface&) = default;
    constexpr kem_interface& operator=(const kem_interface&) = default;
    /// \endcond
};

/// \brief A `kem_interface` from a `kem_like` type: the concept's model behind the virtual interface.
/// \ingroup kem
/// \tparam K The mechanism.
template <kem_like K>
class kem_adapter final : public kem_interface {
public:
    constexpr kem_adapter() = default;

    /// \brief The serialised public key's length.
    /// \return `K::public_key_size`.
    [[nodiscard]] constexpr std::size_t public_key_size() const noexcept override { return K::public_key_size; }
    /// \brief The serialised secret key's length.
    /// \return `K::secret_key_size`.
    [[nodiscard]] constexpr std::size_t secret_key_size() const noexcept override { return K::secret_key_size; }
    /// \brief The ciphertext's length.
    /// \return `K::ciphertext_size`.
    [[nodiscard]] constexpr std::size_t ciphertext_size() const noexcept override { return K::ciphertext_size; }
    /// \brief The shared secret's length.
    /// \return `K::shared_secret_size`.
    [[nodiscard]] constexpr std::size_t shared_secret_size() const noexcept override { return K::shared_secret_size; }
    /// \brief The length of the seed of `derive_key_pair`.
    /// \return `K::key_seed_size`.
    [[nodiscard]] constexpr std::size_t key_seed_size() const noexcept override { return K::key_seed_size; }
    /// \brief The length of the seed of `encapsulate_derand`.
    /// \return `K::encapsulation_seed_size`.
    [[nodiscard]] constexpr std::size_t encapsulation_seed_size() const noexcept override { return K::encapsulation_seed_size; }

    /// \brief `K::generate_key`, after the lengths are checked. Constant time in what is drawn, as `K` is.
    /// \param random The source of the key.
    /// \param public_key Where the public key goes.
    /// \param secret_key Where the secret key goes.
    /// \return Success, `errc::random_failed` or `errc::invalid_length`.
    [[nodiscard]] result<void, errc> generate_key(random_source_interface& random, std::span<std::uint8_t> public_key,
                                                  std::span<std::uint8_t> secret_key) const noexcept override
    {
        if (public_key.size() != K::public_key_size || secret_key.size() != K::secret_key_size)
            return err(errc::invalid_length);
        auto pair = K::generate_key(random);
        if (!pair.is_ok())
            return err(pair.unwrap_err());
        write_pair(pair.unwrap(), public_key, secret_key);
        return succeeded();
    }

    /// \brief `K::derive_key_pair`, after the lengths are checked. Constant time in the seed, as `K` is.
    /// \param seed The seed.
    /// \param public_key Where the public key goes.
    /// \param secret_key Where the secret key goes.
    /// \return Success, or `errc::invalid_length`.
    [[nodiscard]] constexpr result<void, errc> derive_key_pair(std::span<const std::uint8_t> seed, std::span<std::uint8_t> public_key,
                                                               std::span<std::uint8_t> secret_key) const noexcept override
    {
        if (seed.size() != K::key_seed_size || public_key.size() != K::public_key_size || secret_key.size() != K::secret_key_size)
            return err(errc::invalid_length);
        auto pair = K::derive_key_pair(seed.template first<K::key_seed_size>());
        if (!pair.is_ok())
            return err(pair.unwrap_err());
        write_pair(pair.unwrap(), public_key, secret_key);
        return succeeded();
    }

    /// \brief `K::encapsulate` to the parsed key, after the lengths are checked. Constant time as `K` is.
    /// \param public_key The receiver's public key.
    /// \param random The source of the encapsulation.
    /// \param ciphertext Where the ciphertext goes.
    /// \param shared_secret Where the shared secret goes.
    /// \return Success, `errc::random_failed`, `errc::invalid_length` or the mechanism's refusal of the key.
    [[nodiscard]] result<void, errc> encapsulate(std::span<const std::uint8_t> public_key, random_source_interface& random,
                                                 std::span<std::uint8_t> ciphertext, std::span<std::uint8_t> shared_secret) const noexcept override
    {
        if (ciphertext.size() != K::ciphertext_size || shared_secret.size() != K::shared_secret_size)
            return err(errc::invalid_length);
        auto key = K::parse_public_key(public_key);
        if (!key.is_ok())
            return err(key.unwrap_err());
        auto made = K::encapsulate(key.unwrap(), random);
        if (!made.is_ok())
            return err(made.unwrap_err());
        write_encapsulation(made.unwrap(), ciphertext, shared_secret);
        return succeeded();
    }

    /// \brief `K::encapsulate_derand` to the parsed key, after the lengths are checked. Constant time as `K` is.
    /// \param public_key The receiver's public key.
    /// \param seed The seed.
    /// \param ciphertext Where the ciphertext goes.
    /// \param shared_secret Where the shared secret goes.
    /// \return Success, `errc::invalid_length` or the mechanism's refusal of the key.
    [[nodiscard]] constexpr result<void, errc> encapsulate_derand(std::span<const std::uint8_t> public_key, std::span<const std::uint8_t> seed,
                                                                  std::span<std::uint8_t> ciphertext,
                                                                  std::span<std::uint8_t> shared_secret) const noexcept override
    {
        if (seed.size() != K::encapsulation_seed_size || ciphertext.size() != K::ciphertext_size ||
            shared_secret.size() != K::shared_secret_size)
            return err(errc::invalid_length);
        auto key = K::parse_public_key(public_key);
        if (!key.is_ok())
            return err(key.unwrap_err());
        auto made = K::encapsulate_derand(key.unwrap(), seed.template first<K::encapsulation_seed_size>());
        if (!made.is_ok())
            return err(made.unwrap_err());
        write_encapsulation(made.unwrap(), ciphertext, shared_secret);
        return succeeded();
    }

    /// \brief `K::decapsulate` with the parsed key, after the lengths are checked. Constant time as `K` is.
    /// \param secret_key The secret key.
    /// \param ciphertext The ciphertext.
    /// \param shared_secret Where the shared secret goes.
    /// \return Success, `errc::invalid_length` or the mechanism's refusal of the key or the ciphertext.
    [[nodiscard]] constexpr result<void, errc> decapsulate(std::span<const std::uint8_t> secret_key, std::span<const std::uint8_t> ciphertext,
                                                           std::span<std::uint8_t> shared_secret) const noexcept override
    {
        if (ciphertext.size() != K::ciphertext_size || shared_secret.size() != K::shared_secret_size)
            return err(errc::invalid_length);
        auto key = K::parse_secret_key(secret_key);
        if (!key.is_ok())
            return err(key.unwrap_err());
        auto opened = K::decapsulate(key.unwrap(), ciphertext.template first<K::ciphertext_size>());
        if (!opened.is_ok())
            return err(opened.unwrap_err());
        const std::span<const std::uint8_t> secret = opened.unwrap().reveal();
        for (std::size_t i = 0; i < K::shared_secret_size; ++i)
            shared_secret[i] = secret[i];
        return succeeded();
    }

    /// \brief `K::parse_public_key`, for its checks. Variable time; public data only.
    /// \param public_key The bytes.
    /// \return Success, or the mechanism's refusal.
    [[nodiscard]] constexpr result<void, errc> check_public_key(std::span<const std::uint8_t> public_key) const noexcept override
    {
        auto key = K::parse_public_key(public_key);
        if (!key.is_ok())
            return err(key.unwrap_err());
        return succeeded();
    }

    /// \brief `K::parse_secret_key`, for its checks. Constant time in the bytes, as `K` is; the answer is revealed.
    /// \param secret_key The bytes.
    /// \return Success, or the mechanism's refusal.
    [[nodiscard]] constexpr result<void, errc> check_secret_key(std::span<const std::uint8_t> secret_key) const noexcept override
    {
        auto key = K::parse_secret_key(secret_key);
        if (!key.is_ok())
            return err(key.unwrap_err());
        return succeeded();
    }

private:
    // Success, with every byte of the result public. In a result that is a success the bytes of the error are
    // unspecified; they are returned in one register with the flag, and after work on secrets they may be a
    // secret's, so a checker that tracks secrets reports the caller's test of the flag. That a call succeeded is
    // public: it is declassified here, once, for every caller
    [[nodiscard]] static constexpr result<void, errc> succeeded() noexcept { return ct::declassify(result<void, errc>(ok())); }

    // The lengths were checked by the caller
    static constexpr void write_pair(const typename K::key_pair& pair, std::span<std::uint8_t> public_key,
                                     std::span<std::uint8_t> secret_key) noexcept
    {
        const std::array<std::uint8_t, K::public_key_size> public_bytes = K::public_key_bytes(pair.public_key);
        for (std::size_t i = 0; i < K::public_key_size; ++i)
            public_key[i] = public_bytes[i];
        const secret_bytes<K::secret_key_size> secret = K::secret_key_bytes(pair.secret_key);
        const std::span<const std::uint8_t> revealed = secret.reveal();
        for (std::size_t i = 0; i < K::secret_key_size; ++i)
            secret_key[i] = revealed[i];
    }

    static constexpr void write_encapsulation(const typename K::encapsulation& made, std::span<std::uint8_t> ciphertext,
                                              std::span<std::uint8_t> shared_secret) noexcept
    {
        for (std::size_t i = 0; i < K::ciphertext_size; ++i)
            ciphertext[i] = made.ciphertext[i];
        const std::span<const std::uint8_t> secret = made.shared_secret.reveal();
        for (std::size_t i = 0; i < K::shared_secret_size; ++i)
            shared_secret[i] = secret[i];
    }
};

/// \brief The one `kem_adapter<K>` a program needs: the adapter has no state.
/// \ingroup kem
/// \tparam K The mechanism.
template <kem_like K>
inline constexpr kem_adapter<K> kem_of{};

/// \brief A `kem_like` type from a `kem_interface` object: the virtual interface behind the concept.
/// \ingroup kem
///
/// The object has static storage (a template argument is fixed when the program is compiled); what it does when
/// called may still be decided while the program runs. A key is its bytes, checked when parsed and again by every
/// call.
/// \tparam Object The implementation: an object of a class derived from `kem_interface`.
/// \tparam PublicKeySize Its public key's length. If a size is not the object's, every call returns `errc::invalid_length`.
/// \tparam SecretKeySize Its secret key's length.
/// \tparam CiphertextSize Its ciphertext's length.
/// \tparam SharedSecretSize Its shared secret's length.
/// \tparam KeySeedSize The length of its seed of `derive_key_pair`.
/// \tparam EncapsulationSeedSize The length of its seed of `encapsulate_derand`.
template <const auto& Object, std::size_t PublicKeySize, std::size_t SecretKeySize, std::size_t CiphertextSize,
          std::size_t SharedSecretSize, std::size_t KeySeedSize, std::size_t EncapsulationSeedSize>
    requires std::derived_from<std::remove_cvref_t<decltype(Object)>, kem_interface>
struct kem_from_interface {
    static constexpr std::size_t public_key_size = PublicKeySize;                   ///< The public key's length.
    static constexpr std::size_t secret_key_size = SecretKeySize;                   ///< The secret key's length.
    static constexpr std::size_t ciphertext_size = CiphertextSize;                  ///< The ciphertext's length.
    static constexpr std::size_t shared_secret_size = SharedSecretSize;             ///< The shared secret's length.
    static constexpr std::size_t key_seed_size = KeySeedSize;                       ///< The key seed's length.
    static constexpr std::size_t encapsulation_seed_size = EncapsulationSeedSize;   ///< The encapsulation seed's length.

    using public_key_type = std::array<std::uint8_t, PublicKeySize>;       ///< The public key: its bytes.
    using secret_key_type = secret_bytes<SecretKeySize>;                   ///< The secret key: its bytes.
    using ciphertext_type = std::array<std::uint8_t, CiphertextSize>;      ///< The ciphertext's bytes.
    using shared_secret_type = secret_bytes<SharedSecretSize>;             ///< The shared secret.

    /// \brief A public key and its secret key.
    struct key_pair {
        public_key_type public_key{};   ///< The key to publish.
        secret_key_type secret_key;     ///< The key to keep.
    };

    /// \brief What encapsulation gives.
    struct encapsulation {
        ciphertext_type ciphertext{};       ///< The ciphertext to send.
        shared_secret_type shared_secret;   ///< The shared secret to keep.
    };

    /// \brief The object's `generate_key`. Constant time in what is drawn, as the object is.
    /// \tparam Random A `random_source_like`.
    /// \param random The source of the key.
    /// \return The key pair, `errc::random_failed` or `errc::invalid_length`.
    template <random_source_like Random>
    [[nodiscard]] static result<key_pair, errc> generate_key(Random& random) noexcept
    {
        key_pair pair;
        random_source_adapter<Random&> source(random);
        const kem_interface& object = Object;
        const auto made = object.generate_key(source, pair.public_key, pair.secret_key.reveal_mutable());
        if (!made.is_ok())
            return err(made.unwrap_err());
        return ok(std::move(pair));
    }

    /// \brief The object's `derive_key_pair`. Constant time in the seed, as the object is.
    /// \param seed The seed.
    /// \return The key pair, or `errc::invalid_length`.
    [[nodiscard]] static constexpr result<key_pair, errc> derive_key_pair(std::span<const std::uint8_t, KeySeedSize> seed) noexcept
    {
        key_pair pair;
        const kem_interface& object = Object;
        const auto made = object.derive_key_pair(seed, pair.public_key, pair.secret_key.reveal_mutable());
        if (!made.is_ok())
            return err(made.unwrap_err());
        return ok(std::move(pair));
    }

    /// \brief The object's `encapsulate`. Constant time as the object is.
    /// \tparam Random A `random_source_like`.
    /// \param key The receiver's public key.
    /// \param random The source of the encapsulation.
    /// \return The ciphertext and the shared secret, or the object's error.
    template <random_source_like Random>
    [[nodiscard]] static result<encapsulation, errc> encapsulate(const public_key_type& key, Random& random) noexcept
    {
        encapsulation made;
        random_source_adapter<Random&> source(random);
        const kem_interface& object = Object;
        const auto done = object.encapsulate(key, source, made.ciphertext, made.shared_secret.reveal_mutable());
        if (!done.is_ok())
            return err(done.unwrap_err());
        return ok(std::move(made));
    }

    /// \brief The object's `encapsulate_derand`. Constant time in the seed, as the object is.
    /// \param key The receiver's public key.
    /// \param seed The seed.
    /// \return The ciphertext and the shared secret, or the object's error.
    [[nodiscard]] static constexpr result<encapsulation, errc> encapsulate_derand(const public_key_type& key,
                                                                                  std::span<const std::uint8_t, EncapsulationSeedSize> seed) noexcept
    {
        encapsulation made;
        const kem_interface& object = Object;
        const auto done = object.encapsulate_derand(key, seed, made.ciphertext, made.shared_secret.reveal_mutable());
        if (!done.is_ok())
            return err(done.unwrap_err());
        return ok(std::move(made));
    }

    /// \brief The object's `decapsulate`. Constant time in the secret key, as the object is.
    /// \param key The secret key.
    /// \param ciphertext The ciphertext.
    /// \return The shared secret, or the object's error.
    [[nodiscard]] static constexpr result<shared_secret_type, errc> decapsulate(const secret_key_type& key,
                                                                               std::span<const std::uint8_t, CiphertextSize> ciphertext) noexcept
    {
        shared_secret_type secret;
        const kem_interface& object = Object;
        const auto done = object.decapsulate(key.reveal(), ciphertext, secret.reveal_mutable());
        if (!done.is_ok())
            return err(done.unwrap_err());
        return ok(std::move(secret));
    }

    /// \brief A public key from its bytes, with the object's checks. Variable time; public data only.
    /// \param bytes The serialised key.
    /// \return The key, `errc::invalid_length` or the object's refusal.
    [[nodiscard]] static constexpr result<public_key_type, errc> parse_public_key(std::span<const std::uint8_t> bytes) noexcept
    {
        if (bytes.size() != PublicKeySize)
            return err(errc::invalid_length);
        const kem_interface& object = Object;
        const auto checked = object.check_public_key(bytes);
        if (!checked.is_ok())
            return err(checked.unwrap_err());
        public_key_type key{};
        for (std::size_t i = 0; i < PublicKeySize; ++i)
            key[i] = bytes[i];
        return ok(key);
    }

    /// \brief A public key's bytes.
    /// \param key The key.
    /// \return The bytes.
    [[nodiscard]] static constexpr std::array<std::uint8_t, PublicKeySize> public_key_bytes(const public_key_type& key) noexcept { return key; }

    /// \brief A secret key from its bytes, with the object's checks. Constant time in the bytes, as the object is.
    /// \param bytes The serialised key.
    /// \return The key, `errc::invalid_length` or the object's refusal.
    [[nodiscard]] static constexpr result<secret_key_type, errc> parse_secret_key(std::span<const std::uint8_t> bytes) noexcept
    {
        if (bytes.size() != SecretKeySize)
            return err(errc::invalid_length);
        const kem_interface& object = Object;
        const auto checked = object.check_secret_key(bytes);
        if (!checked.is_ok())
            return err(checked.unwrap_err());
        return ok(secret_key_type(bytes.template first<SecretKeySize>()));
    }

    /// \brief A secret key's bytes.
    /// \param key The key.
    /// \return A copy of the bytes.
    [[nodiscard]] static constexpr secret_bytes<SecretKeySize> secret_key_bytes(const secret_key_type& key) noexcept { return key.clone(); }
};

} // namespace snicholls::crypto

#endif /* snicholls_crypto_kem_kem_interface_hpp */
