//
//  vault.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// A mnemonic saved under an alias, sealed with a password. No operating system here: the caller supplies the random
// salt and nonce and reads and writes the file, so the same code seals a wallet on a phone.
//
// The file is text, one field a line:
//
//     snicholls-wallet 1
//     kdf scrypt 131072 8 1
//     salt <16 bytes, hex>
//     nonce <24 bytes, hex>
//     passphrase none | required
//     address <CHAIN> <path> <address>        (any number: public, so `list` needs no password)
//     box <272 bytes, hex>
//
//     key = scrypt(password, salt, N, r, p), 32 bytes           (RFC 7914; core's)
//     box = XChaCha20-Poly1305(key, nonce, aad, plaintext)      ciphertext, then the 16-byte tag
//     aad = every line above `box`, exactly as written          so the addresses and the cost cannot be edited
//     plaintext = two bytes of length, the mnemonic's words, zero padding to 256 bytes
//
// The padding hides whether the mnemonic has 12 or 24 words. A wrong password and a damaged file are the same
// failure, and say nothing about which. The password is the only secret: scrypt at N = 2^17 costs about 128 MiB and a
// noticeable fraction of a second a guess, so a short password is still a short password.

#ifndef snicholls_crypto_apps_wallet_vault_hpp
#define snicholls_crypto_apps_wallet_vault_hpp

#include <snicholls/core/hash/scrypt.hpp>
#include <snicholls/crypto/aead/chacha20_poly1305.hpp>
#include <snicholls/crypto/bip39/mnemonic.hpp>
#include <snicholls/crypto/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace snicholls::wallet {

inline constexpr std::size_t vault_plain_size = 256;
inline constexpr std::size_t vault_box_size = vault_plain_size + 16;
inline constexpr std::string_view vault_magic = "snicholls-wallet 1";

struct vault_address {
    std::string chain, path, address;
};

struct vault_record {
    scrypt_params cost{std::uint64_t{1} << 17, 8, 1};
    std::array<std::uint8_t, 16> salt{};
    std::array<std::uint8_t, 24> nonce{};
    bool passphrase_required = false;   // a BIP-39 passphrase was used: it is not stored, and is asked for again
    std::vector<vault_address> addresses;
    std::array<std::uint8_t, vault_box_size> box{};
};

namespace detail {

inline std::string hex_of(std::span<const std::uint8_t> b)
{
    static constexpr char d[] = "0123456789abcdef";
    std::string s;
    for (const std::uint8_t x : b) {
        s.push_back(d[x >> 4]);
        s.push_back(d[x & 0xf]);
    }
    return s;
}

inline bool hex_to(std::string_view text, std::span<std::uint8_t> out)
{
    if (text.size() != out.size() * 2)
        return false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        const int v = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
        if (v < 0)
            return false;
        out[i / 2] = static_cast<std::uint8_t>((i % 2 == 0 ? 0 : out[i / 2] << 4) | v);
    }
    return true;
}

// The parameters this program will run: a file is not allowed to ask for gigabytes or for no work at all
inline bool cost_allowed(const scrypt_params& c) noexcept
{
    const bool power_of_two = c.n >= (1u << 10) && c.n <= (1u << 20) && (c.n & (c.n - 1)) == 0;
    return power_of_two && c.r >= 1 && c.r <= 16 && c.p >= 1 && c.p <= 4;
}

inline std::optional<crypto::secret_bytes<32>> derive_key(std::string_view password, const vault_record& r)
{
    const auto words = scrypt_work_words(r.cost);
    if (!words || !cost_allowed(r.cost))
        return std::nullopt;
    std::vector<std::uint32_t> work(words.unwrap_unchecked());
    std::array<std::byte, 32> raw{};
    const auto done = scrypt(password, std::span<const std::uint8_t>(r.salt), r.cost, std::span<std::uint32_t>(work), std::span<std::byte>(raw));
    if (!done)
        return std::nullopt;
    std::array<std::uint8_t, 32> key{};
    for (std::size_t i = 0; i < 32; ++i)
        key[i] = static_cast<std::uint8_t>(raw[i]);
    crypto::secure_wipe(raw);
    crypto::secret_bytes<32> out{std::span<const std::uint8_t, 32>(key)};
    crypto::secure_wipe(key);
    return out;
}

}

// Every line above `box`: the associated data
inline std::string vault_header(const vault_record& r)
{
    std::ostringstream s;
    s << vault_magic << '\n'
      << "kdf scrypt " << r.cost.n << ' ' << r.cost.r << ' ' << r.cost.p << '\n'
      << "salt " << detail::hex_of(r.salt) << '\n'
      << "nonce " << detail::hex_of(r.nonce) << '\n'
      << "passphrase " << (r.passphrase_required ? "required" : "none") << '\n';
    for (const auto& a : r.addresses)
        s << "address " << a.chain << ' ' << a.path << ' ' << a.address << '\n';
    return s.str();
}

inline std::string vault_serialise(const vault_record& r) { return vault_header(r) + "box " + detail::hex_of(r.box) + "\n"; }

// Seals the mnemonic's words into `r.box`. `r.salt` and `r.nonce` must already be fresh random bytes
inline bool vault_seal(vault_record& r, std::string_view password, std::string_view words)
{
    if (words.size() > vault_plain_size - 2)
        return false;
    const auto key = detail::derive_key(password, r);
    if (!key)
        return false;
    std::array<std::uint8_t, vault_plain_size> plain{};
    plain[0] = static_cast<std::uint8_t>(words.size() & 0xff);
    plain[1] = static_cast<std::uint8_t>(words.size() >> 8);
    for (std::size_t i = 0; i < words.size(); ++i)
        plain[2 + i] = static_cast<std::uint8_t>(words[i]);
    const std::string aad = vault_header(r);
    const auto tag = crypto::aead::xchacha20_poly1305_seal(
        key->reveal(), r.nonce, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(aad.data()), aad.size()), plain,
        std::span<std::uint8_t>(r.box).first(vault_plain_size));
    crypto::secure_wipe(plain);
    if (!tag)
        return false;
    for (std::size_t i = 0; i < 16; ++i)
        r.box[vault_plain_size + i] = (*tag)[i];
    return true;
}

// The mnemonic's words, written into `words`; its length, or nothing for a wrong password or a changed file
inline std::optional<std::size_t> vault_open(const vault_record& r, std::string_view password,
                                             std::span<char, crypto::bip39::max_text_length> words)
{
    const auto key = detail::derive_key(password, r);
    if (!key)
        return std::nullopt;
    std::array<std::uint8_t, vault_plain_size> plain{};
    const std::string aad = vault_header(r);
    const auto opened = crypto::aead::xchacha20_poly1305_open(
        key->reveal(), r.nonce, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(aad.data()), aad.size()),
        std::span<const std::uint8_t>(r.box).first(vault_plain_size),
        std::span<const std::uint8_t, 16>(r.box.data() + vault_plain_size, 16), plain);
    std::optional<std::size_t> length;
    if (opened) {
        const std::size_t n = plain[0] | (static_cast<std::size_t>(plain[1]) << 8);
        if (n <= words.size()) {
            for (std::size_t i = 0; i < n; ++i)
                words[i] = static_cast<char>(plain[2 + i]);
            length = n;
        }
    }
    crypto::secure_wipe(plain);
    return length;
}

// Reads a file's text, strictly: every field once and in order, nothing else
inline std::optional<vault_record> vault_parse(std::string_view text, std::string& error)
{
    vault_record r;
    std::vector<std::string_view> lines;
    while (!text.empty()) {
        const auto nl = text.find('\n');
        if (nl == std::string_view::npos) {
            error = "the last line is not finished";
            return std::nullopt;
        }
        lines.push_back(text.substr(0, nl));
        text.remove_prefix(nl + 1);
    }
    const auto field = [&](std::size_t i, std::string_view name) -> std::optional<std::string_view> {
        if (i >= lines.size() || lines[i].substr(0, name.size()) != name || lines[i].size() <= name.size() || lines[i][name.size()] != ' ')
            return std::nullopt;
        return lines[i].substr(name.size() + 1);
    };
    if (lines.size() < 6 || lines[0] != vault_magic) {
        error = "not a wallet file of this version";
        return std::nullopt;
    }
    const auto kdf = field(1, "kdf");
    unsigned long long n = 0;
    unsigned rr = 0, p = 0;
    char extra = 0;
    if (!kdf || std::sscanf(std::string(*kdf).c_str(), "scrypt %llu %u %u%c", &n, &rr, &p, &extra) != 3) {
        error = "the kdf line is not `kdf scrypt N r p`";
        return std::nullopt;
    }
    r.cost = scrypt_params{n, rr, p};
    if (!detail::cost_allowed(r.cost)) {
        error = "the file asks for a password cost this program will not run";
        return std::nullopt;
    }
    const auto salt = field(2, "salt"), nonce = field(3, "nonce"), pass = field(4, "passphrase");
    if (!salt || !detail::hex_to(*salt, r.salt) || !nonce || !detail::hex_to(*nonce, r.nonce) || !pass ||
        (*pass != "none" && *pass != "required")) {
        error = "the salt, nonce or passphrase line is damaged";
        return std::nullopt;
    }
    r.passphrase_required = *pass == "required";
    std::size_t i = 5;
    for (; i + 1 < lines.size(); ++i) {
        const auto a = field(i, "address");
        if (!a) {
            error = "an unexpected line before the box";
            return std::nullopt;
        }
        const auto s1 = a->find(' ');
        const auto s2 = s1 == std::string_view::npos ? s1 : a->find(' ', s1 + 1);
        if (s2 == std::string_view::npos || a->find(' ', s2 + 1) != std::string_view::npos) {
            error = "an address line is not `address CHAIN path address`";
            return std::nullopt;
        }
        r.addresses.push_back({std::string(a->substr(0, s1)), std::string(a->substr(s1 + 1, s2 - s1 - 1)), std::string(a->substr(s2 + 1))});
    }
    const auto box = field(i, "box");
    if (!box || !detail::hex_to(*box, r.box)) {
        error = "the box line is missing or damaged";
        return std::nullopt;
    }
    return r;
}

}

#endif
