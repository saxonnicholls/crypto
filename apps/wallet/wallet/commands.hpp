//
//  commands.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// The wallet's commands that need no network: make a wallet, show its addresses and keys at any path, and keep it
// under an alias behind a password. Commands live in a table (`commands()`), so a program built on this one adds
// its own before calling `run`.

#ifndef snicholls_crypto_apps_wallet_commands_hpp
#define snicholls_crypto_apps_wallet_commands_hpp

#include "keys.hpp"
#include "os_random.hpp"
#include "terminal.hpp"
#include "vault.hpp"

#include <snicholls/crypto/bip39/wordlist.hpp>
#include <snicholls/crypto/version.hpp>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace snicholls::wallet {

struct command {
    std::string name;
    std::string usage;
    std::string summary;
    std::function<int(const std::vector<std::string>&)> run;
};

inline std::vector<command>& commands()
{
    static std::vector<command> table;
    return table;
}

// ---- arguments -------------------------------------------------------------------------------------------------

struct arguments {
    std::vector<std::string> positional;
    std::vector<std::pair<std::string, std::string>> options;   // --name or --name value

    [[nodiscard]] bool has(std::string_view name) const
    {
        return std::any_of(options.begin(), options.end(), [&](const auto& o) { return o.first == name; });
    }
    [[nodiscard]] std::optional<std::string> value(std::string_view name) const
    {
        for (const auto& o : options)
            if (o.first == name)
                return o.second;
        return std::nullopt;
    }
    [[nodiscard]] std::vector<std::string> values(std::string_view name) const
    {
        std::vector<std::string> v;
        for (const auto& o : options)
            if (o.first == name)
                v.push_back(o.second);
        return v;
    }
};

// `with_value` lists the options that take a value; any other --option is a switch. An unknown option is an error
inline std::optional<arguments> parse_arguments(const std::vector<std::string>& args, std::initializer_list<std::string_view> switches,
                                                std::initializer_list<std::string_view> with_value)
{
    arguments a;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& s = args[i];
        if (s.size() > 2 && s.compare(0, 2, "--") == 0) {
            const std::string name = s.substr(2);
            if (std::find(with_value.begin(), with_value.end(), name) != with_value.end()) {
                if (i + 1 >= args.size()) {
                    std::fprintf(stderr, "wallet: --%s needs a value\n", name.c_str());
                    return std::nullopt;
                }
                a.options.emplace_back(name, args[++i]);
            } else if (std::find(switches.begin(), switches.end(), name) != switches.end()) {
                a.options.emplace_back(name, "");
            } else {
                std::fprintf(stderr, "wallet: unknown option --%s\n", name.c_str());
                return std::nullopt;
            }
        } else {
            a.positional.push_back(s);
        }
    }
    return a;
}

// ---- the alias store -------------------------------------------------------------------------------------------

inline std::filesystem::path store_directory()
{
    if (const char* home = std::getenv("SNICHOLLS_WALLET_HOME"); home && *home)
        return home;
    const char* home = std::getenv("HOME");
    return std::filesystem::path(home && *home ? home : ".") / ".snicholls-wallet";
}

inline bool valid_alias(std::string_view alias) noexcept
{
    if (alias.empty() || alias.size() > 32)
        return false;
    return std::all_of(alias.begin(), alias.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
    });
}

inline std::filesystem::path alias_file(std::string_view alias) { return store_directory() / (std::string(alias) + ".wallet"); }

// Written whole to a temporary file readable by the owner only, then renamed over the name: never half a wallet
inline bool write_private_file(const std::filesystem::path& path, const std::string& text)
{
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    (void)::chmod(path.parent_path().c_str(), 0700);
    const std::string temporary = path.string() + ".new";
    const int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return false;
    std::size_t done = 0;
    while (done < text.size()) {
        const ssize_t n = ::write(fd, text.data() + done, text.size() - done);
        if (n <= 0) {
            ::close(fd);
            ::unlink(temporary.c_str());
            return false;
        }
        done += static_cast<std::size_t>(n);
    }
    const bool synced = ::fsync(fd) == 0;
    ::close(fd);
    if (!synced || ::rename(temporary.c_str(), path.c_str()) != 0) {
        ::unlink(temporary.c_str());
        return false;
    }
    return true;
}

inline std::optional<vault_record> load_alias(std::string_view alias)
{
    if (!valid_alias(alias)) {
        std::fprintf(stderr, "wallet: an alias is 1 to 32 letters, digits, '_' or '-'\n");
        return std::nullopt;
    }
    std::ifstream in(alias_file(alias), std::ios::binary);
    if (!in) {
        std::fprintf(stderr, "wallet: no wallet is saved as '%.*s' (see `wallet list`)\n", static_cast<int>(alias.size()), alias.data());
        return std::nullopt;
    }
    std::stringstream text;
    text << in.rdbuf();
    std::string error;
    auto record = vault_parse(text.str(), error);
    if (!record)
        std::fprintf(stderr, "wallet: %s: %s\n", alias_file(alias).c_str(), error.c_str());
    return record;
}

// ---- mnemonics on the screen -----------------------------------------------------------------------------------

// A typed mnemonic, tidied the way a person means it: case folded, runs of spaces made one
inline void tidy_mnemonic(const secret_line& typed, secret_line& out)
{
    out.clear();
    bool pending_space = false;
    for (const char c : typed.view()) {
        if (c == ' ' || c == '\t') {
            pending_space = out.size() > 0;
            continue;
        }
        if (pending_space)
            (void)out.push_back(' ');
        pending_space = false;
        (void)out.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c);
    }
}

// The words, numbered, four to a line, each in its own colour. Returns the number of lines printed
inline int print_mnemonic(std::string_view words, const palette& colours)
{
    int lines = 0;
    std::size_t index = 0, start = 0;
    while (start <= words.size()) {
        std::size_t end = words.find(' ', start);
        if (end == std::string_view::npos)
            end = words.size();
        const std::string_view word = words.substr(start, end - start);
        std::printf("  %s%2zu.%s %s%-9.*s%s", colours.dim(), index + 1, colours.off(), colours.word(index), static_cast<int>(word.size()),
                    word.data(), colours.off());
        ++index;
        if (index % 4 == 0) {
            std::printf("\n");
            ++lines;
        }
        start = end + 1;
    }
    if (index % 4 != 0) {
        std::printf("\n");
        ++lines;
    }
    return lines;
}

inline void print_account(const account& a, const palette& colours)
{
    std::printf("%s%-5s%s %s%s%s\n", colours.bold(), std::string(chain_name(a.which)).c_str(), colours.off(), colours.good(), a.address.c_str(),
                colours.off());
    std::printf("      %spath%s        %s\n", colours.dim(), colours.off(), a.path.c_str());
    if (!a.address_note.empty())
        std::printf("      %snote%s        %s\n", colours.dim(), colours.off(), a.address_note.c_str());
    if (a.which != chain::solana)
        std::printf("      %spublic key%s  %s\n", colours.dim(), colours.off(), a.public_key.c_str());
    if (!a.private_key.empty())
        std::printf("      %sPRIVATE KEY%s %s\n      %s            %s%s\n", colours.warn(), colours.off(), a.private_key.c_str(), colours.dim(),
                    a.private_key_note.c_str(), colours.off());
}

// ---- the secrets a command needs -------------------------------------------------------------------------------

struct opened_wallet {
    crypto::secret_bytes<64> seed;
    std::optional<vault_record> record;   // set when it came from an alias
};

inline bool ask_new_secret(std::string_view what, secret_line& out, std::size_t minimum)
{
    const std::string first = "New " + std::string(what) + ": ", again = "Again: ";
    if (!read_secret(first, out))
        return false;
    if (out.size() < minimum) {
        std::fprintf(stderr, "wallet: the %.*s must be at least %zu characters\n", static_cast<int>(what.size()), what.data(), minimum);
        return false;
    }
    if (!input_is_terminal())
        return true;   // nobody typed it, so there is no typing mistake to catch
    secret_line second;
    if (!read_secret(again, second) || second.view() != out.view()) {
        std::fprintf(stderr, "wallet: the two entries differ; nothing was saved\n");
        return false;
    }
    return true;
}

// Says what is wrong with a mnemonic someone typed in terms they can fix, and never repeats a word back
inline void explain_mnemonic(std::string_view words)
{
    std::size_t count = 0, start = 0, first_unknown = 0;
    while (start < words.size()) {
        std::size_t end = words.find(' ', start);
        if (end == std::string_view::npos)
            end = words.size();
        ++count;
        const auto packed = crypto::bip39::pack_word(words.substr(start, end - start));
        if (first_unknown == 0 && crypto::bip39::find_word_ct(packed) == crypto::bip39::word_list_size)
            first_unknown = count;
        start = end + 1;
    }
    if (count < 12 || count > 24 || count % 3 != 0)
        std::fprintf(stderr, "wallet: that is %zu words; a mnemonic has 12, 15, 18, 21 or 24\n", count);
    else if (first_unknown != 0)
        std::fprintf(stderr, "wallet: word %zu is not in the BIP-39 English word list (a spelling mistake?)\n", first_unknown);
    else
        std::fprintf(stderr, "wallet: every word is a BIP-39 word, but the checksum is wrong: a word is mistaken or out of order\n");
}

inline std::optional<crypto::secret_bytes<64>> seed_of(std::string_view words, bool with_passphrase)
{
    const auto m = crypto::bip39::parse(words);
    if (!m) {
        explain_mnemonic(words);
        return std::nullopt;
    }
    secret_line passphrase;
    if (with_passphrase && !read_secret("BIP-39 passphrase (the \"25th word\"): ", passphrase))
        return std::nullopt;
    auto seed = crypto::bip39::to_seed(*m, passphrase.view());
    if (!seed) {
        std::fprintf(stderr, "wallet: the BIP-39 passphrase must be plain ASCII here (%s)\n",
                     std::string(crypto::to_string(seed.unwrap_err())).c_str());
        return std::nullopt;
    }
    return std::move(*seed);
}

// `source` is an alias, or "-" to type a mnemonic
inline std::optional<opened_wallet> open_wallet(std::string_view source, bool passphrase_flag)
{
    std::array<char, crypto::bip39::max_text_length> words{};
    std::optional<opened_wallet> result;
    if (source == "-") {
        secret_line typed, tidy;
        if (!read_secret("Mnemonic (not shown): ", typed))
            return std::nullopt;
        tidy_mnemonic(typed, tidy);
        if (auto seed = seed_of(tidy.view(), passphrase_flag))
            result = opened_wallet{std::move(*seed), std::nullopt};
        return result;
    }
    auto record = load_alias(source);
    if (!record)
        return std::nullopt;
    secret_line password;
    if (!read_secret("Password for '" + std::string(source) + "': ", password))
        return std::nullopt;
    const auto length = vault_open(*record, password.view(), words);
    if (!length) {
        std::fprintf(stderr, "wallet: wrong password, or the file has been changed\n");
        return std::nullopt;
    }
    if (auto seed = seed_of(std::string_view(words.data(), *length), record->passphrase_required || passphrase_flag))
        result = opened_wallet{std::move(*seed), std::move(*record)};
    crypto::secure_wipe(words);
    return result;
}

inline bool save_alias(std::string_view alias, std::string_view words, bool passphrase_required, std::span<const std::uint8_t> seed, bool force)
{
    if (!valid_alias(alias)) {
        std::fprintf(stderr, "wallet: an alias is 1 to 32 letters, digits, '_' or '-'\n");
        return false;
    }
    if (!force && std::filesystem::exists(alias_file(alias))) {
        std::fprintf(stderr, "wallet: '%.*s' already exists; --force replaces it\n", static_cast<int>(alias.size()), alias.data());
        return false;
    }
    secret_line password;
    if (!ask_new_secret("password", password, 8))
        return false;
    vault_record record;
    os_random_source random;
    if (random_failed(random.fill(reinterpret_cast<std::byte*>(record.salt.data()), record.salt.size())) ||
        random_failed(random.fill(reinterpret_cast<std::byte*>(record.nonce.data()), record.nonce.size()))) {
        std::fprintf(stderr, "wallet: the system's random generator failed; nothing was saved\n");
        return false;
    }
    record.passphrase_required = passphrase_required;
    for (const chain c : all_chains) {
        std::string error;
        if (const auto a = derive(seed, c, default_path(c), false, error))
            record.addresses.push_back({std::string(chain_name(c)), a->path, a->address});
    }
    if (const char* cost = std::getenv("SNICHOLLS_WALLET_SCRYPT_N"); cost && *cost)   // tests only: a cheaper cost
        record.cost.n = std::strtoull(cost, nullptr, 10);
    std::fprintf(stderr, "Sealing (scrypt, about %llu MiB)...\n", static_cast<unsigned long long>(record.cost.n * record.cost.r / 8192));
    if (!vault_seal(record, password.view(), words)) {
        std::fprintf(stderr, "wallet: could not seal the wallet\n");
        return false;
    }
    // Prove the file opens before saying it is saved
    std::array<char, crypto::bip39::max_text_length> check{};
    std::string error;
    const auto reread = vault_parse(vault_serialise(record), error);
    const auto reopened = reread ? vault_open(*reread, password.view(), check) : std::nullopt;
    const bool same = reopened && std::string_view(check.data(), *reopened) == words;
    crypto::secure_wipe(check);
    if (!same || !write_private_file(alias_file(alias), vault_serialise(record))) {
        std::fprintf(stderr, "wallet: could not save '%.*s'\n", static_cast<int>(alias.size()), alias.data());
        return false;
    }
    std::printf("Saved as '%.*s' in %s\n", static_cast<int>(alias.size()), alias.data(), store_directory().c_str());
    return true;
}

inline int show_accounts(std::span<const std::uint8_t> seed, const arguments& a)
{
    const palette colours;
    const bool keys = a.has("keys");
    const std::uint32_t account = static_cast<std::uint32_t>(std::strtoul(a.value("account").value_or("0").c_str(), nullptr, 10));
    const std::uint32_t index = static_cast<std::uint32_t>(std::strtoul(a.value("index").value_or("0").c_str(), nullptr, 10));
    std::vector<std::pair<chain, std::string>> wanted;
    for (const auto& p : a.values("path")) {
        const auto parsed = crypto::hd::derivation_path::parse(p);
        const auto c = parsed ? chain_of(*parsed) : std::nullopt;
        if (!parsed || !c) {
            std::fprintf(stderr,
                         "wallet: %s is not a path of a chain this wallet knows: the coin type (second component) must be "
                         "60' (EVM), 0' or 1' (Bitcoin), 195' (TRON) or 501' (Solana)\n",
                         p.c_str());
            return 2;
        }
        wanted.emplace_back(*c, p);
    }
    if (wanted.empty())
        for (const chain c : all_chains)
            wanted.emplace_back(c, default_path(c, account, index, a.has("testnet")));
    if (keys)
        std::printf("%sPrivate keys follow. Anyone who sees one can spend from that address.%s\n\n", colours.warn(), colours.off());
    for (const auto& [c, path] : wanted) {
        std::string error;
        const auto derived = derive(seed, c, path, keys, error);
        if (!derived) {
            std::fprintf(stderr, "wallet: %s\n", error.c_str());
            return 1;
        }
        print_account(*derived, colours);
    }
    return 0;
}

// ---- commands --------------------------------------------------------------------------------------------------

inline int command_new(const std::vector<std::string>& args)
{
    const auto a = parse_arguments(args, {"keys", "passphrase", "keep", "force", "testnet"}, {"save", "account", "index", "path"});
    if (!a)
        return 2;
    const std::size_t count = a->positional.empty() ? 24 : std::strtoul(a->positional[0].c_str(), nullptr, 10);
    if (count < 12 || count > 24 || count % 3 != 0) {
        std::fprintf(stderr, "wallet: a mnemonic has 12, 15, 18, 21 or 24 words\n");
        return 2;
    }
    if (const auto alias = a->value("save"); alias && (!valid_alias(*alias) || (!a->has("force") && std::filesystem::exists(alias_file(*alias))))) {
        std::fprintf(stderr, "wallet: '%s' is not a free alias (1 to 32 letters, digits, '_' or '-'; --force replaces one)\n", alias->c_str());
        return 1;
    }
    std::array<std::uint8_t, 32> entropy{};
    os_random_source random;
    if (random_failed(random.fill(reinterpret_cast<std::byte*>(entropy.data()), count * 4 / 3))) {
        std::fprintf(stderr, "wallet: the system's random generator failed; no wallet was made\n");
        return 1;
    }
    const auto m = crypto::bip39::from_entropy(std::span<const std::uint8_t>(entropy).first(count * 4 / 3));
    crypto::secure_wipe(entropy);
    if (!m)
        return 3;
    std::array<char, crypto::bip39::max_text_length> text{};
    const std::string_view words(text.data(), m->to_text(text));

    const palette colours;
    std::printf("%sYour new %zu-word wallet. Write the words down, in order, on paper.%s\n", colours.bold(), count, colours.off());
    std::printf("%sThey are the wallet: anyone who has them has the funds, and they are shown once.%s\n\n", colours.warn(), colours.off());
    const int lines = print_mnemonic(words, colours);
    std::fflush(stdout);
    if (input_is_terminal() && output_is_terminal() && !a->has("keep")) {
        std::string ignored;
        (void)read_line("\nPress Enter when the words are on paper; they will be cleared from the screen. ", ignored);
        std::printf("\033[%dA\033[J", lines + 2);   // up over the words and the prompt, clear to the end of the screen
        std::printf("%s(words cleared; your terminal's scrollback may still hold them)%s\n", colours.dim(), colours.off());
    }
    std::printf("\n");

    int status = 1;
    if (auto seed = seed_of(words, a->has("passphrase"))) {
        status = show_accounts(seed->reveal(), *a);
        if (status == 0)
            if (const auto alias = a->value("save"))
                status = save_alias(*alias, words, a->has("passphrase"), seed->reveal(), a->has("force")) ? 0 : 1;
    }
    crypto::secure_wipe(text);
    return status;
}

inline int command_import(const std::vector<std::string>& args)
{
    const auto a = parse_arguments(args, {"keys", "passphrase", "force", "testnet"}, {"save", "account", "index", "path"});
    if (!a)
        return 2;
    if (a->positional.size() > 1 || (a->positional.size() == 1 && a->has("save"))) {
        std::fprintf(stderr, "usage: wallet import [ALIAS] [--keys] [--passphrase] [--force]\n");
        return 2;
    }
    const std::optional<std::string> alias = a->positional.empty() ? a->value("save") : std::optional<std::string>(a->positional[0]);
    if (alias && (!valid_alias(*alias) || (!a->has("force") && std::filesystem::exists(alias_file(*alias))))) {
        std::fprintf(stderr, "wallet: '%s' is not a free alias (1 to 32 letters, digits, '_' or '-'; --force replaces one)\n", alias->c_str());
        return 1;
    }
    secret_line typed, tidy;
    if (!read_secret("Mnemonic (not shown): ", typed))
        return 1;
    tidy_mnemonic(typed, tidy);
    auto seed = seed_of(tidy.view(), a->has("passphrase"));
    if (!seed)
        return 1;
    const int status = show_accounts(seed->reveal(), *a);
    if (status != 0 || !alias)
        return status;
    return save_alias(*alias, tidy.view(), a->has("passphrase"), seed->reveal(), a->has("force")) ? 0 : 1;
}

inline int command_show(const std::vector<std::string>& args)
{
    const auto a = parse_arguments(args, {"keys", "passphrase", "testnet"}, {"account", "index", "path"});
    if (!a)
        return 2;
    if (a->positional.empty() || a->positional.size() > 2) {
        std::fprintf(stderr, "usage: wallet show ALIAS|- [PATH] [--path PATH]... [--account N] [--index N] [--keys] [--testnet]\n");
        return 2;
    }
    arguments with_path = *a;
    if (a->positional.size() == 2)
        with_path.options.emplace_back("path", a->positional[1]);
    const auto wallet = open_wallet(a->positional[0], a->has("passphrase"));
    if (!wallet)
        return 1;
    return show_accounts(wallet->seed.reveal(), with_path);
}

inline int command_list(const std::vector<std::string>&)
{
    const palette colours;
    std::error_code ec;
    std::vector<std::string> aliases;
    for (const auto& entry : std::filesystem::directory_iterator(store_directory(), ec))
        if (entry.path().extension() == ".wallet")
            aliases.push_back(entry.path().stem().string());
    std::sort(aliases.begin(), aliases.end());
    if (aliases.empty()) {
        std::printf("No wallets are saved in %s. `wallet new --save NAME` makes one.\n", store_directory().c_str());
        return 0;
    }
    for (const auto& alias : aliases) {
        const auto record = load_alias(alias);
        if (!record)
            continue;
        std::printf("%s%s%s%s\n", colours.bold(), alias.c_str(), colours.off(), record->passphrase_required ? "  (with a BIP-39 passphrase)" : "");
        for (const auto& address : record->addresses)
            std::printf("  %-5s %s  %s%s%s\n", address.chain.c_str(), address.address.c_str(), colours.dim(), address.path.c_str(), colours.off());
    }
    return 0;
}

inline int command_remove(const std::vector<std::string>& args)
{
    const auto a = parse_arguments(args, {"yes"}, {});
    if (!a || a->positional.size() != 1) {
        std::fprintf(stderr, "usage: wallet remove ALIAS [--yes]\n");
        return 2;
    }
    const std::string& alias = a->positional[0];
    if (!load_alias(alias))
        return 1;
    if (!a->has("yes")) {
        std::string typed;
        (void)read_line("This deletes the saved wallet. Only its words on paper can bring it back.\nType the alias to confirm: ", typed);
        if (typed != alias) {
            std::fprintf(stderr, "wallet: not removed\n");
            return 1;
        }
    }
    std::error_code ec;
    if (!std::filesystem::remove(alias_file(alias), ec)) {
        std::fprintf(stderr, "wallet: could not remove '%s'\n", alias.c_str());
        return 1;
    }
    std::printf("Removed '%s'\n", alias.c_str());
    return 0;
}

// The published all-zero-entropy mnemonic gives these addresses in every conforming wallet
inline int command_selftest(const std::vector<std::string>&)
{
    constexpr std::string_view words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    constexpr std::pair<chain, std::string_view> expected[] = {
        {chain::evm, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"},
        {chain::bitcoin, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"},
        {chain::tron, "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"},
        {chain::solana, "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"},
    };
    const auto seed = crypto::bip39::to_seed(crypto::bip39::parse(words).unwrap()).unwrap();
    int failures = 0;
    for (const auto& [c, address] : expected) {
        std::string error;
        const auto a = derive(seed.reveal(), c, default_path(c), true, error);
        const bool ok = a && a->address == address && !a->private_key.empty();
        std::printf("%-5s %-44s %s\n", std::string(chain_name(c)).c_str(), a ? a->address.c_str() : error.c_str(), ok ? "ok" : "WRONG");
        failures += ok ? 0 : 1;
    }
    vault_record record;
    record.cost.n = 1u << 10;
    record.salt.fill(0x11);
    record.nonce.fill(0x22);
    std::array<char, crypto::bip39::max_text_length> out{};
    std::string error;
    const bool sealed = vault_seal(record, "correct horse", words);
    const auto reread = vault_parse(vault_serialise(record), error);
    const auto opened = reread ? vault_open(*reread, "correct horse", out) : std::nullopt;
    const bool vault_ok = sealed && opened && std::string_view(out.data(), *opened) == words && reread &&
                          !vault_open(*reread, "wrong horse", out).has_value();
    std::printf("vault seals, reopens, and refuses a wrong password: %s\n", vault_ok ? "ok" : "WRONG");
    failures += vault_ok ? 0 : 1;
    os_random_source random;
    std::array<std::byte, 32> r1{}, r2{};
    const bool random_ok = !random_failed(random.fill(r1.data(), 32)) && !random_failed(random.fill(r2.data(), 32)) && r1 != r2;
    std::printf("the system's random generator answers: %s\n", random_ok ? "ok" : "WRONG");
    failures += random_ok ? 0 : 1;
    return failures == 0 ? 0 : 3;
}

inline int command_help(const std::vector<std::string>&)
{
    std::printf("wallet %s: a command-line wallet on snicholls-crypto (experimental, not audited)\n\n", SNICHOLLS_CRYPTO_VERSION_STRING);
    for (const auto& c : commands())
        std::printf("  %-44s %s\n", c.usage.c_str(), c.summary.c_str());
    std::printf("\nALIAS is a saved wallet; '-' means type the mnemonic instead. Wallets are kept in\n%s (SNICHOLLS_WALLET_HOME moves it).\n",
                store_directory().c_str());
    return 0;
}

inline void register_offline_commands()
{
    auto& t = commands();
    t.push_back({"new", "new [12|24] [--save ALIAS] [--keys]", "the wallet makes the mnemonic: words shown once, then addresses", command_new});
    t.push_back({"import", "import [ALIAS] [--keys]", "you supply the mnemonic: same output, saved if ALIAS is given", command_import});
    t.push_back({"show", "show ALIAS|- [PATH] [--keys]", "addresses (and keys) at the standard paths or any PATH", command_show});
    t.push_back({"derive", "derive ALIAS|- PATH [--keys]", "the same as show, for one path", command_show});
    t.push_back({"list", "list", "saved wallets and their addresses; no password needed", command_list});
    t.push_back({"remove", "remove ALIAS", "delete a saved wallet", command_remove});
    t.push_back({"selftest", "selftest", "check this build against published vectors", command_selftest});
    t.push_back({"help", "help", "this text", command_help});
}

inline int run(int argc, char** argv)
{
    harden_process();
    std::vector<std::string> args(argv + (argc > 0 ? 1 : 0), argv + argc);
    if (args.empty())
        return command_help({});
    const std::string name = args.front();
    args.erase(args.begin());
    for (const auto& c : commands())
        if (c.name == name)
            return c.run(args);
    std::fprintf(stderr, "wallet: unknown command '%s' (try `wallet help`)\n", name.c_str());
    return 2;
}

}

#endif
