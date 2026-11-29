//
//  network_commands.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// The commands that ask a network: `chains` (what is configured) and `balance`. Reading needs no key, so neither
// asks for a password: a saved wallet's addresses are stored beside its sealed mnemonic.

#ifndef snicholls_crypto_apps_wallet_network_commands_hpp
#define snicholls_crypto_apps_wallet_network_commands_hpp

#include "chains.hpp"
#include "commands.hpp"

#include <cstdio>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace snicholls::wallet {

// The first of: the option, the environment variable, ./.credentials/<name>, <store>/<name>
inline std::string settings_file(const arguments& a, std::string_view option, const char* variable, std::string_view name)
{
    if (const auto given = a.value(option))
        return *given;
    if (const char* env = std::getenv(variable); env && *env)
        return env;
    const std::filesystem::path local = std::filesystem::path(".credentials") / name;
    std::error_code ec;
    return std::filesystem::exists(local, ec) ? local.string() : (store_directory() / name).string();
}

inline settings load_settings(const arguments& a, std::string& rpc_path, std::string& tokens_path)
{
    settings s;
    rpc_path = settings_file(a, "rpc-env", "SNICHOLLS_WALLET_RPC_ENV", "rpc.env");
    tokens_path = settings_file(a, "tokens-env", "SNICHOLLS_WALLET_TOKENS_ENV", "tokens.env");
    load_endpoints(rpc_path, s);
    load_tokens(tokens_path, s);
    for (const auto& p : s.problems)
        std::fprintf(stderr, "wallet: ignored %s\n", p.c_str());
    return s;
}

inline int command_chains(const std::vector<std::string>& args)
{
    const auto a = parse_arguments(args, {}, {"rpc-env", "tokens-env"});
    if (!a)
        return 2;
    const palette colours;
    std::string rpc_path, tokens_path;
    const settings s = load_settings(*a, rpc_path, tokens_path);
    std::printf("%sendpoints%s %s\n%stokens%s    %s\n\n", colours.dim(), colours.off(), rpc_path.c_str(), colours.dim(), colours.off(), tokens_path.c_str());
    for (const auto& n : networks) {
        const auto e = std::find_if(s.endpoints.begin(), s.endpoints.end(), [&](const endpoint& x) { return x.net == &n; });
        std::string tokens;
        for (const auto& t : s.tokens)
            if (t.net == &n)
                tokens += " " + t.symbol;
        std::printf("%s%-14s%s %-4s %-5s %s%-28s%s%s%s\n", colours.bold(), std::string(n.name).c_str(), colours.off(),
                    std::string(chain_name(n.kind)).c_str(), std::string(n.symbol).c_str(), e == s.endpoints.end() ? colours.dim() : colours.good(),
                    e == s.endpoints.end() ? "(no endpoint)" : host_of(e->url).c_str(), colours.off(), n.testnet ? " testnet" : "", tokens.c_str());
    }
    if (s.endpoints.empty())
        std::printf("\nNo endpoints yet. Copy apps/wallet/rpc.env.example to %s and put your endpoints in it.\n", rpc_path.c_str());
    return 0;
}

// The address to ask each kind of network about: from a saved wallet (no password), or one address given directly
inline bool addresses_of(std::string_view who, std::map<chain, std::string>& out)
{
    for (const chain c : {chain::evm, chain::tron, chain::solana})
        if (valid_address(c, who)) {
            if (c == chain::evm && !valid_address(c, who))
                return false;
            out[c] = std::string(who);
            return true;
        }
    const auto record = load_alias(who);
    if (!record)
        return false;
    for (const auto& a : record->addresses)
        for (const chain c : all_chains)
            if (a.chain == chain_name(c))
                out[c] = a.address;
    return true;
}

inline void print_amount(const palette& colours, std::string_view symbol, const std::string& units, unsigned decimals, std::string_view note = {})
{
    const bool zero = units.find_first_not_of('0') == std::string::npos;
    std::printf("  %-6s %s%s%s%s%.*s%s\n", std::string(symbol).c_str(), zero ? colours.dim() : colours.bold(), format_units(units, decimals).c_str(),
                colours.off(), colours.dim(), static_cast<int>(note.size()), note.data(), colours.off());
}

inline int command_balance(const std::vector<std::string>& args)
{
    const auto a = parse_arguments(args, {"testnets"}, {"rpc-env", "tokens-env", "network"});
    if (!a)
        return 2;
    if (a->positional.size() != 1) {
        std::fprintf(stderr, "usage: wallet balance ALIAS|ADDRESS [--network NAME]... [--testnets]\n");
        return 2;
    }
    std::map<chain, std::string> addresses;
    if (!addresses_of(a->positional[0], addresses))
        return 1;
    const palette colours;
    std::string rpc_path, tokens_path;
    const settings s = load_settings(*a, rpc_path, tokens_path);
    const auto only = a->values("network");
    for (const auto& name : only)
        if (!find_network(name)) {
            std::fprintf(stderr, "wallet: %s is not a network this wallet knows (see `wallet chains`)\n", name.c_str());
            return 2;
        }
    int asked = 0, failures = 0;
    for (const auto& e : s.endpoints) {
        const network& n = *e.net;
        const auto address = addresses.find(n.kind);
        if (address == addresses.end())
            continue;
        if (!only.empty() ? std::find(only.begin(), only.end(), n.name) == only.end() : (n.testnet && !a->has("testnets")))
            continue;
        ++asked;
        std::printf("%s%s%s %s%s%s\n", colours.bold(), std::string(n.name).c_str(), colours.off(), colours.dim(), address->second.c_str(), colours.off());
        const auto problem = [&](std::string_view what, const std::string& why) {
            ++failures;
            std::printf("  %-6s %s%s%s\n", std::string(what).c_str(), colours.warn(), why.c_str(), colours.off());
        };
        if (n.kind == chain::evm) {
            const auto id = evm_chain_id(e.url);
            if (!id.value) {
                problem(n.symbol, id.error);
                continue;
            }
            if (*id.value != std::to_string(n.chain_id)) {
                problem(n.symbol, "the endpoint under RPC_" + std::string(n.name) + " is chain " + *id.value + ", not " + std::to_string(n.chain_id) +
                                      ": refused");
                continue;
            }
        }
        const chain_answer native = n.kind == chain::evm    ? evm_native_balance(e.url, address->second)
                                    : n.kind == chain::tron ? tron_native_balance(e.url, address->second)
                                                            : solana_native_balance(e.url, address->second);
        if (native.value)
            print_amount(colours, n.symbol, *native.value, n.decimals);
        else
            problem(n.symbol, native.error);
        for (const auto& t : s.tokens) {
            if (t.net != &n)
                continue;
            if (n.kind == chain::solana) {
                std::string error;
                const auto amount = solana_token_balance(e.url, t, address->second, error);
                if (amount)
                    print_amount(colours, t.symbol, amount->units, amount->decimals, amount->account_exists ? "" : "  (no token account yet)");
                else
                    problem(t.symbol, error);
                continue;
            }
            // The contract's own decimals() decides how an amount reads; a different number in tokens.env is an error
            const chain_answer decimals = n.kind == chain::evm ? evm_token_decimals(e.url, t.address) : tron_token_decimals(e.url, t.address);
            if (!decimals.value || decimals.value->size() > 2) {
                problem(t.symbol, decimals.value ? "the contract's decimals() is not believable" : decimals.error);
                continue;
            }
            const unsigned d = static_cast<unsigned>(std::stoul(*decimals.value));
            if (t.decimals && *t.decimals != d) {
                problem(t.symbol, "tokens.env says " + std::to_string(*t.decimals) + " decimals, the contract says " + std::to_string(d) + ": refused");
                continue;
            }
            const chain_answer balance =
                n.kind == chain::evm ? evm_token_balance(e.url, t.address, address->second) : tron_token_balance(e.url, t.address, address->second);
            if (balance.value)
                print_amount(colours, t.symbol, *balance.value, d);
            else
                problem(t.symbol, balance.error);
        }
    }
    if (asked == 0) {
        std::fprintf(stderr, "wallet: no endpoint is configured for this address (see `wallet chains`; --testnets includes test networks)\n");
        return 1;
    }
    return failures == 0 ? 0 : 1;
}

// The parts of the network layer that need no network: amounts, the JSON reader, endpoint rules, the settings files
inline int command_selftest_network()
{
    int failures = 0;
    const auto check = [&](const char* what, bool ok) {
        std::printf("%-58s %s\n", what, ok ? "ok" : "WRONG");
        failures += ok ? 0 : 1;
    };
    check("amounts: hex to decimal, and base units to an amount",
          hex_to_decimal("0x1bc16d674ec80000") == "2000000000000000000" && hex_to_decimal("0x0") == "0" && hex_to_decimal("0xzz").empty() &&
              hex_to_decimal("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff") ==
                  "115792089237316195423570985008687907853269984665640564039457584007913129639935" &&
              format_units("1500000", 6) == "1.5" && format_units("1", 18) == "0.000000000000000001" && format_units("0", 6) == "0" &&
              format_units("2000000000000000000", 18) == "2");
    const auto doc = json_parse(R"({"jsonrpc":"2.0","id":1,"result":{"value":{"amount":"12","decimals":6},"list":[true,null,-1.5e3,"a\u00e9\n"]}})");
    const json* value = doc ? doc->get("result")->get("value") : nullptr;
    check("JSON: a reply is read, and damaged text is refused",
          value && value->get("amount")->text == "12" && value->get("decimals")->text == "6" &&
              doc->get("result")->get("list")->at(3)->text == "a\xc3\xa9\n" && !json_parse("{\"a\":1,}") && !json_parse("{\"a\":01}") &&
              !json_parse("[1] x") && !json_parse("\"\\ud800\"") && json_quote("a\"b\\c\n") == "\"a\\\"b\\\\c\\u000a\"");
    check("endpoints: https only, http to this machine, and only the host is shown",
          url_allowed("https://node.example/v2/KEY") && url_allowed("http://127.0.0.1:8545") && !url_allowed("http://node.example/") &&
              !url_allowed("https://node.example/\"x") && !url_allowed("file:///etc/passwd") && !url_allowed("https://a b") &&
              host_of("https://user:pw@node.example:8443/v2/KEY?x=1") == "node.example:8443");
    check("addresses: each network accepts its own form only",
          valid_address(chain::evm, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48") && !valid_address(chain::evm, "0xa0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48") &&
              valid_address(chain::tron, "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t") && !valid_address(chain::tron, "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u") &&
              valid_address(chain::solana, "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v") && !valid_address(chain::solana, "0xA0b8"));
    return failures;
}

inline void register_network_commands()
{
    auto& t = commands();
    const auto help = std::find_if(t.begin(), t.end(), [](const command& c) { return c.name == "selftest"; });
    if (help != t.end())
        help->run = [](const std::vector<std::string>& args) {
            const int offline = command_selftest(args);
            return command_selftest_network() == 0 && offline == 0 ? 0 : 3;
        };
    t.insert(std::find_if(t.begin(), t.end(), [](const command& c) { return c.name == "selftest"; }), {{"chains", "chains", "the networks, which have an endpoint, and the tokens watched", command_chains},
                    {"balance", "balance ALIAS|ADDRESS [--network NAME]", "native coin and token balances; no password needed", command_balance}});
}

}

#endif
