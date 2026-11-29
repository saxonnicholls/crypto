//
//  chains.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// The networks the wallet knows, the two settings files that say where to reach them and which tokens to look at,
// and reading a balance from each kind of network.
//
//   rpc.env      RPC_<NETWORK>=https://...            one endpoint a network (QuickNode, Alchemy, your own node)
//   tokens.env   TOKEN_<NETWORK>_<SYMBOL>=<address>   a token to show; optional ",<decimals>" and ",token2022"
//
// An endpoint's URL holds its API key, so it is never printed: messages name the host only. Every EVM endpoint is
// asked for its chain id before it is trusted, so a URL pasted under the wrong name is caught, not believed.

#ifndef snicholls_crypto_apps_wallet_chains_hpp
#define snicholls_crypto_apps_wallet_chains_hpp

#include "json.hpp"
#include "keys.hpp"
#include "transport.hpp"

#include <snicholls/core/uint256.hpp>

#include <snicholls/crypto/address/ethereum.hpp>
#include <snicholls/crypto/address/solana.hpp>
#include <snicholls/crypto/address/tron.hpp>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace snicholls::wallet {

struct network {
    std::string_view name;      // as in RPC_<NAME>
    chain kind;                 // which address and which protocol
    std::uint64_t chain_id;     // EVM only
    std::string_view symbol;    // the native coin
    unsigned decimals;
    bool testnet;
};

inline constexpr network networks[] = {
    {"ETHEREUM", chain::evm, 1, "ETH", 18, false},
    {"BSC", chain::evm, 56, "BNB", 18, false},
    {"BASE", chain::evm, 8453, "ETH", 18, false},
    {"ARBITRUM", chain::evm, 42161, "ETH", 18, false},
    {"OPTIMISM", chain::evm, 10, "ETH", 18, false},
    {"POLYGON", chain::evm, 137, "POL", 18, false},
    {"SEPOLIA", chain::evm, 11155111, "ETH", 18, true},
    {"BASE_SEPOLIA", chain::evm, 84532, "ETH", 18, true},
    {"BSC_TESTNET", chain::evm, 97, "tBNB", 18, true},
    {"LOCAL", chain::evm, 31337, "ETH", 18, true},   // a development node on this machine (anvil, hardhat)
    {"TRON", chain::tron, 0, "TRX", 6, false},
    {"TRON_NILE", chain::tron, 0, "TRX", 6, true},
    {"TRON_SHASTA", chain::tron, 0, "TRX", 6, true},
    {"SOLANA", chain::solana, 0, "SOL", 9, false},
    {"SOLANA_DEVNET", chain::solana, 0, "SOL", 9, true},
};

inline const network* find_network(std::string_view name) noexcept
{
    for (const auto& n : networks)
        if (n.name == name)
            return &n;
    return nullptr;
}

struct token {
    const network* net = nullptr;
    std::string symbol;
    std::string address;                 // the contract (EVM, TRON) or the mint (Solana), validated
    std::optional<unsigned> decimals;    // asked of the chain when absent
    bool token_2022 = false;             // Solana: the mint belongs to the Token-2022 program
};

struct endpoint {
    const network* net = nullptr;
    std::string url;
};

struct settings {
    std::vector<endpoint> endpoints;
    std::vector<token> tokens;
    std::vector<std::string> problems;   // lines that were refused, each with its reason (never a URL)
};

// ---- amounts ---------------------------------------------------------------------------------------------------

// "0x1bc16d674ec80000" -> "2000000000000000000". Empty for text that is not a hexadecimal number of 256 bits
inline std::string hex_to_decimal(std::string_view hex)
{
    const auto value = uint256::from_hex(hex);
    return value ? value->to_string() : std::string{};
}

inline bool is_decimal(std::string_view s) noexcept
{
    return !s.empty() && std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
}

// A whole number of base units as an amount: ("1500000", 6) -> "1.5"
inline std::string format_units(std::string_view units, unsigned decimals)
{
    const auto value = uint256::from_decimal(units);
    return value ? value->format_units(decimals, uint256::fraction_digits::trimmed) : std::string("?");
}

// ---- the settings files ----------------------------------------------------------------------------------------

namespace detail {

inline std::string trimmed(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
        s.remove_suffix(1);
    if (s.size() >= 2 && ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\'')))
        s = s.substr(1, s.size() - 2);
    return std::string(s);
}

// KEY=VALUE lines; '#' comments; an optional leading "export "
inline std::vector<std::pair<std::string, std::string>> env_lines(const std::string& path)
{
    std::vector<std::pair<std::string, std::string>> out;
    std::ifstream in(path);
    for (std::string line; std::getline(in, line);) {
        std::string_view v = line;
        while (!v.empty() && (v.front() == ' ' || v.front() == '\t'))
            v.remove_prefix(1);
        if (v.substr(0, 7) == "export ")
            v.remove_prefix(7);
        const auto eq = v.find('=');
        if (v.empty() || v.front() == '#' || eq == std::string_view::npos)
            continue;
        out.emplace_back(trimmed(v.substr(0, eq)), trimmed(v.substr(eq + 1)));
    }
    return out;
}

// The network whose name is the longest prefix of `rest` followed by '_' (BASE_SEPOLIA before BASE)
inline const network* network_prefix(std::string_view rest, std::string_view& remainder) noexcept
{
    const network* best = nullptr;
    for (const auto& n : networks)
        if (rest.size() > n.name.size() && rest.substr(0, n.name.size()) == n.name && rest[n.name.size()] == '_' &&
            (!best || n.name.size() > best->name.size()))
            best = &n;
    if (best)
        remainder = rest.substr(best->name.size() + 1);
    return best;
}

}

// Whether `address` is a well-formed address of this kind of network (EVM: EIP-55 exactly, or all one case)
inline bool valid_address(chain kind, std::string_view address) noexcept
{
    namespace a = crypto::address;
    switch (kind) {
    case chain::evm: return static_cast<bool>(a::eip55_decode(address, a::eip55_policy::single_case_allowed));
    case chain::tron: return static_cast<bool>(a::tron_decode(address));
    case chain::solana: return static_cast<bool>(a::solana_decode(address));
    case chain::bitcoin: return false;
    }
    return false;
}

inline void load_endpoints(const std::string& path, settings& s)
{
    for (const auto& [key, value] : detail::env_lines(path)) {
        if (key.substr(0, 4) != "RPC_")
            continue;
        const network* n = find_network(std::string_view(key).substr(4));
        if (!n)
            s.problems.push_back(key + ": not a network this wallet knows");
        else if (!url_allowed(value))
            s.problems.push_back(key + ": the endpoint must be an https:// URL");
        else
            s.endpoints.push_back({n, value});
    }
}

inline void load_tokens(const std::string& path, settings& s)
{
    for (const auto& [key, value] : detail::env_lines(path)) {
        if (key.substr(0, 6) != "TOKEN_")
            continue;
        std::string_view symbol;
        const network* n = detail::network_prefix(std::string_view(key).substr(6), symbol);
        if (!n || symbol.empty()) {
            s.problems.push_back(key + ": write TOKEN_<NETWORK>_<SYMBOL>, with a network this wallet knows");
            continue;
        }
        token t;
        t.net = n;
        t.symbol = std::string(symbol);
        std::vector<std::string_view> parts;
        for (std::string_view rest = value;;) {
            const auto comma = rest.find(',');
            parts.push_back(rest.substr(0, comma));
            if (comma == std::string_view::npos)
                break;
            rest.remove_prefix(comma + 1);
        }
        t.address = std::string(parts[0]);
        bool bad = !valid_address(n->kind, t.address);
        for (std::size_t i = 1; i < parts.size(); ++i) {
            if (parts[i] == "token2022" && n->kind == chain::solana)
                t.token_2022 = true;
            else if (is_decimal(parts[i]) && parts[i].size() <= 2)
                t.decimals = static_cast<unsigned>(std::stoul(std::string(parts[i])));
            else
                bad = true;
        }
        if (bad)
            s.problems.push_back(key + ": not a valid " + std::string(n->name) + " token address (an EVM address must have its EIP-55 case)");
        else
            s.tokens.push_back(std::move(t));
    }
}

// ---- reading a chain -------------------------------------------------------------------------------------------

// A value read from a chain, or why not
struct chain_answer {
    std::optional<std::string> value;
    std::string error;
};

namespace detail {

inline chain_answer failed(std::string why) { return {std::nullopt, std::move(why)}; }

// One JSON-RPC 2.0 call; the reply's `result`
inline std::optional<json> json_rpc(const std::string& url, std::string_view method, const std::string& params, std::string& error)
{
    const std::string body = R"({"jsonrpc":"2.0","id":1,"method":")" + std::string(method) + R"(","params":)" + params + "}";
    const auto reply = http_request(url, body);
    if (!reply.ok) {
        error = reply.error;
        return std::nullopt;
    }
    const auto doc = json_parse(reply.body);
    if (!doc || doc->type != json::kind::object) {
        error = host_of(url) + " answered HTTP " + std::to_string(reply.status) + " with something that is not JSON-RPC";
        return std::nullopt;
    }
    if (const json* e = doc->get("error"); e && e->type != json::kind::null) {
        const json* message = e->get("message");
        error = host_of(url) + ": " + (message && message->is_string() ? message->text : std::string("an error"));
        return std::nullopt;
    }
    const json* result = doc->get("result");
    if (!result) {
        error = host_of(url) + " gave no result";
        return std::nullopt;
    }
    return *result;
}

inline chain_answer hex_quantity(const std::optional<json>& result, const std::string& error)
{
    if (!result)
        return failed(error);
    if (!result->is_string() || result->text.size() < 3 || result->text.substr(0, 2) != "0x")
        return failed("the node's answer is not a number");
    const std::string decimal = hex_to_decimal(result->text);
    return decimal.empty() ? failed("the node's answer is not a number") : chain_answer{decimal, {}};
}

// 32 bytes of hex: an EVM account as an ABI `address` argument
inline std::string abi_address(const crypto::address::ethereum_account& account) { return std::string(24, '0') + to_hex(account); }

}

// EVM: the chain id the endpoint reports
inline chain_answer evm_chain_id(const std::string& url)
{
    std::string error;
    return detail::hex_quantity(detail::json_rpc(url, "eth_chainId", "[]", error), error);
}

inline chain_answer evm_native_balance(const std::string& url, std::string_view address)
{
    std::string error;
    return detail::hex_quantity(detail::json_rpc(url, "eth_getBalance", "[" + json_quote(address) + ",\"latest\"]", error), error);
}

// A read-only contract call; the returned word as a decimal number
inline chain_answer evm_call_uint(const std::string& url, std::string_view contract, const std::string& data)
{
    std::string error;
    const auto result = detail::json_rpc(url, "eth_call", "[{\"to\":" + json_quote(contract) + ",\"data\":\"0x" + data + "\"},\"latest\"]", error);
    if (result && result->is_string() && result->text == "0x")
        return detail::failed("no contract answers at that address on this network");
    if (result && result->is_string() && result->text.size() != 66)
        return detail::failed("the contract's answer is not one 32-byte word");
    return detail::hex_quantity(result, error);
}

inline chain_answer evm_token_balance(const std::string& url, std::string_view contract, std::string_view holder)
{
    const auto account = crypto::address::eip55_decode(holder, crypto::address::eip55_policy::single_case_allowed);
    if (!account)
        return detail::failed("not an EVM address");
    return evm_call_uint(url, contract, "70a08231" + detail::abi_address(*account));   // balanceOf(address)
}

inline chain_answer evm_token_decimals(const std::string& url, std::string_view contract)
{
    return evm_call_uint(url, contract, "313ce567");   // decimals()
}

// What a send needs to know first. `pending` counts transactions already waiting, so two sends in a row do not
// take the same nonce
inline chain_answer evm_nonce(const std::string& url, std::string_view address)
{
    std::string error;
    return detail::hex_quantity(detail::json_rpc(url, "eth_getTransactionCount", "[" + json_quote(address) + ",\"pending\"]", error), error);
}

// The base fee of the latest block, in wei
inline chain_answer evm_base_fee(const std::string& url)
{
    std::string error;
    const auto block = detail::json_rpc(url, "eth_getBlockByNumber", "[\"latest\",false]", error);
    if (!block)
        return detail::failed(error);
    const json* fee = block->get("baseFeePerGas");
    if (!fee)
        return detail::failed("the network's latest block has no base fee (it does not take EIP-1559 transactions)");
    return detail::hex_quantity(*fee, error);
}

inline chain_answer evm_priority_fee(const std::string& url)
{
    std::string error;
    return detail::hex_quantity(detail::json_rpc(url, "eth_maxPriorityFeePerGas", "[]", error), error);
}

// The gas a call would use. The node runs it to find out, so an answer also says the call would not fail
inline chain_answer evm_estimate_gas(const std::string& url, std::string_view from, std::string_view to, std::string_view value_hex,
                                     std::string_view data_hex)
{
    std::string error;
    const std::string call = "[{\"from\":" + json_quote(from) + ",\"to\":" + json_quote(to) + ",\"value\":" + json_quote(value_hex) +
                             ",\"data\":" + json_quote(data_hex) + "}]";
    return detail::hex_quantity(detail::json_rpc(url, "eth_estimateGas", call, error), error);
}

// Broadcasts; the node's transaction hash, as it wrote it
inline chain_answer evm_send_raw(const std::string& url, std::string_view raw_hex)
{
    std::string error;
    const auto result = detail::json_rpc(url, "eth_sendRawTransaction", "[" + json_quote(raw_hex) + "]", error);
    if (!result)
        return detail::failed(error);
    return result->is_string() ? chain_answer{result->text, {}} : detail::failed("the node's answer is not a transaction hash");
}

// TRON's HTTP interface (a full node's /wallet/..., as TronGrid and QuickNode serve it)
inline chain_answer tron_native_balance(const std::string& url, std::string_view address)
{
    const auto reply = http_request(url + "/wallet/getaccount", "{\"address\":" + json_quote(address) + ",\"visible\":true}");
    if (!reply.ok)
        return detail::failed(reply.error);
    const auto doc = json_parse(reply.body);
    if (!doc || doc->type != json::kind::object)
        return detail::failed(host_of(url) + " answered HTTP " + std::to_string(reply.status) + " with something that is not JSON");
    if (const json* e = doc->get("Error"))
        return detail::failed(host_of(url) + ": " + e->text);
    const json* balance = doc->get("balance");   // absent for an account with no TRX, and for one never activated
    if (!balance)
        return {std::string("0"), {}};
    return balance->is_number() && is_decimal(balance->text) ? chain_answer{balance->text, {}} : detail::failed("the node's balance is not a number");
}

inline chain_answer tron_call_uint(const std::string& url, std::string_view contract, std::string_view owner, std::string_view selector,
                                   const std::string& parameter)
{
    const std::string body = "{\"owner_address\":" + json_quote(owner) + ",\"contract_address\":" + json_quote(contract) +
                             ",\"function_selector\":" + json_quote(selector) + ",\"parameter\":\"" + parameter + "\",\"visible\":true}";
    const auto reply = http_request(url + "/wallet/triggerconstantcontract", body);
    if (!reply.ok)
        return detail::failed(reply.error);
    const auto doc = json_parse(reply.body);
    const json* results = doc ? doc->get("constant_result") : nullptr;
    const json* first = results ? results->at(0) : nullptr;
    if (!first || !first->is_string() || first->text.size() < 64)
        return detail::failed("no contract answers at that address on this network");
    const std::string decimal = hex_to_decimal(first->text.substr(0, 64));
    return decimal.empty() ? detail::failed("the contract's answer is not a number") : chain_answer{decimal, {}};
}

inline chain_answer tron_token_balance(const std::string& url, std::string_view contract, std::string_view holder)
{
    const auto account = crypto::address::tron_decode(holder);
    if (!account)
        return detail::failed("not a TRON address");
    return tron_call_uint(url, contract, holder, "balanceOf(address)", detail::abi_address(*account));
}

inline chain_answer tron_token_decimals(const std::string& url, std::string_view contract)
{
    return tron_call_uint(url, contract, contract, "decimals()", "");
}

inline chain_answer solana_native_balance(const std::string& url, std::string_view address)
{
    std::string error;
    const auto result = detail::json_rpc(url, "getBalance", "[" + json_quote(address) + "]", error);
    if (!result)
        return detail::failed(error);
    const json* value = result->get("value");
    return value && value->is_number() && is_decimal(value->text) ? chain_answer{value->text, {}} : detail::failed("the node's balance is not a number");
}

struct solana_token_amount {
    std::string units;
    unsigned decimals = 0;
    bool account_exists = true;
};

// The wallet's associated token account for the mint; a wallet that never held the token has none, which is zero
inline std::optional<solana_token_amount> solana_token_balance(const std::string& url, const token& t, std::string_view holder, std::string& error)
{
    namespace a = crypto::address;
    const auto wallet = a::solana_decode(holder);
    const auto mint = a::solana_decode(t.address);
    if (!wallet || !mint) {
        error = "not a Solana address";
        return std::nullopt;
    }
    const auto account = a::associated_token_address(*wallet, *mint, t.token_2022 ? a::solana_token_2022_program : a::solana_token_program);
    if (!account) {
        error = "could not derive the token account";
        return std::nullopt;
    }
    const std::string account_text = text_of(a::solana_encode(*account));
    const auto result = detail::json_rpc(url, "getTokenAccountBalance", "[" + json_quote(account_text) + "]", error);
    if (!result) {
        if (error.find("could not find account") != std::string::npos || error.find("Invalid param") != std::string::npos) {
            error.clear();
            return solana_token_amount{"0", t.decimals.value_or(0), false};
        }
        return std::nullopt;
    }
    const json* value = result->get("value");
    const json* amount = value ? value->get("amount") : nullptr;
    const json* decimals = value ? value->get("decimals") : nullptr;
    if (!amount || !amount->is_string() || !is_decimal(amount->text) || !decimals || !decimals->is_number() || !is_decimal(decimals->text) ||
        decimals->text.size() > 2) {
        error = "the node's token balance is not a number";
        return std::nullopt;
    }
    return solana_token_amount{amount->text, static_cast<unsigned>(std::stoul(decimals->text)), true};
}

}

#endif
