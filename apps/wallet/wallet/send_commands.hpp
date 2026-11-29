//
//  send_commands.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// `send`: move a native coin or a token. Everything that can be checked is checked before the password is asked
// for, and `--dry-run` stops there: it shows exactly what would be signed and signs nothing.
//
//     wallet send 0.05 ETH BASE main 0xRecipient... --dry-run
//     wallet send 100 USDC ETHEREUM main other-alias
//
// EVM networks (EIP-1559 transactions), TRON (TRX and TRC-20) and Solana (SOL and SPL tokens). On each, the network
// is asked to run the transfer first, so one that would fail is refused before it costs a fee.

#ifndef snicholls_crypto_apps_wallet_send_commands_hpp
#define snicholls_crypto_apps_wallet_send_commands_hpp

#include "chains.hpp"
#include "commands.hpp"
#include "evm.hpp"
#include "network_commands.hpp"
#include "solana_tx.hpp"
#include "tron_tx.hpp"

#include <encode_decode_base_whatever.hpp>

#include <cstdio>
#include <optional>
#include <string>
#include <vector>

namespace snicholls::wallet {

inline std::string gwei(const uint256& wei) { return wei.format_units(9, uint256::fraction_digits::trimmed); }


// ---- what every network's send shares ----------------------------------------------------------------------------

struct send_context {
    const arguments* opt = nullptr;
    const network* net = nullptr;
    const token* tok = nullptr;   // null for the network's own coin
    std::string url, symbol, amount_text, from_alias, from, from_path, to, to_label;
    bool dry_run = false;
    palette colours;
};

inline int send_refuse(const std::string& why)
{
    std::fflush(stdout);   // the plan printed so far comes before the reason it stopped
    std::fprintf(stderr, "wallet: %s\n", why.c_str());
    return 1;
}

inline std::string units_text(const uint256& v, unsigned decimals) { return v.format_units(decimals, uint256::fraction_digits::trimmed); }

inline void send_heading(const send_context& c, const uint256& amount, unsigned decimals)
{
    std::printf("%sSend %s %s on %s%s\n", c.colours.bold(), units_text(amount, decimals).c_str(), c.symbol.c_str(), std::string(c.net->name).c_str(),
                c.colours.off());
    std::printf("  from       %s (%s, %s)\n", c.from.c_str(), c.from_alias.c_str(), c.from_path.c_str());
    std::printf("  to         %s%s\n", c.to.c_str(), c.to_label.c_str());
}

inline int send_dry_run_done(const send_context& c)
{
    std::printf("%sDry run: every check passed. Nothing was signed and nothing was sent.%s\n", c.colours.good(), c.colours.off());
    return 0;
}

// The typed word, unless --yes; false when there is no consent
inline bool send_consent(const send_context& c)
{
    if (c.opt->has("yes"))
        return true;
    if (!input_is_terminal()) {
        (void)send_refuse("not sent: there is nobody to confirm (use --yes in a script, or --dry-run to look first)");
        return false;
    }
    std::string typed;
    (void)read_line(c.net->testnet ? "Type send to sign and broadcast: " : "This spends real funds. Type send to sign and broadcast: ", typed);
    if (typed != "send") {
        (void)send_refuse("not sent");
        return false;
    }
    return true;
}

// ---- TRON --------------------------------------------------------------------------------------------------------

inline std::optional<json> tron_post(const std::string& url, std::string_view path, const std::string& body, std::string& error)
{
    const auto reply = http_request(url + std::string(path), body.empty() ? std::string("{}") : body);
    if (!reply.ok) {
        error = reply.error;
        return std::nullopt;
    }
    auto doc = json_parse(reply.body);
    if (!doc || doc->type != json::kind::object) {
        error = host_of(url) + " answered HTTP " + std::to_string(reply.status) + " with something that is not JSON";
        return std::nullopt;
    }
    if (const json* e = doc->get("Error")) {
        error = host_of(url) + ": " + e->text;
        return std::nullopt;
    }
    return doc;
}

// TRON writes some messages as the hexadecimal of their text
inline std::string tron_message(const json* m)
{
    if (!m || !m->is_string())
        return "no reason given";
    std::string text;
    const std::string& h = m->text;
    bool hex = h.size() % 2 == 0 && !h.empty();
    for (std::size_t i = 0; hex && i < h.size(); i += 2) {
        const auto digit = [](char c) { return (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1; };
        const int hi = digit(h[i]), lo = digit(h[i + 1]);
        if (hi < 0 || lo < 0 || hi * 16 + lo < 0x20 || hi * 16 + lo > 0x7e)
            hex = false;
        else
            text.push_back(static_cast<char>(hi * 16 + lo));
    }
    return hex ? text : h;
}

inline std::optional<std::uint64_t> json_u64(const json* v)
{
    if (!v || !v->is_number() || !is_decimal(v->text) || v->text.size() > 19)
        return std::nullopt;
    return std::stoull(v->text);
}

inline int send_tron(const send_context& c)
{
    namespace a = crypto::address;
    const unsigned trx_decimals = c.net->decimals;
    std::string error;

    // the latest block: what the transaction refers to, and the chain's clock
    const auto block = tron_post(c.url, "/wallet/getnowblock", "", error);
    if (!block)
        return send_refuse(error);
    const json* id = block->get("blockID");
    const json* header = block->get("block_header") ? block->get("block_header")->get("raw_data") : nullptr;
    std::uint64_t number = 0, block_time = 0;
    bool block_read = false;
    if (header) {
        const auto n = json_u64(header->get("number"));
        const auto t = json_u64(header->get("timestamp"));
        if (n && t) {
            number = *n;
            block_time = *t;
            block_read = true;
        }
    }
    if (!id || !id->is_string() || id->text.size() != 64 || !block_read)
        return send_refuse("the node's latest block could not be read");
    const auto parameters = tron_post(c.url, "/wallet/getchainparameters", "", error);
    if (!parameters)
        return send_refuse(error);
    std::uint64_t energy_price = 0, bandwidth_price = 0, new_account_fee = 0;
    if (const json* list = parameters->get("chainParameter"))
        for (const auto& p : list->items) {
            const json* key = p.get("key");
            const auto value = json_u64(p.get("value"));
            if (!key || !value)
                continue;
            if (key->text == "getEnergyFee")
                energy_price = *value;
            else if (key->text == "getTransactionFee")
                bandwidth_price = *value;
            else if (key->text == "getCreateNewAccountFeeInSystemContract" || key->text == "getCreateAccountFee")
                new_account_fee += *value;
        }
    if (energy_price == 0 || bandwidth_price == 0)
        return send_refuse("the node did not give the network's fee parameters");

    const auto balance = tron_native_balance(c.url, c.from);
    if (!balance.value)
        return send_refuse(balance.error);
    const uint256 trx_balance = *uint256::from_decimal(*balance.value);

    tron_transaction tx;
    tx.ref_block_bytes = {static_cast<std::uint8_t>(number >> 8), static_cast<std::uint8_t>(number)};
    for (std::size_t i = 0; i < 8; ++i)
        tx.ref_block_hash[i] = static_cast<std::uint8_t>(std::stoul(id->text.substr(16 + 2 * i, 2), nullptr, 16));
    tx.timestamp = block_time;
    tx.expiration = block_time + 10 * 60 * 1000;   // ten minutes to confirm and type a password
    tx.owner = a::tron_decode(c.from).unwrap();
    const auto recipient = a::tron_decode(c.to).unwrap();
    if (recipient == tx.owner)
        return send_refuse("the recipient is the sending wallet itself");

    unsigned decimals = trx_decimals;
    uint256 amount, token_balance;
    std::uint64_t energy = 0;
    bool recipient_is_new = false;
    if (c.tok) {
        const auto d = tron_token_decimals(c.url, c.tok->address);
        if (!d.value || d.value->size() > 2)
            return send_refuse(d.value ? "the token contract's decimals() is not believable" : d.error);
        decimals = static_cast<unsigned>(std::stoul(*d.value));
        if (c.tok->decimals && *c.tok->decimals != decimals)
            return send_refuse("tokens.env says " + c.symbol + " has " + std::to_string(*c.tok->decimals) + " decimals, the contract says " + std::to_string(decimals));
        const auto parsed = uint256::parse_units(c.amount_text, decimals);
        if (!parsed || parsed->is_zero())
            return send_refuse("'" + c.amount_text + "' is not an amount of " + c.symbol + " (a positive number with at most " + std::to_string(decimals) + " decimal places)");
        amount = *parsed;
        if (c.to == c.tok->address)
            return send_refuse("the recipient is the token's own contract: tokens sent there are lost");
        const auto held = tron_token_balance(c.url, c.tok->address, c.from);
        if (!held.value)
            return send_refuse(held.error);
        token_balance = *uint256::from_decimal(*held.value);
        tx.to = a::tron_decode(c.tok->address).unwrap();
        tx.data = erc20_transfer_data(recipient, amount);
        // the network runs the transfer without recording it: whether it would succeed, and the energy it takes
        const std::string parameter = to_hex(std::span<const std::uint8_t>(tx.data).subspan(4));
        const auto run = tron_post(c.url, "/wallet/triggerconstantcontract",
                                   "{\"owner_address\":" + json_quote(c.from) + ",\"contract_address\":" + json_quote(c.tok->address) +
                                       ",\"function_selector\":\"transfer(address,uint256)\",\"parameter\":\"" + parameter + "\",\"visible\":true}",
                                   error);
        if (!run)
            return send_refuse(error);
        const json* result = run->get("result");
        const json* ok = result ? result->get("result") : nullptr;
        const auto used = json_u64(run->get("energy_used"));
        if (token_balance < amount)
            return send_refuse("not enough " + c.symbol + ": the wallet holds " + units_text(token_balance, decimals));
        // a contract that returns false without reverting has also refused the transfer
        const json* returned = run->get("constant_result") ? run->get("constant_result")->at(0) : nullptr;
        const bool returned_false = returned && returned->is_string() && returned->text.size() == 64 &&
                                    returned->text.find_first_not_of('0') == std::string::npos;
        if (!ok || !ok->truth || (result && result->get("message")) || returned_false)
            return send_refuse("the network says this transfer would fail: " +
                               (returned_false ? std::string("the token's transfer returned false") : tron_message(result ? result->get("message") : nullptr)));
        // nodes before java-tron 4.3 run the call but do not say what energy it took
        if (!used && !c.opt->has("fee-limit"))
            return send_refuse("this node ran the transfer but does not report the energy it takes, so no fee limit can be worked out: "
                               "give one with --fee-limit (in TRX), or use a current node");
        energy = used.value_or(0);
        if (const auto limit = c.opt->value("fee-limit")) {
            const auto sun = uint256::parse_units(*limit, trx_decimals);
            if (!sun || !sun->to_uint64())
                return send_refuse("--fee-limit takes an amount of TRX, such as 30");
            tx.fee_limit = *sun->to_uint64();
        } else {
            tx.fee_limit = energy * energy_price + energy * energy_price / 5;   // a fifth of headroom
        }
    } else {
        const auto parsed = uint256::parse_units(c.amount_text, trx_decimals);
        if (!parsed || parsed->is_zero() || !parsed->to_uint64())
            return send_refuse("'" + c.amount_text + "' is not an amount of TRX (a positive number with at most 6 decimal places)");
        amount = *parsed;
        tx.to = recipient;
        tx.amount = *amount.to_uint64();
        const auto account = tron_post(c.url, "/wallet/getaccount", "{\"address\":" + json_quote(c.to) + ",\"visible\":true}", error);
        if (!account)
            return send_refuse(error);
        recipient_is_new = !account->has_members();   // an address the chain has never seen: the sender pays to create it
    }

    // fees: bandwidth for the transaction's bytes (free up to a daily allowance, otherwise burned), energy for a contract
    const std::uint64_t bytes = tron_raw_data(tx).size() + 65 + 69;   // raw data, the signature, and the envelope around them
    const uint256 bandwidth_burn = uint256(bytes) * uint256(bandwidth_price);
    // without an energy figure from the node, the fee limit is the only bound there is
    const uint256 energy_burn = c.tok && energy == 0 ? uint256(tx.fee_limit) : uint256(energy) * uint256(energy_price);
    const uint256 creation = recipient_is_new ? uint256(new_account_fee) : uint256(0);
    const uint256 worst_fee = bandwidth_burn + energy_burn + creation;

    send_heading(c, amount, decimals);
    if (c.tok)
        std::printf("  token      %s, %u decimals: transfer(address,uint256)\n", c.tok->address.c_str(), decimals);
    std::printf("  block      %llu (the transaction is valid for ten minutes from it)\n", static_cast<unsigned long long>(number));
    if (c.tok)
        std::printf("  energy     %s, at most %s TRX if none is staked; fee limit %s TRX\n",
                    energy == 0 ? "not reported by this node" : std::to_string(energy).c_str(), units_text(energy_burn, trx_decimals).c_str(),
                    units_text(uint256(tx.fee_limit), trx_decimals).c_str());
    if (recipient_is_new)
        std::printf("  %snew account%s the recipient has never been used: creating it costs %s TRX\n", c.colours.warn(), c.colours.off(),
                    units_text(creation, trx_decimals).c_str());
    std::printf("  fee        at most %s TRX (%s of it bandwidth, free while the daily allowance lasts)\n", units_text(worst_fee, trx_decimals).c_str(),
                units_text(bandwidth_burn, trx_decimals).c_str());
    std::printf("  %stransaction id %s%s\n", c.colours.dim(), to_hex(tron_txid(tx)).c_str(), c.colours.off());
    std::printf("  balance    %s TRX", units_text(trx_balance, trx_decimals).c_str());
    if (c.tok)
        std::printf(", %s %s", units_text(token_balance, decimals).c_str(), c.symbol.c_str());
    std::printf("\n");
    const uint256 trx_needed = c.tok ? worst_fee : amount + worst_fee;
    if (trx_balance < trx_needed)
        return send_refuse("not enough TRX for " + std::string(c.tok ? "the fee" : "the amount and the fee") + ": " + units_text(trx_needed, trx_decimals) +
                           " needed (staked energy or bandwidth is not counted; --fee-limit sets the most a token transfer may burn)");
    if (c.dry_run)
        return send_dry_run_done(c);

    if (!send_consent(c))
        return 1;
    const auto wallet = open_wallet(c.from_alias, false);
    if (!wallet)
        return 1;
    const auto master = crypto::hd::extended_private_key::from_seed(wallet->seed.reveal());
    const auto path = crypto::hd::derivation_path::parse(c.from_path);
    if (!master || !path)
        return 3;
    const auto node = master->derive(*path);
    if (!node)
        return 3;
    if (text_of(a::tron_address_of(node->private_key().public_key())) != c.from)
        return send_refuse("the wallet's key does not give the address recorded for it: nothing was signed");
    const auto signed_tx = tron_sign(tx, node->private_key());
    if (!signed_tx)
        return send_refuse("the signature failed its own check: nothing was sent");
    const std::string txid = to_hex(signed_tx->txid);
    auto sent = tron_post(c.url, "/wallet/broadcasthex", "{\"transaction\":\"" + to_hex(signed_tx->raw) + "\"}", error);
    if (!sent) {
        // An older node has no broadcasthex. It takes the same transaction as JSON and serialises it again itself;
        // the id it then computes is the one signed only if its bytes are these bytes, which is what makes this safe
        const std::string owner = to_hex(a::tron_payload(tx.owner)), target = to_hex(a::tron_payload(tx.to));
        const std::string value = c.tok ? "{\"data\":\"" + to_hex(tx.data) + "\",\"owner_address\":\"" + owner + "\",\"contract_address\":\"" + target + "\"}"
                                        : "{\"amount\":" + std::to_string(tx.amount) + ",\"owner_address\":\"" + owner + "\",\"to_address\":\"" + target + "\"}";
        const std::string kind_name = c.tok ? "TriggerSmartContract" : "TransferContract";
        std::string body = "{\"visible\":false,\"txID\":\"" + txid + "\",\"raw_data\":{\"contract\":[{\"parameter\":{\"value\":" + value +
                           ",\"type_url\":\"type.googleapis.com/protocol." + kind_name + "\"},\"type\":\"" + kind_name + "\"}],\"ref_block_bytes\":\"" +
                           to_hex(tx.ref_block_bytes) + "\",\"ref_block_hash\":\"" + to_hex(tx.ref_block_hash) + "\",\"expiration\":" +
                           std::to_string(tx.expiration) + ",\"timestamp\":" + std::to_string(tx.timestamp);
        if (tx.fee_limit != 0)
            body += ",\"fee_limit\":" + std::to_string(tx.fee_limit);
        body += "},\"raw_data_hex\":\"" + to_hex(tron_raw_data(tx)) + "\",\"signature\":[\"" + to_hex(signed_tx->signature) + "\"]}";
        std::string second_error;
        sent = tron_post(c.url, "/wallet/broadcasttransaction", body, second_error);
        if (!sent)
            error += "; and by the older interface: " + second_error;
    }
    if (!sent)
        return send_refuse("the network did not take the transaction: " + error + "\n        its id would have been " + txid);
    const json* accepted = sent->get("result");
    if (!accepted || !accepted->truth)
        return send_refuse("the network refused the transaction: " + tron_message(sent->get("message")) + "\n        nothing was sent; its id would have been " + txid);
    std::printf("%sSent.%s transaction %s\n", c.colours.good(), c.colours.off(), txid.c_str());
    return 0;
}

// ---- Solana ------------------------------------------------------------------------------------------------------

inline std::string base64_of(const std::vector<std::uint8_t>& bytes) { return EncodeBase64Binary(bytes); }

inline std::optional<solana_key> solana_latest_blockhash(const std::string& url, std::string& error)
{
    const auto result = detail::json_rpc(url, "getLatestBlockhash", "[{\"commitment\":\"finalized\"}]", error);
    const json* value = result ? result->get("value") : nullptr;
    const json* hash = value ? value->get("blockhash") : nullptr;
    if (!hash || !hash->is_string()) {
        if (error.empty())
            error = "the node gave no recent blockhash";
        return std::nullopt;
    }
    const auto key = crypto::address::solana_decode(hash->text);
    if (!key) {
        error = "the node's blockhash is not 32 bytes";
        return std::nullopt;
    }
    return *key;
}

inline std::optional<std::uint64_t> solana_rent_minimum(const std::string& url, std::size_t bytes, std::string& error)
{
    const auto result = detail::json_rpc(url, "getMinimumBalanceForRentExemption", "[" + std::to_string(bytes) + "]", error);
    const auto v = result ? json_u64(&*result) : std::nullopt;
    if (!v && error.empty())
        error = "the node gave no rent minimum";
    return v;
}

struct solana_account_info {
    bool exists = false;
    std::string owner;                  // the program that owns it
    std::optional<unsigned> decimals;   // for a mint
};

inline std::optional<solana_account_info> solana_account(const std::string& url, std::string_view address, std::string& error)
{
    const auto result = detail::json_rpc(url, "getAccountInfo", "[" + json_quote(address) + ",{\"encoding\":\"jsonParsed\"}]", error);
    if (!result)
        return std::nullopt;
    solana_account_info info;
    const json* value = result->get("value");
    if (!value || value->type != json::kind::object)
        return info;
    info.exists = true;
    if (const json* owner = value->get("owner"); owner && owner->is_string())
        info.owner = owner->text;
    const json* data = value->get("data");
    const json* parsed = data ? data->get("parsed") : nullptr;
    const json* fields = parsed ? parsed->get("info") : nullptr;
    if (const auto d = fields ? json_u64(fields->get("decimals")) : std::nullopt; d && *d <= 255)
        info.decimals = static_cast<unsigned>(*d);
    return info;
}

inline int send_solana(const send_context& c)
{
    namespace a = crypto::address;
    const unsigned sol_decimals = c.net->decimals;
    std::string error;
    const solana_key from = a::solana_decode(c.from).unwrap(), to = a::solana_decode(c.to).unwrap();
    if (from == to)
        return send_refuse("the recipient is the sending wallet itself");
    // Solana addresses have no checksum. A wallet's address is a point on the curve; text that is not one is a
    // program's account, or a typing mistake that happened to decode
    if (!a::solana_is_on_curve(to))
        return send_refuse("the recipient is not a wallet address (it is not a point on the curve): refusing rather than guessing");

    const auto balance = solana_native_balance(c.url, c.from);
    if (!balance.value)
        return send_refuse(balance.error);
    const std::uint64_t sol_balance = std::stoull(*balance.value);
    const auto rent_wallet = solana_rent_minimum(c.url, 0, error);
    if (!rent_wallet)
        return send_refuse(error);

    std::vector<solana_instruction> instructions;
    unsigned decimals = sol_decimals;
    std::uint64_t amount = 0, lamports_out = 0, token_held = 0, account_rent = 0;
    bool creates_account = false;
    if (c.tok) {
        const solana_key mint = a::solana_decode(c.tok->address).unwrap();
        const auto mint_info = solana_account(c.url, c.tok->address, error);
        if (!mint_info)
            return send_refuse(error);
        const solana_key& program = c.tok->token_2022 ? a::solana_token_2022_program : a::solana_token_program;
        if (!mint_info->exists || !mint_info->decimals)
            return send_refuse(c.symbol + "'s address in tokens.env is not a token mint on this network");
        if (mint_info->owner != text_of(a::solana_encode(program)))
            return send_refuse(c.symbol + "'s mint belongs to another token program than tokens.env says (add or remove \",token2022\")");
        decimals = *mint_info->decimals;
        if (c.tok->decimals && *c.tok->decimals != decimals)
            return send_refuse("tokens.env says " + c.symbol + " has " + std::to_string(*c.tok->decimals) + " decimals, the mint says " + std::to_string(decimals));
        const auto parsed = uint256::parse_units(c.amount_text, decimals);
        if (!parsed || parsed->is_zero() || !parsed->to_uint64())
            return send_refuse("'" + c.amount_text + "' is not an amount of " + c.symbol + " (a positive number with at most " + std::to_string(decimals) + " decimal places)");
        amount = *parsed->to_uint64();
        const auto held = solana_token_balance(c.url, *c.tok, c.from, error);
        if (!held)
            return send_refuse(error);
        token_held = std::stoull(held->units);
        if (token_held < amount)
            return send_refuse("not enough " + c.symbol + ": the wallet holds " + format_units(held->units, decimals));
        const solana_key source = a::associated_token_address(from, mint, program).unwrap();
        const solana_key destination = a::associated_token_address(to, mint, program).unwrap();
        const auto destination_info = solana_account(c.url, text_of(a::solana_encode(destination)), error);
        if (!destination_info)
            return send_refuse(error);
        if (!destination_info->exists) {
            const auto rent = solana_rent_minimum(c.url, 165, error);   // a token account is 165 bytes
            if (!rent)
                return send_refuse(error);
            creates_account = true;
            account_rent = *rent;
            instructions.push_back(create_token_account_idempotent(from, destination, to, mint, program));
        }
        instructions.push_back(token_transfer_checked(source, mint, destination, from, amount, static_cast<std::uint8_t>(decimals), program));
        lamports_out = account_rent;
    } else {
        const auto parsed = uint256::parse_units(c.amount_text, sol_decimals);
        if (!parsed || parsed->is_zero() || !parsed->to_uint64())
            return send_refuse("'" + c.amount_text + "' is not an amount of SOL (a positive number with at most 9 decimal places)");
        amount = *parsed->to_uint64();
        const auto recipient = solana_native_balance(c.url, c.to);
        if (!recipient.value)
            return send_refuse(recipient.error);
        if (*recipient.value == "0" && amount < *rent_wallet)
            return send_refuse("the recipient is a new account and must receive at least " + format_units(std::to_string(*rent_wallet), sol_decimals) +
                               " SOL (the network's minimum for an account to exist)");
        instructions.push_back(system_transfer(from, to, amount));
        lamports_out = amount;
    }

    const auto blockhash = solana_latest_blockhash(c.url, error);
    if (!blockhash)
        return send_refuse(error);
    const auto message = solana_message(from, instructions, *blockhash);
    const auto fee_result = detail::json_rpc(c.url, "getFeeForMessage", "[" + json_quote(base64_of(message)) + "]", error);
    const auto fee = fee_result ? json_u64(fee_result->get("value")) : std::nullopt;
    if (!fee)
        return send_refuse(error.empty() ? "the node gave no fee for this transaction" : error);

    send_heading(c, uint256(amount), decimals);
    if (c.tok)
        std::printf("  token      mint %s, %u decimals%s\n", c.tok->address.c_str(), decimals, c.tok->token_2022 ? ", Token-2022" : "");
    if (creates_account)
        std::printf("  %snew account%s the recipient has no account for this token yet: creating it costs %s SOL\n", c.colours.warn(), c.colours.off(),
                    format_units(std::to_string(account_rent), sol_decimals).c_str());
    std::printf("  fee        %s SOL\n", format_units(std::to_string(*fee), sol_decimals).c_str());
    std::printf("  balance    %s SOL", format_units(std::to_string(sol_balance), sol_decimals).c_str());
    if (c.tok)
        std::printf(", %s %s", format_units(std::to_string(token_held), decimals).c_str(), c.symbol.c_str());
    std::printf("\n");
    if (sol_balance < lamports_out + *fee)
        return send_refuse("not enough SOL: " + format_units(std::to_string(lamports_out + *fee), sol_decimals) + " needed");
    const std::uint64_t left = sol_balance - lamports_out - *fee;
    if (left != 0 && left < *rent_wallet)
        return send_refuse("this would leave " + format_units(std::to_string(left), sol_decimals) + " SOL, below the " +
                           format_units(std::to_string(*rent_wallet), sol_decimals) + " an account must keep: send less, or everything but the fee");

    // the network runs the transaction without recording it
    const auto simulated = detail::json_rpc(c.url, "simulateTransaction",
                                            "[" + json_quote(base64_of(solana_transaction_bytes(message, {}))) +
                                                ",{\"encoding\":\"base64\",\"sigVerify\":false,\"replaceRecentBlockhash\":true}]",
                                            error);
    if (!simulated)
        return send_refuse(error);
    if (const json* value = simulated->get("value"); !value || !value->get("err") || value->get("err")->type != json::kind::null) {
        std::string why = "no reason given";
        if (const json* logs = value ? value->get("logs") : nullptr; logs && !logs->items.empty())
            why = logs->items.back().text;
        return send_refuse("the network says this transfer would fail: " + why);
    }
    if (c.dry_run)
        return send_dry_run_done(c);

    if (!send_consent(c))
        return 1;
    const auto wallet = open_wallet(c.from_alias, false);
    if (!wallet)
        return 1;
    const auto master = crypto::hd::slip10_ed25519_key::from_seed(wallet->seed.reveal());
    const auto path = crypto::hd::derivation_path::parse(c.from_path);
    if (!master || !path)
        return 3;
    const auto node = master->derive(*path);
    if (!node)
        return 3;
    const auto pair = node->key_pair();
    if (pair.public_key().bytes != from)
        return send_refuse("the wallet's key does not give the address recorded for it: nothing was signed");
    // a blockhash lasts about a minute, and a password takes time to type: sign over a fresh one
    const auto fresh = solana_latest_blockhash(c.url, error);
    if (!fresh)
        return send_refuse(error);
    const auto signed_tx = solana_sign(solana_message(from, instructions, *fresh), pair);
    if (!signed_tx)
        return send_refuse("the signature failed its own check: nothing was sent");
    const std::string id = text_of(a::base58_encode<64>(signed_tx->signature).unwrap());
    const auto sent = detail::json_rpc(c.url, "sendTransaction", "[" + json_quote(base64_of(signed_tx->raw)) + ",{\"encoding\":\"base64\"}]", error);
    if (!sent)
        return send_refuse("the network refused the transaction: " + error + "\n        nothing was sent; its id would have been " + id);
    std::printf("%sSent.%s transaction %s\n", c.colours.good(), c.colours.off(), id.c_str());
    return 0;
}

inline int command_send(const std::vector<std::string>& args)
{
    namespace a = crypto::address;
    const auto opt = parse_arguments(args, {"dry-run", "yes", "offline"},
                                     {"rpc-env", "tokens-env", "nonce", "gas", "max-fee-gwei", "priority-gwei", "fee-limit"});
    if (!opt)
        return 2;
    if (opt->positional.size() != 5) {
        std::fprintf(stderr,
                     "usage: wallet send AMOUNT SYMBOL NETWORK FROM-ALIAS TO [--dry-run] [--yes]\n"
                     "       EVM: [--nonce N] [--gas N] [--max-fee-gwei G] [--priority-gwei G] [--offline]\n"
                     "       TRON: [--fee-limit TRX]\n"
                     "TO is an address or a saved wallet. --dry-run checks everything and signs nothing.\n"
                     "--offline asks no network: it signs with the nonce, gas and fees you give and prints the transaction.\n");
        return 2;
    }
    const std::string &amount_text = opt->positional[0], &symbol = opt->positional[1], &network_name = opt->positional[2],
                      &from_alias = opt->positional[3], &to_text = opt->positional[4];
    const palette colours;
    const bool dry_run = opt->has("dry-run"), offline = opt->has("offline");
    const auto refuse = [&](const std::string& why) {
        std::fflush(stdout);   // the plan printed so far comes before the reason it stopped
        std::fprintf(stderr, "wallet: %s\n", why.c_str());
        return 1;
    };

    // ---- what is being sent, and on which network ----
    const network* net = find_network(network_name);
    if (!net)
        return refuse(network_name + " is not a network this wallet knows (see `wallet chains`)");
    if (net->kind == chain::bitcoin)
        return refuse("sending on " + network_name + " is not built");
    if (offline && net->kind != chain::evm)
        return refuse("--offline is for EVM networks only: a TRON or Solana transaction names a block only the network can give");
    std::string rpc_path, tokens_path;
    const settings s = load_settings(*opt, rpc_path, tokens_path);
    const token* tok = nullptr;
    if (symbol != net->symbol) {
        for (const auto& t : s.tokens)
            if (t.net == net && t.symbol == symbol)
                tok = &t;
        if (!tok)
            return refuse(symbol + " is not " + network_name + "'s coin (" + std::string(net->symbol) + ") or a token listed for it in " + tokens_path);
    }
    std::string url;
    if (!offline) {
        const auto e = std::find_if(s.endpoints.begin(), s.endpoints.end(), [&](const endpoint& x) { return x.net == net; });
        if (e == s.endpoints.end())
            return refuse("no endpoint for " + network_name + " in " + rpc_path);
        url = e->url;
    }

    // ---- who pays and who is paid: public addresses only, no password yet ----
    const auto from_record = load_alias(from_alias);
    if (!from_record)
        return 1;
    std::string from, from_path;
    const std::string kind(chain_name(net->kind));
    for (const auto& stored : from_record->addresses)
        if (stored.chain == kind) {
            from = stored.address;
            from_path = stored.path;
        }
    if (from.empty())
        return refuse("'" + from_alias + "' has no " + kind + " address recorded");
    std::string to = to_text, to_label;
    // a typed EVM address must carry its checksum; TRON's has one built in; Solana's has none (see send_solana)
    const bool typed = net->kind == chain::evm ? static_cast<bool>(a::eip55_decode(to)) : valid_address(net->kind, to);
    if (!typed) {
        if (net->kind == chain::evm && to.size() == 42 && to.compare(0, 2, "0x") == 0)
            return refuse("the recipient's address does not have its EIP-55 capitals, so a typing mistake could not be caught: paste the checksummed form");
        if (!valid_alias(to) || !std::filesystem::exists(alias_file(to)))
            return refuse("the recipient is neither a " + kind + " address nor a saved wallet: " + to);
        const auto to_record = load_alias(to);
        if (!to_record)
            return 1;
        to_label = " (" + to + ")";
        to.clear();
        for (const auto& stored : to_record->addresses)
            if (stored.chain == kind)
                to = stored.address;
        if (to.empty())
            return refuse("that saved wallet has no " + kind + " address recorded");
    }
    if (net->kind != chain::evm) {
        send_context context;
        context.opt = &*opt;
        context.net = net;
        context.tok = tok;
        context.url = url;
        context.symbol = symbol;
        context.amount_text = amount_text;
        context.from_alias = from_alias;
        context.from = from;
        context.from_path = from_path;
        context.to = to;
        context.to_label = to_label;
        context.dry_run = dry_run;
        return net->kind == chain::tron ? send_tron(context) : send_solana(context);
    }
    const auto to_account = a::eip55_decode(to).unwrap();
    if (to_account == a::ethereum_account{})
        return refuse("the recipient is the zero address: anything sent there is destroyed");
    if (tok && to == tok->address)
        return refuse("the recipient is the token's own contract: tokens sent there are lost");

    // ---- the chain's facts ----
    unsigned decimals = net->decimals;
    uint256 native_balance, token_balance;
    if (!offline) {
        const auto id = evm_chain_id(url);
        if (!id.value)
            return refuse(id.error);
        if (*id.value != std::to_string(net->chain_id))
            return refuse("the endpoint under RPC_" + network_name + " is chain " + *id.value + ", not " + std::to_string(net->chain_id));
        const auto balance = evm_native_balance(url, from);
        if (!balance.value)
            return refuse(balance.error);
        native_balance = *uint256::from_decimal(*balance.value);
        if (tok) {
            const auto d = evm_token_decimals(url, tok->address);
            if (!d.value || d.value->size() > 2)
                return refuse(d.value ? "the token contract's decimals() is not believable" : d.error);
            decimals = static_cast<unsigned>(std::stoul(*d.value));
            if (tok->decimals && *tok->decimals != decimals)
                return refuse("tokens.env says " + symbol + " has " + std::to_string(*tok->decimals) + " decimals, the contract says " +
                              std::to_string(decimals));
            const auto held = evm_token_balance(url, tok->address, from);
            if (!held.value)
                return refuse(held.error);
            token_balance = *uint256::from_decimal(*held.value);
        }
    } else if (tok) {
        if (!tok->decimals)
            return refuse("--offline cannot ask the contract for " + symbol + "'s decimals: give them in tokens.env (TOKEN_..._" + symbol + "=address,6)");
        decimals = *tok->decimals;
    }
    const auto amount = uint256::parse_units(amount_text, decimals);
    if (!amount || amount->is_zero())
        return refuse("'" + amount_text + "' is not an amount of " + symbol + " (a positive number with at most " + std::to_string(decimals) + " decimal places)");

    // ---- the transaction ----
    evm_transaction tx;
    tx.chain_id = net->chain_id;
    if (tok) {
        tx.to = a::eip55_decode(tok->address, a::eip55_policy::single_case_allowed).unwrap();
        tx.data = erc20_transfer_data(to_account, *amount);
    } else {
        tx.to = to_account;
        tx.value = *amount;
    }
    const auto number_option = [&](std::string_view name) -> std::optional<std::uint64_t> {
        const auto v = opt->value(name);
        if (!v || !is_decimal(*v) || v->size() > 18)
            return std::nullopt;
        return std::stoull(*v);
    };
    const auto gwei_option = [&](std::string_view name) -> std::optional<uint256> {
        const auto v = opt->value(name);
        return v ? uint256::parse_units(*v, 9) : std::nullopt;
    };
    for (const std::string_view name : {"nonce", "gas"})
        if (opt->has(name) && !number_option(name))
            return refuse("--" + std::string(name) + " takes a whole number");
    for (const std::string_view name : {"max-fee-gwei", "priority-gwei"})
        if (opt->has(name) && !gwei_option(name))
            return refuse("--" + std::string(name) + " takes an amount in gwei, such as 1.5");
    if (opt->has("max-fee-gwei") != opt->has("priority-gwei"))
        return refuse("give both --max-fee-gwei and --priority-gwei, or neither");
    if (offline && !(opt->has("nonce") && opt->has("gas") && opt->has("max-fee-gwei")))
        return refuse("--offline needs --nonce, --gas, --max-fee-gwei and --priority-gwei: there is no network to ask");

    if (const auto n = number_option("nonce")) {
        tx.nonce = *n;
    } else {
        const auto n2 = evm_nonce(url, from);
        if (!n2.value)
            return refuse(n2.error);
        tx.nonce = std::stoull(*n2.value);
    }
    if (const auto fee = gwei_option("max-fee-gwei")) {
        tx.max_fee_per_gas = *fee;
        tx.max_priority_fee_per_gas = *gwei_option("priority-gwei");
    } else {
        const auto base = evm_base_fee(url);
        if (!base.value)
            return refuse(base.error);
        const auto tip = evm_priority_fee(url);
        tx.max_priority_fee_per_gas = tip.value ? *uint256::from_decimal(*tip.value) : uint256(1000000000);   // 1 gwei where the node has no opinion
        tx.max_fee_per_gas = *uint256::from_decimal(*base.value) * uint256(2) + tx.max_priority_fee_per_gas;  // room for the base fee to double
    }
    if (tx.max_priority_fee_per_gas > tx.max_fee_per_gas)
        return refuse("the priority fee is above the maximum fee");
    const std::string data_hex = "0x" + to_hex(tx.data);
    if (const auto g = number_option("gas")) {
        tx.gas_limit = *g;
    } else {
        const std::string contract_or_to = tok ? tok->address : to;
        const auto estimate = evm_estimate_gas(url, from, contract_or_to, tx.value.to_hex(), data_hex);
        if (!estimate.value)
            return refuse("the network says this transfer would fail: " + estimate.error);
        const std::uint64_t used = std::stoull(*estimate.value);
        tx.gas_limit = tok || used != 21000 ? used + used / 5 : used;   // a fifth of headroom for a contract call
    }
    if (tx.gas_limit < 21000)
        return refuse("a gas limit below 21000 cannot pay for any transaction");
    const uint256 max_fee_total = tx.max_fee_per_gas * uint256(tx.gas_limit);

    // ---- the plan ----
    std::printf("%sSend %s %s on %s%s (chain %llu)\n", colours.bold(), amount->format_units(decimals, uint256::fraction_digits::trimmed).c_str(),
                symbol.c_str(), network_name.c_str(), colours.off(), static_cast<unsigned long long>(net->chain_id));
    std::printf("  from       %s (%s, %s)\n", from.c_str(), from_alias.c_str(), from_path.c_str());
    std::printf("  to         %s%s\n", to.c_str(), to_label.c_str());
    if (tok)
        std::printf("  token      %s, %u decimals: transfer(address,uint256)\n", tok->address.c_str(), decimals);
    std::printf("  nonce      %llu\n", static_cast<unsigned long long>(tx.nonce));
    std::printf("  gas limit  %llu\n", static_cast<unsigned long long>(tx.gas_limit));
    std::printf("  fee        at most %s %s (max %s gwei a gas, of which %s priority)\n",
                max_fee_total.format_units(net->decimals, uint256::fraction_digits::trimmed).c_str(), std::string(net->symbol).c_str(),
                gwei(tx.max_fee_per_gas).c_str(), gwei(tx.max_priority_fee_per_gas).c_str());
    const auto sign_hash = evm_signing_hash(tx);
    std::printf("  %ssigning hash 0x%s%s\n", colours.dim(), to_hex(sign_hash).c_str(), colours.off());
    if (!offline) {
        const uint256 native_needed = tok ? max_fee_total : *amount + max_fee_total;
        std::printf("  balance    %s %s", native_balance.format_units(net->decimals, uint256::fraction_digits::trimmed).c_str(), std::string(net->symbol).c_str());
        if (tok)
            std::printf(", %s %s", token_balance.format_units(decimals, uint256::fraction_digits::trimmed).c_str(), symbol.c_str());
        std::printf("\n");
        if (tok && token_balance < *amount)
            return refuse("not enough " + symbol + ": the wallet holds " + token_balance.format_units(decimals, uint256::fraction_digits::trimmed));
        if (native_balance < native_needed)
            return refuse("not enough " + std::string(net->symbol) + " for " + (tok ? "the fee" : "the amount and the fee") + ": " +
                          native_needed.format_units(net->decimals, uint256::fraction_digits::trimmed) + " needed");
    }
    if (dry_run) {
        std::printf("%sDry run: every check passed. Nothing was signed and nothing was sent.%s\n", colours.good(), colours.off());
        return 0;
    }

    // ---- consent, then the key ----
    if (!opt->has("yes")) {
        if (!input_is_terminal())
            return refuse("not sent: there is nobody to confirm (use --yes in a script, or --dry-run to look first)");
        std::string typed;
        (void)read_line(net->testnet ? "Type send to sign and broadcast: " : "This spends real funds. Type send to sign and broadcast: ", typed);
        if (typed != "send")
            return refuse("not sent");
    }
    const auto wallet = open_wallet(from_alias, false);
    if (!wallet)
        return 1;
    const auto master = crypto::hd::extended_private_key::from_seed(wallet->seed.reveal());
    const auto path = crypto::hd::derivation_path::parse(from_path);
    if (!master || !path)
        return 3;
    const auto node = master->derive(*path);
    if (!node)
        return 3;
    // The key must be the one whose address was shown above; otherwise the plan described another wallet
    if (text_of(a::ethereum_address_of(node->private_key().public_key())) != from)
        return refuse("the wallet's key does not give the address recorded for it: nothing was signed");
    const auto signed_tx = evm_sign(tx, node->private_key());
    if (!signed_tx)
        return refuse("the signature failed its own check: nothing was sent");
    const std::string raw_hex = "0x" + to_hex(signed_tx->raw), hash_hex = "0x" + to_hex(signed_tx->hash);
    if (offline) {
        std::printf("transaction %s\nraw         %s\n%sSigned, not sent. Broadcast the raw bytes from a machine that is online.%s\n", hash_hex.c_str(), raw_hex.c_str(),
                    colours.dim(), colours.off());
        return 0;
    }
    const auto sent = evm_send_raw(url, raw_hex);
    if (!sent.value)
        return refuse("the network refused the transaction: " + sent.error + "\n        nothing was sent; its hash would have been " + hash_hex);
    if (*sent.value != hash_hex)
        std::printf("%snote: the node reports hash %s, this wallet computed %s%s\n", colours.warn(), sent.value->c_str(), hash_hex.c_str(), colours.off());
    std::printf("%sSent.%s transaction %s\n", colours.good(), colours.off(), hash_hex.c_str());
    return 0;
}

// The transaction builder against values other tools give: the ERC-20 call data foundry's `cast calldata` prints,
// and a signed EIP-1559 transfer whose bytes and hash `cast decode-transaction` reads back
inline int command_selftest_send()
{
    namespace a = crypto::address;
    int failures = 0;
    const auto check = [&](const char* what, bool ok) {
        std::printf("%-58s %s\n", what, ok ? "ok" : "WRONG");
        failures += ok ? 0 : 1;
    };
    const auto dead = a::eip55_decode("0x000000000000000000000000000000000000dEaD").unwrap();
    check("ERC-20 transfer call data",
          to_hex(erc20_transfer_data(dead, uint256(1500000))) ==
              "a9059cbb000000000000000000000000000000000000000000000000000000000000dead000000000000000000000000000000000000000000000000000000000016e360");
    evm_transaction tx;
    tx.chain_id = 1;
    tx.nonce = 7;
    tx.max_priority_fee_per_gas = uint256(1000000000);
    tx.max_fee_per_gas = uint256(20000000000ULL);
    tx.gas_limit = 21000;
    tx.to = dead;
    tx.value = *uint256::parse_units("1", 18);
    const auto seed = crypto::bip39::to_seed(crypto::bip39::parse("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap()).unwrap();
    const auto node = crypto::hd::extended_private_key::from_seed(seed.reveal()).unwrap().derive(crypto::hd::derivation_path::parse("m/44'/60'/0'/0/0").unwrap()).unwrap();
    const auto signed_tx = evm_sign(tx, node.private_key());
    check("EIP-1559 transfer: signing hash, signed bytes and hash",
          to_hex(evm_signing_hash(tx)) == "ce34794f0e659c853461ce22d94e9bd6f93147129bf5b04540959e86196b842b" && signed_tx &&
              to_hex(signed_tx->raw) == "02f8730107843b9aca008504a817c80082520894000000000000000000000000000000000000dead880de0b6b3a764000080c080a096aba4d2"
                                        "468581cd337973d5d63b992bad129e9b71ebaf1d9bddf3c7470b3647a069aef9162340349e02584537aaf554b62ddabdff422cb3b3cb8e04"
                                        "d56acfbd7e" &&
              to_hex(signed_tx->hash) == "3a831e446195f27062b817ace79a7aa504b158a56de96cbe1f90bf24850dcc4d");
    // Solana: a System transfer and a token TransferChecked in one message, as the Solana tools compile and sign it
    {
        const auto pair = crypto::hd::slip10_ed25519_key::from_seed(seed.reveal()).unwrap().derive(crypto::hd::derivation_path::parse("m/44'/501'/0'/0'").unwrap()).unwrap().key_pair();
        const solana_key from = pair.public_key().bytes;
        const solana_key to = a::solana_decode("9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM").unwrap();
        const solana_key mint = a::solana_decode("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v").unwrap();
        const std::vector<solana_instruction> instructions{
            system_transfer(from, to, 1234567),
            token_transfer_checked(a::associated_token_address(from, mint).unwrap(), mint, a::associated_token_address(to, mint).unwrap(), from,
                                   1500000, 6)};
        const auto message = solana_message(from, instructions, a::solana_decode("EETubP5AKHgjPAhzPAFcb8BAY1hMH639CWCFTqi3hq1k").unwrap());
        const auto signed_sol = solana_sign(message, pair);
        check("Solana: SOL and token transfer, message and signature",
              to_hex(message) == "01000307f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f740d2f27c461f29e9feba1ab8acd3"
                                     "9496a9c65b0ae62a713f01f941a993bf55ed7e8c088760bfde1dddcf32c17f209b8242ee52aaf131facd88d0ea2c6d0b06f2"
                                     "d3ea8cf5acaca8cd05207512175c43cef54a5dd99ede20a16b55253738f397dc000000000000000000000000000000000000"
                                     "000000000000000000000000000006ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a9c6fa7af3"
                                     "bedbad3a3d65f36aabc97431b1bbe4c2d2f6e0e47ca60203452f5d61c49ae77603782054f17a9decea43b444eba0edb12c6f"
                                     "1d31c6e0e4a84bf052eb02040200020c0200000087d61200000000000504010603000a0c60e316000000000006" &&
                  signed_sol && to_hex(signed_sol->raw).substr(2, 128) == "c1ce5310204f4522c37df528090078f4e2b945430ab564c6c78d15096d9dd6995e489a7f7470383f4c836ae96706d0eed43d"
                                                              "3500bad714d11e13be7def7bde0e" &&
                  to_hex(signed_sol->raw).substr(130) == to_hex(message) &&
                  text_of(a::base58_encode<64>(signed_sol->signature).unwrap()) == "4sjqKyV7m5jv3qBFwRwUbYmgKoGH5ogjMc23kar2ANkpiyyhmCSCkTqbN7DGGhuRwwesyev9NECxvVch6xD4vxvR");
    }
    // TRON: a TRC-20 transfer, its protobuf bytes, id and signature
    {
        const auto tron_node = crypto::hd::extended_private_key::from_seed(seed.reveal()).unwrap().derive(crypto::hd::derivation_path::parse("m/44'/195'/0'/0/0").unwrap()).unwrap();
        tron_transaction t;
        t.ref_block_bytes = {0xa6, 0xef};
        t.ref_block_hash = {0x83, 0x9d, 0x1a, 0xfc, 0x3a, 0x46, 0x4a, 0x83};
        t.expiration = 1787176398000ULL;
        t.timestamp = 1787176339978ULL;
        t.fee_limit = 15000000;
        t.owner = a::ethereum_account_of(tron_node.private_key().public_key());
        t.to = a::tron_decode("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t").unwrap();
        a::ethereum_account recipient{};
        const std::string_view recipient_hex = "b6e708a39781c96bd399c7657780ff9fe9f052a8";
        for (std::size_t i = 0; i < 20; ++i)
            recipient[i] = static_cast<std::uint8_t>(std::stoul(std::string(recipient_hex.substr(2 * i, 2)), nullptr, 16));
        t.data = erc20_transfer_data(recipient, uint256(1000000));
        const auto signed_tron = tron_sign(t, tron_node.private_key());
        check("TRON: TRC-20 transfer, raw data, id and signature",
              to_hex(tron_raw_data(t)) == "0a02a6ef2208839d1afc3a464a8340b0d98ee081345aae01081f12a9010a31747970652e676f6f676c65617069732e636f6d"
                                       "2f70726f746f636f6c2e54726967676572536d617274436f6e747261637412740a1541c8599111f29c1e1e061265b4af93ea"
                                       "1f274ad78a121541a614f803b6fd780986a42c78ec9c7f77e6ded13c2244a9059cbb000000000000000000000000b6e708a3"
                                       "9781c96bd399c7657780ff9fe9f052a800000000000000000000000000000000000000000000000000000000000f4240708a"
                                       "948be081349001c0c39307" &&
                  to_hex(tron_txid(t)) == "6eaa08c8ed99a6ded1f348cfd1b3df257894c598be695f9c31b55d244ba32596" && signed_tron &&
                  to_hex(signed_tron->signature) == "def60058eff744ed310acb58c4945195573aaa8664cf4882c9b2f4d52a5d76e27e292b848d61c4bdddeab9cf2727ce8581e8"
                                                 "c202644b8169dfb144a244c4267601");
        // a TRX transfer: the bytes a TRON node (java-tron, /wallet/createtransaction) builds for the same fields
        tron_transaction x;
        x.ref_block_bytes = {0x14, 0x33};
        x.ref_block_hash = {0x24, 0x0e, 0x1b, 0xe4, 0x6f, 0x60, 0x71, 0xa7};
        x.expiration = 1795914141000ULL;
        x.timestamp = 1795914083902ULL;
        x.owner = a::tron_decode("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t").unwrap();
        x.to = a::tron_decode("TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH").unwrap();
        x.amount = 1000000;
        check("TRON: TRX transfer, raw data and id as a node builds them",
              to_hex(tron_raw_data(x)) == "0a0214332208240e1be46f6071a740c89acca6a2345a67080112630a2d747970652e676f6f676c65617069732e636f6d2f7072"
                                          "6f746f636f6c2e5472616e73666572436f6e747261637412320a1541a614f803b6fd780986a42c78ec9c7f77e6ded13c1215"
                                          "41c8599111f29c1e1e061265b4af93ea1f274ad78a18c0843d70bedcc8a6a234" &&
                  to_hex(tron_txid(x)) == "d8f8be74988fb32da51ea99b9abcd4247c733edcad1b24de444301b49b61e2e9");
    }
    return failures;
}

inline void register_send_commands()
{
    auto& t = commands();
    if (const auto self = std::find_if(t.begin(), t.end(), [](const command& c) { return c.name == "selftest"; }); self != t.end())
        self->run = [earlier = self->run](const std::vector<std::string>& args) {
            const int before = earlier(args);
            return command_selftest_send() == 0 && before == 0 ? 0 : 3;
        };
    t.insert(std::find_if(t.begin(), t.end(), [](const command& c) { return c.name == "selftest"; }),
             {"send", "send AMOUNT SYMBOL NETWORK ALIAS TO [--dry-run]", "send a coin or a token (EVM, TRON, Solana); --dry-run signs nothing", command_send});
}

}

#endif
