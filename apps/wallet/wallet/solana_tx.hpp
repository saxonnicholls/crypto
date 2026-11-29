//
//  solana_tx.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// A Solana transaction: instructions compiled into a legacy message, and the message signed. No operating system
// and no network here.
//
//     message = header (signers, read-only signers, read-only others)
//               the account keys, the fee payer first, then by kind: writable signers, read-only signers,
//                 writable others, read-only others, each kind in order of its key bytes (as Solana's SDK orders them)
//               the recent blockhash
//               the instructions: program index, account indexes, data
//     transaction = the signatures (one, here), then the message
//
// Lengths are "compact-u16": seven bits a byte, low bits first. The signature is Ed25519 over the message bytes,
// and it is also the transaction's id.
//
// Three instructions are all a wallet needs: the System program's transfer of SOL, the Token program's
// TransferChecked (which names the mint and its decimals, so a wrong token or a wrong scale is refused by the
// chain), and the Associated Token Account program's idempotent create, for a recipient who has never held the token.

#ifndef snicholls_crypto_apps_wallet_solana_tx_hpp
#define snicholls_crypto_apps_wallet_solana_tx_hpp

#include <snicholls/crypto/address/solana.hpp>
#include <snicholls/crypto/curve25519/ed25519.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace snicholls::wallet {

using crypto::address::solana_key;

struct solana_account {
    solana_key key{};
    bool signer = false;
    bool writable = false;
};

struct solana_instruction {
    solana_key program{};
    std::vector<solana_account> accounts;
    std::vector<std::uint8_t> data;
};

namespace detail {

inline void compact_u16(std::vector<std::uint8_t>& out, std::size_t value)
{
    do {
        std::uint8_t byte = static_cast<std::uint8_t>(value & 0x7f);
        value >>= 7;
        if (value != 0)
            byte |= 0x80;
        out.push_back(byte);
    } while (value != 0);
}

inline void little_endian(std::vector<std::uint8_t>& out, std::uint64_t value, int bytes)
{
    for (int i = 0; i < bytes; ++i)
        out.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
}

}

inline solana_instruction system_transfer(const solana_key& from, const solana_key& to, std::uint64_t lamports)
{
    solana_instruction ix{crypto::address::solana_system_program, {{from, true, true}, {to, false, true}}, {}};
    detail::little_endian(ix.data, 2, 4);   // SystemInstruction::Transfer
    detail::little_endian(ix.data, lamports, 8);
    return ix;
}

inline solana_instruction token_transfer_checked(const solana_key& source, const solana_key& mint, const solana_key& destination,
                                                 const solana_key& owner, std::uint64_t amount, std::uint8_t decimals,
                                                 const solana_key& token_program = crypto::address::solana_token_program)
{
    solana_instruction ix{token_program, {{source, false, true}, {mint, false, false}, {destination, false, true}, {owner, true, false}}, {12}};
    detail::little_endian(ix.data, amount, 8);
    ix.data.push_back(decimals);
    return ix;
}

// Creates `owner`'s token account for `mint` if it does not exist; does nothing if it does
inline solana_instruction create_token_account_idempotent(const solana_key& payer, const solana_key& token_account, const solana_key& owner,
                                                          const solana_key& mint,
                                                          const solana_key& token_program = crypto::address::solana_token_program)
{
    return {crypto::address::solana_associated_token_program,
            {{payer, true, true}, {token_account, false, true}, {owner, false, false}, {mint, false, false},
             {crypto::address::solana_system_program, false, false}, {token_program, false, false}},
            {1}};
}

// The legacy message of these instructions, paid for by `payer`
inline std::vector<std::uint8_t> solana_message(const solana_key& payer, std::span<const solana_instruction> instructions, const solana_key& blockhash)
{
    std::vector<solana_account> keys{{payer, true, true}};
    const auto merge = [&](const solana_account& a) {
        for (auto& k : keys)
            if (k.key == a.key) {
                k.signer = k.signer || a.signer;
                k.writable = k.writable || a.writable;
                return;
            }
        keys.push_back(a);
    };
    for (const auto& ix : instructions) {
        for (const auto& a : ix.accounts)
            merge(a);
        merge({ix.program, false, false});
    }
    const auto kind = [](const solana_account& a) { return (a.signer ? 0 : 2) + (a.writable ? 0 : 1); };
    std::sort(keys.begin() + 1, keys.end(), [&](const solana_account& x, const solana_account& y) {
        return kind(x) != kind(y) ? kind(x) < kind(y) : x.key < y.key;
    });
    const auto index_of = [&](const solana_key& key) {
        return static_cast<std::uint8_t>(std::find_if(keys.begin(), keys.end(), [&](const solana_account& a) { return a.key == key; }) - keys.begin());
    };
    std::vector<std::uint8_t> out;
    out.push_back(static_cast<std::uint8_t>(std::count_if(keys.begin(), keys.end(), [](const solana_account& a) { return a.signer; })));
    out.push_back(static_cast<std::uint8_t>(std::count_if(keys.begin(), keys.end(), [](const solana_account& a) { return a.signer && !a.writable; })));
    out.push_back(static_cast<std::uint8_t>(std::count_if(keys.begin(), keys.end(), [](const solana_account& a) { return !a.signer && !a.writable; })));
    detail::compact_u16(out, keys.size());
    for (const auto& k : keys)
        out.insert(out.end(), k.key.begin(), k.key.end());
    out.insert(out.end(), blockhash.begin(), blockhash.end());
    detail::compact_u16(out, instructions.size());
    for (const auto& ix : instructions) {
        out.push_back(index_of(ix.program));
        detail::compact_u16(out, ix.accounts.size());
        for (const auto& a : ix.accounts)
            out.push_back(index_of(a.key));
        detail::compact_u16(out, ix.data.size());
        out.insert(out.end(), ix.data.begin(), ix.data.end());
    }
    return out;
}

struct solana_signed_transaction {
    std::vector<std::uint8_t> raw;                 // one signature, then the message
    std::array<std::uint8_t, 64> signature{};      // also the transaction's id (in base58)
};

// A message with one signer as a transaction; `signature` all zero gives the unsigned form a node can simulate
inline std::vector<std::uint8_t> solana_transaction_bytes(std::span<const std::uint8_t> message, const std::array<std::uint8_t, 64>& signature)
{
    std::vector<std::uint8_t> raw{1};
    raw.insert(raw.end(), signature.begin(), signature.end());
    raw.insert(raw.end(), message.begin(), message.end());
    return raw;
}

// Signs and checks the signature verifies before handing it back
inline std::optional<solana_signed_transaction> solana_sign(std::span<const std::uint8_t> message, const crypto::ed25519::key_pair& pair)
{
    const auto signature = pair.sign(message);
    if (!crypto::ed25519::verify(pair.public_key(), message, signature))
        return std::nullopt;
    return solana_signed_transaction{solana_transaction_bytes(message, signature.bytes), signature.bytes};
}

}

#endif
