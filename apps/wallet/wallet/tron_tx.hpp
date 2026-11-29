//
//  tron_tx.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// A TRON transaction: the protobuf bytes of its raw data, their SHA-256 (the transaction's id, and what is signed),
// and the signed form a node accepts. No operating system and no network here.
//
// TRON's transaction is a protocol-buffers message. Two contracts are all a wallet needs:
//
//     TransferContract        (type 1)   owner, to, amount in sun            moves TRX
//     TriggerSmartContract    (type 31)  owner, contract, call data          calls a TRC-20's transfer(address,uint256)
//
//     raw_data  = ref_block_bytes (1), ref_block_hash (4), expiration (8), contract (11), timestamp (14), fee_limit (18)
//     txid      = sha256(raw_data)
//     signature = secp256k1 ECDSA over txid: r, s and the recovery id, 65 bytes
//     signed    = raw_data (1), signature (2)
//
// The reference block ties the transaction to one chain and a recent block: bytes 6 and 7 of the block's number and
// bytes 8 to 15 of its id. Addresses are 21 bytes, 0x41 and the account. Fields that are zero are left out, as
// protocol buffers 3 does, so the bytes are the ones every TRON library writes.

#ifndef snicholls_crypto_apps_wallet_tron_tx_hpp
#define snicholls_crypto_apps_wallet_tron_tx_hpp

#include <snicholls/crypto/address/tron.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/secp256k1/ecdsa.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace snicholls::wallet {

struct tron_transaction {
    std::array<std::uint8_t, 2> ref_block_bytes{};
    std::array<std::uint8_t, 8> ref_block_hash{};
    std::uint64_t expiration = 0;   // milliseconds since 1970
    std::uint64_t timestamp = 0;    // milliseconds since 1970
    std::uint64_t fee_limit = 0;    // sun; the most a contract call may burn. 0 for a TRX transfer
    crypto::address::ethereum_account owner{};
    crypto::address::ethereum_account to{};   // the recipient (TRX), or the contract (TRC-20)
    std::uint64_t amount = 0;                 // sun, for a TRX transfer
    std::vector<std::uint8_t> data;           // the call data, for a contract call; empty for a TRX transfer
};

namespace detail {

inline void pb_varint(std::vector<std::uint8_t>& out, std::uint64_t v)
{
    while (v >= 0x80) {
        out.push_back(static_cast<std::uint8_t>(v | 0x80));
        v >>= 7;
    }
    out.push_back(static_cast<std::uint8_t>(v));
}

inline void pb_uint(std::vector<std::uint8_t>& out, unsigned field, std::uint64_t v)
{
    if (v == 0)
        return;   // proto3: a zero is not written
    pb_varint(out, (field << 3) | 0);
    pb_varint(out, v);
}

inline void pb_bytes(std::vector<std::uint8_t>& out, unsigned field, std::span<const std::uint8_t> bytes)
{
    pb_varint(out, (field << 3) | 2);
    pb_varint(out, bytes.size());
    out.insert(out.end(), bytes.begin(), bytes.end());
}

inline void pb_text(std::vector<std::uint8_t>& out, unsigned field, std::string_view text)
{
    pb_bytes(out, field, {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
}

}

inline std::vector<std::uint8_t> tron_raw_data(const tron_transaction& tx)
{
    const bool call = !tx.data.empty();
    std::vector<std::uint8_t> value;
    detail::pb_bytes(value, 1, crypto::address::tron_payload(tx.owner));
    detail::pb_bytes(value, 2, crypto::address::tron_payload(tx.to));
    if (call)
        detail::pb_bytes(value, 4, tx.data);
    else
        detail::pb_uint(value, 3, tx.amount);
    std::vector<std::uint8_t> any;
    detail::pb_text(any, 1, call ? "type.googleapis.com/protocol.TriggerSmartContract" : "type.googleapis.com/protocol.TransferContract");
    detail::pb_bytes(any, 2, value);
    std::vector<std::uint8_t> contract;
    detail::pb_uint(contract, 1, call ? 31 : 1);
    detail::pb_bytes(contract, 2, any);
    std::vector<std::uint8_t> raw;
    detail::pb_bytes(raw, 1, tx.ref_block_bytes);
    detail::pb_bytes(raw, 4, tx.ref_block_hash);
    detail::pb_uint(raw, 8, tx.expiration);
    detail::pb_bytes(raw, 11, contract);
    detail::pb_uint(raw, 14, tx.timestamp);
    detail::pb_uint(raw, 18, tx.fee_limit);
    return raw;
}

inline std::array<std::uint8_t, 32> tron_txid(const tron_transaction& tx) { return crypto::detail::sha256::hash(tron_raw_data(tx)); }

struct tron_signed_transaction {
    std::vector<std::uint8_t> raw;              // the Transaction message: raw_data and the signature
    std::array<std::uint8_t, 32> txid{};
    std::array<std::uint8_t, 65> signature{};   // r, s, recovery id
};

// Signs, then checks the signature recovers to the owner's own account before handing anything back
inline std::optional<tron_signed_transaction> tron_sign(const tron_transaction& tx, const crypto::secp256k1::private_key& key)
{
    namespace k1 = crypto::secp256k1;
    const auto raw_data = tron_raw_data(tx);
    tron_signed_transaction out;
    out.txid = crypto::detail::sha256::hash(raw_data);
    const k1::recoverable_signature signature = k1::sign(key, out.txid);
    if (signature.recovery_id > 1)
        return std::nullopt;
    const auto recovered = k1::recover_ethereum(out.txid, signature.ethereum(), k1::high_s::reject);
    if (!recovered || crypto::address::ethereum_account_of(*recovered) != tx.owner)
        return std::nullopt;
    const auto rs = signature.sig.compact();
    for (std::size_t i = 0; i < 64; ++i)
        out.signature[i] = rs[i];
    out.signature[64] = signature.recovery_id;
    detail::pb_bytes(out.raw, 1, raw_data);
    detail::pb_bytes(out.raw, 2, out.signature);
    return out;
}

}

#endif
