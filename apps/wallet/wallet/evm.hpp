//
//  evm.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// An EVM transaction: its fields, the bytes that are signed, and the signed bytes a node accepts. No operating
// system and no network here, so an app builds and signs the same way.
//
// The form is EIP-1559 (type 2), which every network this wallet knows accepts:
//
//     payload = rlp([chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas, gas_limit, to, value, data, []])
//     hash    = keccak256(0x02 || payload)                          what is signed
//     raw     = 0x02 || rlp([... the nine fields ..., y_parity, r, s])   what is broadcast
//     id      = keccak256(raw)                                      the transaction's hash
//
// The chain id is inside what is signed (EIP-155's protection, built into type 2): a transaction for one network
// is not valid on another. RLP is base-encode-decode's; Keccak-256 is core's; the signature is this library's
// secp256k1 ECDSA, RFC 6979 nonces and low-S.

#ifndef snicholls_crypto_apps_wallet_evm_hpp
#define snicholls_crypto_apps_wallet_evm_hpp

#include <snicholls/core/uint256.hpp>
#include <snicholls/crypto/address/ethereum.hpp>
#include <snicholls/crypto/detail/hashes.hpp>
#include <snicholls/crypto/secp256k1/ecdsa.hpp>
#include <snicholls/crypto/secp256k1/keys.hpp>

#include <encode_decode_rlp.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace snicholls::wallet {

struct evm_transaction {
    std::uint64_t chain_id = 0;
    std::uint64_t nonce = 0;
    uint256 max_priority_fee_per_gas;   // wei
    uint256 max_fee_per_gas;            // wei
    std::uint64_t gas_limit = 0;
    crypto::address::ethereum_account to{};
    uint256 value;                      // wei
    std::vector<std::uint8_t> data;
};

struct evm_signed_transaction {
    std::vector<std::uint8_t> raw;        // 0x02 and the signed list: what eth_sendRawTransaction takes
    std::array<std::uint8_t, 32> hash{};  // the transaction's hash
};

// A 256-bit value as 32 big-endian bytes
inline std::array<std::uint8_t, 32> big_endian(const uint256& v) noexcept
{
    std::array<std::uint8_t, 32> out{};
    for (std::size_t i = 0; i < 32; ++i)
        out[31 - i] = static_cast<std::uint8_t>(v.limb(i / 8) >> (8 * (i % 8)));
    return out;
}

namespace detail {

inline std::vector<Binary> evm_fields(const evm_transaction& tx)
{
    return {RlpEncodeUint(tx.chain_id),
            RlpEncodeUint(tx.nonce),
            RlpEncodeBigUint(big_endian(tx.max_priority_fee_per_gas)),
            RlpEncodeBigUint(big_endian(tx.max_fee_per_gas)),
            RlpEncodeUint(tx.gas_limit),
            RlpEncodeString(std::span<const std::uint8_t>(tx.to)),
            RlpEncodeBigUint(big_endian(tx.value)),
            RlpEncodeString(std::span<const std::uint8_t>(tx.data)),
            RlpEncodeList({})};   // no access list
}

inline std::vector<std::uint8_t> evm_typed(const std::vector<Binary>& fields)
{
    std::vector<std::uint8_t> out{0x02};
    const Binary list = RlpEncodeList(std::span<const Binary>(fields));
    out.insert(out.end(), list.begin(), list.end());
    return out;
}

}

// keccak256(0x02 || rlp(the nine fields)): what the key signs
inline std::array<std::uint8_t, 32> evm_signing_hash(const evm_transaction& tx)
{
    return crypto::detail::keccak256::hash(detail::evm_typed(detail::evm_fields(tx)));
}

// Signs, then checks its own work before handing anything back: the signature must recover to the key's own
// account. Nothing for the one-in-2^128 signature that has no Ethereum form, or a failed check.
inline std::optional<evm_signed_transaction> evm_sign(const evm_transaction& tx, const crypto::secp256k1::private_key& key)
{
    namespace k1 = crypto::secp256k1;
    const auto hash = evm_signing_hash(tx);
    const k1::recoverable_signature signature = k1::sign(key, hash);
    if (signature.recovery_id > 1)
        return std::nullopt;
    const auto recovered = k1::recover_ethereum(hash, signature.ethereum(), k1::high_s::reject);
    if (!recovered || !(*recovered == key.public_key()))
        return std::nullopt;
    const auto rs = signature.sig.compact();
    auto fields = detail::evm_fields(tx);
    fields.push_back(RlpEncodeUint(signature.recovery_id));
    fields.push_back(RlpEncodeBigUint(std::span<const std::uint8_t>(rs).first(32)));
    fields.push_back(RlpEncodeBigUint(std::span<const std::uint8_t>(rs).subspan(32)));
    evm_signed_transaction out;
    out.raw = detail::evm_typed(fields);
    out.hash = crypto::detail::keccak256::hash(out.raw);
    return out;
}

// The call data of an ERC-20 `transfer(address,uint256)`: the selector a9059cbb and two 32-byte words
inline std::vector<std::uint8_t> erc20_transfer_data(const crypto::address::ethereum_account& to, const uint256& amount)
{
    std::vector<std::uint8_t> data{0xa9, 0x05, 0x9c, 0xbb};
    data.insert(data.end(), 12, 0);
    data.insert(data.end(), to.begin(), to.end());
    const auto word = big_endian(amount);
    data.insert(data.end(), word.begin(), word.end());
    return data;
}

}

#endif
