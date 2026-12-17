//
//  crypto.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

/// \file
/// \brief The umbrella header: every public header of snicholls-crypto. For applications; library code includes
/// only what it uses.
/// \ingroup crypto

/// \defgroup crypto snicholls-crypto
/// \brief Elliptic curves, signatures and wallet key derivation, constant-time where secrets are involved.

/// \defgroup secp256k1 secp256k1
/// \ingroup crypto
/// \brief The curve, ECDSA with RFC 6979 nonces and public-key recovery, BIP-340 Schnorr.

/// \defgroup address Addresses
/// \ingroup crypto
/// \brief Address and key text: base58 (any alphabet), base58check, bech32 and bech32m, segwit addresses.

/// \defgroup curve25519 Curve25519
/// \ingroup crypto
/// \brief The field and scalars of Curve25519, edwards25519, Ed25519 signatures and X25519 key agreement.

/// \defgroup aead Authenticated encryption
/// \ingroup crypto
/// \brief ChaCha20-Poly1305 (RFC 8439), XChaCha20-Poly1305, AES-128-GCM, AES-256-GCM and AES-256 key wrap (RFC 3394).

/// \defgroup p256 P-256
/// \ingroup crypto
/// \brief P-256 (secp256r1): its field, scalars and points, ECDSA with SHA-256 (ES256) with RFC 6979 nonces, and ECDH.

/// \defgroup p384 P-384
/// \ingroup crypto
/// \brief P-384 (secp384r1): its field, scalars and points (the code P-256 uses, at six limbs), ECDSA verification with
/// SHA-384 (ES384, TLS's ecdsa_secp384r1_sha384) and ECDH.

/// \defgroup jose JOSE
/// \ingroup crypto
/// \brief JWE's key agreement: ECDH-ES and ECDH-ES+A*KW on X25519 and P-256, with JOSE's Concat KDF (RFC 7518 4.6).

/// \defgroup hpke HPKE
/// \ingroup crypto
/// \brief Hybrid Public Key Encryption (RFC 9180): DHKEM on X25519 and P-256, HKDF-SHA256 and HKDF-SHA512, AES-GCM and
/// ChaCha20Poly1305, in the Base, PSK, Auth and AuthPSK modes; the KEM is a concept.
/// \defgroup composite Composite signatures
/// \ingroup crypto
/// \brief A post-quantum signature with a traditional one, both required: ML-DSA-65 with Ed25519 (RFC 10073).

/// \defgroup mldsa ML-DSA
/// \ingroup crypto
/// \brief ML-DSA (FIPS 204), the module-lattice signature: ML-DSA-44, ML-DSA-65 and ML-DSA-87, pure, pre-hash and
/// external-mu, hedged and deterministic.

/// \defgroup rsa RSA
/// \ingroup crypto
/// \brief RSA signature verification: RSASSA-PKCS1-v1_5 and RSASSA-PSS with SHA-256, SHA-384 and SHA-512.

/// \defgroup sharing Secret sharing
/// \ingroup crypto
/// \brief Shamir's secret sharing over GF(2^8): a secret split so that any k of n shares rebuild it.

/// \defgroup lms LMS and HSS
/// \ingroup crypto
/// \brief LMS and HSS (RFC 8554, NIST SP 800-208), the stateful hash-based signatures: verification only.

/// \defgroup slhdsa SLH-DSA
/// \ingroup crypto
/// \brief SLH-DSA (FIPS 205), the stateless hash-based signature: all twelve parameter sets, signing and verifying.
/// \defgroup mlkem ML-KEM
/// \ingroup crypto
/// \brief ML-KEM (FIPS 203): the post-quantum key-encapsulation mechanism, ML-KEM-512, ML-KEM-768 and ML-KEM-1024.

/// \defgroup kem Key encapsulation
/// \ingroup crypto
/// \brief What a key-encapsulation mechanism is to generic code (`kem_like`, its pure virtual twin `kem_interface`, their conformance kit), and X-Wing, the
/// hybrid of X25519 and ML-KEM-768.
/// \defgroup fndsa FN-DSA
/// \ingroup crypto
/// \brief FN-DSA (Falcon) signature verification, Falcon specification 1.2 (experimental until FIPS 206). No signing.

/// \defgroup hqc HQC
/// \ingroup crypto
/// \brief HQC-KEM, the code-based key encapsulation mechanism (specification 5.1; experimental until its FIPS).

/// \defgroup wallet Wallets
/// \ingroup crypto
/// \brief BIP-39 mnemonics, BIP-32 and SLIP-10 derivation, and derivation paths.

#ifndef snicholls_crypto_crypto_hpp
#define snicholls_crypto_crypto_hpp

#include <snicholls/crypto/constant_time.hpp>
#include <snicholls/crypto/error.hpp>
#include <snicholls/crypto/secret.hpp>
#include <snicholls/crypto/version.hpp>
#include <snicholls/crypto/address/base58.hpp>
#include <snicholls/crypto/aead/aead.hpp>
#include <snicholls/crypto/aead/aead_conformance.hpp>
#include <snicholls/crypto/aead/aes128_gcm.hpp>
#include <snicholls/crypto/aead/aes256_gcm.hpp>
#include <snicholls/crypto/aead/aes_key_wrap.hpp>
#include <snicholls/crypto/aead/chacha20_poly1305.hpp>
#include <snicholls/crypto/address/base58check.hpp>
#include <snicholls/crypto/address/bech32.hpp>
#include <snicholls/crypto/address/bitcoin.hpp>
#include <snicholls/crypto/address/derived.hpp>
#include <snicholls/crypto/address/ethereum.hpp>
#include <snicholls/crypto/address/solana.hpp>
#include <snicholls/crypto/address/tron.hpp>
#include <snicholls/crypto/bip39/mnemonic.hpp>
#include <snicholls/crypto/composite/mldsa65_ed25519.hpp>
#include <snicholls/crypto/bip39/wordlist.hpp>
#include <snicholls/crypto/curve25519/ed25519.hpp>
#include <snicholls/crypto/curve25519/edwards.hpp>
#include <snicholls/crypto/curve25519/field.hpp>
#include <snicholls/crypto/curve25519/scalar.hpp>
#include <snicholls/crypto/curve25519/x25519.hpp>
#include <snicholls/crypto/fndsa/fn_dsa.hpp>
#include <snicholls/crypto/hd/bip32.hpp>
#include <snicholls/crypto/hd/path.hpp>
#include <snicholls/crypto/hd/slip10.hpp>
#include <snicholls/crypto/hpke/hpke.hpp>
#include <snicholls/crypto/hpke/kem.hpp>
#include <snicholls/crypto/hqc/hqc.hpp>
#include <snicholls/crypto/jose/ecdh_es.hpp>
#include <snicholls/crypto/lms/lms.hpp>
#include <snicholls/crypto/kem/kem.hpp>
#include <snicholls/crypto/kem/kem_conformance.hpp>
#include <snicholls/crypto/kem/kem_interface.hpp>
#include <snicholls/crypto/kem/xwing.hpp>
#include <snicholls/crypto/mlkem/ml_kem.hpp>
#include <snicholls/crypto/mldsa/ml_dsa.hpp>
#include <snicholls/crypto/sharing/shamir.hpp>
#include <snicholls/crypto/slhdsa/slh_dsa.hpp>
#include <snicholls/crypto/p256/ecdh.hpp>
#include <snicholls/crypto/p256/ecdsa.hpp>
#include <snicholls/crypto/p384/ecdh.hpp>
#include <snicholls/crypto/p384/ecdsa.hpp>
#include <snicholls/crypto/rsa/rsa.hpp>
#include <snicholls/crypto/rsa/sign.hpp>
#include <snicholls/crypto/secp256k1/ecdsa.hpp>
#include <snicholls/crypto/secp256k1/field.hpp>
#include <snicholls/crypto/secp256k1/keys.hpp>
#include <snicholls/crypto/secp256k1/point.hpp>
#include <snicholls/crypto/secp256k1/rfc6979.hpp>
#include <snicholls/crypto/secp256k1/scalar.hpp>
#include <snicholls/crypto/secp256k1/schnorr.hpp>
#include <snicholls/crypto/secp256k1/taproot.hpp>

#endif /* snicholls_crypto_crypto_hpp */
