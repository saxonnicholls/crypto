# Changelog

## Unreleased (to be 0.9.0)

### Added

- `aead/aead.hpp`: an AEAD as an interface, twice. `aead_like` is the concept (sizes in the type, static `seal` and
  `open`, `constexpr`); `aead_interface` is its pure virtual twin (sizes asked of the object, a wrong length is
  `errc::invalid_length`); `aead_adapter<A>` and `aead_of<A>` make the second from the first, and
  `aead_from_interface<Object, K, N, T>` the first from the second. The four algorithms are models
  (`aead::chacha20_poly1305`, `xchacha20_poly1305`, `aes128_gcm`, `aes256_gcm`). This is the seam for a second
  implementation of an algorithm beside the portable one. The free functions are unchanged.
- `aead/aead_conformance.hpp`: `check_aead`, the kit an implementation passes (round trips around every block
  boundary, in place, nothing written outside its outputs, every changed bit refused with a zeroed output, every
  wrong length refused), and `check_same_aead`, which holds two implementations of one algorithm to the same
  ciphertext and tag byte for byte.
- `p256::private_key::from_pkcs8_der`: a P-256 private key from an unencrypted PKCS#8 PrivateKeyInfo in DER, which
  is what a PEM "PRIVATE KEY" holds (OpenSSL's `pkcs8 -topk8 -nocrypt`, the `.p8` files Apple issues for push
  notifications and Sign in with Apple). Strict: version 0, id-ecPublicKey with prime256v1, an ECPrivateKey of
  version 1 with 32 bytes in range, the curve optionally named again, and the public key, which when present must
  be the private key's (`errc::invalid_public_key`); anything else, an encrypted key included, is
  `errc::invalid_private_key`. Constant time in the key's bytes. It takes DER: PEM's base64 is not this library's.
- `detail/der.hpp`: the strict DER reader, moved from RSA so that RSA's public keys and P-256's PKCS#8 share one.
- `kem/kem_interface.hpp`: `kem_interface`, the pure virtual twin of `kem_like`. Keys, ciphertexts and shared
  secrets are bytes, the six sizes are asked of the object, randomness is core's `random_source_interface`, and a
  wrong length is `errc::invalid_length` with nothing written. `kem_adapter<K>` and `kem_of<K>` make it from a
  `kem_like` type (the three ML-KEM parameter sets and X-Wing), and `kem_from_interface<Object, ...>` makes a
  `kem_like` type from an object, so HPKE and the kit run over an implementation chosen at run time.
- `kem/kem_conformance.hpp`: `check_same_kem`, which holds two implementations of one mechanism to the same keys,
  ciphertext and shared secret from the same seeds, to reading each other's keys and opening each other's
  ciphertexts, and to the same answer on a changed ciphertext and on bytes that are not a public key.
- `compare/` and `make compare`: the library timed beside libsecp256k1, libsodium, OpenSSL and liboqs on the same
  inputs, in one process in the oracle image; `COMPARISON.md` is generated from it. secp256k1 (public key, ECDSA
  sign, verify and recover, BIP-340 sign and verify), Ed25519, X25519, P-256 (ECDSA, ECDH), RSA-2048 (RS256), the
  two AEADs at three sizes, and the post-quantum ML-KEM-768, HQC-3, ML-DSA-65 and SLH-DSA-SHA2-128f (key
  generation and both operations of each) beside liboqs 0.16.0, which the oracle image now carries, pinned by
  SHA-256. The libraries are made to agree before anything is timed. Test-only
  (`-DSNICHOLLS_CRYPTO_BUILD_COMPARE=ON`): `snicholls::crypto` links none of them.

### Dependencies

- core v0.47.0 (from v0.35.0; still required at 0.23.1 or later). None of the core headers this library includes
  changed between the two.
- tooling v0.4.1 (from v0.3.2), the version core v0.47.0 pins. Test-only.

### Documentation

- `mldsa/ml_dsa.hpp`: the stack figures are measured, for each parameter set and operation, with five compilers. The
  old ones were wrong both ways: signing was understated (40, 65 and 105 kB; measured up to 57, 84 and 128 kB) and
  verification overstated (15 to 30 kB; measured 11 to 17 kB). If you sized a thread's stack for signing from the old
  figures, check it.

## 0.8.3 (2026-12-15)

core v0.35.0: pins snicholls-core at v0.35.0 (still required at 0.23.1 or later); tooling stays at v0.3.2. No
change to the library.

## 0.8.2 (2026-12-14)

core v0.34.0: pins snicholls-core at v0.34.0 (still required at 0.23.1 or later); tooling stays at v0.3.2. No
change to the library.

## 0.8.1 (2026-12-04)

A constant-time fix for AArch64 built with Clang. Upgrade from 0.8.0 if you build for that target.

### Fixed

- `detail/aes.hpp`, `gf256_mul`: Clang 18 on AArch64 compiled the two bit masks of the GF(2^8) multiplication into
  branches on the bit (`tbz`), so HQC decapsulation's Reed-Solomon decoder branched on secret data there. The bits
  now pass through `ct::value_barrier` before they become masks. GCC on AArch64 and every x86-64 build were not
  affected; AES, which shares the function, showed no finding on any target and is covered by the same change,
  which costs AES-GCM about 40% of its speed.
  Found by the secret-marking check on CI's Linux ARM64 Clang leg, which 0.8.0's local gate did not run.

- The MSVC build: two private constructors that MSVC refuses during constant evaluation (`secp256k1/field.hpp`,
  `mldsa/ml_dsa.hpp`, where MSVC alone is given the empty key's constructor) and two narrowing warnings in the HQC
  tests. Known and open: MSVC's constant evaluator gets HPKE's RFC 9180 vectors wrong at compile time (the cause is
  not yet known); they are checked at run time there, and the Windows leg of CI is not yet green.

### Tests

- `tests/ct/secret_marking.cpp`: HQC-5 joins HQC-1 and HQC-3. The HPKE paths' own check of a result was reported
  under Clang on AArch64 (a finding in the test, not in the library): a result that holds no value has bytes
  nothing wrote, and the compiler compared the whole object. The test now makes such a result public before asking
  it, and `make_public` makes the compiler read the value again from memory.
- `scripts/test_ubuntu.sh --arm64` now also builds the secret-marking check with Clang on ARM64 and runs it.

## 0.8.0 (2026-12-03)

Post-quantum cryptography: key encapsulation, signatures and hybrid public-key encryption. Additive: nine new areas
and two new `errc` values. No post-quantum scheme is meant to be used alone: `kem/xwing.hpp` and
`composite/mldsa65_ed25519.hpp` pair each with a classical one, so that breaking either is not enough. `hqc/` and
`fndsa/` follow specifications that are not yet standards and will change with them.

### Key encapsulation

- `mlkem/ml_kem.hpp`: ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203), one code parameterised by the rank.
  `keygen_internal<K>(d, z)`, `encaps_internal(ek, m)` and `decaps(dk, c)` are the standard's internal functions;
  `generate_key<K>(random)` and `encapsulate(ek, random)` draw from core's `random_source`. Keys are made only by
  key generation or by `from_bytes`, which makes FIPS 203's checks (lengths, the modulus check of an
  encapsulation key, the hash check of a decapsulation key). Constant time: no division by q on a secret,
  implicit rejection chosen by a mask. `constexpr` throughout.
- `kem/xwing.hpp`: X-Wing, the hybrid of X25519 and ML-KEM-768, as draft-connolly-cfrg-xwing-kem-11 has it: a
  32-byte seed as the decapsulation key, an expanded key for repeated decapsulation, HPKE's DeriveKeyPair and the
  KEM identifier the draft requests (0x647a).
- `kem/kem.hpp`: `kem_like`, what a key-encapsulation mechanism is to generic code, modelled by `ml_kem_512`,
  `ml_kem_768`, `ml_kem_1024` and `x_wing`; `kem/kem_conformance.hpp`: `check_kem`, its conformance kit.
- `hqc/hqc.hpp`: HQC-KEM (HQC-1, HQC-3 as default, HQC-5), the code-based hedge beside the lattices, as the HQC
  specification 5.1 (2026-11-09) and its reference release v5.1.0 define it; constant time; all 300 reference
  known-answer tests reproduced. Experimental: no FIPS exists yet, and it will change if the standard differs.

### Hybrid public-key encryption

- `hpke/kem.hpp`, `hpke/hpke.hpp`: HPKE (RFC 9180). DHKEM(X25519, HKDF-SHA256), DHKEM(P-256, HKDF-SHA256) and
  X-Wing (`xwing_kem`); HKDF-SHA256 and HKDF-SHA512; AES-128-GCM, AES-256-GCM, ChaCha20Poly1305 and the export-only
  AEAD; the Base, PSK, Auth and AuthPSK modes: sender and recipient contexts (`seal`, `open`, `export_secret`) and
  the single-shot forms, deterministic in a seed or drawing from a `random_source`. The KEM is a concept
  (`hpke::kem_like`, `hpke::authenticated_kem_like`), so the Auth modes exist only where the KEM authenticates:
  over X-Wing a suite has Base and PSK. All 64 of RFC 9180's vectors for the DHKEM suites pass. An exporter
  context is at most 1,024 bytes.
- `error.hpp`: `errc::invalid_psk`, `errc::message_limit_reached`.

### Signatures

- `mldsa/ml_dsa.hpp`: ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204): `keygen_internal`, `sign_internal`,
  `verify_internal`; external mu (`sign_mu`, `verify_mu`, the three message-representative functions); pure ML-DSA
  with a context (`sign`, `sign_deterministic`, `verify`); HashML-DSA with the standard's twelve pre-hash functions
  (`hash_sign`, `hash_verify`); hedged through core's `random_source`, or deterministic. The private key at rest is
  the 32-byte seed; an expanded key is checked when read. Constant time in the key; what is revealed is listed in
  the header.
- `composite/mldsa65_ed25519.hpp`: `id-MLDSA65-Ed25519-SHA512` of RFC 10073: ML-DSA-65 with Ed25519, valid only
  when both verify, both always evaluated.
- `slhdsa/slh_dsa.hpp`: SLH-DSA (FIPS 205), the stateless hash-based signature, all twelve parameter sets (SHA2 and
  SHAKE; 128, 192, 256; s and f). Key generation from seeds or a `random_source`; the internal, pure (context
  string) and pre-hash (HashSLH-DSA, twelve functions) interfaces; hedged and deterministic signing; verification.
  Constant time in SK.seed and SK.prf; signatures written into the caller's buffer; every signature verified
  before it is released (`errc::signing_fault`).
- `lms/lms.hpp`: LMS and HSS (RFC 8554, NIST SP 800-208, RFC 9858) verification for every SHA-256, SHA-256/192,
  SHAKE256/256 and SHAKE256/192 parameter set, one to eight HSS levels, strictly parsed. Every level of an HSS key
  is on the hash function of the top level's (SP 800-208, section 4): a signature whose levels mix hash functions,
  which RFC 8554 alone allows, is refused. Signing is stateful and is deliberately not provided.
- `fndsa/fn_dsa.hpp`: FN-DSA (Falcon) verification for Falcon-512 and Falcon-1024 as the Falcon specification 1.2
  (round 3): integer-only, strict decoding, the three signature encodings and the NIST API's signed message. No
  signing. Experimental: no FIPS 206 draft exists, and a FIPS 206 signature is not expected to verify.

### Shared

- `detail/hashes.hpp`: core's SHA-3 and SHAKE behind the library's wiping adapters (`sha3_256`, `sha3_384`,
  `sha3_512`, `shake128`, `shake256`).
- Other implementations: seven new oracle fixtures, replayed by `*_oracles_test.cpp` and regenerated by
  `make oracles`. `ml_kem.txt`, `xwing.txt`, `ml_dsa.txt`, `slh_dsa.txt` and `fn_dsa.txt` from `@noble/post-quantum`
  (keys, ciphertexts and deterministic signatures byte for byte from the same seeds; the same verdicts on modified
  input; Falcon signatures it made verified here); `hpke.txt` from `@hpke/core` and its X25519, ChaCha20-Poly1305
  and X-Wing packages (160 exchanges in every mode and suite, the only outside check of HPKE on X-Wing);
  `hss.txt` from pyhsslms (HSS of one to three levels; it accepts levels on different hash functions and bytes
  after the signature, this library neither, each held to its stated rule). HQC and the composite signature have
  no second implementation to compare with yet: HQC 5.1 is implemented only by its reference, whose known-answer
  tests are the fixtures.
- Tests: NIST's ACVP vectors for ML-KEM, ML-DSA, SLH-DSA and LMS; Wycheproof's ML-KEM and ML-DSA files; C2SP CCTV's
  unlucky vectors and the Go standard library's accumulated vectors for ML-KEM; RFC 9180, RFC 8554, RFC 9858 and
  RFC 10073's own vectors; X-Wing's draft vectors; the HQC and Falcon reference known-answer tests. Each fixture's
  source and SHA-256 is in `tests/fixtures/README.md`. Every secret path is in the Valgrind secret-marking check.

## 0.7.0 (2026-12-03)

Taproot keys and addresses, and Shamir's secret sharing. Additive: a new header in `secp256k1/`, a new area,
`sharing/`, and five new `errc` values.

### Taproot

Taproot keys and addresses (BIP-341, BIP-86), which a Bitcoin wallet needs to receive at `bc1p...` and to spend
from it. Additive.

- `secp256k1/taproot.hpp`: `taproot_tweak`, `taproot_output_key` (the key in the output, and its parity) and
  `taproot_tweaked_key` (the private key that signs for it with BIP-340), each with and without a script tree's
  root; `tapleaf_hash`, `tapbranch_hash` and `taproot_merkle_root` for the tree. The private path is constant
  time in the key and is in the Valgrind check; everything else is public data. `constexpr` throughout.
- `address/bitcoin.hpp`: `p2tr_address(key, network)` (BIP-86: the key as internal key, no scripts) and
  `p2tr_output_address(output_key, network)` for an output key already made. `address/derived.hpp`:
  `p2tr_address_at(xpub, index or path, network)`.
- One new `errc` value, `invalid_tweak`: a tweak at or above the group order or one that gives no key, which
  BIP-341 also fails on (probability about 2^-128).
- Tests: all of BIP-341's `wallet-test-vectors.json` (a new fixture, `bip341.txt`: tweaks, output keys,
  addresses, every leaf hash and every control block's path to its root, the tweaked private keys and the
  signatures made with them, byte for byte); BIP-86's vectors from its account key; a new oracle fixture,
  `taproot.txt` (bitcoinjs for the output key and address, tiny-secp256k1 for the parity and the tweaked private
  key), and the P2TR column of `key_addresses.txt`, which the library now computes for itself. A demo and a
  benchmark.

### Secret sharing

Shamir's secret sharing, for a key held by several people. Additive: a new area, `sharing/`.

- `sharing/shamir.hpp`: `shamir::split<Shares>(secret, threshold, random)` and `shamir::combine(shares, threshold)`
  over GF(2^8), the field of AES, for a secret of any fixed length. Constant time in the secret, the coefficients
  and the shares' bytes; the field is multiplied by shifts and masks, with no table. `combine` given more shares
  than the threshold checks the further ones against the first (`errc::inconsistent_shares`): Shamir's scheme
  alone does not notice a wrong share. A share at rest is its number, then its bytes.
- Randomness comes through snicholls-core's `random_source_like`, the first use of it here; a source that fails
  gives `errc::random_failed` and nothing else.
- Four new `errc` values: `invalid_threshold`, `invalid_share`, `inconsistent_shares`, `random_failed`.
- Tests: the field against FIPS 197's own products; a split worked by hand, as a `static_assert`; every subset of
  small splits; a new oracle fixture, `shamir.txt` (shares made from stated coefficients, rebuilt by
  shamir-secret-sharing, which keeps the layout and field of HashiCorp Vault's `shamir`). The Valgrind check
  covers `split` and `combine`. A demo and a benchmark.

## 0.6.3 (2026-12-03)

Bitcoin's addresses of an extended public key's child, beside Ethereum's and TRON's. Additive.

- `address/derived.hpp`: `p2wpkh_address_at` (BIP-84, `bc1q...`), `p2sh_p2wpkh_address_at` (BIP-49, `3...`) and
  `p2pkh_address_at` (BIP-44, `1...`), each taking an `hd::extended_public_key`, a child index or a path of
  non-hardened indices, and a network. `constexpr`, public data only; a hardened index is refused.
- **Fixed:** `hd::extended_private_key::from_seed` and `hd::slip10_ed25519_key::from_seed` were declared
  `constexpr` and could not be evaluated in a constant expression (the HMAC key's text was read through a cast).
  They now can: BIP-32's vector 1 and SLIP-10's Ed25519 vector 1 are `static_assert`s from the seed. Nothing
  changes at run time. `bip39::to_seed` stays a run-time function, as its 2048 rounds always made it.
- Tests: BIP-84's own vectors as `static_assert`s from the account `zpub` the BIP prints; every address against
  the private derivation of the same path on three networks; a new oracle fixture, `xpub_bitcoin_addresses.txt`
  (the child key by every BIP-32 oracle, its three addresses on both networks by bitcoinjs).

## 0.6.2 (2026-12-02)

The address of an extended public key's child: a deposit address for each customer from an account's `xpub`, with
no private key held. Additive.

- `address/derived.hpp`: `ethereum_account_at`, `ethereum_address_at` and `tron_address_at`, each taking an
  `hd::extended_public_key` and a child index, or a path of non-hardened indices below the key. `constexpr`,
  public data only. A hardened index is refused (`errc::hardened_required`), never made non-hardened.
- Tests: the development mnemonic's first accounts as `static_assert`s from its account's `xpub`; every address
  against the private derivation of the same path; a new oracle fixture, `xpub_addresses.txt` (ethers, bitcoinjs'
  bip32 and the SLIP-10 reference for the child key, ethers for the EIP-55 text, the base58check oracles for
  TRON's). A demo and a benchmark.

## 0.6.1 (2026-12-01)

core v0.29.2: pins snicholls-core at v0.29.2 (still required at 0.23.1 or later); tooling stays at v0.3.2. No
change to the library.

## 0.6.0 (2026-11-30)

The addresses of a key on each chain a wallet shows: Bitcoin, the EVM chains, TRON and Solana.

- `address/ethereum.hpp`: `ethereum_account_of` (the last 20 bytes of the Keccak-256 of a public key) and EIP-55,
  `eip55_encode` / `eip55_decode`. Decoding is strict: the EIP-55 case exactly, or, only when the caller passes
  `eip55_policy::single_case_allowed`, digits all in one case. Keccak-256 is core's.
- `address/tron.hpp`: `tron_encode` / `tron_decode` / `tron_address_of` (base58check of 0x41 and the account) and
  `tron_payload`, the 21 bytes TRON's interfaces carry.
- `address/bitcoin.hpp`: `p2wpkh_address` (BIP-84), `p2sh_p2wpkh_address` (BIP-49), `p2pkh_address` (BIP-44) over a
  `bitcoin_network` (mainnet, testnet, regtest), and Wallet Import Format keys, `wif_encode` / `wif_decode`
  (strict: the network's version byte, a compression flag of 0x01 or none, a key in range). No Taproot address yet.
- `address/solana.hpp`: `solana_encode` / `solana_decode` / `solana_address_of`, `solana_keypair_text` (the 64-byte
  secret key as wallets import it), and program-derived addresses: `create_program_address`,
  `find_program_address`, `associated_token_address` (where a wallet holds a token), `solana_is_on_curve` by the
  validator's rule, and the System, Token, Token-2022 and Associated Token Account program ids.
- `errc::invalid_version`: an address or key of another network or kind.
- Tests: EIP-55's vectors, BIP-173's example, BIP-84's and BIP-49's vectors from the mnemonic down, and addresses
  computed by foundry's `cast` and the Solana command-line tools (one associated token account needing the second
  bump). Not yet in the oracle fixtures or the fuzz targets.

## 0.5.0 (2026-11-27)

JWE's key agreement, AES-128-GCM, RSA with SHA-384 and SHA-512, P-384, and an experimental RSA signer. Requires
snicholls-core 0.23.1 or later (the Concat KDF); pinned at v0.28.0, tooling at v0.3.2. Experimental and not
independently audited.

- RSA signing, experimental (`rsa/sign.hpp`): `rsa::private_key` (from a JWK's components, a PKCS#1
  RSAPrivateKey or an unencrypted PKCS#8 PrivateKeyInfo; 2048 to 4096 bits) and `sign_pkcs1v15_sha256` / `_sha384`
  / `_sha512` with prehashed forms (RS256, RS384, RS512). CRT with the primes' Montgomery constants computed in
  constant time (`make_mont_ct`) and a fixed 4-bit-window exponentiation (`mont_pow_ct`), on the Montgomery
  arithmetic P-256 and P-384 use. Every key is checked and proved by a signature when it is read; every signature
  is verified with the public key before it is released (`errc::signing_fault`), against CRT fault attacks. All 77
  Wycheproof `rsa_pkcs1_*_sig_gen` cases byte for byte. Not the family's production signer, which is the OpenSSL
  one above this library; no PSS signing and no blinding yet.

P-384 is for TLS 1.3's secp384r1 and ecdsa_secp384r1_sha384, X.509's ecdsa-with-SHA384 and JOSE's ES384.

- P-384 (`p384/`): `field`, `scalar`, `point`, `ecdsa` (keys, SEC1, verification over SHA-384 with
  `verify_message` hashing for you, JOSE's 96-byte r || s and strict DER) and `ecdh` (`shared_secret`, constant
  time, the peer's point checked on the curve again before it is multiplied). Verification only: no P-384 signing.
- One implementation for both NIST curves: the Montgomery arithmetic is a template over the limb count
  (`detail/mont.hpp`; `detail/mont256.hpp` keeps its names at four limbs), the field elements and scalars are one
  class (`detail/mont_residue.hpp`), and the points are one class over the curve (`detail/weierstrass_a3.hpp`, the
  complete addition for a = -3 and the fixed-window multiplication). P-256's `field_element`, `scalar`,
  `affine_point` and `point` are now its instances, with the same interface and behaviour. The ECDSA DER codec is
  a template over the scalar width (`detail/ecdsa_der.hpp`).
- Tests: every Wycheproof `ecdsa_secp384r1_sha384` (DER and P1363) and `ecdh_secp384r1_ecpoint` case, RFC 6979
  A.2.6's key and SHA-384 signature; oracle fixtures from OpenSSL, `@noble/curves` and Node's crypto (keys,
  verification of RFC 6979 signatures and their mutations, ECDH, SEC1); a fuzz target `p384` against OpenSSL; the
  secret paths in the Valgrind check.

- Tooling's one-version rules: the version header's two-versions check before its guard (checked by
  `check_version.py`), and `check_pins` (one version of each library, each pinned where it is used) in `make
  check`, CI and the CTest `check.pins`.

- ECDH on P-256 (`p256/ecdh.hpp`): `shared_secret(private_key, public_key)`, the x-coordinate of d Q, constant time
  in the key; the peer's point is checked to be on the curve again before it is multiplied, so a `public_key` built
  from an unchecked point (an invalid-curve attack) is refused.
- JOSE's ECDH-ES (`jose/ecdh_es.hpp`, RFC 7518 4.6, RFC 8037): `ecdh_es_x25519<N>`, `ecdh_es_p256<N>` and
  `ecdh_es_kdf<N>`, the content encryption key for `"alg": "ECDH-ES"` or the key-encryption key for
  `"ECDH-ES+A256KW"`, through core's `jwa_concat_kdf` with SHA-256, its hash states wiped. With `aead/` this is a
  JWE recipient's whole cryptography (A256GCM, A256KW); the JOSE text is the caller's.
- Tests: RFC 7518 appendix C byte for byte (also as a `static_assert`), RFC 8037 A.6, all 355 Wycheproof
  `ecdh_secp256r1_ecpoint` cases; oracle fixtures of keys against OpenSSL and cryptography's ConcatKDFHash, and of
  whole JWEs made by jose and opened by cryptography, opened and remade here; the secret paths in the Valgrind check.
- AES-128-GCM (`aead/aes128_gcm.hpp`): TLS 1.3's mandatory TLS_AES_128_GCM_SHA256 and JOSE's A128GCM. AES is now
  one template over the key size (`detail::aes_cipher<16>` and `<32>`), so both share the same table-free,
  constant-time code; AES-256-GCM is unchanged. Tests: FIPS 197 C.1 and the GCM specification's test cases 1 to 4
  (also as `static_assert`s), every Wycheproof AES-128 case with a 96-bit nonce, oracle fixtures from OpenSSL and
  Node's crypto, the secret path in the Valgrind check.
- RSA verification with SHA-384 and SHA-512: `verify_pkcs1v15_sha384` / `_sha512` and `verify_pss_sha384` /
  `_sha512` (MGF1 on the same hash, salt the hash's length by default), with prehashed forms: RS384, RS512, PS384,
  PS512, X.509's sha384WithRSAEncryption and TLS's rsa_pss_rsae_sha384 / _sha512. PKCS#1 v1.5 and PSS are now
  one implementation over the hash. Every Wycheproof case for 2048, 3072 and 4096 bits.
- The README's "Future directions": key generation and key formats (PKCS#8, SPKI, PEM), and RSA signing.

## 0.4.2 (2026-11-27)

Pins snicholls-core at v0.28.0 (still required at 0.17.0 or later) and tooling at v0.3.2. No change to the library.

- `tooling.conf`: tooling's new `check_pins.py` exempts `fuzz/cryptofuzz/Makefile` from its reach rule; that
  Makefile's `-I ../../include` paths are Cryptofuzz's own, from the module's place in Cryptofuzz's tree.

## 0.4.1 (2026-11-24)

- Poly1305 (ChaCha20-Poly1305, XChaCha20-Poly1305): the final reduction's choice goes through `ct::select`. Clang 21
  at -O2 compiled the masked choice into a conditional on the accumulator, which Valgrind's secret-marking check
  reported; the result was correct, but the rule is no conditional on secret data. Clean under every compiler of
  the Ubuntu gate.
- Tests: the Wycheproof ChaCha20-Poly1305 and XChaCha20-Poly1305 fixtures wrote an empty tag without its "-", so 18
  lines each were a field short and the test read past them (undefined behaviour that passed on macOS and failed
  on Linux). The converter writes the placeholder; the tests refuse a short line.

## 0.4.0 (2026-11-24)

Authenticated encryption, the single include, and snicholls-core v0.23.0 (required at 0.17.0 or later).
Experimental and not independently audited.

- The single include (the family's rule, tooling v0.2.1): `snicholls_crypto.hpp`, crypto with core expanded in it,
  generated and compiled alone in every build, checked complete (`check.single_include`), never committed; each
  release tag attaches it to the GitHub release. `make single-include` writes it for any commit.
- secp256k1's DER now uses `detail/ecdsa_der.hpp`, as P-256's does: one encoder and one strict decoder.
- MSVC: the tests' braced lists of byte values are `std::initializer_list<std::uint8_t>` (C4244).

- ChaCha20-Poly1305 (RFC 8439) and XChaCha20-Poly1305 (`aead/chacha20_poly1305.hpp`): authenticated encryption
  with associated data, constant time in the key and the data, a constant-time tag check, output zeroed when the
  tag does not verify; in-place use; `constexpr`, no allocation. ChaCha20, HChaCha20 and Poly1305 in `detail/`.
  `errc::authentication_failed`. Keys from a secret: core's `hkdf`.
- AES-256-GCM (`aead/aes256_gcm.hpp`, JWE's A256GCM) and AES-256 key wrap (`aead/aes_key_wrap.hpp`, RFC 3394,
  A256KW): AES-256 without tables (`detail/aes.hpp`: the S-box computed as the GF(2^8) inverse and the affine map,
  no memory index on a secret) and a masked GHASH. Slower than AES-NI, constant time.
- Tests: RFC 8439 and the XChaCha draft's vectors; FIPS 197, the GCM specification and RFC 3394; all 640
  Wycheproof ChaCha20-Poly1305 and XChaCha20-Poly1305 cases, its AES-256-GCM (96-bit nonces) and AES-256 key-wrap
  cases; oracle fixtures from OpenSSL, libsodium and Node's crypto; a fuzz target against libsodium; the secret
  paths in the Valgrind check.

## 0.3.0 (2026-11-24)

P-256 (ES256). Pins snicholls-core at v0.22.0. Experimental and not independently audited.

- P-256 (`p256/`): the field and scalars in Montgomery form on four 64-bit limbs (`detail/mont256.hpp`, constant
  time), points with Renes, Costello and Batina's complete addition for a = -3, keys and SEC1, ECDSA with SHA-256
  (ES256) with RFC 6979 nonces, constant time in the key and the nonce, verification, JOSE's r || s and DER
  (`detail/ecdsa_der.hpp`). `constexpr` throughout: an RFC 6979 signature is a `static_assert`.
- Tests: RFC 6979 A.2.5 (P-256, SHA-256) byte for byte; every Wycheproof `ecdsa_secp256r1_sha256` case, DER and
  P1363; oracle fixtures from OpenSSL, noble-curves, RustCrypto's p256 and Node's crypto; the secret paths in the
  Valgrind check; a fuzz target against OpenSSL.

## 0.2.0 (2026-11-24)

RSA signature verification, and snicholls-core v0.22.0 (required at 0.17.0 or later). Experimental and not
independently audited: not for securing funds yet.

- RSA signature verification (`rsa/rsa.hpp`): RSASSA-PKCS1-v1_5 and RSASSA-PSS with SHA-256 and MGF1-SHA-256
  (JOSE's RS256 and PS256), with keys from components (a JWK's `n` and `e`), a SubjectPublicKeyInfo or an
  RSAPublicKey in strict DER, moduli of 2048 to 4096 bits. Verification only, variable time on public data, no
  allocation, `constexpr` (a whole RS256 verification is a `static_assert`). Montgomery arithmetic for a public
  modulus in `detail/montgomery.hpp`.
- Tests: every Wycheproof RSA PKCS#1 v1.5 and PSS SHA-256 case for 2048, 3072 and 4096 bits (1,203), each key read
  three ways; oracle fixtures from OpenSSL, Node's crypto and RustCrypto's rsa; a fuzz target against OpenSSL.

## 0.1.1 (2026-11-23)

Build fixes for the compilers of CI's first run; no change in behaviour. Pins snicholls-core at v0.21.0 and
requires 0.17.0 or later.

- Clang 21 with libstdc++ 15: the demos and benchmarks get the constexpr step limits the tests had
  (`snicholls_crypto_constexpr_limits`); libstdc++ 15 checks its assertions in constant evaluation, and a field
  inversion then exceeds Clang's default. `secp256k1/field.hpp` says which flags a consumer needs to evaluate an
  inversion or a multiplication at compile time.
- GCC 15 with AVX2 code: `signature::der()` appends each integer straight from r and s instead of copying
  intermediate vectors, which GCC reported as a false `-Wstringop-overflow`; a new test covers the 8- and 72-byte
  encodings.
- GCC 13 on aarch64: base58 decoding's reversal is bounded by the buffer as well as the length, silencing a false
  `-Wstringop-overflow`.
- MSVC: `secp256k1::sign` and `schnorr_sign` retry without `continue` (C3615), and `convert_bits` no longer shifts
  a byte by 8 (C4333).
- The local gate: `make ubuntu` adds Clang 21 (Release, Debug, ASan+UBSan) and GCC 15 at `-march=x86-64-v3` in the
  Ubuntu 26.04 image, built with GNU Make as CI builds them, and `UBUNTU_FLAGS=--arm64` adds ARM64 GCC 13; the
  images' apt caches are their own and locked. The Valgrind secret-marking check now also runs under GCC 15 and
  Clang 21.

## 0.1.0 (2026-11-23)

First release. Experimental and not independently audited: not for securing funds yet (SECURITY.md). Pins
snicholls-core at v0.21.0 and requires 0.17.0 or later.

- secp256k1: field and scalar arithmetic (4 x 64-bit limbs, constant time), complete projective addition,
  fixed-window multiplication; keys and SEC1; RFC 6979 nonces; ECDSA with low-S and the recovery id, verification
  with either high-S policy, public-key recovery and Ethereum's `ecrecover`, strict DER; BIP-340 Schnorr.
- Curve25519: Ed25519 (RFC 8032) and X25519 (RFC 7748).
- BIP-39 (English, constant-time word lookup, NFKD left to the caller for non-ASCII passphrases), derivation paths,
  BIP-32 with xprv / xpub, SLIP-10 for Ed25519.
- Address encodings: base58 with any alphabet, base58check, bech32 / bech32m, segwit addresses.
- `constant_time.hpp` (with `ct::declassify`), `secret_bytes<N>`, `errc`.
- Evidence: Wycheproof, RFC, BIP and SLIP vectors; the Valgrind secret-marking check; a dudect-style timing test.
- Other implementations: 26,109 cases from 25 pinned oracle libraries (libsecp256k1, k256, noble, ethers,
  OpenSSL, libsodium, dalek, python-mnemonic, bitcoinjs and others) replayed on every build and regenerated by
  `make oracles`; differential fuzzing against libsecp256k1, libsodium, OpenSSL and the oracles (`fuzz/`); a
  Cryptofuzz module.
- The scaffold: CMake with core's and crypto's diamond rules, the mirror, version and public-name checks, Doxygen
  with warnings as errors, the Ubuntu gate in Docker; CI on core's pattern with the documentation published to
  GitHub Pages; SECURITY.md.
