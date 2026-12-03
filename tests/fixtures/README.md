# Test fixtures

Official test vectors, read by the tests at run time. Each file is converted from its source by a script in
`scripts/` and never edited by hand; the source's SHA-256 is recorded here and in the file's header, so a
conversion can be checked against a fresh download.

## Wycheproof (`wycheproof/`)

Project Wycheproof, <https://github.com/C2SP/wycheproof>, licensed under the Apache License 2.0. Downloaded from
`testvectors_v1/` at commit `65ca494727a52944c204441c860b039e6786b99b` (2026-11-20) and converted by
`scripts/generate_wycheproof_fixtures.py --source <download dir> --commit <sha>`.

| Fixture | Source file | Source SHA-256 | Tests |
|---|---|---|---|
| `wycheproof/ed25519.txt` | `ed25519_test.json` | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` | 210 |
| `wycheproof/x25519.txt` | `x25519_test.json` | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` | 518 |
| `wycheproof/ecdsa_secp256k1_sha256.txt` | `ecdsa_secp256k1_sha256_test.json` (DER) | `43db761c0a2eae71fb0755d355d5130e28ce64a5b07846cf27e7072082597a81` | 476 |
| `wycheproof/ecdsa_secp256k1_sha256_p1363.txt` | `ecdsa_secp256k1_sha256_p1363_test.json` | `7a339efc7134fb2495cd32afdbd692e0f86427d3c24e9073f6a7d858bb8788d2` | 252 |
| `wycheproof/ecdsa_secp256k1_sha256_bitcoin.txt` | `ecdsa_secp256k1_sha256_bitcoin_test.json` (DER, low-S) | `d3729ce83ff9740c45e74921009a4061eff6c09185b8dd1225ccd06ac57048a4` | 464 |
| `wycheproof/aes256_gcm.txt` | `aes_gcm_test.json (AES-256, 128-bit tags)` | `985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7` | 105 |
| `wycheproof/aes256_wrap.txt` | `aes_wrap_test.json (256-bit key-encryption keys)` | `2fdb3661fd8823d1ec50e03886b24066415018975677dff83d83e77f5a51562d` | 68 |
| `wycheproof/chacha20_poly1305.txt` | `chacha20_poly1305_test.json` | `fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d` | 325 |
| `wycheproof/xchacha20_poly1305.txt` | `xchacha20_poly1305_test.json` | `a79de072571b90eb40c3a63ce0c7f75dcb4b62323c8870228e1f61dcc61d63a9` | 315 |
| `wycheproof/ecdsa_p256_sha256.txt` | `ecdsa_secp256r1_sha256_test.json (DER)` | `182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332` | 484 |
| `wycheproof/ecdsa_p256_sha256_p1363.txt` | `ecdsa_secp256r1_sha256_p1363_test.json` | `c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986` | 262 |
| `wycheproof/ecdh_p256.txt` | `ecdh_secp256r1_ecpoint_test.json` (the private key as 32 bytes) | `648f16d077caf2400d02331ca51f44744c72c799830c8d0595d0b18b6dd9f886` | 355 |
| `wycheproof/rsa_pkcs1_2048_sig_gen.txt` | `rsa_pkcs1_2048_sig_gen_test.json` (SHA-256, SHA-384, SHA-512 groups; published test private keys) | `587b3d27d3429f2118cb02818da4d08eb3f36f50c747939eb550fae4337ccbf0` | 27 |
| `wycheproof/rsa_pkcs1_3072_sig_gen.txt` | `rsa_pkcs1_3072_sig_gen_test.json` (SHA-256, SHA-384, SHA-512 groups; published test private keys) | `45153219d486fd135d35aa968a957a0c015c7829e8dc59bea5f87e6c30912677` | 26 |
| `wycheproof/rsa_pkcs1_4096_sig_gen.txt` | `rsa_pkcs1_4096_sig_gen_test.json` (SHA-256, SHA-384, SHA-512 groups; published test private keys) | `f13eadbec6c45291cb33e6b2fa0a0c2b862d0bd2eaec29f930d3b78067cd48c7` | 24 |
| `wycheproof/ecdh_p384.txt` | `ecdh_secp384r1_ecpoint_test.json` (the private key as 48 bytes) | `ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3` | 790 |
| `wycheproof/ecdsa_p384_sha384.txt` | `ecdsa_secp384r1_sha384_test.json` (DER) | `8a5b3ae1760975143414811f13588c24d951d9d8c904195087ba327591dfe9cc` | 504 |
| `wycheproof/ecdsa_p384_sha384_p1363.txt` | `ecdsa_secp384r1_sha384_p1363_test.json` | `e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be` | 280 |
| `wycheproof/aes128_gcm.txt` | `aes_gcm_test.json (AES-128, 128-bit tags)` | `985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7` | 108 |
| `wycheproof/rsa_pkcs1_2048_sha384.txt` | `rsa_signature_2048_sha384_test.json` | `c571c105d261c0ff588a2888a529f152563fb3b77894b7620d4e4f8f934f2c1d` | 258 |
| `wycheproof/rsa_pkcs1_2048_sha512.txt` | `rsa_signature_2048_sha512_test.json` | `16ea24b039905d054bdb6004f5fd179374e150b7b6d73a7ba654b6d00eab12ef` | 259 |
| `wycheproof/rsa_pkcs1_3072_sha384.txt` | `rsa_signature_3072_sha384_test.json` | `73499ee649d8fb703b3f0f455fa36f7682fde677c590a736958ebce05ab27dae` | 259 |
| `wycheproof/rsa_pkcs1_3072_sha512.txt` | `rsa_signature_3072_sha512_test.json` | `09aa3336fdb7be216180ce944ca7b2a052e1de38c210435c19506327d4a36ebd` | 260 |
| `wycheproof/rsa_pkcs1_4096_sha384.txt` | `rsa_signature_4096_sha384_test.json` | `bc26f16b9fc9a90628864d3d1111ef48a4bd00b9d4870bfab88ff326e309e073` | 259 |
| `wycheproof/rsa_pkcs1_4096_sha512.txt` | `rsa_signature_4096_sha512_test.json` | `9d6e67b1eb0d7040db411835238efd20e9302399a258bdff82de3f38e0f2855a` | 259 |
| `wycheproof/rsa_pss_2048_sha384_mgf1_48.txt` | `rsa_pss_2048_sha384_mgf1_48_test.json` | `66d464778b0b2f683a1d1a20e94f77e9472b8cc393b45f423fa08a48e677063c` | 141 |
| `wycheproof/rsa_pss_4096_sha384_mgf1_48.txt` | `rsa_pss_4096_sha384_mgf1_48_test.json` | `d632649a7630f7c267eda576714ca11cf0ff068d6622f576b8701f923c112577` | 141 |
| `wycheproof/rsa_pss_4096_sha512_mgf1_32.txt` | `rsa_pss_4096_sha512_mgf1_32_test.json` | `af1e1c1c593edf91be3e9880927231d57f9df082f2d8caec2a61d9874ade101f` | 177 |
| `wycheproof/rsa_pss_4096_sha512_mgf1_64.txt` | `rsa_pss_4096_sha512_mgf1_64_test.json` | `c93ceaa56a190c9fd4707441c5c6a75839f108202d88aec891697f9623042547` | 179 |
| `wycheproof/rsa_pkcs1_2048_sha256.txt` | `rsa_signature_2048_sha256_test.json` | `94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393` | 259 |
| `wycheproof/rsa_pkcs1_3072_sha256.txt` | `rsa_signature_3072_sha256_test.json` | `0f5f18cabfaad3e2792e82f7e9882f8999049b456714de924b8a5e202f61ca43` | 259 |
| `wycheproof/rsa_pkcs1_4096_sha256.txt` | `rsa_signature_4096_sha256_test.json` | `957aca128e30bd02c8982f8ca482d6521d16683f4bbc3f193cdfd4c8f04bc667` | 258 |
| `wycheproof/rsa_pss_2048_sha256_mgf1_0.txt` | `rsa_pss_2048_sha256_mgf1_0_test.json` | `b22a8d9a2e7e47f681d0ff1d1a55455daaf325d989c64ad005f848bd50b9b4c0` | 103 |
| `wycheproof/rsa_pss_2048_sha256_mgf1_32.txt` | `rsa_pss_2048_sha256_mgf1_32_test.json` | `7f6efafc160f4816b96cbf1c12188a31051d7e3f001e27505d9edb5f2a0e325c` | 108 |
| `wycheproof/rsa_pss_3072_sha256_mgf1_32.txt` | `rsa_pss_3072_sha256_mgf1_32_test.json` | `cca48433e6d1accb57f65b3396c4f4dd93c776467101c3f0948e74c283fd4749` | 108 |
| `wycheproof/rsa_pss_4096_sha256_mgf1_32.txt` | `rsa_pss_4096_sha256_mgf1_32_test.json` | `e627cbf5139a01e0a446c4fe15911f6268224fdd3ef4a1eb714b3942b5686410` | 108 |

Each line is `tcId result field ...` in hex, `-` for an empty field. `result` is Wycheproof's: `valid` must be
accepted, `invalid` must be rejected, `acceptable` may go either way (each test states what this library does).
`x25519.txt` and the two DER ECDSA files are each about 105 KB: plain hex, one case per line, kept whole. The ECDSA
files give each group's public key once, on a `key - <uncompressed SEC1 key>` line before its tests.

## ML-KEM and X-Wing (`acvp/`, `wycheproof/mlkem_*.txt`, `cctv/`, `xwing/`)

Converted by `scripts/generate_kem_fixtures.py --acvp <dir> --acvp-commit <sha> --wycheproof <dir>
--wycheproof-commit <sha> --cctv <dir> --cctv-commit <sha>` (`--check` compares and writes nothing). Lines are
`kind tcId field ...`, hex, `-` for an empty field; each file's header lists its kinds. A key that is only an expected
output (key generation) is stored as its SHA-256, which the test computes over what it generated; a key that is an
input is stored whole.

**NIST ACVP**, <https://github.com/usnistgov/ACVP-Server>, `gen-val/json-files/`, at commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01): every test of every group, split by parameter set.

| Source file | Source SHA-256 |
|---|---|
| `ML-KEM-keyGen-FIPS203/internalProjection.json` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-encapDecap-FIPS203/internalProjection.json` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |

| Fixture | Tests |
|---|---|
| `acvp/ml_kem_512.txt` | 80: 25 keyGen, 25 encapsulation, 10 decapsulation (5 with a modified ciphertext), 10 decapsulation-key checks, 10 encapsulation-key checks |
| `acvp/ml_kem_768.txt` | 80, the same groups |
| `acvp/ml_kem_1024.txt` | 80, the same groups |

**Wycheproof** (as above: Apache-2.0, commit `65ca494727a52944c204441c860b039e6786b99b`): a subset, to keep each
fixture to a few hundred kilobytes without losing a kind of case; the script's `SUBSET` says what is kept.

| Fixture | Source file | Source SHA-256 | Tests |
|---|---|---|---|
| `wycheproof/mlkem_512.txt` | `mlkem_512_keygen_seed_test.json` (all 100, the keys as SHA-256) | `877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85` | 233 |
| `wycheproof/mlkem_512.txt` | `mlkem_512_test.json` (flagged and invalid cases, first 5 plain valid) | `18bc5455d5bf8226b3ab1d1deb51f3ed7c44b3d90039eb25416d40fa77e76f20` | (same file) |
| `wycheproof/mlkem_512.txt` | `mlkem_512_encaps_test.json` (all but 95 plain valid and 95 "not reduced" cases) | `85a69664f2e8243f5085f01fb22f9635b100b16a8935cf2b2ac94c127511a20c` | (same file) |
| `wycheproof/mlkem_512.txt` | `mlkem_512_semi_expanded_decaps_test.json` (all 9) | `bb90c7997dc3695e52882608b7c79675a012c031dd50dc08e76c4775a762ad14` | (same file) |
| `wycheproof/mlkem_768.txt` | `mlkem_768_keygen_seed_test.json` (all 100, the keys as SHA-256) | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` | 238 |
| `wycheproof/mlkem_768.txt` | `mlkem_768_test.json` (flagged and invalid cases, first 5 plain valid) | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` | (same file) |
| `wycheproof/mlkem_768.txt` | `mlkem_768_encaps_test.json` (all but 95 plain valid and 95 "not reduced" cases) | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` | (same file) |
| `wycheproof/mlkem_768.txt` | `mlkem_768_semi_expanded_decaps_test.json` (all 9) | `e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a` | (same file) |
| `wycheproof/mlkem_1024.txt` | `mlkem_1024_keygen_seed_test.json` (all 100, the keys as SHA-256) | `cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5` | 243 |
| `wycheproof/mlkem_1024.txt` | `mlkem_1024_test.json` (flagged and invalid cases, first 5 plain valid) | `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a` | (same file) |
| `wycheproof/mlkem_1024.txt` | `mlkem_1024_encaps_test.json` (all but 95 plain valid and 95 "not reduced" cases) | `da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e` | (same file) |
| `wycheproof/mlkem_1024.txt` | `mlkem_1024_semi_expanded_decaps_test.json` (all 9) | `a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c` | (same file) |

**C2SP CCTV**, <https://github.com/C2SP/CCTV>, `ML-KEM/unluckysample/`, CC0 1.0, at commit
`b88c4b206254ac543df240097e0f1fcc6a664821`: the "unlucky" vectors, whose matrix needs more than 575 bytes of SHAKE128
for one entry. They were made for the draft of FIPS 203, whose key generation the standard changed, so `d` and `z`
are left out and each vector is kept as encapsulation to `ek` with `m` and decapsulation with `dk`, which the
standard did not change.

| Fixture | Source file | Source SHA-256 | Tests |
|---|---|---|---|
| `cctv/ml_kem_unlucky.txt` | `ML-KEM-512.txt` | `9d4e0ae011978a8f88a49b755ea6996a693428aaea0477c84331580c15b77a9b` | 3 |
| | `ML-KEM-768.txt` | `fede6f787581dc708e5c3337d7e49de33333d23023470668cd0588b65ad0ba90` | |
| | `ML-KEM-1024.txt` | `8da6cdb2fb0d4e2223dfa5229ec97d4ded7b93bd8b2202e9a7533850c817b8cd` | |

**X-Wing** (`xwing/`): the test vectors of the Internet-Draft itself, appendix C of its plain text, converted by
`scripts/generate_kem_fixtures.py --xwing draft-connolly-cfrg-xwing-kem-11.txt` (the hex gathered across the
text's line and page breaks; each value's length is checked).

| Fixture | Source | Source SHA-256 | Tests |
|---|---|---|---|
| `xwing/draft_11.txt` | <https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt> (23 September 2026), appendix C | `1353f61f0d706199d86b6802eab83cabbb5195b2d99fb35bca20f5e4f83db786` | 3 |

The accumulated vectors (100 and 10,000 random key pairs hashed into one value) are the Go standard library's
(`crypto/mlkem`, `mlkem_test.go`, `TestAccumulated`, Go 1.24.0): two hashes, written into the test.

## RFC vectors

RFC 7748 (sections 5.2 and 6.1) vectors are short and are written into the tests
themselves, with the section they come from.

| Fixture | Source | Source SHA-256 |
|---|---|---|
| `rfc8032_ed25519.txt` | RFC 8032 section 7.1, <https://www.rfc-editor.org/rfc/rfc8032.txt>, converted by `scripts/generate_wycheproof_fixtures.py --rfc8032` (TEST 1024's message is 1,023 bytes) | `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3` |

## HPKE

| Fixture | Source | Source SHA-256 | Licence |
|---|---|---|---|
| `rfc9180_hpke.txt` | RFC 9180's test vectors (appendix A prints some of them; the whole set is `test-vectors.json`), <https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb/test-vectors.json>, converted by `scripts/generate_hpke_fixtures.py --source DIR` | `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6` | IETF Trust (RFC 9180) |

Kept: the 64 vectors of the suites this library has (DHKEM(P-256, HKDF-SHA256) and DHKEM(X25519, HKDF-SHA256); HKDF-SHA256
and HKDF-SHA512; AES-128-GCM, AES-256-GCM, ChaCha20Poly1305 and export-only; Base, PSK, Auth and AuthPSK), each with its
three exports and, of its 257 encryptions, the six sequence numbers the RFC prints (0, 1, 2, 4, 255, 256): 288
encryptions and 192 exports, about 160 kB. Left out: the 64 vectors of DHKEM(P-521) and DHKEM(X448).

## secp256k1

| Fixture | Source | Source SHA-256 | Licence |
|---|---|---|---|
| `bip340.txt` | BIP-340's `test-vectors.csv`, <https://github.com/bitcoin/bips/blob/a7f91321f25b5be8d93e901775621c21519e80b7/bip-0340/test-vectors.csv>, converted by `scripts/generate_wycheproof_fixtures.py --bip340` (19 vectors) | `34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d` | BSD-2-Clause (BIP-340) |
| `bip341.txt` | BIP-341's `wallet-test-vectors.json`, <https://github.com/bitcoin/bips/blob/8455d73ddfd763c1057e176d4919b0b061c786f6/bip-0341/wallet-test-vectors.json>, converted by `scripts/generate_taproot_fixtures.py --source DIR` (7 output keys with their 12 leaves and control blocks, 7 key-path signatures) | `403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f` | BSD-3-Clause (BIP-341) |
| `rfc6979_secp256k1.txt` | RFC 6979 signatures over secp256k1 with SHA-256 and low-S: rows 1 and 2 are the values published with the curve's RFC 6979 test suites (key 1, "Satoshi Nakamoto" and "All those moments will be lost in time..."); all 16 rows (4 keys x 4 messages) were produced by `@noble/curves` 1.6.0 (MIT), `secp256k1.sign(sha256(m), key, {lowS: true})`, an independent implementation | - | MIT (the oracle) |

RFC 6979's own vectors (appendix A.2.5, P-256 with SHA-256, "sample" and "test") are written into
`tests/secp256k1/rfc6979_test.cpp`, which checks the nonce generator for any 256-bit order.

## BIP-32 and SLIP-10 (`hd/`)

Converted by `scripts/generate_hd_fixtures.py --source DIR`, which refuses a source whose SHA-256 differs.

| Fixture | Source | Source SHA-256 | Licence |
|---|---|---|---|
| `hd/bip32.txt` | BIP-32's test vectors 1 to 5, <https://github.com/bitcoin/bips/blob/a7f91321f25b5be8d93e901775621c21519e80b7/bip-0032.mediawiki> (17 chains, 16 invalid keys) | `e5e00a8289db2f681052cf24a745320afc225e66b25d1e489a7c884d2fc7f11f` | BSD-2-Clause (BIP-32) |
| `hd/slip10.txt` | SLIP-10's secp256k1 and ed25519 test vectors 1 and 2, <https://github.com/satoshilabs/slips/blob/02e7b618deb32952acf77aceb0b6ba984c2420b5/slip-0010.md> (12 rows each) | `dbd5a324f2a6014bf78fc8cfa85833e4a16256a02283b93d648fccba18ed1ce7` | CC-BY-SA-4.0 (the SLIPs repository) |

## BIP-39 (`bip39/trezor_english.txt`)

- Source: Trezor's reference vectors for BIP-39,
  <https://github.com/trezor/python-mnemonic/blob/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/vectors.json>, the
  `english` array (24 vectors: entropy, mnemonic, seed with the passphrase "TREZOR", BIP-32 master `xprv`).
- SHA-256 of `vectors.json`: `fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8`.
- Licence: MIT (python-mnemonic, Copyright (c) 2013-2016 Pavol Rusnak).
- Script: `scripts/generate_bip39_wordlist.py --source DIR`.

The English word list itself is compiled into `include/snicholls/crypto/bip39/wordlist.hpp` by the same script, from
<https://github.com/bitcoin/bips/blob/a7f91321f25b5be8d93e901775621c21519e80b7/bip-0039/english.txt>, SHA-256
`2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda` (the value published with the BIP and checked by
every BIP-39 implementation). The word lists are part of BIP-39, whose header states `License: MIT`. The CTest
`generated.bip39_wordlist_is_official` recomputes that SHA-256 from the header's words, offline.

## FN-DSA, Falcon (`fndsa/`)

The known-answer tests of the Falcon round-3 submission, `falcon-round3.zip` from <https://falcon-sign.info>
(archive SHA-256 `d625407dbda9e5835f610aaeba1147e029988a6610e0107dfd292033138e1d47`), which implements the Falcon
specification version 1.2 (2020-10-01); MIT. No FIPS 206, final or draft, and no ACVP vectors for FN-DSA existed on
2026-12-03. Converted by `scripts/generate_fndsa_fixtures.py --source <the archive's KAT directory>`.

| Fixture | Source file | Source SHA-256 | Tests |
|---|---|---|---|
| `fndsa/falcon512_kat.txt` | `KAT/falcon512-KAT.rsp` (the first 25 of 100: public key, message, signed message) | `dd75c946fdedef4ec46a2bee7e10c65c9126f1a839b9ced6921fd45f7354b5cd` | 25 |
| `fndsa/falcon1024_kat.txt` | `KAT/falcon1024-KAT.rsp` (the same) | `036a0bf5260573cec44977284dfef756cd1143db9961b981bd1fb55828acb20d` | 25 |

The signed messages are in the NIST API's layout (specification 3.11.6). The specification's own signature
encodings (3.11.3: padded, unpadded, fixed width) have no published vectors: the test frames each known-answer
signature's nonce and polynomial in all three and verifies them. Row 0 of the Falcon-512 fixture is also compiled
in (`tests/support/snicholls/crypto/test/falcon_kat.hpp`), for the compile-time check, the demo and the benchmark;
a test compares the two.

## HQC (`hqc/`)

The known-answer tests of the HQC team's reference implementation, <https://gitlab.com/pqc-hqc/hqc>, release
`v5.1.0` (commit `06567ccbad10580d78dd7863b15d23f41076d57f`, 2026-10-26), which implements the HQC specification
version 5.1 (2026-11-09, <https://pqc-hqc.org>); public domain. No NIST standard or ACVP vectors existed for HQC on
2026-12-03. Converted by `scripts/generate_hqc_fixtures.py --source <checkout>`.

| Fixture | Source file | Source SHA-256 | Tests |
|---|---|---|---|
| `hqc/hqc_1_kat.txt` | `kats/ref/hqc-1/PQCkemKAT_32.rsp` (every test; the key and the ciphertext as their SHA-256) | `c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e` | 100 |
| `hqc/hqc_3_kat.txt` | `kats/ref/hqc-3/PQCkemKAT_32.rsp` (the same) | `7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff` | 100 |
| `hqc/hqc_5_kat.txt` | `kats/ref/hqc-5/PQCkemKAT_32.rsp` (the same) | `e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb` | 100 |
| `hqc/hqc_1_rs.txt` | `kats/rs/hqc-1/rs.tv` (Reed-Solomon decodings: the first 25 of each of the 8 scenarios) | `745b727bbbd679649346d41e799bd8d07afd9fab1e955c5a4c8371786b41c2a3` | 200 |
| `hqc/hqc_3_rs.txt` | `kats/rs/hqc-3/rs.tv` (the same) | `57b316d844a53d47dcdc9ee6e120cbe30d815bec4ac0aa753d8c10d0dcc81f76` | 200 |
| `hqc/hqc_5_rs.txt` | `kats/rs/hqc-5/rs.tv` (the same) | `c84b656037b87e1d880ddbee6297a06bb23ebcf4a715da738835947c0be07785` | 200 |

The known-answer files give each test's 48-byte seed for the NIST AES-256 counter-mode DRBG of the PQC test harness
(`lib/nist-rng/rng.c`), from which the reference draws the key's seed, then the message, then the salt. The test
(`tests/hqc/hqc_test.cpp`) has that generator, for itself only, and reproduces every key, ciphertext and shared
secret from the seed. The reference's `kats/x86_64/avx256` files are byte for byte the same as `kats/ref`; its
`intermediates_values` files (one verbose run a set) are not converted.

## Addresses (`address/`)

Converted by `scripts/generate_address_fixtures.py --source DIR`, which refuses a source whose SHA-256 differs.

| Fixture | Source | Revision | Source SHA-256 | Licence |
|---|---|---|---|---|
| `address/bech32.txt`, `address/segwit.txt` | BIP-173, <https://github.com/bitcoin/bips/blob/a7f91321f25b5be8d93e901775621c21519e80b7/bip-0173.mediawiki>, "Test vectors" | bips `a7f91321` | `b19eab06b264bbd15ad7f7d640fa34de8f4a8809fba8a6ecc3e165545b27a543` | BSD-2-Clause (the BIP's header) |
| the same | BIP-350, <https://github.com/bitcoin/bips/blob/a7f91321f25b5be8d93e901775621c21519e80b7/bip-0350.mediawiki>, "Test vectors" | bips `a7f91321` | `63634b06aa8bae88b31929674736e74964c4598684269ac2b0b140c43a7a0dec` | BSD-2-Clause (the BIP's header) |
| `address/base58.txt` | Bitcoin Core, <https://github.com/bitcoin/bitcoin/blob/110183746150428e6385880c79f8c5733b1361ba/src/test/data/base58_encode_decode.json> | tag `v28.0`, commit `11018374` | `73006fdb9d8337117bf330c1900974a1242f2e61fd6a1b77217328dbc4b72025` | MIT |

`bech32.txt` lines are `variant valid|invalid <hex of the string>` (hex, because BIP-173's invalid strings include a
space, DEL, 0x80 and 0xFF). `segwit.txt` lines are `bip173|bip350 valid|invalid <address> <scriptPubKey>`: BIP-350
supersedes BIP-173's valid addresses of versions 1 to 16 (written with bech32, now required to be bech32m), and the
test checks that those three are refused.

Short vectors are written into the tests with their sources: the addresses and WIF keys of private key 1 (every
Bitcoin library's), BIP-32 test vector 1's master `xprv`, and the XRP Ledger's ACCOUNT_ZERO, ACCOUNT_ONE and genesis
account from the XRPL documentation, <https://github.com/XRPLF/xrpl-dev-portal/blob/7da79fec8e857e77085a0f0d750b8054c4504db1/docs/concepts/accounts/addresses.md>
(SHA-256 `488312c3c7fbe3237e89664d0665638ea584827c7a17d5682f1c4fab08dae347`). The Flickr-alphabet vector and the
decoded payloads of `1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2` and the genesis account were computed with the Python
packages `base58` 2.1.1 and `bech32` 1.2.0 as an independent oracle.

## NIST ACVP (`slhdsa/`)

NIST's Automated Cryptographic Validation Protocol vectors, <https://github.com/usnistgov/ACVP-Server>,
`gen-val/json-files/<algorithm>/internalProjection.json` at tag `v1.1.0.44` (commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`), converted by
`scripts/generate_hash_signature_fixtures.py --source <download dir> --tag v1.1.0.44` (`--check` compares).

| Fixture | Source file | Source SHA-256 | Tests |
|---|---|---|---|
| `slhdsa/acvp_keygen.txt` | `SLH-DSA-keyGen-FIPS205/internalProjection.json` | `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592` | 72 of 120 |
| `slhdsa/acvp_siggen.txt` | `SLH-DSA-sigGen-FIPS205/internalProjection.json` (38 MB) | `88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347` | 68 of 624 |
| `slhdsa/acvp_sigver.txt` | `SLH-DSA-sigVer-FIPS205/internalProjection.json` (31 MB) | `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0` | 20 of 504 |

The SLH-DSA files are a subset, chosen by rules written in the script and never by hand, because a signature is
7,856 to 49,856 bytes and signing with a small (`s`) parameter set takes of the order of a second:

- **keyGen**: all ten tests of each of the six fast (`f`) sets, the first two of each small (`s`) set. All twelve
  parameter sets.
- **sigGen**: the expected signature is kept as its SHA-256, which a byte-for-byte comparison needs and no more.
  For each `f` set, one test from each of its six groups (deterministic and hedged; the internal, pure and pre-hash
  interfaces), and all twelve of the deterministic pre-hash group for the two 128f sets, so each of the twelve
  pre-hash functions is used with both hash families. For each `s` set the deterministic internal test, and for
  the two 128s sets the hedged pure and hedged pre-hash tests as well: ten slow signatures in all. Within a group
  the tests are taken shortest message first, among those of at least 200 bytes where the message is signed
  directly.
- **sigVer**: the signature is kept whole (the file is 504 KB). One test for each of ACVP's seven reasons (valid;
  modified message, R, FORS signature, hypertree signature; one byte short; one byte long) for SLH-DSA-SHA2-128s
  and SLH-DSA-SHAKE-128s, and a valid and a modified signature for SLH-DSA-SHA2-192s, SLH-DSA-SHAKE-256s and
  SLH-DSA-SHA2-128f. The other seven sets' verification is tested on the sigGen signatures and on signatures
  modified by the test itself.

Each line is space-separated, hex fields, `-` for an empty field; each file's header names its fields.

## LMS and HSS (`lms/`)

Converted by `scripts/generate_hash_signature_fixtures.py`: the RFCs' test cases from their plain text
(`--rfc8554 rfc8554.txt`, `--rfc9858 rfc9858.txt`), ACVP's with the SLH-DSA files above (`--source`, `--tag`).

| Fixture | Source | Source SHA-256 | Tests |
|---|---|---|---|
| `lms/rfc8554.txt` | RFC 8554, Appendix F, <https://www.rfc-editor.org/rfc/rfc8554.txt> | `d5bfdbd457dfe7bc5f67cc1f62482999c2f55bf8033f2af56da323f2ffc2c055` | 2 (both) |
| `lms/rfc9858.txt` | RFC 9858, Appendix A, <https://www.rfc-editor.org/rfc/rfc9858.txt> | `87562eee1657467b218c448c608e4605aa1149583e4f2fbf6f3fedfbd000360d` | 4 (all) |
| `lms/acvp_sigver.txt` | ACVP `LMS-sigVer-1.0/internalProjection.json`, tag `v1.1.0.44` | `298bf08f3dab576483b731dc58a4feab18b93e1e741bc6192133285962cf77dd` | 8 (all) |

The RFC fixtures hold each test case's HSS public key, message and HSS signature, each the concatenation of the
values the RFC prints, as its appendix says to read them. RFC 8554's are two-level HSS with SHA-256; RFC 9858's
are one-level with SHA-256/192, SHAKE256/192 and SHAKE256/256. ACVP's file has LMS (not HSS) public keys and
signatures, two groups, both SHA-256/192. NIST SP 800-208 prints no vectors of its own, and Wycheproof has none
for LMS or HSS (its `testvectors_v1/` at the commit above).
## ML-DSA (`mldsa/`)

FIPS 204's vectors from two sources, converted by `scripts/generate_mldsa_fixtures.py --acvp <dir> --acvp-commit <sha>
--wycheproof <dir> --wycheproof-commit <sha>` (`--check` compares, and writes nothing).

NIST ACVP, <https://github.com/usnistgov/ACVP-Server>, `gen-val/json-files/<name>/internalProjection.json` at commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01); a work of the United States Government, in the public domain.

| Fixture | Source | Source SHA-256 | Tests |
|---|---|---|---|
| `mldsa/acvp_keygen.txt` | `ML-DSA-keyGen-FIPS204` | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` | 75 of 75 |
| `mldsa/acvp_siggen.txt` | `ML-DSA-sigGen-FIPS204` | `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6` | 30 of 360 |
| `mldsa/acvp_sigver.txt` | `ML-DSA-sigVer-FIPS204` | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` | 24 of 180 |

Wycheproof, <https://github.com/C2SP/wycheproof>, `testvectors_v1/` at commit
`c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29), Apache-2.0. Its `sign_seed` and `sign_noseed` files carry
NIST's own known answers for the rejection loop among their tests.

| Fixture | Source file | Source SHA-256 | Tests |
|---|---|---|---|
| `mldsa/wycheproof_44_sign_seed.txt` | `mldsa_44_sign_seed_test.json` | `cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd` | 86 of 86 |
| `mldsa/wycheproof_44_sign_noseed.txt` | `mldsa_44_sign_noseed_test.json` | `82191a3caf22c00a2c0686ca7e29dbf45b91b6d1c361bdd5687fb228d423d442` | 73 of 73 |
| `mldsa/wycheproof_44_verify.txt` | `mldsa_44_verify_test.json` | `f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e` | 74 of 180 |
| `mldsa/wycheproof_65_sign_seed.txt` | `mldsa_65_sign_seed_test.json` | `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0` | 105 of 105 |
| `mldsa/wycheproof_65_sign_noseed.txt` | `mldsa_65_sign_noseed_test.json` | `a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223` | 78 of 78 |
| `mldsa/wycheproof_65_verify.txt` | `mldsa_65_verify_test.json` | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` | 91 of 210 |
| `mldsa/wycheproof_87_sign_seed.txt` | `mldsa_87_sign_seed_test.json` | `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e` | 96 of 96 |
| `mldsa/wycheproof_87_sign_noseed.txt` | `mldsa_87_sign_noseed_test.json` | `911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad` | 69 of 69 |
| `mldsa/wycheproof_87_verify.txt` | `mldsa_87_verify_test.json` | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` | 113 of 241 |

An ML-DSA key or signature is thousands of bytes (the twelve source files are 24 MB), so these fixtures, 1.8 MB
together, are kept small in four ways, each stated again in the header of the fixture it applies to:

1. **A value the library must reproduce is given as its SHA-256**: a generated public or private key, a signature
   made. The test hashes what it made; equal digests are equal bytes, so nothing is lost.
2. **A Wycheproof verification test that repeats a signing test is left out**: where its public key, message, context
   and signature are those of a test in the same set's `sign_seed` file, that test already makes the signature, checks
   it byte for byte and verifies it. 71, 75 and 66 tests, listed by tcId in each fixture's header.
3. **A signature a few bytes from an earlier one is written as the difference**, `@<tcId>:<offset>=<hex>,...`
   (Wycheproof makes its invalid signatures by altering valid ones). Nothing is lost.
4. **A subset is taken where tests repeat one check.** ACVP sigGen: from each of its 24 groups the test with the
   shortest message, and two from each pre-hash group, so that each parameter set has every interface (internal,
   external mu, pure, pre-hash), deterministic and hedged, and the twelve pre-hash functions are each signed with
   once. ACVP sigVer: from each of its 12 groups the valid test with the shortest message and one failing test, a
   modified message, z, hint and commitment in turn. Wycheproof verify: of the tests "violate index N in the
   positive / negative direction", every tenth of each direction (35, 44 and 62 left out, listed by tcId).

Nothing is left out for failing: `scripts/generate_mldsa_fixtures.py --all --out <dir>` converts every test of every
file (11.6 MB), and `tests/mldsa/ml_dsa_test.cpp` built with `-DSNICHOLLS_CRYPTO_MLDSA_ALL_VECTORS` and
`SNICHOLLS_CRYPTO_FIXTURE_DIR` set to that directory runs them all.

Lines are space-separated fields, hex for bytes, `-` for an empty field and `none` for an absent one (a Wycheproof
test with no `ctx`, or with `mu` and no `msg`). The Wycheproof fixtures give each group's key once, on a `key - ...`
line before its tests.

## Composite ML-DSA (`composite/rfc10073.txt`)

RFC 10073 (Composite ML-DSA, November 2026), appendix E, read from the RFC's own text,
<https://www.rfc-editor.org/rfc/rfc10073.txt> (SHA-256
`f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0`), by
`scripts/generate_mldsa_fixtures.py --rfc10073 rfc10073.txt`: the appendix's JSON, un-wrapped, its base64 as hex.
Four of its 21 algorithms, those this library has: `id-MLDSA65-Ed25519-SHA512`, and `id-ML-DSA-44`, `-65` and `-87`
on their own. Each line is `algorithm pk sk s sWithContext`, after the message (`m`) and the context of
`sWithContext` (`ctx`). The certificates (`x5c`) and PKCS #8 keys of the appendix are not converted: X.509 is not
this library's. Appendix D's two worked message representatives are short and are written into the test.

## Other implementations (`oracles/`)

Not official vectors: large corpora answered by other implementations, generated by
`scripts/generate_oracle_fixtures.py` from fixed seeds in the oracle image (`docker/oracles`, every toolchain and
package pinned: the base image by digest, Node and rustup by SHA-256, Python by a hashed `requirements.txt`, Node by
`package-lock.json`, Rust by `Cargo.lock`). The oracle programs are `scripts/oracles/{python,node,rust}/`, each
reading JSON lines on stdin. `oracles/manifest.json` records every oracle's version and how many answers it gave;
each fixture's header names its oracles. The CTest `generated.oracle_fixtures_up_to_date` (label `oracle`, `make
oracles`, CI's differential job) regenerates them all and fails on any difference; the `*_oracles_test.cpp` tests
replay them everywhere.

The rule is never a majority vote. A deterministic answer must be the same from every oracle, byte for byte, and
this library must give it. Where implementations follow different rules, each oracle's rule is written in the
generator and its every verdict checked against it, and this library's expected verdict is its own stated rule.
The differences found and stated (each in the fixture's header too):

| Where | Oracle | Its rule | This library |
|---|---|---|---|
| ECDSA recovery, ecrecover | ethers 6.17 | refuses s with the top bit set (s >= 2^255), not EIP-2's s > n/2: an s between n/2 and 2^255 is accepted | `high_s::accept` recovers it, as the precompile does; `high_s::reject` refuses s > n/2 |
| ECDSA verification | libsecp256k1, k256 | low-S only (answered for `accept` after their own normalize) | either policy, chosen by the caller |
| HSS (`hss.txt`) | pyhsslms 2.0.0 | RFC 8554 alone: the levels of an HSS key may use different hash functions | NIST SP 800-208, section 4: every level on the hash function of the top one; a signature whose levels mix them is refused |
| HSS (`hss.txt`) | pyhsslms 2.0.0 | does not look past the last LMS signature: bytes after it are ignored | a signature is exactly its length; anything after it is refused |
| DER | libsecp256k1 | a negative INTEGER, or one at or above n, reads as zero rather than being refused | refuses negative integers; reads r, s >= n as the integer (verification then fails) |
| DER | k256 | refuses r or s outside [1, n - 1] at parse time | parses, then verification refuses |
| SEC1 | libsecp256k1 | reads the hybrid form (0x06 / 0x07) | refuses it, as k256 and noble do |
| Ed25519 verification | OpenSSL 4.0 | decodes A without RFC 8032 5.1.3's canonical checks (y >= p reduced, "negative zero" accepted) | refuses both |
| Ed25519 verification | libsodium, dalek `verify_strict` | refuse small-order A and R | accepts them when the cofactorless equation holds (Wycheproof "acceptable") |
| Ed25519 verification | noble (both modes) | cofactored equation; strict mode refuses small-order A; ZIP-215 mode accepts non-canonical A and R | cofactorless, canonical A, R compared as bytes |
| Ed25519 verification | ed25519-dalek `verify` | A's y may be non-canonical | refuses |
| BIP-39 text | python-mnemonic, ethers, @scure/bip39, bip39 crate | normalise case or whitespace first | canonical text only (CLAUDE.md rule 8); all agree on every canonical text and every checksum, word or length error |
| BIP-32 | bip32 crate 0.6 | seeds of 16, 32 or 64 bytes only | any length from 16 to 64, as BIP-32 |
| BIP-32, SLIP-10 | bitcoinjs bip32, ed25519-hd-key | no derivation along the empty path `m` | the master key |
| Addresses of an xpub's child | ethers, bitcoinjs bip32, the SLIP-10 reference | all refuse a hardened index from a public key; the EIP-55 text is ethers' alone | the same (`errc::hardened_required`) |
| Shamir's secret sharing | shamir-secret-sharing | writes a share as its bytes, then its number; its own splits are random, so it is asked only to rebuild | a share is its number, then its bytes; the generator reorders, the library does not |
| Taproot | bitcoinjs (`payments.p2tr`), tiny-secp256k1 | bitcoinjs gives the output key and address; it has no function for the private key, so the tweaked key is tiny-secp256k1's `privateNegate` and `privateAdd`, as bitcoinjs's own example tweaks a signer, and its public key is checked against the output key before the row is written | `taproot_tweaked_key` |
| Bitcoin addresses of an xpub's child | bitcoinjs for the three addresses on both networks; the child key by every BIP-32 oracle | an extended key's version (xpub, ypub, zpub) does not choose the address: all three kinds are computed for every key | the same: the caller chooses the function |
| RSA SubjectPublicKeyInfo (fuzzing) | OpenSSL 3.0.13 (`d2i_PUBKEY`) | reads an even modulus as a key | refuses it (`errc::invalid_public_key`) |
| RSA SubjectPublicKeyInfo (fuzzing) | OpenSSL 3.0.13 (`d2i_PUBKEY`) | accepts rsaEncryption parameters other than NULL (RFC 3279 requires NULL) | refuses them |
| RSA SubjectPublicKeyInfo (fuzzing) | OpenSSL 3.0.13 (`d2i_PUBKEY`) | reads an INTEGER with its top bit set (negative in DER) as its unsigned magnitude, for the modulus or exponent; OpenSSL 4.0 refuses it | refuses it |
| Paths (fuzzing) | bip32 crate | reads the hardened marks `'` and `h`, not `H` | reads all three, as its grammar states |
| base58check (fuzzing) | python base58 | strips trailing whitespace before decoding | refuses it |
| Segwit | bitcoinjs-lib `fromBech32` | no check of the version range or program length | refuses, as the reference code and the bech32 crate do |
