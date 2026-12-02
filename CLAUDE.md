# snicholls-crypto

Header-only C++20 library of elliptic curves, signatures and wallet key derivation for the snicholls libraries:
secp256k1 (ECDSA with RFC 6979 nonces, low-S, public-key recovery, BIP-340 Schnorr), Ed25519 and X25519, BIP-39
mnemonics, BIP-32 and SLIP-10 derivation, the BIP-44 family of paths, and the address encodings (base58 with any
alphabet, base58check, bech32 and bech32m, segwit addresses). It pins snicholls-core and nothing else.
Namespace `snicholls::crypto`, include root `<snicholls/crypto/...>`, CMake target `snicholls::crypto`.

Signing code holds private keys, so it lives here, apart from core: one place where every secret-dependent path is
constant-time and reviewed together. Hashes, MACs and KDFs are core's (constexpr, no secrets of their own to protect
beyond wiping). Base58 and bech32 live here (decided 2026-11-20: they do not fit base-encode-decode's bit-group
codec design, and wallet formats are their only users); hex digits are core's.

## The family: placement, versions and standards (MUST)

This repository is one of the snicholls libraries. The family's standards (how we write C++; tests, demos and benchmarks against known libraries; interfaces as a concept and its virtual twin; documentation; Docker; the security model) are in tooling's [STANDARDS.md](https://github.com/saxonnicholls/tooling/blob/main/STANDARDS.md). Which repository owns what, and the one version of every library, are kept in the owner's private `internal/` documents (`REPO_LAYOUT.md`, `LIBRARIES.md`): read them before adding code if you have access.

- **Owns:** every secret-key, constant-time path: secp256k1, Ed25519, X25519, BIP-39/32/44, SLIP-10, addresses (base58, bech32, EIP-55), TOTP and HOTP, AES-GCM and envelope encryption; its WebAssembly and React Native builds, so web and mobile sign with the same code.
- **Never:** hashes, MACs and KDFs (core's); key custody, KMS and chain clients (the libraries above).
- **Pins:** core.
- **Code is written once.** Search the family before writing anything. A copy, in a demo, a test, a script or a Dockerfile, is a defect: the best version wins and the others are deleted.
- **One version of every library, ours and third-party:** pinned by tag only, never a branch tip or an untagged commit, at the same tag as everywhere else in the family. A repository without a release takes `v0.1.0` first.
- **Interfaces twice:** every pure virtual interface has its concept twin, with adapters both ways and one conformance kit.
- **Always tests, a demo and a benchmark**, tested against known libraries wherever possible; as much as possible at compile time.
- **Docker** from tooling's base images; **secrets** in the git-ignored `.credentials/<service>.env`, with committed `.env.example` templates; the rest of the security model and the documentation standard as STANDARDS.md says.

## Authorship and commits

This library is the author's own work. Commits are authored by the repository owner and carry **no AI attribution**:
no `Co-Authored-By` trailers, no "Generated with" lines, in commit messages, pull request descriptions, file headers,
README, CHANGELOG or this file. Every source file starts with the banner

    //
    //  <name>.hpp
    //  snicholls-crypto
    //
    //  Copyright 2010-2026 Saxon Herschel Nicholls
    //

It may become public: no file and no commit names a private repository, product, person, credential or local path.
`scripts/check_public.py` (run by `make check`) refuses the known private names and absolute home paths.

## Design rules (MUST)

1. **Every operation on secret data is constant-time.** A private key, a nonce, a seed, a chain code, a mnemonic's
   entropy and anything derived from them never decides a branch, a loop bound or a memory index. Conditions become
   masks (`constant_time.hpp`: `mask_*`, `select`, `conditional_swap`); table lookups scan every entry; scalar
   multiplication is a 4-bit fixed window over complete addition formulas (secp256k1) or a Montgomery ladder /
   fixed window with constant-time selection (Curve25519); inversions are Fermat with a public exponent.
2. **Secrets are wiped.** Key material lives in `secret_bytes<N>` (wiped on destruction, moves wipe the source, copies
   only by `clone()`, reached by `reveal()`) or in a type that wipes in its destructor. Intermediates on the stack are
   wiped with `secure_wipe` before returning.
3. **Public-data paths may be variable time, and say so.** Verification, public-key recovery, decoding a public key or
   a signature: their inputs are public. Each such function says "variable time; public data only" in its
   documentation, and none of them is ever called with a secret.
4. **constexpr where it does not conflict with constant time.** Field and scalar arithmetic, point arithmetic, the
   hashes, derivation and signing are `constexpr`: constant-time code is ordinary arithmetic, and the barriers
   (`ct::value_barrier`, `secure_wipe`) become plain operations in a constant expression. What is not `constexpr`
   says why in its documentation.
5. **No allocation.** Fixed-size arrays and spans in, `std::array` out. A message to sign is a
   `std::span<const std::uint8_t>`, hashed in a stream.
6. **Results, not exceptions.** Anything that can fail on its input returns `snicholls::result<V, errc>`
   (`error.hpp`, one enumeration for the library). Nothing throws.
7. **No dependency beyond core.** The address encodings a wallet format needs (base58check for `xprv` / `xpub` and
   WIF, bech32 / bech32m for segwit) and the addresses of a key on each chain (`bitcoin`, `ethereum` with EIP-55,
   `tron`, `solana`) are in `address/`, over core's hashes (Keccak-256 among them). Transactions, their encodings
   (RLP, ABI) and chain clients are not: they are the libraries' above.
8. **Strict input.** Non-canonical encodings are rejected, never repaired: a mnemonic that is not lower-case words
   separated by single spaces, a path component with a leading zero, a non-hardened index where only hardened is
   defined (never silently hardened), an `s` above n / 2 where only low-S is accepted.

What is constant-time and what is not is listed per header in its **Guarantees** section; the evidence (the
Valgrind secret-marking check and the timing test) and its limits are in README.md, "Constant time".

9. **What is revealed on purpose goes through `ct::declassify`.** A key's or a mnemonic's validity, a retry of
   probability below 2^-127, the recovery id, a mnemonic's text length: each is a `ct::declassify(...)` call, so
   `grep declassify` is the complete list, and the Valgrind check (`tests/ct/secret_marking.cpp`, CTest label `ct`)
   fails on any other branch or index on a secret. A new secret path is added to that check in the same change.

## Layout

- `include/snicholls/crypto/<name>.hpp` for the shared pieces (`version`, `error`, `constant_time`, `secret`),
  `include/snicholls/crypto/<area>/<name>.hpp` for the algorithms. `crypto.hpp` is the umbrella (applications only).
- Areas: `address/` (`base58`, `base58check`, `bech32`, `bitcoin`, `ethereum`, `tron`, `solana`, `derived`; `snicholls::crypto::address`), `secp256k1/` (`field`,
  `scalar`, `point`, `keys`, `rfc6979`, `ecdsa`, `schnorr`, `taproot`; `snicholls::crypto::secp256k1`), `curve25519/` (`field`,
  `scalar`, `edwards` in `snicholls::crypto::curve25519`; `ed25519`, `x25519` in `snicholls::crypto::ed25519` and
  `snicholls::crypto::x25519`), `bip39/` (`wordlist`, `mnemonic`; `snicholls::crypto::bip39`), `hd/` (`path`,
  `bip32`, `slip10`; `snicholls::crypto::hd`), `rsa/` (`rsa`, verification; `sign`, experimental signing; `snicholls::crypto::rsa`), `p256/` (`field`, `scalar`, `point`,
  `ecdsa`, `ecdh`; `snicholls::crypto::p256`), `p384/` (`field`, `scalar`, `point`, `ecdsa` verification only,
  `ecdh`; `snicholls::crypto::p384`; the NIST curves share `detail/mont.hpp`, `detail/mont_residue.hpp` and
  `detail/weierstrass_a3.hpp`), `jose/` (`ecdh_es`; `snicholls::crypto::jose`), `aead/` (`chacha20_poly1305`, `aes128_gcm`, `aes256_gcm`,
  `aes_key_wrap`; `snicholls::crypto::aead`), `sharing/` (`shamir`; `snicholls::crypto::shamir`), `mlkem/` (`ml_kem`: ML-KEM-512, -768 and -1024;
  `snicholls::crypto::mlkem`), `kem/` (`kem`: the `kem_like` concept, and `kem_conformance`, both in `snicholls::crypto`;
  `xwing`; `snicholls::crypto::xwing`), `hpke/` (`kem`: the KEM concept HPKE takes, DHKEM on X25519 and P-256, X-Wing;
  `hpke`: RFC 9180's suites, contexts and modes; `snicholls::crypto::hpke`), `mldsa/` (`ml_dsa`: ML-DSA-44, -65 and -87;
  `snicholls::crypto::mldsa`), `composite/` (`mldsa65_ed25519`: RFC 10073; `snicholls::crypto::composite::mldsa65_ed25519`),
  `slhdsa/` (`slh_dsa`; `snicholls::crypto::slhdsa`), `lms/` (`lms`, verification only; `snicholls::crypto::lms`), `hqc/`
  (`hqc`: HQC-KEM, specification 5.1; `snicholls::crypto::hqc`), `fndsa/` (`fn_dsa`: Falcon 1.2 verification only;
  `snicholls::crypto::fndsa`). HKDF is core's
  (`hash/kdf.hpp`); ciphers holding keys are crypto's (agreed with core, 24 Nov).
- `detail/` holds internals (`snicholls::crypto::detail` and `<area>::detail`): tested, not demonstrated, not
  documented by Doxygen. `detail/hashes.hpp` adapts core's hashes: see "Waiting on other libraries".
- `tests/`, `demos/` and `benchmarks/` mirror `include/snicholls/crypto/`. `tests/fixtures/` holds the official test
  vectors, each with its provenance in `tests/fixtures/README.md`. `tests/support/` holds test-only helpers.
- Header guards are named, `snicholls_crypto_<path>_hpp`. Macros carry the `SNICHOLLS_CRYPTO_` prefix.

## Versioning and the diamond (MUST)

Semantic versioning; a release is a tag `vX.Y.Z` on a commit where every gate is green. The version is in
`include/snicholls/crypto/version.hpp`, `project(... VERSION)` and the tag; `scripts/check_version.py` compares them.

Crypto takes part in two diamonds, each with core's three rules (first copy wins, `*_require(<minimum>)`,
`*_assert_single_version()`), implemented in `CMakeLists.txt` and `cmake/SnichollsCryptoRequire.cmake` and tested by
`tests/cmake/diamond_test.cmake`:

- **Core's.** Crypto pins core as a submodule at `third_party/core`, by tag (`v0.16.0`; for now a development pin on core's feature/hashes, see "Waiting on other libraries"), and adds it in
  `CMakeLists.txt`; when the top-level project added core first, core skips crypto's copy. Crypto states its minimum
  with `snicholls_core_require(...)`. A pin moves only in a commit of its own,
  `third_party: bump core vX.Y.Z -> vA.B.C`, with every test green; a development pin on an untagged core commit is
  marked as such in its commit message and is replaced by the tag before crypto is released.
- **Its own.** A consumer adds crypto after core:

      add_subdirectory(third_party/core EXCLUDE_FROM_ALL)
      add_subdirectory(third_party/crypto EXCLUDE_FROM_ALL)
      snicholls_core_require(0.16.0)
      snicholls_crypto_require(0.1.0)
      target_link_libraries(my_target PRIVATE snicholls::crypto)
      # last lines of the top-level CMakeLists.txt:
      snicholls_core_assert_single_version()
      snicholls_crypto_assert_single_version()

## Tests (MUST)

Every public entity has tests; a change without tests is not done. GoogleTest (`third_party/googletest`, `v1.18.0`).

- `<area>/<name>.hpp` has `tests/<area>/<name>_test.cpp`, listed in `tests/CMakeLists.txt`;
  `scripts/check_mirror.py` enforces it both ways.
- **Official vectors first**: RFC 6979, RFC 8032, RFC 7748, BIP-32 (vectors 1 to 5), SLIP-10, BIP-39 (Trezor's
  `vectors.json`), BIP-340, and Wycheproof (Apache-2.0) for ECDSA, EdDSA and X25519. Each fixture records where it
  came from and the SHA-256 of the file it was converted from (`tests/fixtures/README.md`); fixtures are converted
  by `scripts/generate_fixtures.py` and never edited by hand.
- Edge cases in the style of libsecp256k1's tests: the point at infinity, r = 0, s = 0, r or s at or above n, high-S,
  invalid and off-curve points, x-coordinates at or above p, small-order Curve25519 points, non-canonical encodings.
- Compile-time facilities are tested at compile time (`static_assert` over field identities, the group law, hashes).
- **Other implementations**: `tests/fixtures/oracles/` holds corpora answered by pinned oracles (libsecp256k1, k256,
  noble, ethers, OpenSSL, libsodium, dalek, python-mnemonic, bitcoinjs and others; `docker/oracles`,
  `scripts/oracles/`), generated by `scripts/generate_oracle_fixtures.py` and replayed by the companion tests
  `<area>/<name>_oracles_test.cpp`. Agreement is byte for byte where the operation is deterministic; where
  implementations' rules differ, each oracle's rule is stated in the generator and checked, never decided by a vote.
  A fixture is regenerated, never edited; `make oracles` is the differential gate.
- **Differential fuzzing**: `fuzz/` (`-DSNICHOLLS_CRYPTO_BUILD_FUZZ=ON`, Clang, in the oracle image) compares the
  library with libsecp256k1, libsodium, OpenSSL and the JSON-lines oracles on random and adversarial input; a
  divergence beyond a stated rule aborts, `fuzz/run.sh` minimises it into `fuzz/regressions/<target>/`, and it is
  committed with the fix as a regression (CTest `fuzz.<target>.regressions`). `fuzz/cryptofuzz/` is the Cryptofuzz
  module for OSS-Fuzz. The C oracles are test-only: `snicholls::crypto` never includes or links them.
- Test names `TEST(<Unit><Aspect>, <BehaviourInPlainWords>)`. CTest labels: `unit`, `demo`, `boundary`, `docs`,
  `benchmark`, `ct` (the Valgrind secret-marking check, where Valgrind is installed), `oracle` (the oracle
  fixtures regenerated and compared, in the oracle image), `fuzz` (the fuzz build's regressions and controls).

## Demos (MUST)

Every public header has `demos/<area>/<name>_demo.cpp`, registered with `snicholls_crypto_add_demo(...)`, exercising
every public function, printing what it does and exiting non-zero if the result is not what it documents. Regions
marked `//! [tag]` are pulled into the documentation with `\snippet`. Demos use only published test keys (the
standards' vectors), never a key that could hold funds.

## Benchmarks (MUST)

Anything with a run-time cost (sign, verify, recover, derive, the mnemonic seed) has a Google Benchmark group
(`third_party/benchmark`, `v1.9.5`, `-DSNICHOLLS_CRYPTO_BUILD_BENCHMARKS=ON`). Each benchmark first checks the
operation against an official vector and refuses to run if it disagrees. Constant-time and variable-time forms of
the same arithmetic are timed side by side where both exist. Only Release numbers mean anything; a smoke run of each
is a CTest (label `benchmark`). `benchmarks/ct/` holds the informational timing test (fixed against random secrets,
Welch's t), which is evidence, not proof.

## Documentation (MUST) - Doxygen

Every public entity is documented with Doxygen; warnings are errors (`docs/Doxyfile.in`). Each header, class or major
function in the family's twelve sections, through the aliases: `\brief`, `\overview`, `\relations`, `\impls`,
`\contracts` (thread safety, exception safety, complexity, **which inputs are secret and whether the path is
constant-time**), `\errors`, `\examples` (a `\snippet` from a compiled demo), `\perf`, `\testing`, `\deps`,
`\gotchas`, `\status`. Members: `\brief`, `\param`, `\tparam`, `\return`. Build: `make docs`.

## Build and gates

    make test            # configure, build, every CTest
    make test-werror     # warnings are errors
    make asan            # Address + UB sanitizers
    make docs            # Doxygen, warnings are errors
    make check           # check_version.py, check_mirror.py, check_public.py
    make ubuntu          # Ubuntu 24.04 (GCC 13, Clang 18, Valgrind, Doxygen) and 26.04 (GCC 15, Clang 21) in Docker
    make ubuntu UBUNTU_FLAGS=--arm64   # the same, then ARM64 GCC 13 as CI's ARM64 leg (emulated on x86-64: slow)
    make single-include  # single_include/snicholls_crypto.hpp for this commit (git-ignored; releases attach theirs)
    make oracles         # the differential gate: the oracle fixtures regenerated in docker/oracles and replayed
    make fuzz            # the differential fuzz harness, 30 seconds a target (fuzz/run.sh 3600: an hour each)
    make demos           # build and run every demo with its output shown (scripts/run_demos.sh)
    make benchmarks      # every benchmark in Release; rewrites BENCHMARKS.md

**The local gate is macOS plus Ubuntu-in-Docker**: `make test-werror`, `make docs`, `make check` on the Mac and
`make ubuntu` (and `make oracles` when a change touches what the oracles cover) before a change is done, with
`UBUNTU_FLAGS=--arm64` when it touches loops over byte buffers, which GCC's vectoriser treats differently on aarch64.
The Docker images carry CI's compilers: GCC 13 and Clang 18 (the ARM64 legs, ubuntu-24.04-arm); GCC 15 and Clang 21
with libstdc++ 15 (the x86-64 legs, ubuntu-latest), configured as CI configures them, GNU Make included, and GCC 15
at `-march=x86-64-v3`, because CI's g++ emits AVX2 code and GCC's overflow warnings change with the vector width.
`.github/workflows/ci.yml` runs the same legs when the repository is hosted.
Docker is shared with other projects: never stop a container or remove an image this repository did not create.

## The family

Crypto is a member of the snicholls family and keeps its rules (core's CLAUDE.md, "The family"): one function in one
place, pins point down, one core version, the same contract in every repository, nothing moved without an order.
In particular a helper that belongs to core (hex digits, a hash) is never added here; it is proposed to core, and a
test-only stand-in, if one is unavoidable, is marked as such and deleted when core has it.

## Waiting on other libraries

- **Hashes (core 0.17.0).** SHA-256, SHA-512, RIPEMD-160, HMAC and PBKDF2 are core's (`hash/`), reached through
  `detail/hashes.hpp`, an adapter that gives them the library's byte types and wipes their states. Core is pinned
  for now at a **development commit** of its feature/hashes branch (564d0c4, not yet on core's public remote); it
  becomes the v0.17.0 tag before crypto is released. PBKDF2 with a two-part salt (BIP-39) uses core's
  `detail::pbkdf2_blocks` until core offers a public form.
- **NFKD.** BIP-39 seeds hash the NFKD form of the mnemonic and passphrase. English mnemonics are ASCII and need
  none; a non-ASCII passphrase is refused (`errc::non_canonical`) unless the caller states it is already NFKD.
  Core's Unicode tables have canonical decomposition (NFD) only; compatibility decomposition would lift the limit.
- **Hex.** `tests/support/snicholls/crypto/test/hex.hpp` is test-only, until core has a hex codec.

## Naming

Boost / standard library style, as core: lower_snake for namespaces, types, functions and variables; CamelCase
template parameters; `SNICHOLLS_CRYPTO_` macros. `noexcept` is accurate.

## Dependencies

| Dependency | Path | Pinned to | Used by |
|---|---|---|---|
| snicholls-core | `third_party/core` | `564d0c4` (development pin, to be `v0.17.0`) | the library |
| GoogleTest | `third_party/googletest` | `v1.18.0` | tests only |
| snicholls-tooling | `third_party/tooling` | `v0.2.1` | the single include and its check (`tooling.conf`); never the library |
| Google Benchmark | `third_party/benchmark` | `v1.9.5` | benchmarks only |
| The oracles | `docker/oracles`, `scripts/oracles/` (locks) | `tests/fixtures/oracles/manifest.json` | differential tests only |

Pin release tags, HTTPS URLs, `shallow = true`; never edit a file inside a submodule; one bump per commit.
