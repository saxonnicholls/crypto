# Comparison with other libraries

The same operation on the same inputs, in one process on one machine: this library beside libsecp256k1,
libsodium, OpenSSL and liboqs. Before anything is timed the libraries are made to agree, byte for byte where
the operation is deterministic and by verifying each other's signature where it is not; a disagreement
refuses the run (`compare/compare.cpp`). HQC is the one exception, explained below.

**This file is generated.** Do not edit it: run `make compare` and commit the result.

How to read it:

- "ratio" is this library's time over the fastest other library's: 2.00x means this library takes twice as
  long, 0.50x half as long.
- The other libraries use hand-written assembly and vector instructions for these operations where they have
  them (OpenSSL's AES-GCM, ChaCha20, P-256 and RSA; libsodium's ChaCha20 and Curve25519; libsecp256k1's field
  arithmetic; liboqs's AVX2 or NEON code for ML-KEM and ML-DSA, chosen at run time, and OpenSSL's SHA-2
  under its SLH-DSA). This library is portable C++ with none, and every secret path in it is constant time.
- **HQC is timed, not matched.** It is not a standard yet: this library follows version 5.1 of its
  specification (2026-11-09) and liboqs 0.16.0 the version of 2025-08-22, so neither opens the other's
  ciphertext. The parameters, the sizes and the work are the same.
- ML-DSA signing is hedged in both libraries: the number of rejected attempts varies, and the time is the
  mean. liboqs's key generation and HQC encapsulation draw their randomness inside the timed call.
- The numbers are from a container, so they rank and give ratios; they are not a machine's best.

| | |
| --- | --- |
| date | 2026-12-07 |
| machine | Intel(R) Xeon(R) W-3245 CPU @ 3.20GHz |
| OS | Ubuntu 24.04.5 LTS, x86_64 (the oracle image) |
| compiler | Ubuntu clang version 18.1.3 (1ubuntu1), Release |
| compared with | libsecp256k1 0.8.0, libsodium 1.0.22, liboqs 0.16.0, OpenSSL 3.0.13 |
| min time per benchmark | 0.5 s |

| operation | snicholls | libsecp256k1 | libsodium | OpenSSL | liboqs | ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Secp256k1PublicKey` | 140.60 us | 19.08 us |  |  |  | 7.37x |
| `Secp256k1EcdsaSign` | 167.66 us | 28.64 us |  |  |  | 5.85x |
| `Secp256k1EcdsaVerify` | 193.86 us | 33.34 us |  |  |  | 5.81x |
| `Secp256k1EcdsaRecover` | 204.94 us | 37.74 us |  |  |  | 5.43x |
| `Secp256k1SchnorrSign` | 275.37 us | 20.62 us |  |  |  | 13.36x |
| `Secp256k1SchnorrVerify` | 186.68 us | 33.60 us |  |  |  | 5.56x |
| `Ed25519Sign` | 75.22 us |  | 19.28 us | 43.73 us |  | 3.90x |
| `Ed25519Verify` | 89.95 us |  | 55.53 us | 115.50 us |  | 1.62x |
| `X25519SharedSecret` | 70.79 us |  | 37.38 us | 37.42 us |  | 1.89x |
| `P256EcdsaSign` | 231.58 us |  |  | 20.59 us |  | 11.25x |
| `P256EcdsaVerify` | 266.47 us |  |  | 60.92 us |  | 4.37x |
| `P256SharedSecret` | 211.93 us |  |  | 46.57 us |  | 4.55x |
| `Rsa2048Sign` | 1.32 ms |  |  | 554.76 us |  | 2.38x |
| `Rsa2048Verify` | 41.54 us |  |  | 18.99 us |  | 2.19x |
| `ChaCha20Poly1305Seal, 64 bytes` | 559 ns |  | 312 ns | 1.02 us |  | 1.79x |
| `ChaCha20Poly1305Seal, 1,024 bytes` | 5.22 us |  | 1.06 us | 1.65 us |  | 4.94x |
| `ChaCha20Poly1305Seal, 16,384 bytes` | 80.33 us |  | 13.92 us | 8.56 us |  | 9.39x |
| `Aes256GcmSeal, 64 bytes` | 153.90 us |  | 154 ns | 957 ns |  | 999.62x |
| `Aes256GcmSeal, 1,024 bytes` | 1.63 ms |  | 439 ns | 1.23 us |  | 3725.03x |
| `Aes256GcmSeal, 16,384 bytes` | 25.31 ms |  | 5.12 us | 5.40 us |  | 4945.61x |
| `MlKem768KeyGen` | 56.50 us |  |  |  | 10.66 us | 5.30x |
| `MlKem768Encapsulate` | 65.45 us |  |  |  | 11.84 us | 5.53x |
| `MlKem768Decapsulate` | 81.99 us |  |  |  | 15.34 us | 5.34x |
| `Hqc3KeyGen` | 4.33 ms |  |  |  | 4.87 ms | 0.89x |
| `Hqc3Encapsulate` | 8.96 ms |  |  |  | 10.31 ms | 0.87x |
| `Hqc3Decapsulate` | 17.25 ms |  |  |  | 14.42 ms | 1.20x |
| `MlDsa65KeyGen` | 230.47 us |  |  |  | 41.59 us | 5.54x |
| `MlDsa65Sign` | 984.12 us |  |  |  | 123.52 us | 7.97x |
| `MlDsa65Verify` | 218.82 us |  |  |  | 38.96 us | 5.62x |
| `SlhDsaSha2128fKeyGen` | 1.71 ms |  |  |  | 1.15 ms | 1.48x |
| `SlhDsaSha2128fSign` | 44.96 ms |  |  |  | 26.87 ms | 1.67x |
| `SlhDsaSha2128fVerify` | 2.39 ms |  |  |  | 1.69 ms | 1.41x |
