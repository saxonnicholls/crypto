# Comparison with other libraries

The same operation on the same inputs, in one process on one machine: this library beside libsecp256k1,
libsodium and OpenSSL. Before anything is timed the libraries are made to agree, byte for byte where the
operation is deterministic and by verifying each other's signature where it is not; a disagreement refuses
the run (`compare/compare.cpp`).

**This file is generated.** Do not edit it: run `make compare` and commit the result.

How to read it:

- "ratio" is this library's time over the fastest other library's: 2.00x means this library takes twice as
  long, 0.50x half as long.
- The other libraries use hand-written assembly and vector instructions for these operations where they have
  them (OpenSSL's AES-GCM, ChaCha20, P-256 and RSA; libsodium's ChaCha20 and Curve25519; libsecp256k1's field
  arithmetic). This library is portable C++ with none, and every secret path in it is constant time.
- The numbers are from a container, so they rank and give ratios; they are not a machine's best.

| | |
| --- | --- |
| date | 2026-12-04 |
| machine | Intel(R) Xeon(R) W-3245 CPU @ 3.20GHz |
| OS | Ubuntu 24.04.5 LTS, x86_64 (the oracle image) |
| compiler | Ubuntu clang version 18.1.3 (1ubuntu1), Release |
| compared with | libsecp256k1 0.8.0, libsodium 1.0.22, OpenSSL 3.0.13 |
| min time per benchmark | 0.2 s |

| operation | snicholls | libsecp256k1 | libsodium | OpenSSL | ratio |
| --- | ---: | ---: | ---: | ---: | ---: |
| `Secp256k1PublicKey` | 145.46 us | 20.46 us |  |  | 7.11x |
| `Secp256k1EcdsaSign` | 181.10 us | 33.32 us |  |  | 5.43x |
| `Secp256k1EcdsaVerify` | 197.25 us | 34.71 us |  |  | 5.68x |
| `Secp256k1EcdsaRecover` | 216.33 us | 43.58 us |  |  | 4.96x |
| `Secp256k1SchnorrSign` | 282.58 us | 21.14 us |  |  | 13.36x |
| `Secp256k1SchnorrVerify` | 188.17 us | 34.43 us |  |  | 5.46x |
| `Ed25519Sign` | 82.03 us |  | 23.32 us | 51.45 us | 3.52x |
| `Ed25519Verify` | 96.68 us |  | 58.22 us | 137.77 us | 1.66x |
| `X25519SharedSecret` | 74.47 us |  | 46.65 us | 40.43 us | 1.84x |
| `P256EcdsaSign` | 239.91 us |  |  | 21.79 us | 11.01x |
| `P256EcdsaVerify` | 271.93 us |  |  | 67.40 us | 4.03x |
| `P256SharedSecret` | 221.56 us |  |  | 52.57 us | 4.21x |
| `Rsa2048Sign` | 1.50 ms |  |  | 600.62 us | 2.49x |
| `Rsa2048Verify` | 47.58 us |  |  | 21.84 us | 2.18x |
| `ChaCha20Poly1305Seal, 64 bytes` | 585 ns |  | 333 ns | 1.01 us | 1.75x |
| `ChaCha20Poly1305Seal, 1,024 bytes` | 5.24 us |  | 1.20 us | 1.65 us | 4.36x |
| `ChaCha20Poly1305Seal, 16,384 bytes` | 82.24 us |  | 13.75 us | 9.05 us | 9.08x |
| `Aes256GcmSeal, 64 bytes` | 160.58 us |  | 153 ns | 975 ns | 1052.85x |
| `Aes256GcmSeal, 1,024 bytes` | 1.69 ms |  | 471 ns | 1.22 us | 3594.44x |
| `Aes256GcmSeal, 16,384 bytes` | 26.30 ms |  | 5.26 us | 5.08 us | 5172.41x |
