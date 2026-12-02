# Benchmarks

Every benchmark checks its result against an official test vector before it times anything, and refuses
to run if they disagree (CLAUDE.md, "Benchmarks"). Where a hand-written equivalent exists it is timed beside
the library on identical data. Only Release numbers mean anything; a header quotes its own numbers in its
**Performance** section.

**This file is generated.** Do not edit it: run

    make benchmarks                      # every benchmark, about a minute
    scripts/benchmarks_md.py --filter X  # one file's sections; the rest are kept

and commit the result. The "relative" column is each row's time over the fastest row in its file.

| | |
| --- | --- |
| date | 2026-12-03 |
| machine | Intel(R) Xeon(R) W-3245 CPU @ 3.20GHz, 32 CPUs |
| OS | Darwin 25.6.0 |
| compiler | AppleClang 17.0.0.17000309 |
| build | Release, `build-bench` |
| min time per benchmark | 0.5 s |

## address_derived_benchmark

`benchmarks/address/derived_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `ParseExtendedPublicKey` | 20.19 us | 1.00x |  |
| `PublicChildAlone` | 184.77 us | 9.15x |  |
| `EthereumAddressAt` | 177.25 us | 8.78x |  |
| `TronAddressAt` | 199.53 us | 9.88x |  |
| `P2wpkhAddressAt` | 184.22 us | 9.12x |  |

## aes128_gcm_benchmark

`benchmarks/aead/aes128_gcm_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `AeadAes128GcmSeal/64` | 92.23 us | 1.00x |  |
| `AeadAes128GcmSeal/1024` | 953.20 us | 10.34x |  |
| `AeadAes128GcmSeal/16384` | 15.29 ms | 165.73x |  |
| `AeadAes128GcmOpen/64` | 102.24 us | 1.11x |  |
| `AeadAes128GcmOpen/1024` | 1.07 ms | 11.63x |  |
| `AeadAes128GcmOpen/16384` | 16.07 ms | 174.20x |  |

## aes256_gcm_benchmark

`benchmarks/aead/aes256_gcm_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `AeadAes256GcmSeal/64` | 131.21 us | 1.01x |  |
| `AeadAes256GcmSeal/1024` | 1.47 ms | 11.29x |  |
| `AeadAes256GcmOpen/64` | 130.32 us | 1.00x |  |
| `AeadAes256GcmOpen/1024` | 1.32 ms | 10.15x |  |
| `AeadAes256KeyWrap` | 547.01 us | 4.20x |  |

## base58_benchmark

`benchmarks/address/base58_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `Base58EncodeAddress` | 706.4 ns | 1.32x |  |
| `Base58DecodeAddress` | 534.9 ns | 1.00x |  |
| `Base58checkEncodeAddress` | 1.53 us | 2.86x |  |
| `Base58checkDecodeAddress` | 1.22 us | 2.27x |  |
| `Base58checkEncodeExtendedKey` | 8.65 us | 16.16x |  |
| `Base58checkDecodeExtendedKey` | 6.62 us | 12.38x |  |

## bech32_benchmark

`benchmarks/address/bech32_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `SegwitEncodeP2wpkh` | 321.1 ns | 1.00x |  |
| `SegwitDecodeP2wpkh` | 501.3 ns | 1.56x |  |
| `SegwitEncodeTaproot` | 529.8 ns | 1.65x |  |
| `SegwitDecodeTaproot` | 802.4 ns | 2.50x |  |

## bip32_benchmark

`benchmarks/hd/bip32_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `MasterFromSeed` | 3.08 us | 1.00x |  |
| `HardenedChild` | 170.71 us | 55.35x |  |
| `NonHardenedChild` | 172.45 us | 55.91x |  |
| `Bip44EthereumPath` | 836.47 us | 271.20x |  |
| `PublicChild` | 166.42 us | 53.96x |  |
| `Slip10SolanaPath` | 600.74 us | 194.77x |  |

## chacha20_poly1305_benchmark

`benchmarks/aead/chacha20_poly1305_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `AeadChaCha20Poly1305Seal/64` | 711.8 ns | 1.00x |  |
| `AeadChaCha20Poly1305Seal/16384` | 99.98 us | 140.46x |  |
| `AeadXChaCha20Poly1305Open/64` | 775.2 ns | 1.09x |  |
| `AeadXChaCha20Poly1305Open/16384` | 91.97 us | 129.21x |  |

## ecdsa_benchmark

`benchmarks/secp256k1/ecdsa_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `PublicKey` | 162.66 us | 12.81x |  |
| `Sign` | 215.21 us | 16.95x |  |
| `Verify` | 236.92 us | 18.66x |  |
| `Recover` | 245.80 us | 19.36x |  |
| `ParsePublicKeyCompressed` | 12.69 us | 1.00x |  |

## ed25519_benchmark

`benchmarks/curve25519/ed25519_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `Ed25519KeyPairFromSeed` | 88.82 us | 1.54x |  |
| `Ed25519Sign` | 104.69 us | 1.82x |  |
| `Ed25519Verify` | 105.39 us | 1.83x |  |
| `Edwards25519MulBaseConstantTime` | 69.70 us | 1.21x |  |
| `Edwards25519MulPublicVariableTime` | 57.58 us | 1.00x |  |

## jose_ecdh_es_benchmark

`benchmarks/jose/ecdh_es_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `JoseConcatKdf<16>` | 776.7 ns | 1.00x |  |
| `JoseConcatKdf<32>` | 787.4 ns | 1.01x |  |
| `JoseConcatKdf<64>` | 1.64 us | 2.11x |  |
| `JoseEcdhEsX25519` | 77.34 us | 99.57x |  |
| `JoseEcdhEsP256` | 241.52 us | 310.98x |  |

## mnemonic_benchmark

`benchmarks/bip39/mnemonic_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `EntropyToText` | 69.52 us | 1.11x |  |
| `ParseText` | 62.74 us | 1.00x |  |
| `MnemonicToSeed` | 2.07 ms | 32.97x |  |

## p256_ecdh_benchmark

`benchmarks/p256/ecdh_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `P256SharedSecret` | 223.91 us | 1.00x |  |

## p256_ecdsa_benchmark

`benchmarks/p256/ecdsa_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `P256PublicKey` | 224.02 us | 1.00x |  |
| `P256Sign` | 266.01 us | 1.19x |  |
| `P256Verify` | 291.43 us | 1.30x |  |

## p384_ecdh_benchmark

`benchmarks/p384/ecdh_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `P384SharedSecret` | 658.78 us | 1.00x |  |

## p384_ecdsa_benchmark

`benchmarks/p384/ecdsa_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `P384PublicKey` | 756.99 us | 1.00x |  |
| `P384Verify` | 895.78 us | 1.18x |  |

## rsa_benchmark

`benchmarks/rsa/rsa_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `RsaKeyFromSpki` | 102.58 us | 2.22x |  |
| `RsaVerifyRs256` | 46.18 us | 1.00x |  |
| `RsaVerifyPs256` | 54.83 us | 1.19x |  |

## rsa_sign_benchmark

`benchmarks/rsa/sign_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `RsaSign2048` | 1.64 ms | 1.00x |  |
| `RsaReadPrivateKey2048` | 1.96 ms | 1.19x |  |

## schnorr_benchmark

`benchmarks/secp256k1/schnorr_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `XonlyPublicKey` | 147.36 us | 1.00x |  |
| `SchnorrSign` | 302.49 us | 2.05x |  |
| `SchnorrVerify` | 219.56 us | 1.49x |  |

## sharing_shamir_benchmark

`benchmarks/sharing/shamir_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `Split<3, 2>` | 959.6 ns | 2.31x |  |
| `Split<5, 3>` | 1.53 us | 3.69x |  |
| `Split<9, 5>` | 6.53 us | 15.74x |  |
| `Combine<3, 2, 2>` | 415.1 ns | 1.00x |  |
| `Combine<3, 2, 3>` | 781.0 ns | 1.88x |  |
| `Combine<5, 3, 3>` | 629.0 ns | 1.52x |  |
| `Combine<9, 5, 5>` | 1.09 us | 2.64x |  |
| `Combine<9, 5, 9>` | 5.60 us | 13.50x |  |

## taproot_benchmark

`benchmarks/secp256k1/taproot_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `TaprootOutputKey` | 153.71 us | 134.52x |  |
| `TaprootTweakedKey` | 142.42 us | 124.64x |  |
| `TapleafHash` | 1.14 us | 1.00x |  |
| `P2trAddress` | 170.68 us | 149.37x |  |

## x25519_benchmark

`benchmarks/curve25519/x25519_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `X25519PublicKey` | 87.26 us | 1.22x |  |
| `X25519SharedSecret` | 71.35 us | 1.00x |  |
