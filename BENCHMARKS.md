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
| `ParseExtendedPublicKey` | 14.94 us | 1.00x |  |
| `PublicChildAlone` | 133.19 us | 8.92x |  |
| `EthereumAddressAt` | 132.78 us | 8.89x |  |
| `TronAddressAt` | 137.09 us | 9.18x |  |
| `P2wpkhAddressAt` | 137.75 us | 9.22x |  |

## aes128_gcm_benchmark

`benchmarks/aead/aes128_gcm_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `AeadAes128GcmSeal/64` | 72.76 us | 1.00x |  |
| `AeadAes128GcmSeal/1024` | 839.88 us | 11.54x |  |
| `AeadAes128GcmSeal/16384` | 12.77 ms | 175.55x |  |
| `AeadAes128GcmOpen/64` | 74.49 us | 1.02x |  |
| `AeadAes128GcmOpen/1024` | 781.38 us | 10.74x |  |
| `AeadAes128GcmOpen/16384` | 11.97 ms | 164.54x |  |

## aes256_gcm_benchmark

`benchmarks/aead/aes256_gcm_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `AeadAes256GcmSeal/64` | 100.91 us | 1.00x |  |
| `AeadAes256GcmSeal/1024` | 1.07 ms | 10.63x |  |
| `AeadAes256GcmOpen/64` | 100.63 us | 1.00x |  |
| `AeadAes256GcmOpen/1024` | 1.08 ms | 10.69x |  |
| `AeadAes256KeyWrap` | 386.51 us | 3.84x |  |

## base58_benchmark

`benchmarks/address/base58_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `Base58EncodeAddress` | 516.9 ns | 1.46x |  |
| `Base58DecodeAddress` | 353.2 ns | 1.00x |  |
| `Base58checkEncodeAddress` | 1.21 us | 3.43x |  |
| `Base58checkDecodeAddress` | 1.02 us | 2.88x |  |
| `Base58checkEncodeExtendedKey` | 7.13 us | 20.18x |  |
| `Base58checkDecodeExtendedKey` | 4.57 us | 12.93x |  |

## bech32_benchmark

`benchmarks/address/bech32_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `SegwitEncodeP2wpkh` | 217.5 ns | 1.00x |  |
| `SegwitDecodeP2wpkh` | 441.2 ns | 2.03x |  |
| `SegwitEncodeTaproot` | 420.5 ns | 1.93x |  |
| `SegwitDecodeTaproot` | 643.4 ns | 2.96x |  |

## bip32_benchmark

`benchmarks/hd/bip32_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `MasterFromSeed` | 2.21 us | 1.00x |  |
| `HardenedChild` | 141.27 us | 64.01x |  |
| `NonHardenedChild` | 135.11 us | 61.22x |  |
| `Bip44EthereumPath` | 672.15 us | 304.55x |  |
| `PublicChild` | 137.11 us | 62.12x |  |
| `Slip10SolanaPath` | 360.96 us | 163.55x |  |

## chacha20_poly1305_benchmark

`benchmarks/aead/chacha20_poly1305_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `AeadChaCha20Poly1305Seal/64` | 525.6 ns | 1.00x |  |
| `AeadChaCha20Poly1305Seal/16384` | 74.92 us | 142.55x |  |
| `AeadXChaCha20Poly1305Open/64` | 617.0 ns | 1.17x |  |
| `AeadXChaCha20Poly1305Open/16384` | 69.97 us | 133.12x |  |

## composite_mldsa65_ed25519_benchmark

`benchmarks/composite/mldsa65_ed25519_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `PrivateKeyFromBytes` | 362.52 us | 1.24x |  |
| `SignDeterministic` | 1.08 ms | 3.72x |  |
| `Verify` | 297.85 us | 1.02x |  |
| `VerifyRefusedInTheFirstHalf` | 291.36 us | 1.00x |  |

## ecdsa_benchmark

`benchmarks/secp256k1/ecdsa_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `PublicKey` | 128.01 us | 11.72x |  |
| `Sign` | 156.53 us | 14.33x |  |
| `Verify` | 182.92 us | 16.75x |  |
| `Recover` | 195.00 us | 17.85x |  |
| `ParsePublicKeyCompressed` | 10.92 us | 1.00x |  |

## ed25519_benchmark

`benchmarks/curve25519/ed25519_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `Ed25519KeyPairFromSeed` | 69.95 us | 1.50x |  |
| `Ed25519Sign` | 72.67 us | 1.56x |  |
| `Ed25519Verify` | 82.72 us | 1.78x |  |
| `Edwards25519MulBaseConstantTime` | 59.75 us | 1.29x |  |
| `Edwards25519MulPublicVariableTime` | 46.49 us | 1.00x |  |

## fn_dsa_benchmark

`benchmarks/fndsa/fn_dsa_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `FnDsa512PublicKeyFromBytes` | 4.72 us | 3.41x |  |
| `FnDsa512Open` | 16.71 us | 12.08x |  |
| `FnDsa512HashToPoint` | 6.54 us | 4.73x |  |
| `FnDsa512DecodeCompressed` | 1.38 us | 1.00x |  |
| `FnDsa512VerifyPoint` | 8.78 us | 6.34x |  |

## hpke_benchmark

`benchmarks/hpke/hpke_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `HpkeSetupBaseS<x_suite>` | 140.26 us | 255.54x |  |
| `HpkeSetupBaseS<p_suite>` | 421.96 us | 768.75x |  |
| `HpkeSetupBaseR<x_suite>` | 75.42 us | 137.40x |  |
| `HpkeSetupBaseR<p_suite>` | 219.42 us | 399.75x |  |
| `HpkeSetupAuthPskS<x_suite>` | 204.71 us | 372.94x |  |
| `HpkeSetupAuthPskS<p_suite>` | 633.21 us | 1153.60x |  |
| `HpkeSetupAuthPskR<x_suite>` | 144.12 us | 262.57x |  |
| `HpkeSetupAuthPskR<p_suite>` | 421.45 us | 767.83x |  |
| `HpkeContextSeal<x_suite>/64` | 548.9 ns | 1.00x |  |
| `HpkeContextSeal<x_suite>/16384` | 71.89 us | 130.97x |  |
| `HpkeContextSeal<p_suite>/64` | 99.40 us | 181.09x |  |
| `HpkeContextSeal<p_suite>/16384` | 16.35 ms | 29795.25x |  |
| `HpkeContextSealAndOpen<x_suite>/64` | 1.10 us | 2.00x |  |
| `HpkeContextSealAndOpen<x_suite>/16384` | 144.02 us | 262.38x |  |
| `HpkeContextSealAndOpen<p_suite>/64` | 199.70 us | 363.83x |  |
| `HpkeContextSealAndOpen<p_suite>/16384` | 32.75 ms | 59658.71x |  |
| `HpkeExport32<x_suite>` | 1.36 us | 2.47x |  |
| `HpkeExport32<p_suite>` | 1.95 us | 3.56x |  |
| `HpkeSingleShotSeal<x_suite>` | 142.31 us | 259.26x |  |
| `HpkeSingleShotSeal<p_suite>` | 503.83 us | 917.91x |  |
| `HpkeSingleShotOpen<x_suite>` | 76.56 us | 139.49x |  |
| `HpkeSingleShotOpen<p_suite>` | 291.53 us | 531.12x |  |

## hpke_kem_benchmark

`benchmarks/hpke/kem_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `HpkeKemDeriveKeyPair<hpke::dhkem_x25519_hkdf_sha256>` | 65.73 us | 1.00x |  |
| `HpkeKemDeriveKeyPair<hpke::dhkem_p256_hkdf_sha256>` | 209.95 us | 3.19x |  |
| `HpkeKemEncap<hpke::dhkem_x25519_hkdf_sha256>` | 133.10 us | 2.03x |  |
| `HpkeKemEncap<hpke::dhkem_p256_hkdf_sha256>` | 423.10 us | 6.44x |  |
| `HpkeKemDecap<hpke::dhkem_x25519_hkdf_sha256>` | 66.92 us | 1.02x |  |
| `HpkeKemDecap<hpke::dhkem_p256_hkdf_sha256>` | 209.49 us | 3.19x |  |
| `HpkeKemAuthEncap<hpke::dhkem_x25519_hkdf_sha256>` | 197.68 us | 3.01x |  |
| `HpkeKemAuthEncap<hpke::dhkem_p256_hkdf_sha256>` | 672.59 us | 10.23x |  |
| `HpkeKemAuthDecap<hpke::dhkem_x25519_hkdf_sha256>` | 131.00 us | 1.99x |  |
| `HpkeKemAuthDecap<hpke::dhkem_p256_hkdf_sha256>` | 414.54 us | 6.31x |  |

## hqc_benchmark

`benchmarks/hqc/hqc_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `HqcGenerateKeyPair<hqc::hqc_1>` | 1.38 ms | 1.03x |  |
| `HqcEncapsulate<hqc::hqc_1>` | 2.73 ms | 2.04x |  |
| `HqcDecapsulate<hqc::hqc_1>` | 5.56 ms | 4.16x |  |
| `HqcGenerateKeyPair<hqc::hqc_3>` | 4.11 ms | 3.07x |  |
| `HqcEncapsulate<hqc::hqc_3>` | 8.21 ms | 6.14x |  |
| `HqcDecapsulate<hqc::hqc_3>` | 16.60 ms | 12.41x |  |
| `HqcDecapsulateRejected<hqc::hqc_3>` | 16.46 ms | 12.30x |  |
| `HqcGenerateKeyPair<hqc::hqc_5>` | 8.81 ms | 6.59x |  |
| `HqcEncapsulate<hqc::hqc_5>` | 17.88 ms | 13.37x |  |
| `HqcDecapsulate<hqc::hqc_5>` | 35.37 ms | 26.43x |  |
| `HqcMultiply<hqc::hqc_1>` | 1.34 ms | 1.00x |  |
| `HqcMultiply<hqc::hqc_3>` | 3.99 ms | 2.98x |  |
| `HqcMultiply<hqc::hqc_5>` | 8.70 ms | 6.51x |  |

## jose_ecdh_es_benchmark

`benchmarks/jose/ecdh_es_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `JoseConcatKdf<16>` | 704.2 ns | 1.01x |  |
| `JoseConcatKdf<32>` | 693.9 ns | 1.00x |  |
| `JoseConcatKdf<64>` | 1.40 us | 2.02x |  |
| `JoseEcdhEsX25519` | 65.03 us | 93.72x |  |
| `JoseEcdhEsP256` | 209.25 us | 301.56x |  |

## kem_xwing_benchmark

`benchmarks/kem/xwing_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `XWingKeyGen` | 115.42 us | 1.00x |  |
| `XWingEncapsulate` | 184.47 us | 1.60x |  |
| `XWingDecapsulateFromSeed` | 246.84 us | 2.14x |  |
| `XWingDecapsulateExpanded` | 131.62 us | 1.14x |  |

## lms_lms_benchmark

`benchmarks/lms/lms_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `HssVerifyOneLevelSha256_192W8` | 1.45 ms | 24033.96x |  |
| `HssVerifyTwoLevelsSha256W8` | 3.93 ms | 65278.74x |  |
| `HssPublicKeyParse` | 60.2 ns | 1.00x |  |

## mldsa_ml_dsa_benchmark

`benchmarks/mldsa/ml_dsa_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `KeyGenFromSeed<mldsa::ml_dsa_44>` | 127.98 us | 1.06x |  |
| `KeyGenFromSeed<mldsa::ml_dsa_65>` | 235.48 us | 1.95x |  |
| `KeyGenFromSeed<mldsa::ml_dsa_87>` | 394.80 us | 3.27x |  |
| `PrivateKeyFromBytes<mldsa::ml_dsa_44>` | 120.86 us | 1.00x |  |
| `PrivateKeyFromBytes<mldsa::ml_dsa_65>` | 190.43 us | 1.58x |  |
| `PrivateKeyFromBytes<mldsa::ml_dsa_87>` | 335.36 us | 2.77x |  |
| `SignDeterministic<mldsa::ml_dsa_44>` | 569.27 us | 4.71x |  |
| `SignDeterministic<mldsa::ml_dsa_65>` | 973.72 us | 8.06x |  |
| `SignDeterministic<mldsa::ml_dsa_87>` | 1.15 ms | 9.53x |  |
| `Verify<mldsa::ml_dsa_44>` | 136.12 us | 1.13x |  |
| `Verify<mldsa::ml_dsa_65>` | 214.83 us | 1.78x |  |
| `Verify<mldsa::ml_dsa_87>` | 356.33 us | 2.95x |  |
| `HashSignSha512OneMegabyte65` | 4.67 ms | 38.63x |  |

## mlkem_ml_kem_benchmark

`benchmarks/mlkem/ml_kem_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `MlKem512KeyGen` | 33.07 us | 11.48x |  |
| `MlKem768KeyGen` | 51.05 us | 17.73x |  |
| `MlKem1024KeyGen` | 77.60 us | 26.94x |  |
| `MlKem512Encaps` | 34.10 us | 11.84x |  |
| `MlKem768Encaps` | 55.19 us | 19.16x |  |
| `MlKem1024Encaps` | 81.63 us | 28.34x |  |
| `MlKem512Decaps` | 44.81 us | 15.56x |  |
| `MlKem768Decaps` | 69.14 us | 24.01x |  |
| `MlKem1024Decaps` | 105.91 us | 36.77x |  |
| `MlKem768DecapsImplicitRejection` | 71.34 us | 24.77x |  |
| `MlKem768ReadEncapsulationKey` | 2.88 us | 1.00x |  |

## mnemonic_benchmark

`benchmarks/bip39/mnemonic_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `EntropyToText` | 64.89 us | 1.13x |  |
| `ParseText` | 57.28 us | 1.00x |  |
| `MnemonicToSeed` | 1.73 ms | 30.16x |  |

## p256_ecdh_benchmark

`benchmarks/p256/ecdh_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `P256SharedSecret` | 206.86 us | 1.00x |  |

## p256_ecdsa_benchmark

`benchmarks/p256/ecdsa_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `P256PublicKey` | 201.22 us | 1.00x |  |
| `P256Sign` | 222.58 us | 1.11x |  |
| `P256Verify` | 255.17 us | 1.27x |  |

## p384_ecdh_benchmark

`benchmarks/p384/ecdh_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `P384SharedSecret` | 613.31 us | 1.00x |  |

## p384_ecdsa_benchmark

`benchmarks/p384/ecdsa_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `P384PublicKey` | 633.69 us | 1.00x |  |
| `P384Verify` | 750.18 us | 1.18x |  |

## rsa_benchmark

`benchmarks/rsa/rsa_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `RsaKeyFromSpki` | 78.65 us | 1.98x |  |
| `RsaVerifyRs256` | 39.78 us | 1.00x |  |
| `RsaVerifyPs256` | 42.69 us | 1.07x |  |

## rsa_sign_benchmark

`benchmarks/rsa/sign_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `RsaSign2048` | 1.36 ms | 1.00x |  |
| `RsaReadPrivateKey2048` | 1.66 ms | 1.22x |  |

## schnorr_benchmark

`benchmarks/secp256k1/schnorr_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `XonlyPublicKey` | 128.46 us | 1.00x |  |
| `SchnorrSign` | 263.22 us | 2.05x |  |
| `SchnorrVerify` | 176.42 us | 1.37x |  |

## sharing_shamir_benchmark

`benchmarks/sharing/shamir_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `Split<3, 2>` | 861.2 ns | 2.28x |  |
| `Split<5, 3>` | 1.36 us | 3.60x |  |
| `Split<9, 5>` | 5.60 us | 14.86x |  |
| `Combine<3, 2, 2>` | 377.0 ns | 1.00x |  |
| `Combine<3, 2, 3>` | 730.5 ns | 1.94x |  |
| `Combine<5, 3, 3>` | 532.1 ns | 1.41x |  |
| `Combine<9, 5, 5>` | 995.0 ns | 2.64x |  |
| `Combine<9, 5, 9>` | 4.74 us | 12.56x |  |

## slhdsa_slh_dsa_benchmark

`benchmarks/slhdsa/slh_dsa_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `SlhDsaKeyGen<slhdsa::sha2_128s>` | 120.56 ms | 118.38x |  |
| `SlhDsaSign<slhdsa::sha2_128s>` | 923.89 ms | 907.16x |  |
| `SlhDsaVerify<slhdsa::sha2_128s>` | 1.02 ms | 1.00x |  |
| `SlhDsaKeyGen<slhdsa::sha2_128f>` | 1.62 ms | 1.59x |  |
| `SlhDsaSign<slhdsa::sha2_128f>` | 42.56 ms | 41.79x |  |
| `SlhDsaVerify<slhdsa::sha2_128f>` | 2.28 ms | 2.24x |  |
| `SlhDsaKeyGen<slhdsa::shake_128s>` | 167.23 ms | 164.20x |  |
| `SlhDsaSign<slhdsa::shake_128s>` | 1.28 s | 1253.38x |  |
| `SlhDsaVerify<slhdsa::shake_128s>` | 1.21 ms | 1.19x |  |
| `SlhDsaKeyGen<slhdsa::shake_128f>` | 2.58 ms | 2.54x |  |
| `SlhDsaSign<slhdsa::shake_128f>` | 68.62 ms | 67.38x |  |
| `SlhDsaVerify<slhdsa::shake_128f>` | 3.41 ms | 3.35x |  |
| `SlhDsaKeyGen<slhdsa::sha2_256f>` | 6.35 ms | 6.23x |  |
| `SlhDsaSign<slhdsa::sha2_256f>` | 137.62 ms | 135.13x |  |
| `SlhDsaVerify<slhdsa::sha2_256f>` | 3.50 ms | 3.44x |  |
| `SlhDsaKeyGen<slhdsa::shake_256f>` | 10.30 ms | 10.11x |  |
| `SlhDsaSign<slhdsa::shake_256f>` | 218.74 ms | 214.78x |  |
| `SlhDsaVerify<slhdsa::shake_256f>` | 5.40 ms | 5.30x |  |

## taproot_benchmark

`benchmarks/secp256k1/taproot_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `TaprootOutputKey` | 145.47 us | 147.92x |  |
| `TaprootTweakedKey` | 129.50 us | 131.68x |  |
| `TapleafHash` | 983.4 ns | 1.00x |  |
| `P2trAddress` | 143.32 us | 145.74x |  |

## x25519_benchmark

`benchmarks/curve25519/x25519_benchmark.cpp`

| benchmark | time | relative | throughput |
| --- | ---: | ---: | ---: |
| `X25519PublicKey` | 62.54 us | 1.00x |  |
| `X25519SharedSecret` | 62.93 us | 1.01x |  |
