# The comparison benchmarks: this library timed beside libsecp256k1, libsodium, OpenSSL and liboqs on the same inputs.
# Test-only, built with -DSNICHOLLS_CRYPTO_BUILD_COMPARE=ON in the oracle image (docker/oracles), where the C
# libraries are installed; none of them is reachable from the snicholls::crypto target. compare/run.sh builds and
# runs it and scripts/compare_md.py writes COMPARISON.md.
find_package(PkgConfig REQUIRED)
pkg_check_modules(SNICHOLLS_COMPARE_SECP256K1 REQUIRED IMPORTED_TARGET libsecp256k1)
pkg_check_modules(SNICHOLLS_COMPARE_SODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(SNICHOLLS_COMPARE_OQS REQUIRED IMPORTED_TARGET liboqs)
find_package(OpenSSL 3.0 REQUIRED)

add_executable(snicholls_crypto_compare compare.cpp)
target_link_libraries(snicholls_crypto_compare PRIVATE snicholls::crypto benchmark::benchmark
    PkgConfig::SNICHOLLS_COMPARE_SECP256K1 PkgConfig::SNICHOLLS_COMPARE_SODIUM PkgConfig::SNICHOLLS_COMPARE_OQS OpenSSL::Crypto)
target_include_directories(snicholls_crypto_compare PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_definitions(snicholls_crypto_compare PRIVATE NDEBUG OPENSSL_SUPPRESS_DEPRECATED)
target_compile_options(snicholls_crypto_compare PRIVATE -Wall -Wextra -Wpedantic)
if(SNICHOLLS_CRYPTO_WERROR)
    target_compile_options(snicholls_crypto_compare PRIVATE -Werror)
endif()

# A smoke run: the libraries agree, and every benchmark runs once
add_test(NAME compare.smoke COMMAND snicholls_crypto_compare --benchmark_min_time=0.01s)
set_tests_properties(compare.smoke PROPERTIES LABELS compare TIMEOUT 600)
