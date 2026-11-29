# The command-line wallet: an application on the library, built with the tests. It needs a POSIX system (a terminal,
# getentropy); the key and vault logic in wallet/keys.hpp and wallet/vault.hpp does not.
if(WIN32)
    return()
endif()

add_executable(snicholls_crypto_wallet main.cpp)
set_target_properties(snicholls_crypto_wallet PROPERTIES OUTPUT_NAME wallet)
target_link_libraries(snicholls_crypto_wallet PRIVATE snicholls::crypto)
# RLP for EVM transactions: base-encode-decode's, pinned for this application only (the library pins core alone).
# SYSTEM: its headers are not held to this project's warning set.
target_include_directories(snicholls_crypto_wallet SYSTEM PRIVATE ${PROJECT_SOURCE_DIR}/third_party/base-encode-decode/BaseEncodeDecode)
snicholls_crypto_test_options(snicholls_crypto_wallet)

add_test(NAME app.wallet.selftest COMMAND snicholls_crypto_wallet selftest)
add_test(NAME app.wallet.round_trip
         COMMAND ${CMAKE_COMMAND} -DWALLET=$<TARGET_FILE:snicholls_crypto_wallet> -DWORK=${CMAKE_CURRENT_BINARY_DIR}/round_trip
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/round_trip_test.cmake)
set_tests_properties(app.wallet.selftest app.wallet.round_trip PROPERTIES LABELS demo)
