# Drives the wallet as a script would: input is not a terminal, so each prompt reads one line of standard input.
# Uses the published all-zero-entropy mnemonic, a temporary store and a cheap scrypt cost.
file(REMOVE_RECURSE ${WORK})
file(MAKE_DIRECTORY ${WORK})
set(ENV{SNICHOLLS_WALLET_HOME} ${WORK}/store)
set(ENV{SNICHOLLS_WALLET_SCRYPT_N} 1024)
# no settings from the machine running the test: the tests that need endpoints name their own files
set(ENV{SNICHOLLS_WALLET_RPC_ENV} ${WORK}/no-rpc.env)
set(ENV{SNICHOLLS_WALLET_TOKENS_ENV} ${WORK}/no-tokens.env)
set(words "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")

function(wallet expect_status input out_var)
    file(WRITE ${WORK}/input.txt "${input}")
    execute_process(COMMAND ${WALLET} ${ARGN} INPUT_FILE ${WORK}/input.txt OUTPUT_VARIABLE out ERROR_VARIABLE err RESULT_VARIABLE status)
    if(NOT status EQUAL expect_status)
        message(FATAL_ERROR "wallet ${ARGN}: exit ${status}, expected ${expect_status}\n${out}\n${err}")
    endif()
    set(${out_var} "${out}" PARENT_SCOPE)
endfunction()

function(expect text out)
    string(FIND "${out}" "${text}" at)
    if(at EQUAL -1)
        message(FATAL_ERROR "expected '${text}' in:\n${out}")
    endif()
endfunction()

function(refuse text out)
    string(FIND "${out}" "${text}" at)
    if(NOT at EQUAL -1)
        message(FATAL_ERROR "did not expect '${text}' in:\n${out}")
    endif()
endfunction()

# import: mnemonic, then the new password
wallet(0 "${words}\ncorrect horse battery\n" out import test)
expect("0x9858EfFD232B4033E47d90003D41EC34EcaEda94" "${out}")
expect("Saved as 'test'" "${out}")

# a second import under the same alias is refused
wallet(1 "${words}\ncorrect horse battery\n" out import test)

# list needs no password and shows the four addresses
wallet(0 "" out list)
expect("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu" "${out}")
expect("TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH" "${out}")
expect("HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk" "${out}")

# show with the password: addresses, no keys
wallet(0 "correct horse battery\n" out show test)
expect("0x9858EfFD232B4033E47d90003D41EC34EcaEda94" "${out}")
refuse("PRIVATE KEY" "${out}")

# show --keys: BIP-84's published WIF key for this mnemonic
wallet(0 "correct horse battery\n" out show test --keys)
expect("KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d" "${out}")
expect("0x1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727" "${out}")

# send, offline: a 1 ETH transfer signed with no network gives exactly the bytes other tools decode; --dry-run
# with the same fields asks for no password and signs nothing; and nothing is signed without consent
wallet(0 "correct horse battery\n" out send 1 ETH ETHEREUM test 0x000000000000000000000000000000000000dEaD
       --offline --nonce 7 --gas 21000 --max-fee-gwei 20 --priority-gwei 1 --yes)
expect("0x02f8730107843b9aca008504a817c80082520894000000000000000000000000000000000000dead880de0b6b3a764000080c080a096aba4d2468581cd337973d5d63b992bad129e9b71ebaf1d9bddf3c7470b3647a069aef9162340349e02584537aaf554b62ddabdff422cb3b3cb8e04d56acfbd7e" "${out}")
expect("0x3a831e446195f27062b817ace79a7aa504b158a56de96cbe1f90bf24850dcc4d" "${out}")
wallet(0 "" out send 1 ETH ETHEREUM test 0x000000000000000000000000000000000000dEaD
       --offline --nonce 7 --gas 21000 --max-fee-gwei 20 --priority-gwei 1 --dry-run)
expect("signing hash 0xce34794f0e659c853461ce22d94e9bd6f93147129bf5b04540959e86196b842b" "${out}")
expect("Nothing was signed" "${out}")
refuse("raw " "${out}")
wallet(1 "correct horse battery\n" out send 1 ETH ETHEREUM test 0x000000000000000000000000000000000000dEaD
       --offline --nonce 7 --gas 21000 --max-fee-gwei 20 --priority-gwei 1)
refuse("raw " "${out}")
# a recipient without its checksum, the zero address, too many decimals, a network that cannot send yet
wallet(1 "" out send 1 ETH ETHEREUM test 0x000000000000000000000000000000000000dead --offline --nonce 7 --gas 21000 --max-fee-gwei 20 --priority-gwei 1 --dry-run)
wallet(1 "" out send 1 ETH ETHEREUM test 0x0000000000000000000000000000000000000000 --offline --nonce 7 --gas 21000 --max-fee-gwei 20 --priority-gwei 1 --dry-run)
wallet(1 "" out send 0.0000000000000000001 ETH ETHEREUM test 0x000000000000000000000000000000000000dEaD --offline --nonce 7 --gas 21000 --max-fee-gwei 20 --priority-gwei 1 --dry-run)
# TRON and Solana: an address of another chain is not a recipient, --offline is refused, and with no endpoint
# configured nothing is attempted
wallet(1 "" out send 1 SOL SOLANA test 0x000000000000000000000000000000000000dEaD --dry-run)
wallet(1 "" out send 1 TRX TRON test HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk --dry-run)
wallet(1 "" out send 1 SOL SOLANA test Hh8QwFUA6MtVu1qAoq12ucvFHNwCcVTV7hpWjeY1Hztb --offline --dry-run)
wallet(1 "" out send 1 TRX TRON test TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t --dry-run)
wallet(1 "" out send 1 SOL SOLANA test Hh8QwFUA6MtVu1qAoq12ucvFHNwCcVTV7hpWjeY1Hztb --dry-run)

# a new path: the second EVM address, and a Bitcoin legacy path
wallet(0 "correct horse battery\n" out derive test "m/44'/60'/0'/0/1")
expect("0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0" "${out}")
wallet(0 "correct horse battery\n" out show test --path "m/44'/0'/0'/0/0" --path "m/44'/501'/1'/0'")
expect("1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA" "${out}")
expect("Hh8QwFUA6MtVu1qAoq12ucvFHNwCcVTV7hpWjeY1Hztb" "${out}")

# a wrong password, a path of an unknown coin, a Solana path that is not hardened
wallet(1 "wrong password here\n" out show test)
wallet(2 "correct horse battery\n" out show test --path "m/44'/9999'/0'/0/0")
wallet(1 "correct horse battery\n" out show test --path "m/44'/501'/0'/0")

# the mnemonic typed directly, untidily
wallet(0 "  Abandon abandon abandon abandon abandon abandon  abandon abandon abandon abandon abandon ABOUT \n" out show -)
expect("0x9858EfFD232B4033E47d90003D41EC34EcaEda94" "${out}")
wallet(1 "abandon abandon abandon\n" out show -)

# import without an alias shows the wallet and saves nothing; the three ways a typed mnemonic is wrong are told apart
wallet(0 "${words}\n" out import --keys)
expect("KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d" "${out}")
refuse("Saved as" "${out}")
function(wallet_error input text)
    file(WRITE ${WORK}/input.txt "${input}")
    execute_process(COMMAND ${WALLET} import INPUT_FILE ${WORK}/input.txt OUTPUT_VARIABLE out ERROR_VARIABLE err RESULT_VARIABLE status)
    string(FIND "${err}" "${text}" at)
    if(status EQUAL 0 OR at EQUAL -1)
        message(FATAL_ERROR "expected failure saying '${text}', got exit ${status}:\n${err}")
    endif()
endfunction()
wallet_error("abandon abandon abandon\n" "that is 3 words")
wallet_error("abandon abandon abandon abandon abandon abandom abandon abandon abandon abandon abandon about\n" "word 6 is not in the BIP-39")
wallet_error("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon\n" "checksum is wrong")

# a new wallet saved, reopened, and its first address the same both times
wallet(0 "another password 1\n" out new 12 --save fresh)
string(REGEX MATCH "0x[0-9a-fA-F]+" first "${out}")
wallet(0 "another password 1\n" out show fresh)
expect("${first}" "${out}")

# a damaged file is refused
file(READ ${WORK}/store/test.wallet text)
string(REPLACE "address EVM" "address EVN" text "${text}")
file(WRITE ${WORK}/store/test.wallet "${text}")
wallet(1 "correct horse battery\n" out show test)

wallet(0 "" out remove fresh --yes)
wallet(1 "" out show fresh)

# settings files: a known network and token are listed by host only, an unknown network, a plain-http endpoint and a
# token address with the wrong capitals are refused, and nothing prints the endpoint's key
file(WRITE ${WORK}/rpc.env "RPC_ETHEREUM=https://node.example/v2/SECRETKEY\nexport RPC_SOLANA_DEVNET=\"https://sol.example/SECRETKEY\"\nRPC_MOON=https://x.example\nRPC_BASE=http://node.example\n")
file(WRITE ${WORK}/tokens.env "TOKEN_ETHEREUM_USDC=0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48,6\nTOKEN_ETHEREUM_BAD=0xa0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48\nTOKEN_SOLANA_DEVNET_USDC=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v\n")
file(WRITE ${WORK}/input.txt "")
execute_process(COMMAND ${WALLET} chains --rpc-env ${WORK}/rpc.env --tokens-env ${WORK}/tokens.env INPUT_FILE ${WORK}/input.txt
                OUTPUT_VARIABLE out ERROR_VARIABLE err RESULT_VARIABLE status)
if(NOT status EQUAL 0)
    message(FATAL_ERROR "wallet chains: exit ${status}\n${out}\n${err}")
endif()
expect("node.example" "${out}")
expect("sol.example" "${out}")
expect("USDC" "${out}")
refuse("SECRETKEY" "${out}${err}")
refuse("BAD" "${out}")
expect("RPC_MOON: not a network" "${err}")
expect("RPC_BASE: the endpoint must be an https" "${err}")
expect("TOKEN_ETHEREUM_BAD: not a valid" "${err}")
