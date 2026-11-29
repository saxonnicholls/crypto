# wallet

A command-line wallet built on snicholls-crypto: one BIP-39 mnemonic, and its accounts on the EVM chains, Bitcoin,
TRON and Solana. It shows what the library does end to end, and its key and vault logic (`wallet/keys.hpp`,
`wallet/vault.hpp`) has no operating system in it, so an app can use the same code.

**Experimental and not audited, like the library. Do not use it for funds you cannot lose.**

    wallet new 24 --save main        make a wallet, show its words once, save it behind a password
    wallet new 12 --keys             a throwaway wallet with its private keys shown
    wallet import main               you supply the mnemonic: shown the same way, saved as 'main'
    wallet import --keys             the same without saving: addresses and keys of a mnemonic you type
    wallet list                      saved wallets and their addresses (no password)
    wallet show main                 the four addresses
    wallet show main --keys          and the private keys, each in the form that chain's wallets import
    wallet show main --account 1     the next account on every chain
    wallet derive main "m/44'/60'/0'/0/5"     any path; the chain is read from its coin type
    wallet show - --path "m/49'/0'/0'/0/0"    '-' types the mnemonic instead of naming a saved wallet
    wallet chains                    the networks, which have an endpoint, and the tokens watched
    wallet balance main              native coins and tokens on every configured network (no password)
    wallet balance 0x...             the same for any address: EVM, TRON (T...) or Solana
    wallet send 0.05 ETH BASE main 0xRecipient... --dry-run     check everything, sign nothing
    wallet send 100 USDC ETHEREUM main other-wallet             a token, to another saved wallet
    wallet send 25 USDT TRON main TRecipient... --dry-run       TRC-20; shows the energy and the fee limit
    wallet send 1.5 USDC SOLANA main Recipient...               creates the recipient's token account if needed
    wallet remove main
    wallet selftest

A mnemonic comes from one of two places, and everything after that is the same code:

- **The wallet makes it** (`new`): entropy from the operating system, shown once.
- **You supply it** (`import`, or `-` in place of an alias): typed without echo, tidied (case, extra spaces) and
  checked. A wrong one is explained without repeating any word: the wrong number of words, which word number is not
  in the BIP-39 list, or a failed checksum.

It is built with the tests (`make test`) as `build/apps/wallet/wallet`.

## What it does today, and what it does not

It makes and restores wallets, derives addresses and keys at any path, keeps a wallet under an alias, and reads
balances and sends the native coin and the tokens you list on the EVM chains, TRON and Solana. Nothing watches for
incoming payments or waits for a sent transaction to confirm, and it does not ask a Bitcoin network anything.

| Chain | Standard path | Address | Private key shown as |
|---|---|---|---|
| EVM (Ethereum, BNB Smart Chain, Base, Arbitrum, Optimism, Polygon) | `m/44'/60'/0'/0/0` | `0x...`, EIP-55 | `0x` and 64 hex digits |
| Bitcoin | `m/84'/0'/0'/0/0` (also `49'` and `44'`; coin type `1'` is testnet) | `bc1q...` | WIF |
| TRON | `m/44'/195'/0'/0/0` | `T...` | 64 hex digits |
| Solana | `m/44'/501'/0'/0'` (SLIP-10, hardened throughout) | base58 | base58 of the 64-byte secret key |

## Networks and tokens

Two settings files, looked for in `.credentials/` and then beside the saved wallets (or named with `--rpc-env`,
`--tokens-env`, `SNICHOLLS_WALLET_RPC_ENV`, `SNICHOLLS_WALLET_TOKENS_ENV`):

- `rpc.env`, from `rpc.env.example`: `RPC_<NETWORK>=https://...`, one endpoint a network (QuickNode, Alchemy, your
  own node). A URL holds its API key, so the wallet never prints one, only its host, and passes it to `curl` on
  standard input, not on the command line.
- `tokens.env`, from `tokens.env.example`: `TOKEN_<NETWORK>_<SYMBOL>=<address>`, the tokens to show. The example
  has USDC and USDT on each network.

What the wallet checks before it believes a number:

- every EVM endpoint is asked for its chain id, and one that answers as another chain is refused;
- a token's address must be well formed for its network (an EVM address with its EIP-55 capitals);
- a token's decimals come from the contract, and a different number in `tokens.env` is an error, not a guess;
- on Solana a token balance is read from the wallet's associated token account, and "no token account yet" is
  shown as zero.

Networks: Ethereum, BNB Smart Chain, Base, Arbitrum, Optimism, Polygon, TRON, Solana, and their test networks
(Sepolia, Base Sepolia, BSC testnet, TRON Nile and Shasta, Solana devnet; shown with `--testnets`).

## Sending

    wallet send AMOUNT SYMBOL NETWORK FROM-ALIAS TO [--dry-run] [--yes]

`SYMBOL` is the network's coin or a token from `tokens.env`; `TO` is an address or another saved wallet. Everything
that can be checked is checked before the password is asked for:

- the endpoint answers as the network named, and the token's decimals are the contract's;
- the recipient's address has its EIP-55 capitals (an all-lower-case address is refused: a typing mistake in it
  could not be caught), and is not the zero address or the token's own contract;
- the amount has no more decimal places than the coin or token has, so nothing is rounded;
- the network is asked to run the transfer (`eth_estimateGas`), so one that would fail is refused before it costs
  a fee, and the balance covers the amount and the largest possible fee.

Then the plan is printed: from, to, nonce, gas limit, the most the fee can be, and the hash that would be signed.
**`--dry-run` stops there: nothing is signed and no password is asked for.** Otherwise you type `send` (or pass
`--yes` in a script), give the password, and the wallet signs, checks that its own signature recovers to the
sender's address, and broadcasts. The key must give the address the plan showed, or nothing is signed.

That is the same on every network. What differs:

| | EVM | TRON | Solana |
|---|---|---|---|
| Transaction | EIP-1559, RLP | protobuf: TransferContract, or TriggerSmartContract for a TRC-20 | a legacy message: System transfer, or the Token program's TransferChecked |
| Run first by the network | `eth_estimateGas` | `triggerconstantcontract` (token transfers) | `simulateTransaction` |
| Fee shown | the most it can be: gas limit times max fee | bandwidth, energy at the network's price, and 1.1 TRX if the recipient has never been used | the fee, and the rent of a token account if the recipient has none |
| Recipient check | EIP-55 capitals required | base58check (built into the address) | no checksum exists: must be a point on the curve, so a program's account or most typing mistakes are refused |
| Refused as well | zero address, the token's contract | the sender itself, the token's contract | a new account sent less than the rent minimum; leaving the sender below it |
| Options | `--nonce`, `--gas`, `--max-fee-gwei`, `--priority-gwei`, `--offline` | `--fee-limit TRX` | |

A TRON node older than java-tron 4.3 does not say how much energy a token transfer takes, so the wallet asks
for `--fee-limit` there instead of guessing; and where a node has no `broadcasthex` the wallet uses the older
`broadcasttransaction`. Both were met on a 2020 development image; current nodes need neither.

On TRON the fee check does not know about staked energy or bandwidth, so a wallet that relies on them needs enough
TRX to cover the burn all the same. On Solana balances are read at the "finalized" level, a few seconds behind a
transaction just sent, and the blockhash is fetched again after the password is typed, since one lasts about a
minute.

On EVM the transaction is EIP-1559; the fee defaults to twice the latest base fee plus the node's suggested priority fee,
or `--max-fee-gwei` and `--priority-gwei`. `--nonce` and `--gas` override what the network says. `--offline` asks
no network at all: it signs with the nonce, gas and fees you give and prints the raw transaction, to broadcast from
another machine. RLP is base-encode-decode's (pinned for this application only).

## Secrets

- The words are shown once, each in its own colour, and cleared from the screen when you press Enter. A terminal's
  scrollback may keep them; `--keep` leaves them up.
- Typed secrets (a mnemonic, a password) are never echoed and never taken from the command line, where other
  programs could read them. When input is not a terminal each prompt reads one line of standard input, so a script
  can drive it.
- `--passphrase` asks for a BIP-39 passphrase (the "25th word"). It is never stored; a saved wallet records only
  that one is needed.
- Private keys are printed only with `--keys`.
- Random numbers come from the operating system (`getentropy`); a failure makes no wallet.

## A saved wallet

One file per alias in `~/.snicholls-wallet` (or `SNICHOLLS_WALLET_HOME`), readable by its owner only. The format is
in `wallet/vault.hpp`: the mnemonic, padded so its length does not show, sealed with XChaCha20-Poly1305 under a key
that scrypt (N = 2^17, about 128 MiB and half a second) derives from the password. The standard addresses are stored
beside it in the clear so `list` needs no password, and are authenticated with it, so they cannot be edited.

The password is the only protection of that file. Paper is still the backup.

## Building on it

Commands are a table (`snicholls::wallet::commands()`); a program adds its own and calls `run`, as `main.cpp` does.
