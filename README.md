# Hybrid Ethereum Wallets for Post-Quantum Security and Secure Migration

CS559 Blockchains group project. Team: HsiangEn Liu, Marcus Izumi, Asya Dente.

We implement and compare four smart contract wallets under a simulated ECDSA
compromise ("Q-day"): an ECDSA-only baseline, an always-hybrid wallet
(ECDSA + hash-based signature), a wallet with a post-quantum recovery key, and a
wallet with time-delayed withdrawals that the post-quantum key can cancel. We
also study migrating funds from an EOA into a protected wallet before and after
Q-day.

## Repository layout

| Path | What lives there | Owner |
| --- | --- | --- |
| `src/` | Solidity wallets and the hash-based verifier | Marcus (wallets), Asya (verifier) |
| `test/` | Foundry tests; `test/vectors/` holds shared test vectors (JSON) | everyone |
| `script/` | Example deployment script (`forge script`) | Marcus |
| `signer/` | Python off-chain signer (key generation, signing, used-key tracking) | HsiangEn |
| `harness/` | Attack, race, migration and cost scenarios on Anvil; see [harness/README.md](harness/README.md) | HsiangEn (migration: Asya) |

## Setup

1. Install Foundry: `curl -L https://foundry.paradigm.xyz | bash`, open a new terminal, then `foundryup`.
2. Clone with dependencies: `git clone --recurse-submodules <repo-url>`
   (already cloned? run `git submodule update --init --recursive`).
3. Python 3.9+ (standard library only, nothing to install).
4. Build and test: `forge build` then `forge test -vv`

## Reproducing results

From the repo root (`anvil` must be on your PATH; the harness starts its own chains):

| Command | What it checks | Expected |
| --- | --- | --- |
| `forge test` | Wallets, verifier, shared test vectors | 87 tests pass |
| `python3 -m unittest discover -s signer` | Python signer, incl. key-reuse refusal | 12 tests pass |
| `python3 -m harness.run` | Parts A–D: normal use, Q-day attacks, races, migration, stuck wallet | 26/26 scenarios pass |
| `python3 -m harness.cost` | Part E: gas, transaction size, signature size, signing time | cost tables printed |

Results are written as CSV files to `harness/results/`. [harness/README.md](harness/README.md) explains every scenario.

## Everyday commands

| Command | What it does |
| --- | --- |
| `forge test -vv` | Run all tests (more `v`s = more detail, `-vvvv` shows full call traces) |
| `forge test --match-test test_ReplayRejected -vvvv` | Run one test with a trace |
| `forge test --gas-report` | Per-function execution gas (excludes calldata and the 21k base cost) |
| `anvil` | Start a local chain at http://127.0.0.1:8545 with 10 funded test accounts |
| `anvil --no-mining` | Local chain that only mines when told to (for transaction-ordering experiments) |
| `cast receipt <txhash>` | Full receipt; `gasUsed` is the number we report |

## Rules

- **Never commit real private keys.** Tests use hard-coded test keys; scripts read `PRIVATE_KEY` from your environment. Anvil's printed keys are public and only safe on a local chain.
- Signed messages are defined by each wallet's `digest()` function; the Lamport key and signature format is in [signer/README.md](signer/README.md).
