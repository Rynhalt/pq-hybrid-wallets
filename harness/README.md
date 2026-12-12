# Test harness

Runs attack scenarios against the wallets on a local Anvil chain (optionally
`--no-mining`, so we control transaction order within a block) and records
`gasUsed` from receipts. Python standard library + Foundry (`anvil`, `cast`, `forge`); no installs.

```bash
python3 -m harness.run --list         # what scenarios exist
python3 -m harness.run                # build contracts, run everything
python3 -m harness.run qday_hybrid    # one scenario
```

## Structure

| File | Role |
| --- | --- |
| `chain.py` | Starts a fresh `anvil` per scenario, JSON-RPC calls, mining/ordering control (`mine`, `set_automine`, `warp`, `pending`), receipts, revert reasons from tx traces |
| `contracts.py` | Deploys contracts from `out/` artifacts, encodes calls with `cast` (same ABI encoding as `forge test`) |
| `scenarios/__init__.py` | `@scenario` registry and `Context`: actors, Lamport keys (Python signer), `ctx.record`, `ctx.check` |
| `scenarios/*.py` | One file per scenario |
| `results.py` | One CSV row per recorded tx, written to `harness/results/<run id>.csv` (git-ignored) |
| `run.py` | Runs scenarios, prints PASS/FAIL + gas table, saves the CSV |

## How a scenario is set up

- Each scenario gets a **fresh Anvil chain**, so nothing leaks between scenarios.
- Actors are Anvil test accounts: `deployer` (0), `owner` (1), `bob` (2), `attacker` (9).
- **Q-day** = the attacker holds a copy of the owner's ECDSA key (`ctx.attacker_with_owner_ecdsa()`),
  but never the owner's Lamport seed. The attacker can use their own Lamport keys (`ctx.attacker_pq()`).
- Lamport signatures come from the real Python signer (`signer/keystore.py`), so used-key tracking applies.
- `no_mining=True` scenarios leave txs in the mempool until `ctx.chain.mine()`; Anvil orders a block by
  priority fee (`tip_gwei=`), which is how we model front-running.
- `ctx.check(cond, msg)` collects failed expectations instead of stopping, so a run lists everything broken.

## How results are recorded

Every tx passed to `ctx.record(step, actor, tx_hash)` becomes a row:

`run_id, scenario, wallet, step, actor, tx_hash, success, gas_used, block, tx_index, revert_reason, note`

`gas_used` is the receipt's `gasUsed` (includes the 21k base cost and calldata), the number we report.
`block` / `tx_index` show ordering inside a block. `revert_reason` is the wallet's custom error, e.g. `BadPQSignature`.

## Scenarios

Grouped by the test parts in our timeline (mapped from the proposal's Experiments section).
Run a whole part with e.g. `python3 -m harness.run partB`. Attack scenarios (B, C) also write
`harness/results/<run id>-outcomes.csv`: one row per scenario with what the attacker held, ETH stolen,
ETH kept, who controls the wallet, and whether theft was the expected result.

**A, basic (no attacker):** `partA_baseline`, `partA_hybrid`, `partA_recovery`, `partA_timedelay`.

**B, what the attacker holds** (`partB_*`) and **C, order and timing** (`partC_*`):

| Attacker holds / situation | Baseline | Hybrid | Recovery | Time-delay |
| --- | --- | --- | --- | --- |
| ECDSA key | `partB_ecdsa_baseline`: theft | `partB_ecdsa_hybrid`: safe | `partB_ecdsa_recovery`: theft | `partB_ecdsa_timedelay`: safe (owner cancels) |
| Lamport key only | n/a | `partB_pqonly_hybrid`: safe | `partB_pqonly_recovery`: theft | `partB_pqonly_timedelay`: no theft, funds stuck |
| Both keys | (same as ECDSA) | `partB_both_hybrid`: theft | `partB_both_recovery`: theft | `partC_both_timedelay_*`: whoever uses the Lamport key first wins |
| Same-block race | `partC_race_baseline`: theft | `partC_race_hybrid`: safe | `partC_race_recovery_*`: higher fee wins | n/a (queued) |
| Cancel vs deadline | n/a | n/a | n/a | `partC_cancel_before_deadline`: safe, `partC_cancel_after_deadline`: theft |

`partB_invalid_requests` checks replayed, modified, forged and reused-key requests on all four wallets.
"Theft" rows are expected design weaknesses, not bugs: each scenario checks that its expected outcome happens.

**D, migration** (`partD_*`, Asya): moving funds from an ECDSA-only account (EOA) into a hybrid wallet.
`partD_before_qday_hybrid` migrates before Q-day (pre-registration: the wallet's first Lamport commitment is set at deploy) and is safe.
After Q-day it becomes a race on the EOA's nonce: `partD_after_qday_attacker_first` (attacker's higher-fee tx with the same nonce replaces the migration)
and `partD_after_qday_owner_first` (migration confirms first; the attacker's tx is rejected as "nonce too low").
Only the hybrid wallet is tested as the destination: the risky step is the funds leaving the EOA, which is the same for any wallet.

**E, cost:** `python3 -m harness.cost` runs the Part A scenarios plus the migration deposit and writes
`results/<run>-costs.csv` (gasUsed, ratio to the baseline withdraw, calldata bytes, signature + public-key bytes per action)
and `results/<run>-signer.csv` (Python signer timing: Lamport keygen, sign, off-chain verify; median of 20).
Every per-tx row in `<run>.csv` also records `gas_used` and `calldata_bytes`.

**Stuck wallet** (`stuck_resend_hybrid`): a withdrawal with valid ECDSA + Lamport signatures reverts because the wallet is short of funds.
The revert also undoes the nonce bump and key rotation, so the wallet still expects key 0 while the signer refuses to reuse it.
The fix needs no contract change: top up the wallet and resend the identical transaction. The digest is unchanged, so the old
signatures stay valid and no new Lamport secrets are revealed (the amount and recipient cannot change).

## Adding a scenario

1. Create `scenarios/<name>.py` with a function decorated `@scenario("<name>", "<Wallet>", "<description>")`.
2. Import it at the bottom of `scenarios/__init__.py`.
3. Use `ctx.record(...)` for every tx you want in the results and `ctx.check(...)` for expected outcomes.
