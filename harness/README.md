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

| Name | Wallet | Status |
| --- | --- | --- |
| `qday_baseline` | Baseline | done: stolen ECDSA key drains the wallet |
| `qday_hybrid` | Hybrid | done: ECDSA-only attacker and Lamport replay both rejected |
| `race_baseline` | Baseline | done: same-block race, higher tip wins (ordering template) |
| `qday_recovery` | Recovery | TODO: attacker withdraws with ECDSA vs owner freezes/recovers with Lamport key; race the two |
| `qday_timedelay` | TimeDelay | TODO: attacker queues a withdrawal, owner cancels with Lamport key before the delay; race cancel vs execute at the deadline |
| `migration_pre_qday` | EOA → wallet | TODO: move funds from an EOA into a protected wallet before Q-day |
| `migration_post_qday` | EOA → wallet | TODO: same after Q-day; attacker front-runs the migration tx |
| `gas_comparison` | all | TODO: same withdrawal on every wallet, one row each, for the report table |

## Adding a scenario

1. Create `scenarios/<name>.py` with a function decorated `@scenario("<name>", "<Wallet>", "<description>")`.
2. Import it at the bottom of `scenarios/__init__.py`.
3. Use `ctx.record(...)` for every tx you want in the results and `ctx.check(...)` for expected outcomes.
