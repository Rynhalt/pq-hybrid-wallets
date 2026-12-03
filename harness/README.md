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
Run a whole part with e.g. `python3 -m harness.run partA`.

| Part | Name | Wallet | Status |
| --- | --- | --- | --- |
| A basic | `partA_baseline` | Baseline | done: two withdrawals, nonce advances |
| A basic | `partA_hybrid` | Hybrid | done: two ECDSA+Lamport withdrawals, key rotates 0→1→2, signer refuses reuse (A7) |
| A basic | `partA_recovery` | Recovery | done: ECDSA withdraw uses no PQ key, freeze, withdraw refused (`WalletFrozen`), recover sweeps all |
| A basic | `partA_timedelay` | TimeDelay | done: execute refused before delay (`TooEarly`), executes after; cancel in window; cancelAll |
| B/C attack | `qday_baseline` | Baseline | done: stolen ECDSA key drains the wallet |
| B/C attack | `qday_hybrid` | Hybrid | done: ECDSA-only attacker and Lamport replay both rejected |
| B/C attack | `race_baseline` | Baseline | done: same-block race, higher tip wins (ordering template) |
| B/C attack | recovery / time-delay Q-day | Recovery, TimeDelay | TODO: attacker withdraw vs owner freeze/recover race; attacker request vs owner cancel, before and after the deadline |
| B/C attack | PQ-key-only / both keys | all | TODO: attacker holds only the recovery key, or both keys |
| B/C attack | replay / modified / invalid / reused key | all | TODO (hybrid replay done) |
| D migration | before Q-day / after Q-day / pre-registration | EOA → wallet | TODO: needs Marcus + Asya's migration scripts |
| E cost | gas, tx size, signature size, signing time | all | partly: every row already records `gasUsed`; summary table TODO |

## Adding a scenario

1. Create `scenarios/<name>.py` with a function decorated `@scenario("<name>", "<Wallet>", "<description>")`.
2. Import it at the bottom of `scenarios/__init__.py`.
3. Use `ctx.record(...)` for every tx you want in the results and `ctx.check(...)` for expected outcomes.
