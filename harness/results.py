"""How results are recorded.

Every transaction a scenario cares about becomes one Row. A run writes all rows
to harness/results/<run id>.csv (one file per run, never overwritten), plus a
pass/fail line per scenario printed to the terminal.

`gas_used` is the receipt's gasUsed: the number we report (includes the 21k base
cost and calldata, unlike `forge test --gas-report`).
"""

from __future__ import annotations

import csv
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .chain import Chain

RESULTS_DIR = Path(__file__).resolve().parent / "results"


@dataclass
class Row:
    run_id: str
    scenario: str  # e.g. "qday_hybrid"
    wallet: str  # Baseline | Hybrid | Recovery | TimeDelay | EOA
    step: str  # what this tx is, e.g. "attacker withdraw (ECDSA only)"
    actor: str  # owner | attacker | ...
    tx_hash: str
    success: bool
    gas_used: int
    block: int
    tx_index: int  # position inside the block (ordering experiments)
    calldata_bytes: int = 0  # size of the tx input data (Part E: tx size)
    revert_reason: str = ""
    note: str = ""


@dataclass
class Outcome:
    """One row per attack scenario: what the attacker held and what happened."""
    run_id: str
    scenario: str
    wallet: str
    attacker_has: str  # "ECDSA" | "PQ" | "ECDSA+PQ"
    stolen_eth: float
    kept_eth: float  # still with the owner (wallet or owner's safe address)
    owner_control: str  # e.g. "kept", "lost", "regained: 1 PQ tx in delay window"
    expected: str  # "safe" or "theft" (a design weakness we expect to show)
    note: str = ""


@dataclass
class Recorder:
    run_id: str = field(default_factory=lambda: time.strftime("%Y%m%d-%H%M%S"))
    rows: list[Row] = field(default_factory=list)
    outcomes: list[Outcome] = field(default_factory=list)

    def tx(self, chain: Chain, scenario: str, wallet: str, step: str, actor: str,
           tx_hash: str, note: str = "") -> Row:
        """Record a mined transaction from its receipt."""
        r = chain.receipt(tx_hash)
        ok = r["status"] == "0x1"
        tx = chain.rpc("eth_getTransactionByHash", tx_hash)
        row = Row(
            run_id=self.run_id, scenario=scenario, wallet=wallet, step=step, actor=actor,
            tx_hash=tx_hash, success=ok, gas_used=int(r["gasUsed"], 16),
            block=int(r["blockNumber"], 16), tx_index=int(r["transactionIndex"], 16),
            calldata_bytes=(len(tx["input"]) - 2) // 2,
            revert_reason="" if ok else chain.revert_reason(tx_hash), note=note,
        )
        self.rows.append(row)
        return row

    def save(self) -> Path:
        """Write <run>.csv (one row per tx) and, if any, <run>-outcomes.csv."""
        RESULTS_DIR.mkdir(exist_ok=True)
        path = RESULTS_DIR / f"{self.run_id}.csv"
        _write(path, Row, self.rows)
        if self.outcomes:
            _write(RESULTS_DIR / f"{self.run_id}-outcomes.csv", Outcome, self.outcomes)
        return path


def _write(path: Path, cls, items) -> None:
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(cls.__dataclass_fields__))
        w.writeheader()
        for item in items:
            w.writerow(asdict(item))
