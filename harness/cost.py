"""Part E: cost summary for every wallet action.

From the repo root:
    python3 -m harness.cost            # build, run, print the table, write CSV
    python3 -m harness.cost --no-build

It runs the Part A scenarios (plus the Part D migration deposit) on fresh chains,
picks one successful tx per wallet action, and reports:

- gasUsed: the receipt's gasUsed (21k base + calldata + execution)
- calldata bytes: size of the tx input data (what a user pays to submit)
- signature data: what the user must send (ECDSA sig, Lamport sig, Lamport public key)
- overhead vs the baseline ECDSA withdraw

It also times the Python signer (Lamport key generation, signing and off-chain
verification; median over several runs). Results go to
harness/results/<run>-costs.csv next to the usual per-tx CSV.
"""

from __future__ import annotations

import argparse
import csv
import os
import statistics
import sys
import time
from dataclasses import asdict, dataclass

from .chain import Chain
from .contracts import build
from .results import RESULTS_DIR, Recorder
from .scenarios import REGISTRY, Context

import lamport  # noqa: E402  (on sys.path via harness.scenarios)

ECDSA_SIG = 65
LAMPORT_SIG = lamport.N_BITS * lamport.HASH_LEN  # 256 revealed preimages = 8,192 B
LAMPORT_PK = 2 * lamport.N_BITS * lamport.HASH_LEN  # 512 hashes = 16,384 B

# (scenario, step prefix) -> (wallet, action, signatures sent).
# The step names come from part_a.py / migration.py.
ACTIONS = [
    ("partA_baseline", "owner withdraw #1", "Baseline", "withdraw", "ECDSA"),
    ("partA_hybrid", "owner withdraw #1", "Hybrid", "withdraw", "ECDSA + Lamport"),
    ("partA_recovery", "owner ECDSA withdraw", "Recovery", "withdraw", "ECDSA"),
    ("partA_recovery", "owner freeze", "Recovery", "freeze", "Lamport"),
    ("partA_recovery", "owner recover all", "Recovery", "recover", "Lamport"),
    ("partA_timedelay", "owner request #0", "TimeDelay", "request", "ECDSA"),
    ("partA_timedelay", "execute #0 after delay", "TimeDelay", "execute", "none"),
    ("partA_timedelay", "owner cancel #1", "TimeDelay", "cancel", "Lamport"),
    ("partA_timedelay", "owner cancelAll", "TimeDelay", "cancelAll", "Lamport"),
    ("partD_before_qday_hybrid", "migrate 5 ETH from EOA", "EOA -> Hybrid", "migrate (deposit)", "ECDSA (tx)"),
]


@dataclass
class CostRow:
    run_id: str
    wallet: str
    action: str
    signatures: str
    gas_used: int
    vs_baseline: float  # gas_used / baseline withdraw gas
    calldata_bytes: int
    sig_bytes: int  # signature + public key data the user sends


def sig_bytes(signatures: str) -> int:
    n = 0
    if "ECDSA" in signatures and "(tx)" not in signatures:
        n += ECDSA_SIG
    if "Lamport" in signatures:
        n += LAMPORT_SIG + LAMPORT_PK
    return n


def time_signer(runs: int = 20) -> dict[str, float]:
    """Median milliseconds for Lamport keygen, sign and off-chain verify."""
    seed, digest = os.urandom(32), os.urandom(32)
    keygen, sign, verify = [], [], []
    for i in range(runs):
        t = time.perf_counter(); kp = lamport.generate_keypair(seed, i); keygen.append(time.perf_counter() - t)
        t = time.perf_counter(); sig = lamport.sign_raw(kp, digest); sign.append(time.perf_counter() - t)
        t = time.perf_counter(); ok = lamport.verify(kp.public, digest, sig); verify.append(time.perf_counter() - t)
        assert ok
    ms = lambda xs: statistics.median(xs) * 1000
    return {"keygen_ms": ms(keygen), "sign_ms": ms(sign), "verify_ms": ms(verify)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-build", action="store_true", help="skip forge build")
    args = ap.parse_args(argv)
    if not args.no_build:
        build()

    rec = Recorder()
    for name in dict.fromkeys(s for s, *_ in ACTIONS):
        sc = REGISTRY[name]
        with Chain(no_mining=sc.no_mining) as chain:
            ctx = Context(chain=chain, rec=rec, sc=sc)
            sc.fn(ctx)
        if ctx.failures:
            print(f"{name} failed: {ctx.failures}")
            return 1

    costs: list[CostRow] = []
    for scenario, step, wallet, action, sigs in ACTIONS:
        row = next(r for r in rec.rows if r.scenario == scenario and r.step.startswith(step) and r.success)
        costs.append(CostRow(rec.run_id, wallet, action, sigs, row.gas_used, 0.0, row.calldata_bytes,
                             sig_bytes(sigs)))
    base = costs[0].gas_used
    for c in costs:
        c.vs_baseline = round(c.gas_used / base, 1)

    print(f"\n{'wallet':14} {'action':18} {'signatures':16} {'gasUsed':>9} {'x base':>7} {'calldata B':>11} {'sig+pk B':>9}")
    for c in costs:
        print(f"{c.wallet:14} {c.action:18} {c.signatures:16} {c.gas_used:>9,} {c.vs_baseline:>6}x "
              f"{c.calldata_bytes:>11,} {c.sig_bytes:>9,}")

    t = time_signer()
    print(f"\nSizes: ECDSA signature {ECDSA_SIG} B, Lamport signature {LAMPORT_SIG:,} B, "
          f"Lamport public key {LAMPORT_PK:,} B, commitment 32 B")
    print(f"Python signer (median of 20): keygen {t['keygen_ms']:.2f} ms, sign {t['sign_ms']:.3f} ms, "
          f"off-chain verify {t['verify_ms']:.2f} ms")

    RESULTS_DIR.mkdir(exist_ok=True)
    rec.save()
    path = RESULTS_DIR / f"{rec.run_id}-costs.csv"
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(CostRow.__dataclass_fields__))
        w.writeheader()
        for c in costs:
            w.writerow(asdict(c))
    with (RESULTS_DIR / f"{rec.run_id}-signer.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(t))
        w.writeheader()
        w.writerow({k: round(v, 4) for k, v in t.items()})
    print(f"\nresults: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
