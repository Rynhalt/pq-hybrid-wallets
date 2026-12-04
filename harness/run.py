"""Run harness scenarios and record results.

From the repo root:
    python3 -m harness.run              # all scenarios
    python3 -m harness.run qday_hybrid  # just one
    python3 -m harness.run partA        # every partA_* scenario
    python3 -m harness.run --list
"""

from __future__ import annotations

import argparse
import sys
import traceback

from .chain import Chain
from .contracts import build
from .results import Recorder
from .scenarios import REGISTRY, Context


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("names", nargs="*", help="scenario names (default: all)")
    ap.add_argument("--list", action="store_true", help="list scenarios and exit")
    ap.add_argument("--no-build", action="store_true", help="skip forge build")
    args = ap.parse_args(argv)

    if args.list:
        for s in REGISTRY.values():
            print(f"{s.name:16} {s.wallet:10} {s.description}")
        return 0

    # A name selects that scenario, or every scenario starting with "<name>_"
    # (e.g. `partA` runs partA_baseline, partA_hybrid, ...).
    selected = []
    for n in args.names:
        hits = [s for s in REGISTRY.values() if s.name == n or s.name.startswith(n + "_")]
        if not hits:
            print(f"unknown scenario: {n}  (try --list)")
            return 2
        selected += [s for s in hits if s not in selected]
    selected = selected or list(REGISTRY.values())

    if not args.no_build:
        build()

    rec = Recorder()
    failed = 0
    for sc in selected:
        with Chain(no_mining=sc.no_mining) as chain:
            ctx = Context(chain=chain, rec=rec, sc=sc)
            try:
                sc.fn(ctx)
            except Exception as e:  # a crash counts as a failure, keep going
                ctx.failures.append(f"crashed: {e}")
                traceback.print_exc()
        status = "PASS" if not ctx.failures else "FAIL"
        failed += bool(ctx.failures)
        print(f"[{status}] {sc.name}: {sc.description}")
        for f in ctx.failures:
            print(f"       - {f}")

    print()
    print(f"{'scenario':16} {'step':52} {'ok':>3} {'gasUsed':>9}  revert")
    for r in rec.rows:
        print(f"{r.scenario:16} {r.step[:52]:52} {'y' if r.success else 'n':>3} {r.gas_used:>9}  {r.revert_reason}")
    if rec.outcomes:
        print(f"\n{'scenario':34} {'attacker has':12} {'stolen':>7} {'kept':>6}  {'expected':8} owner control")
        for o in rec.outcomes:
            print(f"{o.scenario:34} {o.attacker_has:12} {o.stolen_eth:>7g} {o.kept_eth:>6g}  {o.expected:8} {o.owner_control}")
    path = rec.save()
    print(f"\n{len(selected) - failed}/{len(selected)} scenarios passed; results: {path}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
