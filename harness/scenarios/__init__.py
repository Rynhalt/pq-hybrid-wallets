"""How a scenario is set up.

A scenario is a function decorated with @scenario. The runner gives it:
  - ctx.chain   a FRESH Anvil chain (one per scenario, so nothing leaks between them)
  - ctx.rec     the Recorder; call ctx.record(...) for every tx you want in the results
  - ctx.check   assert an expected outcome; failures are collected, not raised,
                so one run reports every broken expectation

Actors are Anvil test accounts. Q-day is simulated by giving the attacker a copy
of the owner's ECDSA private key (but never the owner's Lamport seed).

To add a scenario: create a module in this folder, decorate a function with
@scenario(...), and import the module at the bottom of this file.
"""

from __future__ import annotations

import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..chain import REPO_ROOT, Account, Chain
from ..results import Recorder, Row

sys.path.insert(0, str(REPO_ROOT / "signer"))
from keystore import KeyStore  # noqa: E402  (Python signer)

ETHER = 10**18


@dataclass
class Scenario:
    name: str
    wallet: str
    description: str
    fn: Callable[["Context"], None]
    no_mining: bool = False  # True: txs wait in the mempool until ctx.chain.mine()


REGISTRY: dict[str, Scenario] = {}


def scenario(name: str, wallet: str, description: str, no_mining: bool = False):
    def wrap(fn):
        REGISTRY[name] = Scenario(name, wallet, description, fn, no_mining)
        return fn
    return wrap


@dataclass
class Context:
    chain: Chain
    rec: Recorder
    sc: Scenario
    failures: list[str] = field(default_factory=list)
    _tmp: tempfile.TemporaryDirectory = field(default_factory=tempfile.TemporaryDirectory)

    # Standard cast of characters (Anvil accounts 0, 1, 2, 9).
    @property
    def deployer(self) -> Account:
        return Account.anvil(0)

    @property
    def owner(self) -> Account:
        return Account.anvil(1)

    @property
    def bob(self) -> Account:
        return Account.anvil(2)

    @property
    def attacker(self) -> Account:
        return Account.anvil(9)

    def attacker_with_owner_ecdsa(self) -> Account:
        """Q-day: attacker's address, owner's stolen ECDSA key."""
        return Account(key=self.owner.key, address=self.attacker.address)

    def owner_pq(self) -> KeyStore:
        """Owner's Lamport keys (Python signer), test-only seed, temp state file."""
        seed = b"harness owner seed, test only!!!"
        return KeyStore(seed, Path(self._tmp.name) / f"{self.sc.name}-owner.json")

    def attacker_pq(self) -> KeyStore:
        """An unrelated Lamport key set the attacker controls (not the owner's)."""
        seed = b"harness attacker seed, test only"
        return KeyStore(seed, Path(self._tmp.name) / f"{self.sc.name}-attacker.json")

    @property
    def safe_address(self) -> str:
        """A fresh, empty address the owner recovers funds to (Anvil account 5)."""
        return Account.anvil(5).address

    @staticmethod
    def commit(ks: KeyStore, index: int) -> str:
        """Commitment of Lamport key `index`, as a 0x hex string."""
        return "0x" + ks.keypair(index).commitment.hex()

    @staticmethod
    def pq_sign(ks: KeyStore, index: int, digest: str) -> tuple[str, str]:
        """Sign a 0x digest with Lamport key `index` (marks it used first).
        Returns (signature, public key) formatted as cast arguments."""
        from ..contracts import arr, arr2
        sig = ks.sign(index, bytes.fromhex(digest[2:]))
        return arr(sig), arr2(ks.keypair(index).public)

    def record(self, step: str, actor: str, tx_hash: str, note: str = "") -> Row:
        return self.rec.tx(self.chain, self.sc.name, self.sc.wallet, step, actor, tx_hash, note)

    def check(self, ok: bool, what: str) -> None:
        if not ok:
            self.failures.append(what)


# Register scenarios (import order = run order).
from . import part_a, qday_baseline, qday_hybrid, race_baseline, migration # noqa: E402,F401