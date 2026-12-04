"""Talk to a local Anvil chain: start/stop it, send transactions, control mining.

Plain JSON-RPC over urllib (no web3 install). ABI encoding/decoding and ECDSA
signing are delegated to Foundry's `cast`, so the harness uses exactly the same
encoding as `forge test`.

Anvil's default accounts are unlocked, so we send with eth_sendTransaction and
never handle a transaction-signing key in Python. Wallet owners still sign
withdrawal digests with their (public, Anvil test) private keys via `cast`.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Anvil's well-known test accounts (mnemonic "test test ... junk"). Public; local only.
ANVIL_KEYS = [
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
    "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
    "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
    "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356",
    "0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97",
    "0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6",
]


def _find_tool(name: str) -> str:
    path = shutil.which(name) or str(Path.home() / ".foundry" / "bin" / name)
    if not Path(path).exists():
        raise RuntimeError(f"{name} not found; install Foundry (see README)")
    return path


CAST = _find_tool("cast")
ANVIL = _find_tool("anvil")


def cast(*args: str) -> str:
    """Run `cast` and return stdout (stripped). Raises with cast's error on failure."""
    r = subprocess.run([CAST, *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"cast {args[0]} failed: {r.stderr.strip()}")
    return r.stdout.strip()


@dataclass
class Account:
    key: str
    address: str

    @classmethod
    def anvil(cls, i: int) -> "Account":
        key = ANVIL_KEYS[i]
        return cls(key=key, address=cast("wallet", "address", "--private-key", key))

    def sign_digest(self, digest: str) -> str:
        """65-byte ECDSA signature over the EIP-191 form of a 32-byte digest
        (same as MessageHashUtils.toEthSignedMessageHash + vm.sign in the tests)."""
        return cast("wallet", "sign", "--private-key", self.key, digest)


class RpcError(Exception):
    pass


class Chain:
    """A running Anvil instance plus helpers. Use as a context manager."""

    def __init__(self, port: int | None = None, no_mining: bool = False, order: str = "fees"):
        self.port = port or _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.no_mining = no_mining
        self.order = order  # "fees" (highest tip first) or "fifo"
        self._proc: subprocess.Popen | None = None
        self._id = 0

    # ---------- lifecycle ----------

    def __enter__(self) -> "Chain":
        cmd = [ANVIL, "--port", str(self.port), "--order", self.order, "--silent"]
        if self.no_mining:
            cmd.append("--no-mining")
        self._proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                self.rpc("eth_chainId")
                return self
            except (OSError, RpcError):
                time.sleep(0.05)
        self.__exit__()
        raise RuntimeError("anvil did not start")

    def __exit__(self, *exc) -> None:
        if self._proc:
            self._proc.terminate()
            self._proc.wait(timeout=5)
            self._proc = None

    # ---------- raw JSON-RPC ----------

    def rpc(self, method: str, *params):
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": list(params)})
        req = urllib.request.Request(self.url, body.encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            out = json.loads(resp.read())
        if "error" in out:
            raise RpcError(out["error"].get("message", str(out["error"])))
        return out["result"]

    # ---------- mining / ordering control ----------

    def set_automine(self, on: bool) -> None:
        self.rpc("evm_setAutomine", on)

    def mine(self, blocks: int = 1) -> None:
        self.rpc("anvil_mine", hex(blocks))

    def warp(self, seconds: int) -> None:
        """Move block time forward (for time-delay wallets); takes effect next block."""
        self.rpc("evm_increaseTime", hex(seconds))

    def pending(self) -> dict:
        """The mempool, as an attacker watching it would see it."""
        return self.rpc("txpool_content")

    def snapshot(self) -> str:
        return self.rpc("evm_snapshot")

    def revert(self, snap: str) -> None:
        self.rpc("evm_revert", snap)

    # ---------- transactions ----------

    def send(self, frm: Account, to: str | None, data: str = "0x", value: int = 0,
             gas: int = 8_000_000, tip_gwei: float | None = None, nonce: int | None = None) -> str:
        """Submit a tx from an unlocked Anvil account; returns its hash (not mined yet
        if automine is off). `tip_gwei` sets the priority fee, which decides order
        within a block under --order fees (used for front-running scenarios)."""
        tx = {"from": frm.address, "data": data, "value": hex(value), "gas": hex(gas)}
        if nonce is not None: #this is used for front-running scenarios, to control nonce of tx
            tx["nonce"] = hex(nonce)
        if to:
            tx["to"] = to
        if tip_gwei is not None:
            tip = int(tip_gwei * 1e9)
            tx["maxPriorityFeePerGas"] = hex(tip)
            tx["maxFeePerGas"] = hex(tip + 100 * 10**9)
        return self.rpc("eth_sendTransaction", tx)

    def receipt(self, tx_hash: str, wait: float = 3.0) -> dict:
        """Receipt of a mined tx. Polls briefly (Anvil returns the hash just before
        the receipt exists); with no-mining, call chain.mine() first."""
        deadline = time.time() + wait
        while True:
            r = self.rpc("eth_getTransactionReceipt", tx_hash)
            if r is not None:
                return r
            if time.time() > deadline:
                raise RuntimeError(f"tx {tx_hash} not mined (no-mining mode? call chain.mine())")
            time.sleep(0.05)

    def call(self, to: str, data: str) -> str:
        return self.rpc("eth_call", {"to": to, "data": data}, "latest")

    def balance(self, address: str) -> int:
        return int(self.rpc("eth_getBalance", address, "latest"), 16)

    def revert_reason(self, tx_hash: str) -> str:
        """Custom error name of a failed tx (e.g. 'BadPQSignature'), read from a trace
        of the tx itself, so it is correct even inside a multi-tx block."""
        try:
            trace = self.rpc("debug_traceTransaction", tx_hash, {"disableStorage": True,
                                                                 "disableMemory": True, "disableStack": True})
        except RpcError as e:
            return f"trace failed: {e}"
        ret = (trace.get("returnValue") or "").removeprefix("0x")
        return _ERRORS.get(ret[:8], "0x" + ret[:8] if ret else "no revert data")


# Custom error selectors used by the wallets, so results show readable names.
_ERRORS: dict[str, str] = {}
for _sig in ["BadSignature()", "BadPQSignature()", "BadNextCommitment()", "SendFailed()",
             "WalletFrozen()", "ZeroDelay()", "UnknownRequest()", "AlreadyFinalized()",
             "TooEarly()", "WindowClosed()", "ECDSAInvalidSignature()",
             "ECDSAInvalidSignatureLength(uint256)", "ECDSAInvalidSignatureS(bytes32)"]:
    _ERRORS[cast("sig", _sig)[2:]] = _sig.split("(")[0]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
