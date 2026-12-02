"""Deploy and call the project's contracts using Foundry build artifacts (out/)."""

from __future__ import annotations

import json
import subprocess

from .chain import REPO_ROOT, Account, Chain, _find_tool, cast

OUT = REPO_ROOT / "out"


def build() -> None:
    """Compile with forge so out/ matches src/."""
    r = subprocess.run([_find_tool("forge"), "build"], cwd=REPO_ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"forge build failed:\n{r.stderr or r.stdout}")


class Contract:
    def __init__(self, chain: Chain, address: str):
        self.chain = chain
        self.address = address

    @classmethod
    def deploy(cls, chain: Chain, frm: Account, name: str, ctor_sig: str | None = None,
               *args: str, file: str | None = None, value: int = 0) -> "Contract":
        """Deploy contract `name` from out/<file or name>.sol/<name>.json.
        `ctor_sig` like 'constructor(address,address,bytes32)'."""
        art = OUT / f"{file or name}.sol" / f"{name}.json"
        if not art.exists():
            raise RuntimeError(f"{art} missing; run `forge build`")
        code = json.loads(art.read_text())["bytecode"]["object"]
        if ctor_sig:
            code += cast("abi-encode", ctor_sig, *args)[2:]
        h = chain.send(frm, None, data=code, value=value)
        if chain.no_mining:
            chain.mine()
        r = chain.receipt(h)
        if r["status"] != "0x1":
            raise RuntimeError(f"deploy of {name} failed")
        return cls(chain, r["contractAddress"])

    def call(self, sig: str, *args: str) -> str:
        """Read-only call. `sig` like 'digest(address,uint256)(bytes32)'; returns the
        first return value as cast prints it."""
        fn, sep, ret = sig.partition(")(")
        fn += ")"
        raw = self.chain.call(self.address, cast("calldata", fn, *args))
        if not sep:
            return raw
        return cast("abi-decode", f"f()({ret}", raw).splitlines()[0].split(" ")[0]

    def send(self, frm: Account, sig: str, *args: str, **kw) -> str:
        """State-changing call; returns the tx hash (mine it if automine is off)."""
        return self.chain.send(frm, self.address, data=cast("calldata", sig, *args), **kw)


# ---------- argument formatting for cast ----------

def arr(values) -> str:
    """bytes32[256] → cast array literal."""
    return "[" + ",".join(_hex(v) for v in values) + "]"


def arr2(pairs) -> str:
    """bytes32[2][256] → cast nested array literal."""
    return "[" + ",".join(f"[{_hex(a)},{_hex(b)}]" for a, b in pairs) + "]"


def _hex(v) -> str:
    return v if isinstance(v, str) else "0x" + v.hex()
