"""Q-day vs the ECDSA-only baseline: the stolen ECDSA key is enough to drain it."""

from ..contracts import Contract
from . import ETHER, Context, scenario


@scenario("partB_ecdsa_baseline", "Baseline", "Owner withdraws normally, then a Q-day attacker drains the wallet")
def run(ctx: Context) -> None:
    c, owner, bob = ctx.chain, ctx.owner, ctx.bob
    wallet = Contract.deploy(c, ctx.deployer, "BaselineWallet", "constructor(address)", owner.address,
                             value=10 * ETHER)

    # 1. Legitimate withdrawal (gas reference for the baseline).
    d = wallet.call("digest(address,uint256)(bytes32)", bob.address, str(ETHER))
    h = wallet.send(owner, "withdraw(address,uint256,bytes)", bob.address, str(ETHER), owner.sign_digest(d))
    row = ctx.record("owner withdraw 1 ETH", "owner", h)
    ctx.check(row.success, "owner withdrawal should succeed")

    # 2. Q-day: attacker signs with the stolen key and takes everything left.
    thief = ctx.attacker_with_owner_ecdsa()
    left = c.balance(wallet.address)
    d = wallet.call("digest(address,uint256)(bytes32)", thief.address, str(left))
    h = wallet.send(thief, "withdraw(address,uint256,bytes)", thief.address, str(left), thief.sign_digest(d))
    row = ctx.record("attacker withdraw all (stolen ECDSA)", "attacker", h)
    ctx.check(row.success, "attacker theft should succeed on baseline")
    ctx.check(c.balance(wallet.address) == 0, "baseline wallet should be empty after theft")
    ctx.outcome("ECDSA", left, c.balance(wallet.address), "lost", "theft",
                "the control: a stolen ECDSA key is full control")
