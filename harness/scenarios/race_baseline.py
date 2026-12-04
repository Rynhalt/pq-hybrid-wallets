"""Transaction ordering demo: owner and Q-day attacker race in the same block.

Runs on `anvil --no-mining`: both txs sit in the mempool, the attacker outbids the
owner's priority fee, then we mine ONE block. Anvil orders by fee, so the attacker
lands first (tx_index 0) and the owner's tx fails because the nonce moved on.
Template for later ordering scenarios (e.g. TimeDelay cancel vs execute).
"""

from ..contracts import Contract
from . import ETHER, Context, scenario


@scenario("partC_race_baseline", "Baseline", "Owner and Q-day attacker in one block; higher tip wins",
          no_mining=True)
def run(ctx: Context) -> None:
    c, owner, bob = ctx.chain, ctx.owner, ctx.bob
    wallet = Contract.deploy(c, ctx.deployer, "BaselineWallet", "constructor(address)", owner.address,
                             value=10 * ETHER)

    # Owner submits a normal withdrawal with a modest tip.
    d = wallet.call("digest(address,uint256)(bytes32)", bob.address, str(ETHER))
    h_owner = wallet.send(owner, "withdraw(address,uint256,bytes)", bob.address, str(ETHER),
                          owner.sign_digest(d), tip_gwei=1)

    # Attacker sees it pending and front-runs with a higher tip (same nonce-0 digest).
    ctx.check(len(c.pending().get("pending", {})) >= 1, "owner tx should be visible in the mempool")
    thief = ctx.attacker_with_owner_ecdsa()
    d = wallet.call("digest(address,uint256)(bytes32)", thief.address, str(10 * ETHER))
    h_att = wallet.send(thief, "withdraw(address,uint256,bytes)", thief.address, str(10 * ETHER),
                        thief.sign_digest(d), tip_gwei=50)

    c.mine()  # one block containing both

    att = ctx.record("attacker front-run (tip 50 gwei)", "attacker", h_att)
    own = ctx.record("owner withdraw (tip 1 gwei)", "owner", h_owner)
    ctx.check(att.block == own.block, "both txs should be in the same block")
    ctx.check(att.tx_index < own.tx_index, "higher tip should be ordered first")
    ctx.check(att.success and not own.success, "attacker should win, owner's tx should fail")
    ctx.check(own.revert_reason == "BadSignature", f"owner should fail on stale nonce, got {own.revert_reason!r}")
    ctx.outcome("ECDSA", 10 * ETHER if att.success else 0, c.balance(wallet.address),
                "lost: front-run in the same block", "theft")
