"""Stuck wallet: a validly signed hybrid withdrawal fails because the wallet is short of funds.

The revert also undoes the nonce bump and the Lamport key rotation, so the wallet still
expects key 0, while the signer has already marked key 0 used and refuses to sign again.
Fix: top up the wallet and resend the EXACT same transaction. The digest is unchanged,
so the old signatures are still valid and no new Lamport secrets are revealed.
"""

from ..chain import cast
from ..contracts import Contract, arr, arr2
from . import ETHER, Context, scenario

DIGEST_SIG = "digest(address,uint256,bytes32)(bytes32)"
WITHDRAW_SIG = "withdraw(address,uint256,bytes32,bytes,bytes32[256],bytes32[2][256])"


@scenario("stuck_resend_hybrid", "Hybrid",
          "Valid withdrawal reverts (insufficient funds); owner tops up and resends the same tx")
def run(ctx: Context) -> None:
    c, owner, bob = ctx.chain, ctx.owner, ctx.bob
    pq = ctx.owner_pq()

    verifier = Contract.deploy(c, ctx.deployer, "LamportVerifier", file="Verifier")
    key0 = ctx.commit(pq, 0)
    wallet = Contract.deploy(
        c, ctx.deployer, "HybridWallet", "constructor(address,address,bytes32)",
        owner.address, verifier.address, key0, value=1 * ETHER,
    )

    # 1. Owner signs a 2 ETH withdrawal with valid ECDSA + Lamport key 0, but the wallet holds 1 ETH.
    amount, nxt = 2 * ETHER, ctx.commit(pq, 1)
    d = wallet.call(DIGEST_SIG, bob.address, str(amount), nxt)
    pq_sig, pq_pk = ctx.pq_sign(pq, 0, d)  # signer marks key 0 used here
    data = cast("calldata", WITHDRAW_SIG, bob.address, str(amount), nxt, owner.sign_digest(d), pq_sig, pq_pk)

    h = c.send(owner, wallet.address, data=data)
    row = ctx.record("owner withdraw 2 ETH from 1 ETH wallet (valid sigs)", "owner", h)
    ctx.check(not row.success, "withdrawal should revert: wallet only has 1 ETH")
    ctx.check(row.revert_reason == "SendFailed", f"expected SendFailed, got {row.revert_reason!r}")

    # 2. The revert undid the rotation and nonce bump: the wallet is still on key 0 ...
    ctx.check(wallet.call("pqCommitment()(bytes32)") == key0, "wallet should still expect key 0")
    ctx.check(wallet.call("nonce()(uint256)") == "0", "nonce should still be 0")
    ctx.check(wallet.call(DIGEST_SIG, bob.address, str(amount), nxt) == d, "digest should be unchanged")
    # ... but the signer will not sign with key 0 again (this is the stuck state).
    try:
        pq.sign(0, bytes.fromhex(d[2:]))
        ctx.check(False, "signer should refuse to reuse key 0")
    except Exception as e:  # KeyReuseError
        ctx.check(type(e).__name__ == "KeyReuseError", f"expected KeyReuseError, got {type(e).__name__}")

    # 3. Fix: top up the wallet, then resend the exact same signed transaction (no new signature).
    h = c.send(owner, wallet.address, value=1 * ETHER)
    ctx.check(ctx.record("owner tops up wallet with 1 ETH", "owner", h).success, "top-up should succeed")

    bob_before = c.balance(bob.address)
    h = c.send(owner, wallet.address, data=data)
    row = ctx.record("owner resends the same signed withdrawal", "owner", h)
    ctx.check(row.success, "resent withdrawal should succeed once the wallet is funded")
    ctx.check(c.balance(bob.address) - bob_before == amount, "bob should receive 2 ETH")
    ctx.check(wallet.call("pqCommitment()(bytes32)") == nxt, "wallet should now rotate to key 1")
    ctx.check(wallet.call("nonce()(uint256)") == "1", "nonce should advance to 1")

    ctx.outcome("none", 0, c.balance(wallet.address), "kept", "recovered",
                "stuck after a reverted valid withdrawal; fixed by top-up + resending the identical tx")
