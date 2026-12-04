"""Q-day vs the always-hybrid wallet: ECDSA alone is not enough."""

from ..contracts import Contract, arr, arr2
from . import ETHER, Context, scenario

DIGEST_SIG = "digest(address,uint256,bytes32)(bytes32)"
WITHDRAW_SIG = "withdraw(address,uint256,bytes32,bytes,bytes32[256],bytes32[2][256])"


@scenario("partB_ecdsa_hybrid", "Hybrid", "Owner withdraws with ECDSA+Lamport; Q-day attacker with ECDSA only fails")
def run(ctx: Context) -> None:
    c, owner, bob = ctx.chain, ctx.owner, ctx.bob
    pq = ctx.owner_pq()

    verifier = Contract.deploy(c, ctx.deployer, "LamportVerifier", file="Verifier")
    wallet = Contract.deploy(
        c, ctx.deployer, "HybridWallet", "constructor(address,address,bytes32)",
        owner.address, verifier.address, "0x" + pq.keypair(0).commitment.hex(), value=10 * ETHER,
    )

    # 1. Legitimate withdrawal: ECDSA + Lamport key 0, rotating to key 1.
    k0, k1 = pq.keypair(0), pq.keypair(1)
    nxt = "0x" + k1.commitment.hex()
    d = wallet.call(DIGEST_SIG, bob.address, str(ETHER), nxt)
    pq_sig = pq.sign(0, bytes.fromhex(d[2:]))  # marks key 0 used before returning
    h = wallet.send(owner, WITHDRAW_SIG, bob.address, str(ETHER), nxt,
                    owner.sign_digest(d), arr(pq_sig), arr2(k0.public))
    row = ctx.record("owner withdraw 1 ETH (ECDSA+Lamport)", "owner", h)
    ctx.check(row.success, "owner hybrid withdrawal should succeed")
    ctx.check(wallet.call("pqCommitment()(bytes32)") == nxt, "wallet should rotate to key 1")

    # 2. Q-day: attacker has the ECDSA key and signs with their OWN Lamport key.
    thief, fake = ctx.attacker_with_owner_ecdsa(), ctx.attacker_pq()
    left = c.balance(wallet.address)
    a0, a1 = fake.keypair(0), fake.keypair(1)
    anxt = "0x" + a1.commitment.hex()
    d = wallet.call(DIGEST_SIG, thief.address, str(left), anxt)
    h = wallet.send(thief, WITHDRAW_SIG, thief.address, str(left), anxt,
                    thief.sign_digest(d), arr(fake.sign(0, bytes.fromhex(d[2:]))), arr2(a0.public))
    row = ctx.record("attacker withdraw all (stolen ECDSA, own Lamport key)", "attacker", h)
    ctx.check(not row.success, "attacker should be rejected by the hybrid wallet")
    ctx.check(row.revert_reason == "BadPQSignature", f"expected BadPQSignature, got {row.revert_reason!r}")

    # 3. Attacker replays the owner's public Lamport signature + public key from step 1
    #    (both are visible on-chain). Key 0 is retired and the digest changed, so it fails.
    d = wallet.call(DIGEST_SIG, thief.address, str(left), anxt)
    h = wallet.send(thief, WITHDRAW_SIG, thief.address, str(left), anxt,
                    thief.sign_digest(d), arr(pq_sig), arr2(k0.public))
    row = ctx.record("attacker replays owner's old Lamport sig", "attacker", h)
    ctx.check(not row.success, "replayed Lamport signature should be rejected")
    ctx.check(row.revert_reason == "BadPQSignature", f"expected BadPQSignature, got {row.revert_reason!r}")

    ctx.check(c.balance(wallet.address) == 9 * ETHER, "hybrid wallet should keep the remaining 9 ETH")
    ctx.outcome("ECDSA", 0, c.balance(wallet.address), "kept", "safe",
                "kept = 9 ETH because the owner had already paid bob 1 ETH")
