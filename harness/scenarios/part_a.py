"""Part A: basic functional tests on all four wallets, no attacker.

Proposal, Experiments: "We will first test the withdrawals, recovery actions, key
rotation and migration before assuming attacks." (Migration is Part D.)

Each scenario checks: legitimate operations succeed, rejected-by-design operations
revert with the expected error, the PQ key rotates after every PQ action, ECDSA-only
operations do not consume a PQ key, and the signer refuses to reuse a key (A7).
"""

from keystore import KeyReuseError

from ..contracts import Contract
from . import ETHER, Context, scenario

DAY = 24 * 60 * 60


def _deploy_pq_wallet(ctx: Context, name: str, ks, *extra_types_and_args):
    verifier = Contract.deploy(ctx.chain, ctx.deployer, "LamportVerifier", file="Verifier")
    types = "address,address,bytes32" + "".join("," + t for t, _ in extra_types_and_args)
    args = [ctx.owner.address, verifier.address, ctx.commit(ks, 0)] + [a for _, a in extra_types_and_args]
    return Contract.deploy(ctx.chain, ctx.deployer, name, f"constructor({types})", *args, value=10 * ETHER)


@scenario("partA_baseline", "Baseline", "Two ECDSA withdrawals; nonce advances")
def baseline(ctx: Context) -> None:
    owner, bob = ctx.owner, ctx.bob
    w = Contract.deploy(ctx.chain, ctx.deployer, "BaselineWallet", "constructor(address)", owner.address,
                        value=10 * ETHER)
    for i in range(2):
        d = w.call("digest(address,uint256)(bytes32)", bob.address, str(ETHER))
        row = ctx.record(f"owner withdraw #{i + 1}", "owner",
                         w.send(owner, "withdraw(address,uint256,bytes)", bob.address, str(ETHER), owner.sign_digest(d)))
        ctx.check(row.success, f"withdraw #{i + 1} should succeed")
    ctx.check(w.call("ecdsaNonce()(uint256)") == "2", "nonce should be 2")
    ctx.check(ctx.chain.balance(w.address) == 8 * ETHER, "wallet should hold 8 ETH")


@scenario("partA_hybrid", "Hybrid", "Two ECDSA+Lamport withdrawals; key rotates 0->1->2; signer refuses reuse")
def hybrid(ctx: Context) -> None:
    owner, bob, ks = ctx.owner, ctx.bob, ctx.owner_pq()
    w = _deploy_pq_wallet(ctx, "HybridWallet", ks)
    sig_t = "withdraw(address,uint256,bytes32,bytes,bytes32[256],bytes32[2][256])"
    for i in range(2):
        nxt = ctx.commit(ks, i + 1)
        d = w.call("digest(address,uint256,bytes32)(bytes32)", bob.address, str(ETHER), nxt)
        pq_sig, pk = ctx.pq_sign(ks, i, d)
        row = ctx.record(f"owner withdraw #{i + 1} (Lamport key {i})", "owner",
                         w.send(owner, sig_t, bob.address, str(ETHER), nxt, owner.sign_digest(d), pq_sig, pk))
        ctx.check(row.success, f"hybrid withdraw #{i + 1} should succeed")
        ctx.check(w.call("pqCommitment()(bytes32)") == nxt, f"key should rotate to {i + 1}")
    ctx.check(ctx.chain.balance(bob.address) >= 2 * ETHER, "bob should receive 2 ETH")
    _check_signer_refuses_reuse(ctx, ks, 0)


@scenario("partA_recovery", "Recovery", "ECDSA withdraw (no PQ key used), freeze, withdraw refused, recover sweeps")
def recovery(ctx: Context) -> None:
    c, owner, bob, ks = ctx.chain, ctx.owner, ctx.bob, ctx.owner_pq()
    safe = ctx.safe_address
    w = _deploy_pq_wallet(ctx, "RecoveryWallet", ks)
    k0 = ctx.commit(ks, 0)

    def ecdsa_withdraw(step):
        d = w.call("withdrawDigest(address,uint256)(bytes32)", bob.address, str(ETHER))
        return ctx.record(step, "owner",
                          w.send(owner, "withdraw(address,uint256,bytes)", bob.address, str(ETHER), owner.sign_digest(d)))

    row = ecdsa_withdraw("owner ECDSA withdraw")
    ctx.check(row.success, "ECDSA withdraw should succeed")
    ctx.check(w.call("pqCommitment()(bytes32)") == k0, "ECDSA withdraw must not consume a PQ key")

    # Freeze with recovery key 0 -> rotates to key 1.
    nxt = ctx.commit(ks, 1)
    d = w.call("pqDigest(uint8,address,bytes32)(bytes32)", "2", "0x" + "00" * 20, nxt)
    pq_sig, pk = ctx.pq_sign(ks, 0, d)
    row = ctx.record("owner freeze (Lamport key 0)", "owner",
                     w.send(owner, "freeze(bytes32,bytes32[256],bytes32[2][256])", nxt, pq_sig, pk))
    ctx.check(row.success, "freeze should succeed")
    ctx.check(w.call("frozen()(bool)") == "true", "wallet should be frozen")
    ctx.check(w.call("pqCommitment()(bytes32)") == nxt, "freeze should rotate key to 1")

    row = ecdsa_withdraw("owner ECDSA withdraw after freeze")
    ctx.check(not row.success and row.revert_reason == "WalletFrozen",
              f"withdraw after freeze should revert WalletFrozen, got {row.revert_reason!r}")

    # Recover with key 1 -> sweeps everything to a fresh safe address, rotates to key 2.
    before, safe_before = c.balance(w.address), c.balance(safe)
    nxt = ctx.commit(ks, 2)
    d = w.call("pqDigest(uint8,address,bytes32)(bytes32)", "3", safe, nxt)
    pq_sig, pk = ctx.pq_sign(ks, 1, d)
    row = ctx.record("owner recover all (Lamport key 1)", "owner",
                     w.send(owner, "recover(address,bytes32,bytes32[256],bytes32[2][256])", safe, nxt, pq_sig, pk))
    ctx.check(row.success, "recover should succeed")
    ctx.check(c.balance(w.address) == 0, "wallet should be empty after recover")
    ctx.check(c.balance(safe) - safe_before == before, "safe address should receive the full balance")
    _check_signer_refuses_reuse(ctx, ks, 1)


@scenario("partA_timedelay", "TimeDelay",
          "Request, too-early execute refused, execute after delay; cancel in window; cancelAll")
def timedelay(ctx: Context) -> None:
    c, owner, bob, ks = ctx.chain, ctx.owner, ctx.bob, ctx.owner_pq()
    w = _deploy_pq_wallet(ctx, "TimeDelayWallet", ks, ("uint256", str(DAY)))
    k0 = ctx.commit(ks, 0)

    def request(step):
        d = w.call("requestDigest(address,uint256)(bytes32)", bob.address, str(ETHER))
        return ctx.record(step, "owner",
                          w.send(owner, "request(address,uint256,bytes)", bob.address, str(ETHER), owner.sign_digest(d)))

    def pq_action(step, action, req_id, key_index, fn_sig, *fn_args):
        nxt = ctx.commit(ks, key_index + 1)
        d = w.call("pqDigest(uint8,uint256,bytes32)(bytes32)", str(action), str(req_id), nxt)
        pq_sig, pk = ctx.pq_sign(ks, key_index, d)
        return ctx.record(step, "owner", w.send(owner, fn_sig, *fn_args, nxt, pq_sig, pk)), nxt

    # Request 0: wait out the delay, then execute.
    ctx.check(request("owner request #0").success, "request should succeed")
    ctx.check(w.call("pqCommitment()(bytes32)") == k0, "ECDSA request must not consume a PQ key")
    row = ctx.record("execute #0 before delay", "owner", w.send(bob, "execute(uint256)", "0"))
    ctx.check(row.revert_reason == "TooEarly", f"early execute should revert TooEarly, got {row.revert_reason!r}")
    c.warp(DAY + 1)
    row = ctx.record("execute #0 after delay", "owner", w.send(bob, "execute(uint256)", "0"))
    ctx.check(row.success, "execute after delay should succeed")

    # Request 1: cancel inside the window with Lamport key 0.
    request("owner request #1")
    row, nxt = pq_action("owner cancel #1 (Lamport key 0)", 4, 1, 0,
                         "cancel(uint256,bytes32,bytes32[256],bytes32[2][256])", "1")
    ctx.check(row.success, "cancel inside window should succeed")
    ctx.check(w.call("pqCommitment()(bytes32)") == nxt, "cancel should rotate key to 1")
    c.warp(DAY + 1)
    row = ctx.record("execute cancelled #1", "owner", w.send(bob, "execute(uint256)", "1"))
    ctx.check(row.revert_reason == "AlreadyFinalized",
              f"cancelled request should revert AlreadyFinalized, got {row.revert_reason!r}")

    # Requests 2 and 3: cancelAll with key 1 wipes both.
    request("owner request #2")
    request("owner request #3")
    row, _ = pq_action("owner cancelAll (Lamport key 1)", 5, 0, 1,
                       "cancelAll(bytes32,bytes32[256],bytes32[2][256])")
    ctx.check(row.success, "cancelAll should succeed")
    c.warp(DAY + 1)
    for i in (2, 3):
        row = ctx.record(f"execute #{i} after cancelAll", "owner", w.send(bob, "execute(uint256)", str(i)))
        ctx.check(row.revert_reason == "AlreadyFinalized", f"request #{i} should be wiped by cancelAll")
    ctx.check(c.balance(w.address) == 9 * ETHER, "only request #0 should have paid out")
    _check_signer_refuses_reuse(ctx, ks, 0)


def _check_signer_refuses_reuse(ctx: Context, ks, index: int) -> None:
    """A7: the Python signer must refuse a second signature with a used key."""
    try:
        ks.sign(index, b"\x00" * 32)
        ctx.check(False, f"signer should refuse to reuse key {index}")
    except KeyReuseError:
        pass
