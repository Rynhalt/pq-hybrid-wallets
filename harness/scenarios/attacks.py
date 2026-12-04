"""Parts B and C: attack tests after a simulated compromise.

Part B = what the attacker holds (ECDSA key, post-quantum key only, both keys) and
forged/replayed requests. Part C = order and timing (same-block races, cancelling
before/after the time-delay deadline).

Proposal, Experiments: "For each, we record whether funds were stolen, how much,
and how long the owner took to regain control." Every scenario ends with
ctx.outcome(...), written to <run>-outcomes.csv.

Conventions so amounts are exact (gas is paid by whoever SENDS a tx):
  - stolen funds go to DROP (Anvil account 8), which never sends a tx;
  - the owner moves funds to ctx.safe_address (Anvil account 5), which never sends a tx;
  - kept = wallet balance + what reached the safe address.
Some scenarios are EXPECTED to show theft: those are design weaknesses we report,
not bugs (proposal: "we don't want every wallet to prevent theft in all scenarios").
"""

from keystore import KeyReuseError
from lamport import sign_raw

from ..chain import Account
from ..contracts import Contract, arr, arr2
from . import ETHER, Context, scenario
from .part_a import DAY, _deploy_pq_wallet

DROP = Account.anvil(8).address  # attacker's collection address
ZERO = "0x" + "00" * 20
TEN = 10 * ETHER

# ---------------------------------------------------------------------------
# Wallet helpers (sender = who submits and pays gas; signer = whose keys sign)
# ---------------------------------------------------------------------------

H_DIGEST = "digest(address,uint256,bytes32)(bytes32)"
H_WITHDRAW = "withdraw(address,uint256,bytes32,bytes,bytes32[256],bytes32[2][256])"


def deploy_baseline(ctx: Context) -> Contract:
    return Contract.deploy(ctx.chain, ctx.deployer, "BaselineWallet", "constructor(address)",
                           ctx.owner.address, value=TEN)


def deploy_hybrid(ctx: Context, ks) -> Contract:
    return _deploy_pq_wallet(ctx, "HybridWallet", ks)


def deploy_recovery(ctx: Context, ks) -> Contract:
    return _deploy_pq_wallet(ctx, "RecoveryWallet", ks)


def deploy_timedelay(ctx: Context, ks) -> Contract:
    return _deploy_pq_wallet(ctx, "TimeDelayWallet", ks, ("uint256", str(DAY)))


def b_withdraw(w, signer: Account, sender: Account, to: str, amount: int, **kw) -> str:
    d = w.call("digest(address,uint256)(bytes32)", to, str(amount))
    return w.send(sender, "withdraw(address,uint256,bytes)", to, str(amount), signer.sign_digest(d), **kw)


def h_withdraw(ctx, w, ecdsa: Account, sender: Account, ks, idx: int, to: str, amount: int,
               nxt: str | None = None, **kw) -> str:
    nxt = nxt or ctx.commit(ks, idx + 1)
    d = w.call(H_DIGEST, to, str(amount), nxt)
    sig, pk = ctx.pq_sign(ks, idx, d)
    return w.send(sender, H_WITHDRAW, to, str(amount), nxt, ecdsa.sign_digest(d), sig, pk, **kw)


def r_withdraw(w, signer: Account, sender: Account, to: str, amount: int, **kw) -> str:
    d = w.call("withdrawDigest(address,uint256)(bytes32)", to, str(amount))
    return w.send(sender, "withdraw(address,uint256,bytes)", to, str(amount), signer.sign_digest(d), **kw)


def r_freeze(ctx, w, sender: Account, ks, idx: int, nxt: str | None = None, **kw) -> str:
    nxt = nxt or ctx.commit(ks, idx + 1)
    d = w.call("pqDigest(uint8,address,bytes32)(bytes32)", "2", ZERO, nxt)
    sig, pk = ctx.pq_sign(ks, idx, d)
    return w.send(sender, "freeze(bytes32,bytes32[256],bytes32[2][256])", nxt, sig, pk, **kw)


def r_recover(ctx, w, sender: Account, ks, idx: int, to: str, nxt: str | None = None, **kw) -> str:
    nxt = nxt or ctx.commit(ks, idx + 1)
    d = w.call("pqDigest(uint8,address,bytes32)(bytes32)", "3", to, nxt)
    sig, pk = ctx.pq_sign(ks, idx, d)
    return w.send(sender, "recover(address,bytes32,bytes32[256],bytes32[2][256])", to, nxt, sig, pk, **kw)


def t_request(w, signer: Account, sender: Account, to: str, amount: int, **kw) -> str:
    d = w.call("requestDigest(address,uint256)(bytes32)", to, str(amount))
    return w.send(sender, "request(address,uint256,bytes)", to, str(amount), signer.sign_digest(d), **kw)


def t_execute(w, sender: Account, req_id: int, **kw) -> str:
    return w.send(sender, "execute(uint256)", str(req_id), **kw)


def t_cancel(ctx, w, sender: Account, ks, idx: int, req_id: int, nxt: str | None = None, **kw) -> str:
    nxt = nxt or ctx.commit(ks, idx + 1)
    d = w.call("pqDigest(uint8,uint256,bytes32)(bytes32)", "4", str(req_id), nxt)
    sig, pk = ctx.pq_sign(ks, idx, d)
    return w.send(sender, "cancel(uint256,bytes32,bytes32[256],bytes32[2][256])", str(req_id), nxt, sig, pk, **kw)


def t_cancel_all(ctx, w, sender: Account, ks, idx: int, nxt: str | None = None, **kw) -> str:
    nxt = nxt or ctx.commit(ks, idx + 1)
    d = w.call("pqDigest(uint8,uint256,bytes32)(bytes32)", "5", "0", nxt)
    sig, pk = ctx.pq_sign(ks, idx, d)
    return w.send(sender, "cancelAll(bytes32,bytes32[256],bytes32[2][256])", nxt, sig, pk, **kw)


def kept(ctx: Context, w, safe_before: int) -> int:
    return ctx.chain.balance(w.address) + ctx.chain.balance(ctx.safe_address) - safe_before


def expect_error(ctx: Context, row, error: str) -> None:
    ctx.check(not row.success and row.revert_reason == error,
              f"'{row.step}' should revert {error}, got {'success' if row.success else row.revert_reason!r}")


# ===========================================================================
# PART B: what the attacker holds
# ===========================================================================

@scenario("partB_ecdsa_recovery", "Recovery", "Attacker with the ECDSA key drains before the owner freezes")
def ecdsa_recovery(ctx: Context) -> None:
    c, ks, thief = ctx.chain, ctx.owner_pq(), ctx.attacker_with_owner_ecdsa()
    w = deploy_recovery(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)

    row = ctx.record("attacker ECDSA withdraw all", "attacker", r_withdraw(w, thief, thief, DROP, TEN))
    ctx.check(row.success, "attacker withdrawal should succeed (everyday path is ECDSA only)")
    row = ctx.record("owner freezes (too late)", "owner", r_freeze(ctx, w, ctx.owner, ks, 0))
    ctx.check(row.success, "freeze still works, but the wallet is already empty")

    stolen = c.balance(DROP) - drop0
    ctx.check(stolen == TEN, "attacker should get all 10 ETH")
    ctx.outcome("ECDSA", stolen, kept(ctx, w, safe0), "lost: drained before the freeze", "theft",
                "reactive recovery only helps if the owner acts first (see partC_race_recovery_*)")


@scenario("partB_ecdsa_timedelay", "TimeDelay",
          "Attacker with the ECDSA key queues withdrawals; owner cancels them in the window")
def ecdsa_timedelay(ctx: Context) -> None:
    c, ks, thief, owner = ctx.chain, ctx.owner_pq(), ctx.attacker_with_owner_ecdsa(), ctx.owner
    w = deploy_timedelay(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)

    for i in range(3):  # attacker spams three requests (ids 0, 1, 2)
        ctx.record(f"attacker request #{i} (10 ETH)", "attacker", t_request(w, thief, thief, DROP, TEN))
    row = ctx.record("owner cancelAll (Lamport key 0)", "owner", t_cancel_all(ctx, w, owner, ks, 0))
    ctx.check(row.success, "one cancelAll should wipe all three attacker requests")

    # Owner moves funds out; attacker immediately queues another request, owner cancels it.
    ctx.record("owner request all to safe (#3)", "owner", t_request(w, owner, owner, ctx.safe_address, TEN))
    ctx.record("attacker request #4", "attacker", t_request(w, thief, thief, DROP, TEN))
    row = ctx.record("owner cancel #4 (Lamport key 1)", "owner", t_cancel(ctx, w, owner, ks, 1, 4))
    ctx.check(row.success, "owner should cancel the new attacker request")

    c.warp(DAY + 1)
    expect_error(ctx, ctx.record("attacker execute #0", "attacker", t_execute(w, ctx.attacker, 0)), "AlreadyFinalized")
    expect_error(ctx, ctx.record("attacker execute #4", "attacker", t_execute(w, ctx.attacker, 4)), "AlreadyFinalized")
    row = ctx.record("execute owner's #3", "owner", t_execute(w, owner, 3))
    ctx.check(row.success, "owner's request should pay out after the delay")

    stolen = c.balance(DROP) - drop0
    ctx.check(stolen == 0, "attacker should get nothing")
    ctx.outcome("ECDSA", stolen, kept(ctx, w, safe0), "kept: 2 PQ txs inside the 1-day window", "safe",
                "cancelAll cleared 3 attacker requests with one Lamport key")


@scenario("partB_pqonly_hybrid", "Hybrid", "Attacker with only the owner's Lamport key cannot withdraw")
def pqonly_hybrid(ctx: Context) -> None:
    c, ks, stolen_ks, att = ctx.chain, ctx.owner_pq(), ctx.owner_pq_copy(), ctx.attacker
    w = deploy_hybrid(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)

    # Attacker signs ECDSA with their OWN key (they don't have the owner's).
    row = ctx.record("attacker withdraw all (stolen Lamport, own ECDSA)", "attacker",
                     h_withdraw(ctx, w, att, att, stolen_ks, 0, DROP, TEN))
    expect_error(ctx, row, "BadSignature")

    # Owner's next withdrawal rotates to a key from a FRESH seed the attacker doesn't have.
    fresh = ctx.fresh_pq("owner")
    nxt = ctx.commit(fresh, 0)
    row = ctx.record("owner withdraw 1 ETH, rotate to fresh seed", "owner",
                     h_withdraw(ctx, w, ctx.owner, ctx.owner, ks, 0, ctx.safe_address, ETHER, nxt=nxt))
    ctx.check(row.success and w.call("pqCommitment()(bytes32)") == nxt, "owner should rotate to the fresh key")

    stolen = c.balance(DROP) - drop0
    ctx.outcome("PQ", stolen, kept(ctx, w, safe0), "kept; next withdrawal rotated to a fresh seed", "safe")


@scenario("partB_pqonly_recovery", "Recovery", "Attacker with only the recovery key sweeps the wallet")
def pqonly_recovery(ctx: Context) -> None:
    c, ks, stolen_ks = ctx.chain, ctx.owner_pq(), ctx.owner_pq_copy()
    w = deploy_recovery(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)

    row = ctx.record("attacker recover all to self (stolen Lamport)", "attacker",
                     r_recover(ctx, w, ctx.attacker, stolen_ks, 0, DROP))
    ctx.check(row.success, "recover needs only the Lamport key, so it should succeed")
    expect_error(ctx, ctx.record("owner ECDSA withdraw after", "owner",
                                 r_withdraw(w, ctx.owner, ctx.owner, ctx.safe_address, ETHER)), "WalletFrozen")

    stolen = c.balance(DROP) - drop0
    ctx.check(stolen == TEN, "attacker should get all 10 ETH")
    ctx.outcome("PQ", stolen, kept(ctx, w, safe0), "lost: recover also froze the wallet", "theft",
                "the recovery key alone is a master key: it can sweep without ECDSA")


@scenario("partB_pqonly_timedelay", "TimeDelay",
          "Attacker with only the Lamport key can block withdrawals but not steal")
def pqonly_timedelay(ctx: Context) -> None:
    c, ks, stolen_ks, att, owner = ctx.chain, ctx.owner_pq(), ctx.owner_pq_copy(), ctx.attacker, ctx.owner
    w = deploy_timedelay(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)
    att_fresh = ctx.fresh_pq("attacker")

    ctx.record("owner request 1 ETH (#0)", "owner", t_request(w, owner, owner, ctx.safe_address, ETHER))
    # Worst case: attacker cancels AND rotates to a key only they know, locking the owner out.
    row = ctx.record("attacker cancel #0, rotate to own key", "attacker",
                     t_cancel(ctx, w, att, stolen_ks, 0, 0, nxt=ctx.commit(att_fresh, 0)))
    ctx.check(row.success, "the stolen Lamport key can cancel")
    expect_error(ctx, ctx.record("attacker request (own ECDSA)", "attacker",
                                 t_request(w, att, att, DROP, TEN)), "BadSignature")

    ctx.record("owner request 1 ETH (#1)", "owner", t_request(w, owner, owner, ctx.safe_address, ETHER))
    row = ctx.record("attacker cancel #1 (own key)", "attacker", t_cancel(ctx, w, att, att_fresh, 0, 1))
    ctx.check(row.success, "attacker keeps cancelling with their own key")
    expect_error(ctx, ctx.record("owner cancelAll (Lamport key 1)", "owner",
                                 t_cancel_all(ctx, w, owner, ks, 1)), "BadPQSignature")

    c.warp(DAY + 1)
    expect_error(ctx, ctx.record("execute #1", "owner", t_execute(w, owner, 1)), "AlreadyFinalized")
    stolen = c.balance(DROP) - drop0
    ctx.check(stolen == 0 and c.balance(w.address) == TEN, "funds should stay in the wallet")
    ctx.outcome("PQ", stolen, kept(ctx, w, safe0), "lost: attacker cancels every withdrawal", "safe",
                "no theft, but funds are stuck (denial of service)")


@scenario("partB_both_hybrid", "Hybrid", "Attacker with both keys drains the hybrid wallet")
def both_hybrid(ctx: Context) -> None:
    c, ks, stolen_ks, thief = ctx.chain, ctx.owner_pq(), ctx.owner_pq_copy(), ctx.attacker_with_owner_ecdsa()
    w = deploy_hybrid(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)
    row = ctx.record("attacker withdraw all (both keys)", "attacker",
                     h_withdraw(ctx, w, thief, thief, stolen_ks, 0, DROP, TEN))
    ctx.check(row.success, "both keys = full control")
    stolen = c.balance(DROP) - drop0
    ctx.outcome("ECDSA+PQ", stolen, kept(ctx, w, safe0), "lost", "theft", "no design survives both keys at once")


@scenario("partB_both_recovery", "Recovery", "Attacker with both keys drains the recovery wallet")
def both_recovery(ctx: Context) -> None:
    c, ks, stolen_ks = ctx.chain, ctx.owner_pq(), ctx.owner_pq_copy()
    w = deploy_recovery(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)
    row = ctx.record("attacker recover all to self", "attacker", r_recover(ctx, w, ctx.attacker, stolen_ks, 0, DROP))
    ctx.check(row.success, "attacker sweeps with the recovery key")
    stolen = c.balance(DROP) - drop0
    ctx.outcome("ECDSA+PQ", stolen, kept(ctx, w, safe0), "lost", "theft")


@scenario("partB_invalid_requests", "all",
          "Replayed, modified, forged and reused-key requests are rejected on every wallet")
def invalid_requests(ctx: Context) -> None:
    c, owner, anyone, bob = ctx.chain, ctx.owner, ctx.attacker, ctx.bob
    one = str(ETHER)

    # --- Baseline ---
    w = deploy_baseline(ctx)
    d = w.call("digest(address,uint256)(bytes32)", bob.address, one)
    sig = owner.sign_digest(d)
    ctx.check(ctx.record("baseline: owner withdraw", "owner",
                         w.send(owner, "withdraw(address,uint256,bytes)", bob.address, one, sig)).success,
              "baseline legit withdraw")
    expect_error(ctx, ctx.record("baseline: replay", "attacker",
                                 w.send(anyone, "withdraw(address,uint256,bytes)", bob.address, one, sig)), "BadSignature")
    expect_error(ctx, ctx.record("baseline: modified amount", "attacker",
                                 w.send(anyone, "withdraw(address,uint256,bytes)", bob.address, str(2 * ETHER), sig)),
                 "BadSignature")
    expect_error(ctx, ctx.record("baseline: garbage signature", "attacker",
                                 w.send(anyone, "withdraw(address,uint256,bytes)", bob.address, one, "0x" + "11" * 65)),
                 "ECDSAInvalidSignature")

    # --- Hybrid ---
    ks = ctx.fresh_pq("hybrid-owner")
    w = deploy_hybrid(ctx, ks)
    nxt = ctx.commit(ks, 1)
    d = w.call(H_DIGEST, bob.address, one, nxt)
    pq = ks.sign(0, bytes.fromhex(d[2:]))
    pk = arr2(ks.keypair(0).public)
    ecdsa = owner.sign_digest(d)
    ctx.check(ctx.record("hybrid: owner withdraw", "owner",
                         w.send(owner, H_WITHDRAW, bob.address, one, nxt, ecdsa, arr(pq), pk)).success,
              "hybrid legit withdraw")
    # Rejected by the first check: the replay names key 1 as "next", but key 1 is now
    # the CURRENT key (the original withdrawal rotated to it).
    expect_error(ctx, ctx.record("hybrid: replay", "attacker",
                                 w.send(anyone, H_WITHDRAW, bob.address, one, nxt, ecdsa, arr(pq), pk)),
                 "BadNextCommitment")
    # Fresh valid ECDSA, but one Lamport secret tampered.
    nxt2 = ctx.commit(ks, 2)
    d2 = w.call(H_DIGEST, bob.address, one, nxt2)
    good = ks.sign(1, bytes.fromhex(d2[2:]))
    bad = list(good)
    bad[100] = bytes(32)
    expect_error(ctx, ctx.record("hybrid: tampered Lamport secret", "attacker",
                                 w.send(anyone, H_WITHDRAW, bob.address, one, nxt2, owner.sign_digest(d2),
                                        arr(bad), arr2(ks.keypair(1).public))), "BadPQSignature")
    # Reused key: sign the new digest with retired key 0 (bypassing the signer's guard).
    reused = sign_raw(ks.keypair(0), bytes.fromhex(d2[2:]))
    expect_error(ctx, ctx.record("hybrid: reused Lamport key 0", "attacker",
                                 w.send(anyone, H_WITHDRAW, bob.address, one, nxt2, owner.sign_digest(d2),
                                        arr(reused), pk)), "BadPQSignature")
    try:
        ks.sign(0, bytes(32))
        ctx.check(False, "signer should refuse to reuse key 0")
    except KeyReuseError:
        pass

    # --- Recovery ---
    ks = ctx.fresh_pq("recovery-owner")
    w = deploy_recovery(ctx, ks)
    d = w.call("withdrawDigest(address,uint256)(bytes32)", bob.address, one)
    sig = owner.sign_digest(d)
    ctx.record("recovery: owner withdraw", "owner", w.send(owner, "withdraw(address,uint256,bytes)", bob.address, one, sig))
    expect_error(ctx, ctx.record("recovery: replay", "attacker",
                                 w.send(anyone, "withdraw(address,uint256,bytes)", bob.address, one, sig)), "BadSignature")
    cur = ctx.commit(ks, 0)
    expect_error(ctx, ctx.record("recovery: freeze rotating to same key", "attacker",
                                 r_freeze(ctx, w, anyone, ks, 0, nxt=cur)), "BadNextCommitment")

    # --- Time-delay ---
    ks = ctx.fresh_pq("timedelay-owner")
    w = deploy_timedelay(ctx, ks)
    d = w.call("requestDigest(address,uint256)(bytes32)", bob.address, one)
    sig = owner.sign_digest(d)
    ctx.record("timedelay: owner request", "owner", w.send(owner, "request(address,uint256,bytes)", bob.address, one, sig))
    expect_error(ctx, ctx.record("timedelay: replay request", "attacker",
                                 w.send(anyone, "request(address,uint256,bytes)", bob.address, one, sig)), "BadSignature")
    expect_error(ctx, ctx.record("timedelay: cancel unknown id", "attacker",
                                 t_cancel(ctx, w, anyone, ks, 0, 99)), "UnknownRequest")


# ===========================================================================
# PART C: order and timing
# ===========================================================================

@scenario("partC_race_hybrid", "Hybrid", "Same block, attacker (ECDSA only) outbids the owner and still fails",
          no_mining=True)
def race_hybrid(ctx: Context) -> None:
    c, ks, thief = ctx.chain, ctx.owner_pq(), ctx.attacker_with_owner_ecdsa()
    w = deploy_hybrid(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)
    h_own = h_withdraw(ctx, w, ctx.owner, ctx.owner, ks, 0, ctx.safe_address, ETHER, tip_gwei=1)
    h_att = h_withdraw(ctx, w, thief, thief, ctx.attacker_pq(), 0, DROP, TEN, tip_gwei=50)
    c.mine()
    att = ctx.record("attacker withdraw all (tip 50)", "attacker", h_att)
    own = ctx.record("owner withdraw 1 ETH (tip 1)", "owner", h_own)
    ctx.check(att.block == own.block and att.tx_index < own.tx_index, "attacker should land first in the block")
    expect_error(ctx, att, "BadPQSignature")
    ctx.check(own.success, "owner should still succeed")
    ctx.outcome("ECDSA", c.balance(DROP) - drop0, kept(ctx, w, safe0), "kept", "safe",
                "landing first does not help without the Lamport key")


def _race_recovery(ctx: Context, attacker_tip: float, owner_tip: float) -> tuple:
    c, ks, thief = ctx.chain, ctx.owner_pq(), ctx.attacker_with_owner_ecdsa()
    w = deploy_recovery(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)
    h_att = r_withdraw(w, thief, thief, DROP, TEN, tip_gwei=attacker_tip)
    h_own = r_recover(ctx, w, ctx.owner, ks, 0, ctx.safe_address, tip_gwei=owner_tip)
    c.mine()
    att = ctx.record(f"attacker ECDSA withdraw all (tip {attacker_tip:g})", "attacker", h_att)
    own = ctx.record(f"owner recover to safe (tip {owner_tip:g})", "owner", h_own)
    ctx.check(att.block == own.block, "both should be in one block")
    return w, att, own, c.balance(DROP) - drop0, kept(ctx, w, safe0)


@scenario("partC_race_recovery_attacker_first", "Recovery",
          "Same block: attacker's withdrawal lands before the owner's recover", no_mining=True)
def race_recovery_attacker_first(ctx: Context) -> None:
    w, att, own, stolen, keep = _race_recovery(ctx, attacker_tip=50, owner_tip=1)
    ctx.check(att.tx_index < own.tx_index and att.success, "attacker should land first and succeed")
    ctx.check(own.success and stolen == TEN, "owner's recover succeeds but sweeps nothing")
    ctx.outcome("ECDSA", stolen, keep, "lost: recover landed second and swept 0", "theft",
                "who pays the higher fee decides the outcome")


@scenario("partC_race_recovery_owner_first", "Recovery",
          "Same block: owner's recover lands before the attacker's withdrawal", no_mining=True)
def race_recovery_owner_first(ctx: Context) -> None:
    w, att, own, stolen, keep = _race_recovery(ctx, attacker_tip=1, owner_tip=50)
    ctx.check(own.tx_index < att.tx_index and own.success, "owner should land first and succeed")
    expect_error(ctx, att, "WalletFrozen")
    ctx.outcome("ECDSA", stolen, keep, "regained in the same block", "safe")


@scenario("partC_cancel_before_deadline", "TimeDelay", "Owner cancels the attacker's request 1 minute before the deadline")
def cancel_before_deadline(ctx: Context) -> None:
    c, ks, thief = ctx.chain, ctx.owner_pq(), ctx.attacker_with_owner_ecdsa()
    w = deploy_timedelay(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)
    ctx.record("attacker request all (#0)", "attacker", t_request(w, thief, thief, DROP, TEN))
    c.warp(DAY - 60)
    row = ctx.record("owner cancel #0 at deadline - 1 min", "owner", t_cancel(ctx, w, ctx.owner, ks, 0, 0))
    ctx.check(row.success, "cancel inside the window should succeed")
    c.warp(120)
    expect_error(ctx, ctx.record("attacker execute #0", "attacker", t_execute(w, ctx.attacker, 0)), "AlreadyFinalized")
    ctx.outcome("ECDSA", c.balance(DROP) - drop0, kept(ctx, w, safe0), "kept: cancelled 1 min before deadline", "safe")


@scenario("partC_cancel_after_deadline", "TimeDelay", "Owner tries to cancel after the deadline; attacker executes")
def cancel_after_deadline(ctx: Context) -> None:
    c, ks, thief = ctx.chain, ctx.owner_pq(), ctx.attacker_with_owner_ecdsa()
    w = deploy_timedelay(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)
    ctx.record("attacker request all (#0)", "attacker", t_request(w, thief, thief, DROP, TEN))
    c.warp(DAY + 1)
    expect_error(ctx, ctx.record("owner cancel #0 after deadline", "owner",
                                 t_cancel(ctx, w, ctx.owner, ks, 0, 0)), "WindowClosed")
    row = ctx.record("attacker execute #0", "attacker", t_execute(w, ctx.attacker, 0))
    ctx.check(row.success, "attacker's request should execute")
    ctx.outcome("ECDSA", c.balance(DROP) - drop0, kept(ctx, w, safe0), "lost: owner missed the window", "theft",
                "protection depends on the owner noticing within the delay")


@scenario("partC_both_timedelay_owner_first", "TimeDelay",
          "Both keys stolen; owner's first PQ action rotates to a fresh seed and wins")
def both_timedelay_owner_first(ctx: Context) -> None:
    c, ks, stolen_ks, thief, owner = ctx.chain, ctx.owner_pq(), ctx.owner_pq_copy(), ctx.attacker_with_owner_ecdsa(), ctx.owner
    w = deploy_timedelay(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)
    fresh = ctx.fresh_pq("owner")

    ctx.record("attacker request all (#0)", "attacker", t_request(w, thief, thief, DROP, TEN))
    row = ctx.record("owner cancelAll, rotate to fresh seed", "owner",
                     t_cancel_all(ctx, w, owner, ks, 0, nxt=ctx.commit(fresh, 0)))
    ctx.check(row.success, "owner's cancelAll should succeed")
    expect_error(ctx, ctx.record("attacker cancelAll (stolen key 1)", "attacker",
                                 t_cancel_all(ctx, w, ctx.attacker, stolen_ks, 1)), "BadPQSignature")
    ctx.record("owner request all to safe (#1)", "owner", t_request(w, owner, owner, ctx.safe_address, TEN))
    ctx.record("attacker request all (#2)", "attacker", t_request(w, thief, thief, DROP, TEN))
    row = ctx.record("owner cancel #2 (fresh key 0)", "owner", t_cancel(ctx, w, owner, fresh, 0, 2))
    ctx.check(row.success, "owner cancels the attacker's new request")
    c.warp(DAY + 1)
    expect_error(ctx, ctx.record("attacker execute #2", "attacker", t_execute(w, ctx.attacker, 2)), "AlreadyFinalized")
    ctx.check(ctx.record("execute owner's #1", "owner", t_execute(w, owner, 1)).success, "owner's request pays out")
    ctx.outcome("ECDSA+PQ", c.balance(DROP) - drop0, kept(ctx, w, safe0),
                "regained: first PQ action rotated away from the leaked seed", "safe",
                "survives both keys only if the owner uses the PQ key first")


@scenario("partC_both_timedelay_attacker_first", "TimeDelay",
          "Both keys stolen; attacker's first PQ action rotates to their own key and wins")
def both_timedelay_attacker_first(ctx: Context) -> None:
    c, ks, stolen_ks, thief, owner = ctx.chain, ctx.owner_pq(), ctx.owner_pq_copy(), ctx.attacker_with_owner_ecdsa(), ctx.owner
    w = deploy_timedelay(ctx, ks)
    drop0, safe0 = c.balance(DROP), c.balance(ctx.safe_address)
    att_fresh = ctx.fresh_pq("attacker")

    row = ctx.record("attacker cancelAll, rotate to own key", "attacker",
                     t_cancel_all(ctx, w, ctx.attacker, stolen_ks, 0, nxt=ctx.commit(att_fresh, 0)))
    ctx.check(row.success, "attacker's cancelAll should succeed")
    ctx.record("attacker request all (#0)", "attacker", t_request(w, thief, thief, DROP, TEN))
    expect_error(ctx, ctx.record("owner cancel #0 (key 1)", "owner", t_cancel(ctx, w, owner, ks, 1, 0)), "BadPQSignature")
    c.warp(DAY + 1)
    ctx.check(ctx.record("attacker execute #0", "attacker", t_execute(w, ctx.attacker, 0)).success,
              "attacker's request should execute")
    ctx.outcome("ECDSA+PQ", c.balance(DROP) - drop0, kept(ctx, w, safe0),
                "lost: attacker rotated the PQ key first", "theft",
                "with both keys leaked, whoever uses the PQ key first controls the wallet")
