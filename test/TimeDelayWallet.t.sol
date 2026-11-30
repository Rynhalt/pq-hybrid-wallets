// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {TimeDelayWallet} from "../src/TimeDelayWallet.sol";
import {LamportVerifier} from "../src/Verifier.sol";
import {LamportTestKeys} from "./utils/LamportTestKeys.sol";

/// Ordering note: "attacker first" means the attacker's call is made first. Real
/// same-block ordering on `anvil --no-mining` is the harness's job. Time moves with vm.warp.
/// Signatures are always built BEFORE vm.prank / vm.expectRevert, because building
/// them calls the wallet (an external call would consume the cheatcode).
contract TimeDelayWalletTest is Test, LamportTestKeys {
    TimeDelayWallet wallet;
    LamportVerifier verifier;

    uint256 constant DELAY = 1 days;
    uint8 constant CANCEL = 4; // = wallet.ACTION_CANCEL()
    uint8 constant CANCEL_ALL = 5; // = wallet.ACTION_CANCEL_ALL()

    uint256 ownerKey = 0xA11CE; // test-only ECDSA key
    bytes32 ownerSeed = keccak256("owner PQ seed (test only)");
    bytes32 attackerSeed = keccak256("attacker PQ seed (test only)");

    address owner;
    address bob = makeAddr("bob");
    address safe = makeAddr("safe");
    address attacker = makeAddr("attacker");

    struct PQRequest {
        uint8 action;
        uint256 id;
        bytes32 next;
        bytes32[256] sig;
        bytes32[2][256] pk;
    }

    function setUp() public {
        owner = vm.addr(ownerKey);
        verifier = new LamportVerifier();
        wallet = new TimeDelayWallet(owner, verifier, _lamportCommitment(ownerSeed, 0), DELAY);
        vm.deal(address(wallet), 10 ether);
    }

    // ---------- helpers ----------

    function _ecdsaSig(uint256 key, address to, uint256 amount) internal view returns (bytes memory) {
        bytes32 d = MessageHashUtils.toEthSignedMessageHash(wallet.requestDigest(to, amount));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, d);
        return abi.encodePacked(r, s, v);
    }

    function _request(uint256 key, address to, uint256 amount) internal returns (uint256) {
        return wallet.request(to, amount, _ecdsaSig(key, to, amount));
    }

    function _pq(uint8 action, bytes32 seed, uint256 index, uint256 id, bytes32 next)
        internal
        view
        returns (PQRequest memory r)
    {
        r.action = action;
        r.id = id;
        r.next = next;
        r.sig = _lamportSign(seed, index, wallet.pqDigest(action, id, next));
        r.pk = _lamportPublicKey(seed, index);
    }

    function _ownerCancel(uint256 keyIndex, uint256 id) internal view returns (PQRequest memory) {
        return _pq(CANCEL, ownerSeed, keyIndex, id, _lamportCommitment(ownerSeed, keyIndex + 1));
    }

    function _ownerCancelAll(uint256 keyIndex) internal view returns (PQRequest memory) {
        return _pq(CANCEL_ALL, ownerSeed, keyIndex, 0, _lamportCommitment(ownerSeed, keyIndex + 1));
    }

    function _submit(PQRequest memory r) internal {
        if (r.action == CANCEL) wallet.cancel(r.id, r.next, r.sig, r.pk);
        else wallet.cancelAll(r.next, r.sig, r.pk);
    }

    // ---------- legitimate use ----------

    function test_RequestThenExecuteAfterDelay() public {
        uint256 id = _request(ownerKey, bob, 1 ether);
        assertEq(bob.balance, 0, "nothing moves at request time");

        vm.warp(block.timestamp + DELAY);
        wallet.execute(id);
        assertEq(bob.balance, 1 ether);
    }

    function test_ExecuteTooEarlyRejected() public {
        uint256 id = _request(ownerKey, bob, 1 ether);
        vm.warp(block.timestamp + DELAY - 1);
        vm.expectRevert(TimeDelayWallet.TooEarly.selector);
        wallet.execute(id);
    }

    function test_AnyoneCanExecute() public {
        uint256 id = _request(ownerKey, bob, 1 ether);
        vm.warp(block.timestamp + DELAY);
        vm.prank(attacker);
        wallet.execute(id);
        assertEq(bob.balance, 1 ether, "funds still go to the signed recipient");
    }

    /// Proposal requirement: ECDSA-only operations must not consume a PQ key.
    function test_RequestAndExecuteDoNotTouchPQKey() public {
        uint256 id = _request(ownerKey, bob, 1 ether);
        vm.warp(block.timestamp + DELAY);
        wallet.execute(id);
        assertEq(wallet.pqNonce(), 0);
        assertEq(wallet.pqCommitment(), _lamportCommitment(ownerSeed, 0));
    }

    function testFuzz_RequestExecute(uint256 amount) public {
        amount = bound(amount, 0, 10 ether);
        uint256 id = _request(ownerKey, bob, amount);
        vm.warp(block.timestamp + DELAY);
        wallet.execute(id);
        assertEq(bob.balance, amount);
    }

    function test_OwnerCancelsOwnRequest() public {
        uint256 id = _request(ownerKey, bob, 1 ether);
        _submit(_ownerCancel(0, id));
        assertEq(wallet.pqCommitment(), _lamportCommitment(ownerSeed, 1), "rotated to key 1");

        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(TimeDelayWallet.AlreadyFinalized.selector);
        wallet.execute(id);
    }

    // ---------- simulated Q-day: attacker holds the owner's ECDSA key ----------

    function test_OwnerCancelsAttackerRequestInWindow() public {
        bytes memory stolen = _ecdsaSig(ownerKey, attacker, 10 ether);
        vm.prank(attacker);
        uint256 id = wallet.request(attacker, 10 ether, stolen);

        vm.warp(block.timestamp + DELAY / 2); // owner notices mid-window
        _submit(_ownerCancel(0, id));

        vm.warp(block.timestamp + DELAY);
        vm.prank(attacker);
        vm.expectRevert(TimeDelayWallet.AlreadyFinalized.selector);
        wallet.execute(id);
        assertEq(address(wallet).balance, 10 ether);
    }

    /// Proposal scenario: cancel AFTER the deadline fails, and the attacker gets paid.
    /// Expected weakness: the owner must react within the window.
    function test_CancelAfterDeadlineFails() public {
        bytes memory stolen = _ecdsaSig(ownerKey, attacker, 10 ether);
        vm.prank(attacker);
        uint256 id = wallet.request(attacker, 10 ether, stolen);

        vm.warp(block.timestamp + DELAY);
        PQRequest memory c = _ownerCancel(0, id);
        vm.expectRevert(TimeDelayWallet.WindowClosed.selector);
        _submit(c);

        vm.prank(attacker);
        wallet.execute(id);
        assertEq(attacker.balance, 10 ether);
    }

    /// Boundary: at exactly executeAfter the window is closed and execute is open.
    function test_DeadlineBoundary() public {
        uint256 id = _request(ownerKey, attacker, 1 ether);
        vm.warp(block.timestamp + DELAY - 1);
        _submit(_ownerCancel(0, id)); // last second of the window: still allowed
        assertEq(address(wallet).balance, 10 ether);

        uint256 id2 = _request(ownerKey, attacker, 1 ether);
        vm.warp(block.timestamp + DELAY);
        PQRequest memory c = _ownerCancel(1, id2);
        vm.expectRevert(TimeDelayWallet.WindowClosed.selector);
        _submit(c);
    }

    /// Full race: attacker queues a drain first; owner queues a sweep to a safe address
    /// with the same (shared) ECDSA key and cancels the attacker's request.
    function test_OwnerRescuesFundsDuringRace() public {
        bytes memory stolen = _ecdsaSig(ownerKey, attacker, 10 ether);
        vm.prank(attacker);
        uint256 bad = wallet.request(attacker, 10 ether, stolen); // attacker first

        uint256 good = _request(ownerKey, safe, 10 ether);
        _submit(_ownerCancel(0, bad));

        vm.warp(block.timestamp + DELAY);
        wallet.execute(good);
        assertEq(safe.balance, 10 ether);
        assertEq(attacker.balance, 0);
    }

    /// Attacker spams requests; one cancelAll (one Lamport key) wipes them all.
    function test_CancelAllWipesSpam() public {
        uint256[] memory ids = new uint256[](3);
        for (uint256 i = 0; i < 3; i++) {
            bytes memory stolen = _ecdsaSig(ownerKey, attacker, 3 ether);
            vm.prank(attacker);
            ids[i] = wallet.request(attacker, 3 ether, stolen);
        }
        _submit(_ownerCancelAll(0));
        assertEq(wallet.pqNonce(), 1, "one key for all three");

        vm.warp(block.timestamp + DELAY);
        for (uint256 i = 0; i < 3; i++) {
            vm.expectRevert(TimeDelayWallet.AlreadyFinalized.selector);
            wallet.execute(ids[i]);
        }
        assertEq(address(wallet).balance, 10 ether);
    }

    /// cancelAll also wipes the owner's own pending request; a new one works.
    function test_RequestsAfterCancelAllStillWork() public {
        uint256 old = _request(ownerKey, safe, 1 ether);
        _submit(_ownerCancelAll(0));
        uint256 fresh = _request(ownerKey, safe, 1 ether);

        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(TimeDelayWallet.AlreadyFinalized.selector);
        wallet.execute(old);
        wallet.execute(fresh);
        assertEq(safe.balance, 1 ether);
    }

    function test_EcdsaKeyCannotCancel() public {
        uint256 id = _request(ownerKey, safe, 1 ether);
        PQRequest memory c = _pq(CANCEL, attackerSeed, 0, id, _lamportCommitment(attackerSeed, 1));
        vm.prank(attacker);
        vm.expectRevert(TimeDelayWallet.BadPQSignature.selector);
        _submit(c);
    }

    /// Attacker copies the owner's pending cancel (for the attacker's request) and points
    /// it at the owner's own rescue request instead.
    function test_FrontRunRedirectCancelRejected() public {
        uint256 bad = _request(ownerKey, attacker, 10 ether);
        uint256 good = _request(ownerKey, safe, 10 ether);
        PQRequest memory c = _ownerCancel(0, bad);
        c.id = good;
        vm.prank(attacker);
        vm.expectRevert(TimeDelayWallet.BadPQSignature.selector);
        _submit(c);
    }

    function test_CancelSignatureCannotBeUsedAsCancelAll() public {
        uint256 id = _request(ownerKey, attacker, 1 ether);
        PQRequest memory c = _ownerCancel(0, id);
        c.action = CANCEL_ALL;
        vm.expectRevert(TimeDelayWallet.BadPQSignature.selector);
        _submit(c);
    }

    function test_OldPQKeyRejectedAfterRotation() public {
        uint256 a = _request(ownerKey, attacker, 1 ether);
        uint256 b = _request(ownerKey, attacker, 1 ether);
        PQRequest memory first = _ownerCancel(0, a);
        _submit(first);

        PQRequest memory r = first; // key 0's published material
        r.id = b;
        r.next = _lamportCommitment(attackerSeed, 0);
        vm.expectRevert(TimeDelayWallet.BadPQSignature.selector);
        _submit(r);
    }

    // ---------- other compromise scenarios ----------

    /// Expected weakness: the PQ key alone can't steal, but can block every withdrawal
    /// (denial of service).
    function test_PQKeyAloneCanOnlyBlock() public {
        uint256 id = _request(ownerKey, bob, 1 ether); // owner's honest request
        PQRequest memory c = _pq(CANCEL, ownerSeed, 0, id, _lamportCommitment(attackerSeed, 0));
        vm.prank(attacker);
        _submit(c);

        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(TimeDelayWallet.AlreadyFinalized.selector);
        wallet.execute(id);
        assertEq(address(wallet).balance, 10 ether);
        assertEq(attacker.balance, 0);
    }

    function test_PQKeyAloneCannotRequest() public {
        bytes memory sig = _ecdsaSig(0xBAD, attacker, 1 ether);
        vm.expectRevert(TimeDelayWallet.BadSignature.selector);
        wallet.request(attacker, 1 ether, sig);
    }

    /// Expected weakness: with both keys, the attacker rotates the PQ key to their own
    /// first, after which the owner can no longer cancel.
    function test_BothKeysCompromisedAllowsTheft() public {
        // 1. Attacker spends the owner's current PQ key first, rotating to their own key.
        PQRequest memory hijack = _pq(CANCEL_ALL, ownerSeed, 0, 0, _lamportCommitment(attackerSeed, 0));
        vm.prank(attacker);
        _submit(hijack);
        assertEq(wallet.pqCommitment(), _lamportCommitment(attackerSeed, 0), "attacker owns PQ key");

        // 2. Attacker queues a drain with the stolen ECDSA key.
        bytes memory stolen = _ecdsaSig(ownerKey, attacker, 10 ether);
        vm.prank(attacker);
        uint256 id = wallet.request(attacker, 10 ether, stolen);

        // 3. Owner's cancel with their (now stale) key 0 fails...
        PQRequest memory c = _ownerCancel(0, id);
        vm.expectRevert(TimeDelayWallet.BadPQSignature.selector);
        _submit(c);

        // ...and the attacker's request executes.
        vm.warp(block.timestamp + DELAY);
        wallet.execute(id);
        assertEq(attacker.balance, 10 ether);
    }

    // ---------- malformed / replayed requests ----------

    function test_ExecuteTwiceRejected() public {
        uint256 id = _request(ownerKey, bob, 1 ether);
        vm.warp(block.timestamp + DELAY);
        wallet.execute(id);
        vm.expectRevert(TimeDelayWallet.AlreadyFinalized.selector);
        wallet.execute(id);
    }

    function test_EcdsaRequestReplayRejected() public {
        bytes memory sig = _ecdsaSig(ownerKey, bob, 1 ether);
        wallet.request(bob, 1 ether, sig);
        vm.expectRevert(TimeDelayWallet.BadSignature.selector);
        wallet.request(bob, 1 ether, sig);
    }

    function test_UnknownRequestRejected() public {
        vm.expectRevert(TimeDelayWallet.UnknownRequest.selector);
        wallet.execute(42);
    }

    function test_SameKeyRotationRejected() public {
        uint256 id = _request(ownerKey, attacker, 1 ether);
        PQRequest memory c = _pq(CANCEL, ownerSeed, 0, id, _lamportCommitment(ownerSeed, 0));
        vm.expectRevert(TimeDelayWallet.BadNextCommitment.selector);
        _submit(c);
    }

    /// Over-committed queue: the second execute fails, rolls back, and can retry later.
    function test_FailedExecuteCanBeRetried() public {
        uint256 a = _request(ownerKey, bob, 8 ether);
        uint256 b = _request(ownerKey, bob, 8 ether);
        vm.warp(block.timestamp + DELAY);
        wallet.execute(a);

        vm.expectRevert(TimeDelayWallet.SendFailed.selector);
        wallet.execute(b);

        vm.deal(address(wallet), 8 ether); // top up
        wallet.execute(b);
        assertEq(bob.balance, 16 ether);
    }

    function test_ActionCodesMatchContract() public view {
        assertEq(CANCEL, wallet.ACTION_CANCEL());
        assertEq(CANCEL_ALL, wallet.ACTION_CANCEL_ALL());
        assertEq(DELAY, wallet.delay());
    }

    function test_ConstructorRejectsZeroCommitmentOrDelay() public {
        vm.expectRevert(TimeDelayWallet.BadNextCommitment.selector);
        new TimeDelayWallet(owner, verifier, bytes32(0), DELAY);
        bytes32 c0 = _lamportCommitment(ownerSeed, 0);
        vm.expectRevert(TimeDelayWallet.ZeroDelay.selector);
        new TimeDelayWallet(owner, verifier, c0, 0);
    }
}
