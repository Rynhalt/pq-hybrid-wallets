// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {RecoveryWallet} from "../src/RecoveryWallet.sol";
import {LamportVerifier} from "../src/Verifier.sol";
import {LamportTestKeys} from "./utils/LamportTestKeys.sol";

/// Ordering note: in Foundry, calls run one after another, so "attacker first" just
/// means the attacker's call is made first. Real same-block ordering on
/// `anvil --no-mining` is the harness's job.
contract RecoveryWalletTest is Test, LamportTestKeys {
    RecoveryWallet wallet;
    LamportVerifier verifier;

    // Local copies of the action codes: reading wallet.ACTION_*() is an external call,
    // which would consume a pending vm.prank / vm.expectRevert.
    uint8 constant FREEZE = 2;
    uint8 constant RECOVER = 3;

    uint256 ownerKey = 0xA11CE; // test-only ECDSA key
    bytes32 ownerSeed = keccak256("owner PQ seed (test only)");
    bytes32 attackerSeed = keccak256("attacker PQ seed (test only)");

    address owner;
    address bob = makeAddr("bob");
    address safe = makeAddr("safe"); // owner's fresh recovery destination
    address attacker = makeAddr("attacker");

    /// Everything one freeze()/recover() call needs.
    struct PQRequest {
        uint8 action;
        address payable to;
        bytes32 next;
        bytes32[256] sig;
        bytes32[2][256] pk;
    }

    function setUp() public {
        owner = vm.addr(ownerKey);
        verifier = new LamportVerifier();
        wallet = new RecoveryWallet(owner, verifier, _lamportCommitment(ownerSeed, 0));
        vm.deal(address(wallet), 10 ether);
    }

    // ---------- helpers ----------

    function _ecdsaSig(uint256 key, address to, uint256 amount) internal view returns (bytes memory) {
        bytes32 d = MessageHashUtils.toEthSignedMessageHash(wallet.withdrawDigest(to, amount));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, d);
        return abi.encodePacked(r, s, v);
    }

    function _withdraw(uint256 key, address to, uint256 amount) internal {
        wallet.withdraw(payable(to), amount, _ecdsaSig(key, to, amount));
    }

    /// PQ request against the wallet's CURRENT pqNonce, signed by key `index` of `seed`.
    function _pq(uint8 action, bytes32 seed, uint256 index, address to, bytes32 next)
        internal
        view
        returns (PQRequest memory r)
    {
        r.action = action;
        r.to = payable(to);
        r.next = next;
        r.sig = _lamportSign(seed, index, wallet.pqDigest(action, to, next));
        r.pk = _lamportPublicKey(seed, index);
    }

    /// Owner's honest request: key `i` signs, rotating to key `i + 1`.
    function _ownerFreeze(uint256 i) internal view returns (PQRequest memory) {
        return _pq(FREEZE, ownerSeed, i, address(0), _lamportCommitment(ownerSeed, i + 1));
    }

    function _ownerRecover(uint256 i, address to) internal view returns (PQRequest memory) {
        return _pq(RECOVER, ownerSeed, i, to, _lamportCommitment(ownerSeed, i + 1));
    }

    function _submit(PQRequest memory r) internal {
        if (r.action == FREEZE) wallet.freeze(r.next, r.sig, r.pk);
        else wallet.recover(r.to, r.next, r.sig, r.pk);
    }

    // ---------- legitimate use ----------

    function test_OwnerWithdrawsWithEcdsaOnly() public {
        _withdraw(ownerKey, bob, 1 ether);
        assertEq(bob.balance, 1 ether);
        assertEq(wallet.ecdsaNonce(), 1);
    }

    /// Proposal requirement: ECDSA-only withdrawals must not consume a PQ key.
    function test_EcdsaWithdrawDoesNotTouchPQKey() public {
        _withdraw(ownerKey, bob, 1 ether);
        _withdraw(ownerKey, bob, 1 ether);
        assertEq(wallet.pqNonce(), 0);
        assertEq(wallet.pqCommitment(), _lamportCommitment(ownerSeed, 0));
    }

    function testFuzz_Withdraw(uint256 amount) public {
        amount = bound(amount, 0, 10 ether);
        _withdraw(ownerKey, bob, amount);
        assertEq(bob.balance, amount);
    }

    function test_OwnerFreezeBlocksEcdsa() public {
        _submit(_ownerFreeze(0));
        assertTrue(wallet.frozen());
        assertEq(wallet.pqCommitment(), _lamportCommitment(ownerSeed, 1), "rotated to key 1");

        bytes memory sig = _ecdsaSig(ownerKey, bob, 1 ether);
        vm.expectRevert(RecoveryWallet.WalletFrozen.selector);
        wallet.withdraw(payable(bob), 1 ether, sig);
        assertEq(address(wallet).balance, 10 ether);
    }

    function test_OwnerRecoverSweepsAndFreezes() public {
        _submit(_ownerRecover(0, safe));
        assertEq(safe.balance, 10 ether);
        assertEq(address(wallet).balance, 0);
        assertTrue(wallet.frozen());
    }

    function test_FreezeThenRecoverUsesTwoKeys() public {
        _submit(_ownerFreeze(0));
        _submit(_ownerRecover(1, safe));
        assertEq(safe.balance, 10 ether);
        assertEq(wallet.pqNonce(), 2);
        assertEq(wallet.pqCommitment(), _lamportCommitment(ownerSeed, 2));
    }

    function test_FundsReceivedAfterFreezeCanStillBeRecovered() public {
        _submit(_ownerFreeze(0));
        vm.deal(attacker, 1 ether);
        vm.prank(attacker);
        (bool ok,) = address(wallet).call{value: 1 ether}(""); // late deposit
        assertTrue(ok);
        _submit(_ownerRecover(1, safe));
        assertEq(safe.balance, 11 ether);
    }

    // ---------- simulated Q-day: attacker holds the owner's ECDSA key ----------

    /// Expected weakness of a REACTIVE design: whoever lands first wins.
    function test_AttackerFirstStealsBeforeFreeze() public {
        PQRequest memory freezeReq = _ownerFreeze(0); // owner signed, tx pending
        bytes memory stolen = _ecdsaSig(ownerKey, attacker, 10 ether);

        vm.prank(attacker);
        wallet.withdraw(payable(attacker), 10 ether, stolen); // attacker's tx lands first
        _submit(freezeReq); // owner's freeze still valid, but too late

        assertEq(attacker.balance, 10 ether);
        assertEq(address(wallet).balance, 0);
        assertTrue(wallet.frozen());
    }

    function test_OwnerFirstFreezeBlocksAttacker() public {
        _submit(_ownerFreeze(0)); // owner's tx lands first

        bytes memory sig = _ecdsaSig(ownerKey, attacker, 10 ether);
        vm.prank(attacker);
        vm.expectRevert(RecoveryWallet.WalletFrozen.selector);
        wallet.withdraw(payable(attacker), 10 ether, sig);

        _submit(_ownerRecover(1, safe));
        assertEq(safe.balance, 10 ether);
        assertEq(attacker.balance, 0);
    }

    /// Partial race: the attacker drains some, and the owner's PRE-SIGNED recover still
    /// works (separate PQ nonce, whole-balance sweep) and saves the rest.
    function test_PreSignedRecoverSurvivesPartialDrain() public {
        PQRequest memory rec = _ownerRecover(0, safe);

        vm.startPrank(attacker);
        _withdraw(ownerKey, attacker, 3 ether);
        _withdraw(ownerKey, attacker, 1 ether);
        vm.stopPrank();

        _submit(rec);
        assertEq(attacker.balance, 4 ether);
        assertEq(safe.balance, 6 ether);
    }

    function test_EcdsaKeyCannotFreezeOrRecover() public {
        // ECDSA key gives no PQ power; attacker's own Lamport key doesn't match.
        PQRequest memory r =
            _pq(RECOVER, attackerSeed, 0, attacker, _lamportCommitment(attackerSeed, 1));
        vm.prank(attacker);
        vm.expectRevert(RecoveryWallet.BadPQSignature.selector);
        _submit(r);
        assertEq(address(wallet).balance, 10 ether);
    }

    /// Attacker copies the owner's pending recover from the mempool and swaps the destination.
    function test_FrontRunRedirectRecoveryRejected() public {
        PQRequest memory r = _ownerRecover(0, safe);
        r.to = payable(attacker);
        vm.prank(attacker);
        vm.expectRevert(RecoveryWallet.BadPQSignature.selector);
        _submit(r);
    }

    /// A signed freeze can't be turned into a recover (action is in the digest).
    function test_FreezeSignatureCannotBeUsedAsRecover() public {
        PQRequest memory r = _ownerFreeze(0);
        r.action = RECOVER;
        r.to = payable(attacker);
        vm.prank(attacker);
        vm.expectRevert(RecoveryWallet.BadPQSignature.selector);
        _submit(r);
    }

    function test_OldPQKeyRejectedAfterRotation() public {
        PQRequest memory first = _ownerFreeze(0);
        _submit(first);

        // Re-use key 0's published material for a recover to the attacker.
        PQRequest memory r = first;
        r.action = RECOVER;
        r.to = payable(attacker);
        r.next = _lamportCommitment(attackerSeed, 0);
        vm.prank(attacker);
        vm.expectRevert(RecoveryWallet.BadPQSignature.selector);
        _submit(r);
    }

    // ---------- other compromise scenarios ----------

    /// Expected weakness: the recovery key alone is all-powerful in this design.
    function test_PQKeyAloneCanSweep() public {
        PQRequest memory r =
            _pq(RECOVER, ownerSeed, 0, attacker, _lamportCommitment(attackerSeed, 0));
        vm.prank(attacker);
        _submit(r);
        assertEq(attacker.balance, 10 ether);
    }

    function test_PQKeyAloneCannotUseEcdsaPath() public {
        bytes memory sig = _ecdsaSig(0xBAD, attacker, 1 ether);
        vm.prank(attacker);
        vm.expectRevert(RecoveryWallet.BadSignature.selector);
        wallet.withdraw(payable(attacker), 1 ether, sig);
    }

    // ---------- malformed / replayed requests ----------

    function test_EcdsaReplayRejected() public {
        bytes memory sig = _ecdsaSig(ownerKey, bob, 1 ether);
        wallet.withdraw(payable(bob), 1 ether, sig);
        vm.expectRevert(RecoveryWallet.BadSignature.selector);
        wallet.withdraw(payable(bob), 1 ether, sig);
    }

    function test_PQReplayRejected() public {
        PQRequest memory r = _ownerFreeze(0);
        _submit(r);
        vm.expectRevert(RecoveryWallet.BadNextCommitment.selector); // wallet already on r.next
        _submit(r);
    }

    function test_SameKeyRotationRejected() public {
        PQRequest memory r = _pq(FREEZE, ownerSeed, 0, address(0), _lamportCommitment(ownerSeed, 0));
        vm.expectRevert(RecoveryWallet.BadNextCommitment.selector);
        _submit(r);
    }

    function test_ZeroNextCommitmentRejected() public {
        PQRequest memory r = _pq(FREEZE, ownerSeed, 0, address(0), bytes32(0));
        vm.expectRevert(RecoveryWallet.BadNextCommitment.selector);
        _submit(r);
    }

    function test_ActionCodesMatchContract() public view {
        assertEq(FREEZE, wallet.ACTION_FREEZE());
        assertEq(RECOVER, wallet.ACTION_RECOVER());
    }

    function test_ConstructorRejectsZeroCommitment() public {
        vm.expectRevert(RecoveryWallet.BadNextCommitment.selector);
        new RecoveryWallet(owner, verifier, bytes32(0));
    }
}
