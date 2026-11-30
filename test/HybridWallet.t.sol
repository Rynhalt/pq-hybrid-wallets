// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {HybridWallet} from "../src/HybridWallet.sol";
import {LamportVerifier} from "../src/Verifier.sol";
import {LamportTestKeys} from "./utils/LamportTestKeys.sol";

/// Recipient that refuses ETH, to test that a failed send undoes everything.
contract RejectsEth {
    receive() external payable {
        revert("no thanks");
    }
}

contract HybridWalletTest is Test, LamportTestKeys {
    HybridWallet wallet;
    LamportVerifier verifier;

    uint256 ownerKey = 0xA11CE; // test-only ECDSA key
    bytes32 ownerSeed = keccak256("owner PQ seed (test only)");
    bytes32 attackerSeed = keccak256("attacker PQ seed (test only)");

    address owner;
    address bob = makeAddr("bob");
    address attacker = makeAddr("attacker");

    /// Everything one withdraw() call needs.
    struct Request {
        address payable to;
        uint256 amount;
        bytes32 next;
        bytes ecdsaSig;
        bytes32[256] pqSig;
        bytes32[2][256] pqPublicKey;
    }

    function setUp() public {
        owner = vm.addr(ownerKey);
        verifier = new LamportVerifier();
        wallet = new HybridWallet(owner, verifier, _lamportCommitment(ownerSeed, 0));
        vm.deal(address(wallet), 10 ether);
    }

    // ---------- helpers ----------

    /// Build a request against the wallet's CURRENT nonce: ECDSA-sign with `ecdsaKey`,
    /// Lamport-sign with key `pqIndex` from `pqSeed`, rotating to `next`.
    function _request(
        uint256 ecdsaKey,
        bytes32 pqSeed,
        uint256 pqIndex,
        address to,
        uint256 amount,
        bytes32 next
    ) internal view returns (Request memory r) {
        r.to = payable(to);
        r.amount = amount;
        r.next = next;
        bytes32 d = wallet.digest(to, amount, next);
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(ecdsaKey, MessageHashUtils.toEthSignedMessageHash(d));
        r.ecdsaSig = abi.encodePacked(rr, s, v);
        r.pqSig = _lamportSign(pqSeed, pqIndex, d);
        r.pqPublicKey = _lamportPublicKey(pqSeed, pqIndex);
    }

    /// The owner's honest request: key `i` signs, rotating to key `i + 1`.
    function _ownerRequest(uint256 i, address to, uint256 amount) internal view returns (Request memory) {
        return _request(ownerKey, ownerSeed, i, to, amount, _lamportCommitment(ownerSeed, i + 1));
    }

    function _submit(Request memory r) internal {
        wallet.withdraw(r.to, r.amount, r.next, r.ecdsaSig, r.pqSig, r.pqPublicKey);
    }

    /// ECDSA-sign an arbitrary request as `key` (used to model an attacker who
    /// holds the owner's ECDSA key and edits a request).
    function _ecdsaSign(uint256 key, address to, uint256 amount, bytes32 next) internal view returns (bytes memory) {
        bytes32 d = wallet.digest(to, amount, next);
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(key, MessageHashUtils.toEthSignedMessageHash(d));
        return abi.encodePacked(rr, s, v);
    }

    // ---------- legitimate use ----------

    function test_OwnerCanWithdraw() public {
        _submit(_ownerRequest(0, bob, 1 ether));

        assertEq(bob.balance, 1 ether);
        assertEq(wallet.nonce(), 1);
        assertEq(wallet.pqCommitment(), _lamportCommitment(ownerSeed, 1), "rotated to key 1");
    }

    function test_TwoWithdrawalsRotateKeys() public {
        _submit(_ownerRequest(0, bob, 1 ether));
        _submit(_ownerRequest(1, bob, 2 ether));

        assertEq(bob.balance, 3 ether);
        assertEq(wallet.nonce(), 2);
        assertEq(wallet.pqCommitment(), _lamportCommitment(ownerSeed, 2), "rotated to key 2");
    }

    function testFuzz_Withdraw(uint256 amount) public {
        amount = bound(amount, 0, 10 ether);
        _submit(_ownerRequest(0, bob, amount));
        assertEq(bob.balance, amount);
        assertEq(address(wallet).balance, 10 ether - amount);
    }

    function test_AnyoneCanSubmitOwnersRequest() public {
        Request memory r = _ownerRequest(0, bob, 1 ether);
        vm.prank(attacker); // a relayer (or anyone) pays gas; funds still go to bob
        _submit(r);
        assertEq(bob.balance, 1 ether);
    }

    // ---------- simulated Q-day: attacker holds the owner's ECDSA key ----------

    /// The baseline loses everything in this scenario; the hybrid wallet must not.
    function test_CompromisedEcdsaAloneCannotSteal() public {
        // Valid ECDSA signature (stolen key) + attacker's own Lamport key.
        Request memory r =
            _request(ownerKey, attackerSeed, 0, attacker, 10 ether, _lamportCommitment(attackerSeed, 1));

        vm.prank(attacker);
        vm.expectRevert(HybridWallet.BadPQSignature.selector);
        _submit(r);

        assertEq(address(wallet).balance, 10 ether);
        assertEq(wallet.pqCommitment(), _lamportCommitment(ownerSeed, 0), "key not rotated");
    }

    /// Attacker sees the owner's pending request in the mempool, keeps the PQ
    /// signature, changes the recipient and re-signs the ECDSA half.
    function test_FrontRunRedirectRecipientRejected() public {
        Request memory r = _ownerRequest(0, bob, 1 ether);
        r.to = payable(attacker);
        r.ecdsaSig = _ecdsaSign(ownerKey, attacker, r.amount, r.next);

        vm.prank(attacker);
        vm.expectRevert(HybridWallet.BadPQSignature.selector);
        _submit(r);
    }

    /// Same, but the attacker tries to rotate the wallet to a PQ key they control.
    function test_FrontRunHijackNextKeyRejected() public {
        Request memory r = _ownerRequest(0, bob, 1 ether);
        r.next = _lamportCommitment(attackerSeed, 0);
        r.ecdsaSig = _ecdsaSign(ownerKey, r.to, r.amount, r.next);

        vm.prank(attacker);
        vm.expectRevert(HybridWallet.BadPQSignature.selector);
        _submit(r);
    }

    /// After key 0 has been used (and its public key + signature are public on-chain),
    /// it can't authorize anything else.
    function test_OldPQKeyRejectedAfterRotation() public {
        Request memory first = _ownerRequest(0, bob, 1 ether);
        _submit(first);

        // Attacker re-uses key 0's published material for a fresh request.
        bytes32 next = _lamportCommitment(attackerSeed, 0);
        Request memory r;
        r.to = payable(attacker);
        r.amount = 9 ether;
        r.next = next;
        r.ecdsaSig = _ecdsaSign(ownerKey, attacker, 9 ether, next);
        r.pqSig = first.pqSig;
        r.pqPublicKey = first.pqPublicKey;

        vm.prank(attacker);
        vm.expectRevert(HybridWallet.BadPQSignature.selector);
        _submit(r);
    }

    // ---------- other compromise scenarios ----------

    function test_PQKeyAloneCannotSteal() public {
        // Attacker somehow has the owner's PQ seed but not the ECDSA key.
        Request memory r = _request(0xBAD, ownerSeed, 0, attacker, 10 ether, _lamportCommitment(ownerSeed, 1));
        vm.prank(attacker);
        vm.expectRevert(HybridWallet.BadSignature.selector);
        _submit(r);
    }

    /// Expected weakness, not a bug: with BOTH keys the attacker is the owner.
    function test_BothKeysCompromisedAllowsTheft() public {
        Request memory r = _request(ownerKey, ownerSeed, 0, attacker, 10 ether, _lamportCommitment(attackerSeed, 0));
        vm.prank(attacker);
        _submit(r);
        assertEq(attacker.balance, 10 ether);
        assertEq(wallet.pqCommitment(), _lamportCommitment(attackerSeed, 0), "attacker now controls PQ key");
    }

    // ---------- malformed / replayed requests ----------

    function test_ReplayRejected() public {
        Request memory r = _ownerRequest(0, bob, 1 ether);
        _submit(r);

        // The wallet already rotated to r.next, so "rotate to r.next" is now a
        // same-key rotation and is refused before any signature check.
        vm.prank(attacker);
        vm.expectRevert(HybridWallet.BadNextCommitment.selector);
        _submit(r);
        assertEq(bob.balance, 1 ether);
    }

    function test_ModifiedAmountRejected() public {
        Request memory r = _ownerRequest(0, bob, 1 ether);
        r.amount = 2 ether;
        vm.expectRevert(HybridWallet.BadSignature.selector); // ECDSA is checked first
        _submit(r);
    }

    function test_WrongEcdsaKeyRejected() public {
        Request memory r = _request(0xBAD, ownerSeed, 0, bob, 1 ether, _lamportCommitment(ownerSeed, 1));
        vm.expectRevert(HybridWallet.BadSignature.selector);
        _submit(r);
    }

    function test_TamperedPQSignatureRejected() public {
        Request memory r = _ownerRequest(0, bob, 1 ether);
        r.pqSig[88] = bytes32(uint256(765));
        vm.expectRevert(HybridWallet.BadPQSignature.selector);
        _submit(r);
    }

    function test_SameKeyRotationRejected() public {
        Request memory r = _request(ownerKey, ownerSeed, 0, bob, 1 ether, _lamportCommitment(ownerSeed, 0));
        vm.expectRevert(HybridWallet.BadNextCommitment.selector);
        _submit(r);
    }

    function test_ZeroNextCommitmentRejected() public {
        Request memory r = _request(ownerKey, ownerSeed, 0, bob, 1 ether, bytes32(0));
        vm.expectRevert(HybridWallet.BadNextCommitment.selector);
        _submit(r);
    }

    function test_ConstructorRejectsZeroCommitment() public {
        vm.expectRevert(HybridWallet.BadNextCommitment.selector);
        new HybridWallet(owner, verifier, bytes32(0));
    }

    /// A failed ETH send must undo the nonce bump AND the key rotation.
    /// (Off-chain, the signer has still burned key 0: see the burned-key note.)
    function test_FailedSendRevertsRotation() public {
        address rejector = address(new RejectsEth());
        Request memory r = _ownerRequest(0, rejector, 1 ether);

        vm.expectRevert(HybridWallet.SendFailed.selector);
        _submit(r);

        assertEq(wallet.nonce(), 0);
        assertEq(wallet.pqCommitment(), _lamportCommitment(ownerSeed, 0));
        assertEq(address(wallet).balance, 10 ether);
    }
}
