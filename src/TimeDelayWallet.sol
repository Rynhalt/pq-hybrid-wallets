// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {LamportVerifier} from "./Verifier.sol";

/// @title TimeDelayWallet
/// @notice Recovery key with time delay: every withdrawal is an ECDSA-signed REQUEST
///         that waits `delay` seconds before anyone can execute it. During that window
///         the Lamport key can cancel it (or cancel every pending request at once).
/// @dev Unlike RecoveryWallet, a stolen ECDSA key can't win a same-block race: its
///      withdrawals sit in the queue where the owner can see and cancel them.
///      The owner can also move funds out safely with their own ECDSA request while
///      cancelling the attacker's. PQ key rotation works as in HybridWallet.
contract TimeDelayWallet {
    bytes32 public constant TAG = keccak256("PQWallet.v1");
    uint8 public constant ACTION_WITHDRAW = 1; // ECDSA: queue a withdrawal
    uint8 public constant ACTION_CANCEL = 4; // PQ: cancel one request
    uint8 public constant ACTION_CANCEL_ALL = 5; // PQ: cancel every pending request

    address public immutable owner;
    LamportVerifier public immutable verifier;
    uint256 public immutable delay; // seconds a request waits before it can execute

    // Separate counters, as in RecoveryWallet: attacker requests can't invalidate
    // a cancel the owner has already signed.
    uint256 public ecdsaNonce; // also the id of the next request
    uint256 public pqNonce;
    bytes32 public pqCommitment;

    // Bumped by cancelAll; requests from an older epoch can never execute.
    uint256 public epoch;

    struct Request {
        address to;
        uint256 amount;
        uint64 executeAfter; // 0 = no such request
        uint64 epoch;
        bool executed;
        bool cancelled;
    }

    mapping(uint256 => Request) public requests;

    event Requested(uint256 indexed id, address indexed to, uint256 amount, uint256 executeAfter);
    event Executed(uint256 indexed id, address indexed to, uint256 amount);
    event Cancelled(uint256 indexed id);
    event CancelledAll(uint256 newEpoch);
    event PQKeyRotated(bytes32 indexed oldCommitment, bytes32 indexed newCommitment);

    error BadSignature();
    error BadPQSignature();
    error BadNextCommitment();
    error ZeroDelay();
    error UnknownRequest();
    error AlreadyFinalized(); // executed, cancelled, or wiped by cancelAll
    error TooEarly(); // execute before the window ends
    error WindowClosed(); // cancel after the window ends
    error SendFailed();

    constructor(address _owner, LamportVerifier _verifier, bytes32 _pqCommitment, uint256 _delay) payable {
        if (_pqCommitment == bytes32(0)) revert BadNextCommitment();
        if (_delay == 0) revert ZeroDelay();
        owner = _owner;
        verifier = _verifier;
        pqCommitment = _pqCommitment;
        delay = _delay;
    }

    receive() external payable {}

    // ---------------------------------------------------------------------
    // ECDSA path: queue, then execute after the delay
    // ---------------------------------------------------------------------

    /// @notice What the ECDSA key signs to queue a withdrawal (same layout as BaselineWallet).
    function requestDigest(address to, uint256 amount) public view returns (bytes32) {
        return keccak256(
            abi.encode(TAG, address(this), block.chainid, ecdsaNonce, ACTION_WITHDRAW, to, amount, bytes32(0))
        );
    }

    /// @notice Queue a withdrawal. Does not move funds and does not touch the PQ key.
    /// @return id the request id (= the ECDSA nonce it used)
    function request(address to, uint256 amount, bytes calldata sig) external returns (uint256 id) {
        bytes32 d = MessageHashUtils.toEthSignedMessageHash(requestDigest(to, amount));
        if (ECDSA.recover(d, sig) != owner) revert BadSignature();

        id = ecdsaNonce++;
        uint64 executeAfter = uint64(block.timestamp + delay);
        requests[id] = Request(to, amount, executeAfter, uint64(epoch), false, false);
        emit Requested(id, to, amount, executeAfter);
    }

    /// @notice Anyone may execute a request once its window has passed.
    function execute(uint256 id) external {
        Request storage r = _live(id);
        if (block.timestamp < r.executeAfter) revert TooEarly();

        r.executed = true;
        emit Executed(id, r.to, r.amount);

        (bool ok,) = r.to.call{value: r.amount}("");
        if (!ok) revert SendFailed(); // undoes `executed`, so it can be retried later
    }

    // ---------------------------------------------------------------------
    // PQ path: cancel during the window
    // ---------------------------------------------------------------------

    /// @notice What the Lamport key signs (raw). `to` is unused (0); the request id
    ///         goes in the amount slot (0 for cancelAll).
    function pqDigest(uint8 action, uint256 id, bytes32 nextCommitment) public view returns (bytes32) {
        return keccak256(abi.encode(TAG, address(this), block.chainid, pqNonce, action, address(0), id, nextCommitment));
    }

    /// @notice Cancel one pending request. Only while its window is still open.
    function cancel(uint256 id, bytes32 nextCommitment, bytes32[256] calldata pqSig, bytes32[2][256] calldata pqPublicKey)
        external
    {
        Request storage r = _live(id);
        if (block.timestamp >= r.executeAfter) revert WindowClosed();

        _usePQKey(ACTION_CANCEL, id, nextCommitment, pqSig, pqPublicKey);
        r.cancelled = true;
        emit Cancelled(id);
    }

    /// @notice Cancel every pending request with one PQ key (defence against an
    ///         attacker spamming requests, each of which would otherwise cost the
    ///         owner a Lamport key to cancel).
    function cancelAll(bytes32 nextCommitment, bytes32[256] calldata pqSig, bytes32[2][256] calldata pqPublicKey)
        external
    {
        _usePQKey(ACTION_CANCEL_ALL, 0, nextCommitment, pqSig, pqPublicKey);
        epoch++;
        emit CancelledAll(epoch);
    }

    // ---------------------------------------------------------------------
    // internals
    // ---------------------------------------------------------------------

    /// @dev A request that exists and can still execute or be cancelled.
    function _live(uint256 id) internal view returns (Request storage r) {
        r = requests[id];
        if (r.executeAfter == 0) revert UnknownRequest();
        if (r.executed || r.cancelled || r.epoch != epoch) revert AlreadyFinalized();
    }

    /// @dev Check the Lamport signature, then rotate to the next key.
    function _usePQKey(
        uint8 action,
        uint256 id,
        bytes32 nextCommitment,
        bytes32[256] calldata pqSig,
        bytes32[2][256] calldata pqPublicKey
    ) internal {
        bytes32 current = pqCommitment;
        if (nextCommitment == bytes32(0) || nextCommitment == current) revert BadNextCommitment();

        bytes32 d = pqDigest(action, id, nextCommitment);
        if (!verifier.verifyWithCommitment(d, pqSig, pqPublicKey, current)) revert BadPQSignature();

        pqNonce++;
        pqCommitment = nextCommitment;
        emit PQKeyRotated(current, nextCommitment);
    }
}
