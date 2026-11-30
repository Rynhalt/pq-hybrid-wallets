// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {LamportVerifier} from "./Verifier.sol";

/// @title RecoveryWallet
/// @notice Recovery-key wallet: everyday withdrawals use ECDSA only (cheap, no PQ key
///         consumed). A Lamport recovery key can, at any time:
///           - freeze the wallet (ECDSA withdrawals stop for good), or
///           - recover: sweep the whole balance to a chosen address (also freezes).
/// @dev Reactive protection: if an attacker with the ECDSA key withdraws BEFORE the
///      owner's freeze/recover lands, those funds are gone. That race is the point of
///      comparison with the always-hybrid and time-delay wallets.
///      PQ key rotation works as in HybridWallet: each PQ action names the next key's
///      commitment inside the signed digest.
contract RecoveryWallet {
    // Same labels and digest layout as BaselineWallet / HybridWallet.
    bytes32 public constant TAG = keccak256("PQWallet.v1");
    uint8 public constant ACTION_WITHDRAW = 1;
    uint8 public constant ACTION_FREEZE = 2;
    uint8 public constant ACTION_RECOVER = 3;

    address public immutable owner; // ECDSA key for everyday withdrawals
    LamportVerifier public immutable verifier;

    // Separate counters, so ECDSA withdrawals (e.g. an attacker's) can't invalidate
    // a PQ recovery the owner has already signed.
    uint256 public ecdsaNonce;
    uint256 public pqNonce;

    bytes32 public pqCommitment; // commitment to the current recovery key
    bool public frozen; // once true, ECDSA withdrawals are refused forever

    event Withdrawn(uint256 indexed nonce, address indexed to, uint256 amount);
    event Frozen(uint256 indexed pqNonce);
    event Recovered(uint256 indexed pqNonce, address indexed to, uint256 amount);
    event PQKeyRotated(bytes32 indexed oldCommitment, bytes32 indexed newCommitment);

    error BadSignature(); // ECDSA check failed
    error BadPQSignature(); // Lamport check failed
    error BadNextCommitment(); // zero, or the same key again
    error WalletFrozen(); // ECDSA withdrawal after a freeze
    error SendFailed();

    constructor(address _owner, LamportVerifier _verifier, bytes32 _pqCommitment) payable {
        if (_pqCommitment == bytes32(0)) revert BadNextCommitment();
        owner = _owner;
        verifier = _verifier;
        pqCommitment = _pqCommitment;
    }

    receive() external payable {}

    // ---------------------------------------------------------------------
    // Everyday path: ECDSA only
    // ---------------------------------------------------------------------

    /// @notice What the ECDSA key signs for a withdrawal (identical to BaselineWallet).
    function withdrawDigest(address to, uint256 amount) public view returns (bytes32) {
        return keccak256(
            abi.encode(TAG, address(this), block.chainid, ecdsaNonce, ACTION_WITHDRAW, to, amount, bytes32(0))
        );
    }

    /// @notice ECDSA-only withdrawal. Does not touch the PQ key.
    function withdraw(address payable to, uint256 amount, bytes calldata sig) external {
        if (frozen) revert WalletFrozen();
        bytes32 d = MessageHashUtils.toEthSignedMessageHash(withdrawDigest(to, amount));
        if (ECDSA.recover(d, sig) != owner) revert BadSignature();

        uint256 n = ecdsaNonce++;
        emit Withdrawn(n, to, amount);

        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert SendFailed();
    }

    // ---------------------------------------------------------------------
    // Recovery path: Lamport recovery key only
    // ---------------------------------------------------------------------

    /// @notice What the recovery key signs (raw, no EIP-191 prefix).
    /// @dev Freeze signs to = 0; recover signs the destination. Amount is always 0:
    ///      recover sweeps the whole balance, so an attacker draining part of it first
    ///      can't make the owner's signed recovery fail.
    function pqDigest(uint8 action, address to, bytes32 nextCommitment) public view returns (bytes32) {
        return keccak256(abi.encode(TAG, address(this), block.chainid, pqNonce, action, to, uint256(0), nextCommitment));
    }

    /// @notice Stop all ECDSA withdrawals. Funds stay in the wallet.
    function freeze(bytes32 nextCommitment, bytes32[256] calldata pqSig, bytes32[2][256] calldata pqPublicKey)
        external
    {
        uint256 n = _usePQKey(ACTION_FREEZE, address(0), nextCommitment, pqSig, pqPublicKey);
        frozen = true;
        emit Frozen(n);
    }

    /// @notice Freeze and move the entire balance to `to`.
    function recover(
        address payable to,
        bytes32 nextCommitment,
        bytes32[256] calldata pqSig,
        bytes32[2][256] calldata pqPublicKey
    ) external {
        uint256 n = _usePQKey(ACTION_RECOVER, to, nextCommitment, pqSig, pqPublicKey);
        frozen = true;
        uint256 amount = address(this).balance;
        emit Recovered(n, to, amount);

        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert SendFailed();
    }

    /// @dev Check the recovery key's signature, then rotate to the next key.
    ///      Returns the pqNonce that was used.
    function _usePQKey(
        uint8 action,
        address to,
        bytes32 nextCommitment,
        bytes32[256] calldata pqSig,
        bytes32[2][256] calldata pqPublicKey
    ) internal returns (uint256 n) {
        bytes32 current = pqCommitment;
        if (nextCommitment == bytes32(0) || nextCommitment == current) revert BadNextCommitment();

        bytes32 d = pqDigest(action, to, nextCommitment);
        if (!verifier.verifyWithCommitment(d, pqSig, pqPublicKey, current)) revert BadPQSignature();

        n = pqNonce++;
        pqCommitment = nextCommitment;
        emit PQKeyRotated(current, nextCommitment);
    }
}
