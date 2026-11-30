// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {LamportVerifier} from "./Verifier.sol";

/// @title HybridWallet
/// @notice Always-hybrid wallet: every withdrawal needs BOTH an ECDSA signature from
///         `owner` AND a Lamport one-time signature from the current PQ key.
///         A stolen ECDSA key alone (simulated Q-day) is not enough to move funds.
/// @dev Key rotation: the wallet stores only a commitment (sha256 of the public key,
///      see LamportVerifier.computeCommitment). Each withdrawal names the NEXT key's
///      commitment inside the signed digest, and the wallet switches to it, so every
///      Lamport key signs exactly one message.
contract HybridWallet {
    // Same labels and digest layout as BaselineWallet, so results are comparable.
    bytes32 public constant TAG = keccak256("PQWallet.v1");
    uint8 public constant ACTION_WITHDRAW = 1;

    // ECDSA half of the authorization (set once at deploy).
    address public immutable owner;
    // Shared, stateless Lamport verifier (Asya's contract).
    LamportVerifier public immutable verifier;

    // Replay counter: goes up by one after every withdrawal.
    uint256 public nonce;
    // Commitment to the PQ public key that must sign the next withdrawal.
    bytes32 public pqCommitment;

    event Withdrawn(uint256 indexed nonce, address indexed to, uint256 amount);
    event PQKeyRotated(bytes32 indexed oldCommitment, bytes32 indexed newCommitment);

    error BadSignature(); // ECDSA check failed
    error BadPQSignature(); // Lamport check failed (wrong key, wrong digest, or forged)
    error BadNextCommitment(); // zero, or the same key again
    error SendFailed();

    /// @param _owner         ECDSA address that must co-sign every withdrawal
    /// @param _verifier      deployed LamportVerifier
    /// @param _pqCommitment  commitment to the owner's first Lamport public key
    constructor(address _owner, LamportVerifier _verifier, bytes32 _pqCommitment) payable {
        if (_pqCommitment == bytes32(0)) revert BadNextCommitment();
        owner = _owner;
        verifier = _verifier;
        pqCommitment = _pqCommitment;
    }

    /// @notice Accept plain ETH deposits (e.g. migration transfers from an EOA).
    receive() external payable {}

    /// @notice The exact 32 bytes both keys sign for a withdrawal.
    /// @dev Binds wallet, chain, nonce, action, recipient, amount and the next PQ key.
    ///      Changing any field (including nextCommitment) invalidates both signatures.
    function digest(address to, uint256 amount, bytes32 nextCommitment) public view returns (bytes32) {
        return keccak256(
            abi.encode(TAG, address(this), block.chainid, nonce, ACTION_WITHDRAW, to, amount, nextCommitment)
        );
    }

    /// @notice Anyone may submit; the two signatures are what authorize.
    /// @param ecdsaSig        owner's 65-byte signature over the EIP-191 form of digest()
    /// @param pqSig           256 revealed Lamport secrets over the RAW digest()
    /// @param pqPublicKey     full public key of the current PQ key (must match pqCommitment)
    /// @param nextCommitment  commitment to the PQ key for the following withdrawal
    function withdraw(
        address payable to,
        uint256 amount,
        bytes32 nextCommitment,
        bytes calldata ecdsaSig,
        bytes32[256] calldata pqSig,
        bytes32[2][256] calldata pqPublicKey
    ) external {
        // 1. Checks.
        // Never rotate to "no key" (would lock the wallet forever) or to the same key
        // (would let one Lamport key sign twice, which leaks secrets).
        bytes32 current = pqCommitment;
        if (nextCommitment == bytes32(0) || nextCommitment == current) revert BadNextCommitment();

        bytes32 d = digest(to, amount, nextCommitment);

        // ECDSA first: it is far cheaper, so bad requests fail fast.
        if (ECDSA.recover(MessageHashUtils.toEthSignedMessageHash(d), ecdsaSig) != owner) revert BadSignature();

        // PQ: the public key must be the committed one, and it must have signed d.
        if (!verifier.verifyWithCommitment(d, pqSig, pqPublicKey, current)) revert BadPQSignature();

        // 2. Effects: bump nonce and rotate the key BEFORE sending ETH.
        uint256 n = nonce++;
        pqCommitment = nextCommitment;
        emit PQKeyRotated(current, nextCommitment);
        emit Withdrawn(n, to, amount);

        // 3. Interaction last; revert everything (including the rotation) if it fails.
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert SendFailed();
    }
}
