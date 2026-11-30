// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Test-only Lamport key generation and signing, so wallet tests can make fresh
/// keys on the fly (the JSON vectors in test/vectors/ are fixed).
///
/// Same public-key / signature / commitment FORMAT as signer/lamport.py and
/// src/Verifier.sol, but a simpler secret derivation (keccak instead of HMAC),
/// so these keys do NOT match the Python signer's keys for the same seed.
/// That is fine: the cross-language check lives in test/LamportVectors.t.sol.
abstract contract LamportTestKeys {
    /// Secret for (key index, bit position, bit value). Deterministic from the seed.
    function _lamportSecret(bytes32 seed, uint256 index, uint256 position, uint256 bit)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(seed, index, position, bit));
    }

    /// Public key number `index`: pk[i][b] = sha256(sk[i][b]).
    function _lamportPublicKey(bytes32 seed, uint256 index) internal pure returns (bytes32[2][256] memory pk) {
        for (uint256 i = 0; i < 256; i++) {
            pk[i][0] = sha256(abi.encodePacked(_lamportSecret(seed, index, i, 0)));
            pk[i][1] = sha256(abi.encodePacked(_lamportSecret(seed, index, i, 1)));
        }
    }

    /// Commitment, identical to LamportVerifier.computeCommitment.
    function _lamportCommitment(bytes32 seed, uint256 index) internal pure returns (bytes32) {
        return sha256(abi.encode(_lamportPublicKey(seed, index)));
    }

    /// Signature: for each digest bit (top bit of byte 0 first), reveal sk[i][bit].
    function _lamportSign(bytes32 seed, uint256 index, bytes32 digest) internal pure returns (bytes32[256] memory sig) {
        for (uint256 i = 0; i < 256; i++) {
            uint256 bit = (uint256(digest) >> (255 - i)) & 1;
            sig[i] = _lamportSecret(seed, index, i, bit);
        }
    }
}
