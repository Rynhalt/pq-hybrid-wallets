// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {LamportVerifier} from "../src/Verifier.sol";

/// Check-in test: signatures produced by the Python signer (signer/make_vectors.py)
/// must be accepted by LamportVerifier, and the commitments must match.
/// Regenerate the JSON with: python3 signer/make_vectors.py
contract LamportVectorsTest is Test {
    LamportVerifier verifier;
    string json;
    uint256 count;

    function setUp() public {
        verifier = new LamportVerifier();
        json = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/lamport.json"));
        count = vm.parseJsonUint(json, ".count");
    }

    function _load(uint256 c)
        internal
        view
        returns (bytes32 digest, bytes32[256] memory sig, bytes32[2][256] memory pk, bytes32 commit)
    {
        string memory p = string.concat(".cases[", vm.toString(c), "]");
        digest = vm.parseJsonBytes32(json, string.concat(p, ".digest"));
        commit = vm.parseJsonBytes32(json, string.concat(p, ".commitment"));

        bytes32[] memory s = vm.parseJsonBytes32Array(json, string.concat(p, ".signature"));
        bytes32[] memory flat = vm.parseJsonBytes32Array(json, string.concat(p, ".publicKey"));
        require(s.length == 256 && flat.length == 512, "bad vector lengths");
        for (uint256 i = 0; i < 256; i++) {
            sig[i] = s[i];
            pk[i][0] = flat[2 * i];
            pk[i][1] = flat[2 * i + 1];
        }
    }

    function test_SignerVectorsVerify() public view {
        assertGt(count, 0);
        for (uint256 c = 0; c < count; c++) {
            (bytes32 digest, bytes32[256] memory sig, bytes32[2][256] memory pk, bytes32 commit) = _load(c);
            assertTrue(verifier.verify(digest, sig, pk), "verify failed");
            assertTrue(verifier.verifyWithCommitment(digest, sig, pk, commit), "verifyWithCommitment failed");
        }
    }

    function test_SignerCommitmentsMatch() public view {
        for (uint256 c = 0; c < count; c++) {
            (,, bytes32[2][256] memory pk, bytes32 commit) = _load(c);
            assertEq(verifier.computeCommitment(pk), commit, "commitment mismatch");
        }
    }

    function test_SignerVectorRejectsFlippedDigestBit() public view {
        for (uint256 c = 0; c < count; c++) {
            (bytes32 digest, bytes32[256] memory sig, bytes32[2][256] memory pk,) = _load(c);
            // Real keys have both halves set, so flipping any bit must fail.
            bytes32 flipped = digest ^ bytes32(uint256(1) << 128);
            assertFalse(verifier.verify(flipped, sig, pk));
        }
    }

    function test_SignerVectorRejectsWrongCommitment() public view {
        (bytes32 digest, bytes32[256] memory sig, bytes32[2][256] memory pk, bytes32 commit) = _load(0);
        assertFalse(verifier.verifyWithCommitment(digest, sig, pk, ~commit));
    }
}
