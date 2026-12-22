// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {BaseTest} from "./Base.t.sol";
import {HashDocketHashes} from "../src/HashDocketHashes.sol";
import {IssuerRegistry} from "../src/IssuerRegistry.sol";

contract VectorsTest is BaseTest {
    string internal json;

    function setUp() public override {
        super.setUp();
        json = vm.readFile(string.concat(vm.projectRoot(), "/../spec/vectors/v0.json"));
    }

    function _b32(string memory key) internal view returns (bytes32) {
        return vm.parseJsonBytes32(json, key);
    }

    function _idx(string memory prefix, uint256 i, string memory suffix)
        internal
        pure
        returns (string memory)
    {
        return string.concat(prefix, "[", vm.toString(i), "]", suffix);
    }

    function test_Constants() public view {
        assertEq(HashDocketHashes.LEAF_TAG, _b32(".constants.leafTag"));
        assertEq(HashDocketHashes.SUPER_TAG, _b32(".constants.superTag"));
        assertEq(HashDocketHashes.BATCH_TYPEHASH, _b32(".constants.batchTypeHash"));
        assertEq(
            HashDocketHashes.DOMAIN_NAME_HASH,
            keccak256(bytes(vm.parseJsonString(json, ".constants.domainName")))
        );
    }

    function test_IssuerIds() public view {
        assertEq(
            keccak256(bytes(vm.parseJsonString(json, ".issuerA.did"))), _b32(".issuerA.issuerId")
        );
        assertEq(
            keccak256(bytes(vm.parseJsonString(json, ".issuerB.did"))), _b32(".issuerB.issuerId")
        );
    }

    function test_DocumentLeavesAndMerklePaths() public view {
        bytes32 superRoot = _b32(".superRoot");
        for (uint256 i = 0; i < 4; i++) {
            string memory p = _idx(".proofs", i, "");
            bytes32 issuerId =
                keccak256(bytes(vm.parseJsonString(json, string.concat(p, ".issuer.did"))));
            bytes16 docId = bytes16(vm.parseJsonBytes(json, _idx(".documents", i, ".docId")));
            bytes32 leaf = HashDocketHashes.documentLeaf(
                issuerId,
                docId,
                _b32(_idx(".documents", i, ".docHash")),
                _b32(_idx(".documents", i, ".salt")),
                _b32(_idx(".documents", i, ".metaHash"))
            );
            assertEq(leaf, _b32(_idx(".documents", i, ".leaf")), "leaf");

            bytes32 issuerRoot = _b32(string.concat(p, ".issuer.root"));
            bytes32[] memory path = vm.parseJsonBytes32Array(json, string.concat(p, ".issuer.path"));
            assertTrue(MerkleProof.verify(path, issuerRoot, leaf), "issuer path");

            uint64 seq = uint64(vm.parseJsonUint(json, string.concat(p, ".issuer.batchSeq")));
            bytes32 sl = HashDocketHashes.superLeaf(issuerId, issuerRoot, seq);
            bytes32[] memory superPath =
                vm.parseJsonBytes32Array(json, string.concat(p, ".anchor.path"));
            assertTrue(MerkleProof.verify(superPath, superRoot, sl), "super path");
        }
    }

    function test_BatchDigestAndSignature() public view {
        bytes32 digest = HashDocketHashes.batchDigest(
            _b32(".issuerA.issuerId"), _b32(".issuerA.root"), 1, 3, 1_797_897_600
        );
        assertEq(digest, _b32(".issuerA.digest"));
        bytes memory expected = vm.parseJsonBytes(json, ".issuerA.signature");
        uint256 key = uint256(_b32(".issuerA.privateKey"));
        assertEq(_sign(key, digest), expected, "RFC 6979 signature matches viem");
        assertEq(ECDSA.recover(digest, expected), vm.parseJsonAddress(json, ".issuerA.address"));
    }

    function test_RevocationDigest() public view {
        bytes32 digest = HashDocketHashes.revocationDigest(
            _b32(".revocation.issuerId"),
            _b32(".revocation.leaf"),
            uint8(vm.parseJsonUint(json, ".revocation.reason"))
        );
        assertEq(digest, _b32(".revocation.digest"));
    }

    function test_EndToEndAnchorAndRevokeWithVectorSignatures() public {
        bytes32 issuerA = _b32(".issuerA.issuerId");
        address signerA = vm.parseJsonAddress(json, ".issuerA.address");
        _registerIssuer(issuerA, signerA);

        bytes32 superRoot = _b32(".superRoot");
        vm.prank(relayer);
        uint64 batchId = anchors.anchor(superRoot, bytes32(0));
        assertEq(batchId, 1);

        bytes32 sl = HashDocketHashes.superLeaf(issuerA, _b32(".issuerA.root"), 1);
        assertTrue(
            anchors.isIncluded(
                batchId, sl, vm.parseJsonBytes32Array(json, ".proofs[0].anchor.path")
            )
        );
        assertEq(
            uint8(issuers.keyStatusAt(issuerA, signerA, anchors.anchorOf(batchId).timestamp)),
            uint8(IssuerRegistry.KeyStatus.Active)
        );

        bytes32 leaf = _b32(".revocation.leaf");
        revocations.revoke(issuerA, leaf, 1, vm.parseJsonBytes(json, ".revocation.signature"));
        assertTrue(revocations.isRevoked(issuerA, leaf));
        assertFalse(revocations.isRevoked(_b32(".issuerB.issuerId"), leaf));
    }

    function test_KeyRejectionDigest() public view {
        bytes32 digest = HashDocketHashes.keyRejectionDigest(
            _b32(".keyRejection.issuerId"),
            vm.parseJsonAddress(json, ".keyRejection.signer"),
            uint64(vm.parseJsonUint(json, ".keyRejection.validFrom"))
        );
        assertEq(digest, _b32(".keyRejection.digest"));
        assertEq(
            ECDSA.recover(digest, vm.parseJsonBytes(json, ".keyRejection.signature")),
            vm.parseJsonAddress(json, ".keyRejection.approver")
        );
    }

    function test_EndToEndPendingKeyRejectionWithVectorSignature() public {
        bytes32 issuerA = _b32(".keyRejection.issuerId");
        _registerIssuer(issuerA, vm.parseJsonAddress(json, ".keyRejection.approver"));
        address pending = vm.parseJsonAddress(json, ".keyRejection.signer");
        vm.prank(governor);
        issuers.addKey(issuerA, pending);
        uint64 validFrom = issuers.keyOf(issuerA, pending).validFrom;
        assertEq(validFrom, vm.parseJsonUint(json, ".keyRejection.validFrom"));
        issuers.rejectPendingKey(
            issuerA, pending, vm.parseJsonBytes(json, ".keyRejection.signature")
        );
        assertEq(
            uint8(issuers.keyStatusAt(issuerA, pending, validFrom)),
            uint8(IssuerRegistry.KeyStatus.Compromised)
        );
    }
}
