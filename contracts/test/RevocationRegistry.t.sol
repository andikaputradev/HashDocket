// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {BaseTest} from "./Base.t.sol";
import {HashDocketHashes} from "../src/HashDocketHashes.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";

contract RevocationRegistryTest is BaseTest {
    bytes32 internal constant ISSUER = keccak256("did:web:pelatihan.contoh.id");
    bytes32 internal constant OTHER_ISSUER = keccak256("did:web:lain.contoh.id");
    bytes32 internal constant LEAF = keccak256("leaf");
    uint256 internal signerKey;
    address internal signer;

    function setUp() public override {
        super.setUp();
        (signer, signerKey) = makeAddrAndKey("issuer-signer");
        _registerIssuer(ISSUER, signer);
    }

    function _revocationSig(uint256 key, bytes32 issuerId, bytes32 leaf, uint8 reason)
        internal
        pure
        returns (bytes memory)
    {
        return _sign(key, HashDocketHashes.revocationDigest(issuerId, leaf, reason));
    }

    function test_IssuerSignedRevocationIsRecordedByAnySubmitter() public {
        bytes memory sig = _revocationSig(signerKey, ISSUER, LEAF, 1);
        vm.prank(stranger);
        revocations.revoke(ISSUER, LEAF, 1, sig);
        RevocationRegistry.Revocation memory r = revocations.revocationOf(ISSUER, LEAF);
        assertEq(r.reason, 1);
        assertEq(r.revokedAt, block.timestamp);
        assertEq(r.revoker, signer);
        assertEq(revocations.revocationCount(), 1);
    }

    function test_RevertWhen_AlreadyRevoked() public {
        bytes memory sig = _revocationSig(signerKey, ISSUER, LEAF, 1);
        revocations.revoke(ISSUER, LEAF, 1, sig);
        vm.expectRevert(
            abi.encodeWithSelector(RevocationRegistry.AlreadyRevoked.selector, ISSUER, LEAF)
        );
        revocations.revoke(ISSUER, LEAF, 1, sig);
    }

    function test_RevertWhen_SignerBelongsToAnotherIssuer() public {
        bytes memory sig = _revocationSig(signerKey, OTHER_ISSUER, LEAF, 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                RevocationRegistry.SignerNotAuthorized.selector, OTHER_ISSUER, signer
            )
        );
        revocations.revoke(OTHER_ISSUER, LEAF, 1, sig);
    }

    function test_RevocationsAreScopedPerIssuer() public {
        (address otherSigner, uint256 otherKey) = makeAddrAndKey("other-signer");
        _registerIssuer(OTHER_ISSUER, otherSigner);
        revocations.revoke(OTHER_ISSUER, LEAF, 1, _revocationSig(otherKey, OTHER_ISSUER, LEAF, 1));
        assertFalse(revocations.isRevoked(ISSUER, LEAF));
        revocations.revoke(ISSUER, LEAF, 2, _revocationSig(signerKey, ISSUER, LEAF, 2));
        assertTrue(revocations.isRevoked(ISSUER, LEAF));
    }

    function test_RevertWhen_SignatureTampered() public {
        bytes memory sig = _revocationSig(signerKey, ISSUER, LEAF, 1);
        vm.expectRevert();
        revocations.revoke(ISSUER, LEAF, 2, sig);
        sig[64] = bytes1(uint8(sig[64]) ^ 0x01);
        vm.expectRevert();
        revocations.revoke(ISSUER, LEAF, 1, sig);
    }

    function test_RevertWhen_InvalidReason() public {
        vm.expectRevert(abi.encodeWithSelector(RevocationRegistry.InvalidReason.selector, uint8(0)));
        revocations.revoke(ISSUER, LEAF, 0, "");
        vm.expectRevert(abi.encodeWithSelector(RevocationRegistry.InvalidReason.selector, uint8(4)));
        revocations.revoke(ISSUER, LEAF, 4, "");
    }

    function test_RevertWhen_KeyRetired() public {
        vm.prank(governor);
        issuers.retireKey(ISSUER, signer);
        vm.warp(block.timestamp + KEY_DELAY);
        bytes memory sig = _revocationSig(signerKey, ISSUER, LEAF, 1);
        vm.expectRevert(
            abi.encodeWithSelector(RevocationRegistry.SignerNotAuthorized.selector, ISSUER, signer)
        );
        revocations.revoke(ISSUER, LEAF, 1, sig);
    }

    function test_GuardianCanRevokeForKeyCompromise() public {
        vm.prank(guardian);
        revocations.revokeByGuardian(ISSUER, LEAF, 4);
        assertEq(revocations.revocationOf(ISSUER, LEAF).reason, 4);
        vm.prank(stranger);
        vm.expectRevert();
        revocations.revokeByGuardian(ISSUER, keccak256("x"), 4);
    }

    function test_RevertWhen_GuardianReasonInvalid() public {
        vm.startPrank(guardian);
        vm.expectRevert(abi.encodeWithSelector(RevocationRegistry.InvalidReason.selector, 0));
        revocations.revokeByGuardian(ISSUER, LEAF, 0);
        vm.expectRevert(abi.encodeWithSelector(RevocationRegistry.InvalidReason.selector, 5));
        revocations.revokeByGuardian(ISSUER, LEAF, 5);
        vm.stopPrank();
    }

    function test_RevertWhen_ZeroLeaf() public {
        vm.prank(guardian);
        vm.expectRevert(RevocationRegistry.ZeroLeaf.selector);
        revocations.revokeByGuardian(ISSUER, bytes32(0), 4);
    }

    function testFuzz_OnlyTheRegisteredKeyCanRevoke(uint256 attackerKey, bytes32 leaf) public {
        attackerKey = bound(attackerKey, 1, ECDSA_ORDER - 1);
        vm.assume(attackerKey != signerKey && leaf != bytes32(0));
        address attacker = vm.addr(attackerKey);
        bytes memory sig = _revocationSig(attackerKey, ISSUER, leaf, 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                RevocationRegistry.SignerNotAuthorized.selector, ISSUER, attacker
            )
        );
        revocations.revoke(ISSUER, leaf, 1, sig);
    }

    uint256 internal constant ECDSA_ORDER =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function test_EcdsaRejectsHighS() public view {
        bytes32 digest = HashDocketHashes.revocationDigest(ISSUER, LEAF, 1);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, digest);
        bytes32 highS = bytes32(ECDSA_ORDER - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, flippedV, r, highS);
        assertEq(recovered, address(0));
        assertEq(uint8(err), uint8(ECDSA.RecoverError.InvalidSignatureS));
    }
}
