// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {AnchorRegistry} from "../../src/AnchorRegistry.sol";
import {IssuerRegistry} from "../../src/IssuerRegistry.sol";
import {RevocationRegistry} from "../../src/RevocationRegistry.sol";
import {HashDocketHashes} from "../../src/HashDocketHashes.sol";

contract RegistryHandler is Test {
    AnchorRegistry internal immutable anchors;
    RevocationRegistry internal immutable revocations;
    address internal immutable relayer;
    bytes32 internal immutable issuerId;
    uint256 internal immutable signerKey;

    bytes32[] public anchoredRoots;
    bytes32[] public revokedLeaves;
    mapping(bytes32 leaf => uint8 reason) public reasonOf;

    constructor(
        AnchorRegistry anchors_,
        RevocationRegistry revocations_,
        address relayer_,
        bytes32 issuerId_,
        uint256 signerKey_
    ) {
        anchors = anchors_;
        revocations = revocations_;
        relayer = relayer_;
        issuerId = issuerId_;
        signerKey = signerKey_;
    }

    function anchor(bytes32 root, uint16 warpBy) external {
        vm.warp(block.timestamp + warpBy);
        if (root == bytes32(0) || anchors.batchIdOf(root) != 0) return;
        vm.prank(relayer);
        anchors.anchor(root, bytes32(0));
        anchoredRoots.push(root);
    }

    function revoke(bytes32 leaf, uint8 reasonSeed) external {
        uint8 reason = uint8(bound(reasonSeed, 1, 3));
        if (leaf == bytes32(0) || revocations.isRevoked(issuerId, leaf)) return;
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(signerKey, HashDocketHashes.revocationDigest(issuerId, leaf, reason));
        revocations.revoke(issuerId, leaf, reason, abi.encodePacked(r, s, v));
        revokedLeaves.push(leaf);
        reasonOf[leaf] = reason;
    }

    function anchoredCount() external view returns (uint256) {
        return anchoredRoots.length;
    }

    function revokedCount() external view returns (uint256) {
        return revokedLeaves.length;
    }
}

contract RegistriesInvariantTest is Test {
    AnchorRegistry internal anchors;
    IssuerRegistry internal issuers;
    RevocationRegistry internal revocations;
    RegistryHandler internal handler;
    bytes32 internal constant ISSUER = keccak256("did:web:invariant.contoh.id");

    function setUp() public {
        vm.warp(1_797_800_000);
        address admin = makeAddr("admin");
        address governor = makeAddr("governor");
        address guardian = makeAddr("guardian");
        address relayer = makeAddr("relayer");
        (address signer, uint256 key) = makeAddrAndKey("signer");
        issuers = new IssuerRegistry(1 days, admin, governor, guardian);
        anchors = new AnchorRegistry(1 days, admin, relayer, guardian);
        revocations = new RevocationRegistry(1 days, admin, guardian, issuers);
        vm.startPrank(governor);
        issuers.registerIssuer(ISSUER, bytes32(0));
        issuers.addKey(ISSUER, signer);
        vm.stopPrank();
        handler = new RegistryHandler(anchors, revocations, relayer, ISSUER, key);
        targetContract(address(handler));
    }

    function invariant_BatchCountMatchesSuccessfulAnchors() public view {
        assertEq(anchors.batchCount(), handler.anchoredCount());
    }

    function invariant_AnchoredRootsAreImmutableAndIndexed() public view {
        uint256 n = handler.anchoredCount();
        uint64 previousTs;
        for (uint256 i = 0; i < n; i++) {
            bytes32 root = handler.anchoredRoots(i);
            uint64 id = uint64(i + 1);
            AnchorRegistry.Anchor memory a = anchors.anchorOf(id);
            assertEq(a.superRoot, root);
            assertEq(anchors.batchIdOf(root), id);
            assertGe(a.timestamp, previousTs);
            previousTs = a.timestamp;
        }
    }

    function invariant_RevocationsPersistWithTheirReason() public view {
        uint256 n = handler.revokedCount();
        assertEq(revocations.revocationCount(), n);
        for (uint256 i = 0; i < n; i++) {
            bytes32 leaf = handler.revokedLeaves(i);
            RevocationRegistry.Revocation memory r = revocations.revocationOf(ISSUER, leaf);
            assertGt(r.revokedAt, 0);
            assertEq(r.reason, handler.reasonOf(leaf));
        }
    }
}
