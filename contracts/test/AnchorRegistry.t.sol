// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {BaseTest} from "./Base.t.sol";
import {AnchorRegistry} from "../src/AnchorRegistry.sol";

contract AnchorRegistryTest is BaseTest {
    bytes32 internal constant ROOT = keccak256("root-1");

    function test_AnchorStoresRecordAndEmits() public {
        vm.expectEmit(true, true, false, true, address(anchors));
        emit AnchorRegistry.Anchored(1, ROOT, bytes32(uint256(7)), uint64(block.timestamp));
        vm.prank(relayer);
        uint64 batchId = anchors.anchor(ROOT, bytes32(uint256(7)));

        AnchorRegistry.Anchor memory a = anchors.anchorOf(batchId);
        assertEq(batchId, 1);
        assertEq(a.superRoot, ROOT);
        assertEq(a.statusListHash, bytes32(uint256(7)));
        assertEq(a.timestamp, block.timestamp);
        assertEq(a.blockNumber, block.number);
        assertEq(anchors.batchIdOf(ROOT), 1);
        assertEq(anchors.batchCount(), 1);
    }

    function test_RevertWhen_NotRelayer() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector,
                stranger,
                anchors.RELAYER_ROLE()
            )
        );
        vm.prank(stranger);
        anchors.anchor(ROOT, bytes32(0));
    }

    function test_RevertWhen_ZeroOrDuplicateRoot() public {
        vm.startPrank(relayer);
        vm.expectRevert(AnchorRegistry.ZeroRoot.selector);
        anchors.anchor(bytes32(0), bytes32(0));
        anchors.anchor(ROOT, bytes32(0));
        vm.expectRevert(
            abi.encodeWithSelector(AnchorRegistry.RootAlreadyAnchored.selector, ROOT, uint64(1))
        );
        anchors.anchor(ROOT, bytes32(0));
        vm.stopPrank();
    }

    function test_RevertWhen_UnknownBatch() public {
        vm.expectRevert(abi.encodeWithSelector(AnchorRegistry.UnknownBatch.selector, uint64(1)));
        anchors.anchorOf(1);
    }

    function test_PauseBlocksAnchoringAndOnlyAdminUnpauses() public {
        vm.prank(pauser);
        anchors.pause();
        vm.prank(relayer);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        anchors.anchor(ROOT, bytes32(0));

        vm.prank(pauser);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, pauser, bytes32(0)
            )
        );
        anchors.unpause();

        vm.prank(admin);
        anchors.unpause();
        vm.prank(relayer);
        anchors.anchor(ROOT, bytes32(0));
    }

    function test_AdminTransferRequiresDelay() public {
        address next = makeAddr("next-admin");
        vm.prank(admin);
        anchors.beginDefaultAdminTransfer(next);
        vm.prank(next);
        vm.expectRevert();
        anchors.acceptDefaultAdminTransfer();
        vm.warp(block.timestamp + ADMIN_DELAY + 1);
        vm.prank(next);
        anchors.acceptDefaultAdminTransfer();
        assertEq(anchors.defaultAdmin(), next);
    }

    function testFuzz_BatchIdsAreSequential(uint8 count) public {
        count = uint8(bound(count, 1, 50));
        vm.startPrank(relayer);
        for (uint256 i = 1; i <= count; i++) {
            bytes32 root = keccak256(abi.encode("fuzz", i));
            assertEq(anchors.anchor(root, bytes32(0)), uint64(i));
            assertEq(anchors.batchIdOf(root), uint64(i));
        }
        vm.stopPrank();
        assertEq(anchors.batchCount(), count);
    }

    function testFuzz_InclusionRejectsWrongLeaf(bytes32 left, bytes32 right, bytes32 other) public {
        vm.assume(left != right && other != left && other != right);
        bytes32 root = left < right
            ? keccak256(abi.encodePacked(left, right))
            : keccak256(abi.encodePacked(right, left));
        vm.assume(root != bytes32(0));
        vm.prank(relayer);
        uint64 id = anchors.anchor(root, bytes32(0));
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = right;
        assertTrue(anchors.isIncluded(id, left, proof));
        assertFalse(anchors.isIncluded(id, other, proof));
    }
}
