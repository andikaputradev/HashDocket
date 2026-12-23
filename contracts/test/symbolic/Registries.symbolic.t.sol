// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {AnchorRegistry} from "../../src/AnchorRegistry.sol";
import {IssuerRegistry} from "../../src/IssuerRegistry.sol";
import {RevocationRegistry} from "../../src/RevocationRegistry.sol";

contract RegistriesSymbolicTest is Test {
    uint48 internal constant ADMIN_DELAY = 2 days;
    uint64 internal constant KEY_DELAY = 6 hours;
    uint64 internal constant START = 1_797_800_000;
    bytes32 internal constant ISSUER = keccak256("issuer");

    address internal admin = address(0xA11CE);
    address internal governor = address(0x60D);
    address internal guardian = address(0x6A2D);
    address internal relayer = address(0x2E1A);
    address internal pauser = address(0x9A05E);
    address internal signer = address(0x516E);

    IssuerRegistry internal issuers;
    AnchorRegistry internal anchors;
    RevocationRegistry internal revocations;

    function setUp() public {
        vm.warp(START);
        issuers = new IssuerRegistry(ADMIN_DELAY, admin, governor, guardian, KEY_DELAY);
        anchors = new AnchorRegistry(ADMIN_DELAY, admin, relayer, pauser);
        revocations = new RevocationRegistry(ADMIN_DELAY, admin, guardian, issuers);
        vm.startPrank(governor);
        issuers.registerIssuer(ISSUER, keccak256("kyb"));
        issuers.addKey(ISSUER, signer);
        vm.stopPrank();
    }

    function check_keyNeverActiveBeforeDelay(uint64 at) public view {
        vm.assume(at < START + KEY_DELAY);
        assertTrue(issuers.keyStatusAt(ISSUER, signer, at) != IssuerRegistry.KeyStatus.Active);
    }

    function check_activeExactlyInsideWindow(uint64 retireAfter, uint64 at) public {
        vm.assume(retireAfter <= 3650 days);
        vm.warp(START + retireAfter);
        vm.prank(governor);
        issuers.retireKey(ISSUER, signer);
        uint64 validFrom = START + KEY_DELAY;
        uint64 validUntil = START + retireAfter + KEY_DELAY;
        bool inside = at >= validFrom && at < validUntil;
        bool active = issuers.keyStatusAt(ISSUER, signer, at) == IssuerRegistry.KeyStatus.Active;
        assertEq(active, inside);
    }

    function check_compromiseDominates(uint64 elapsed, uint64 since, uint64 at, bool retire)
        public
    {
        vm.assume(elapsed <= 3650 days);
        if (retire) {
            vm.prank(governor);
            issuers.retireKey(ISSUER, signer);
        }
        vm.warp(START + elapsed);
        vm.assume(since != 0 && since <= START + elapsed);
        vm.prank(guardian);
        issuers.markCompromised(ISSUER, signer, since);
        bool compromised =
            issuers.keyStatusAt(ISSUER, signer, at) == IssuerRegistry.KeyStatus.Compromised;
        assertEq(compromised, at >= since);
    }

    function check_revokedIssuerIsPermanent(uint8 rawStatus, address newSigner) public {
        vm.assume(rawStatus <= uint8(IssuerRegistry.IssuerStatus.Revoked));
        vm.assume(newSigner != address(0) && newSigner != signer);
        vm.prank(governor);
        issuers.setIssuerStatus(ISSUER, IssuerRegistry.IssuerStatus.Revoked);

        vm.prank(governor);
        try issuers.setIssuerStatus(ISSUER, IssuerRegistry.IssuerStatus(rawStatus)) {
            assertTrue(false);
        } catch {}

        vm.prank(governor);
        try issuers.addKey(ISSUER, newSigner) {
            assertTrue(false);
        } catch {}

        assertTrue(issuers.issuerOf(ISSUER).status == IssuerRegistry.IssuerStatus.Revoked);
        assertFalse(issuers.canRevoke(ISSUER, signer));
    }

    function check_onlyGovernorMutatesIssuers(address caller, bytes32 issuerId, address key)
        public
    {
        vm.assume(caller != governor);
        vm.startPrank(caller);
        try issuers.registerIssuer(issuerId, bytes32(0)) {
            assertTrue(false);
        } catch {}
        try issuers.addKey(ISSUER, key) {
            assertTrue(false);
        } catch {}
        try issuers.retireKey(ISSUER, signer) {
            assertTrue(false);
        } catch {}
        try issuers.setIssuerStatus(ISSUER, IssuerRegistry.IssuerStatus.Suspended) {
            assertTrue(false);
        } catch {}
        vm.stopPrank();
    }

    function check_onlyGuardianMarksCompromised(address caller, uint64 since) public {
        vm.assume(caller != guardian);
        vm.prank(caller);
        try issuers.markCompromised(ISSUER, signer, since) {
            assertTrue(false);
        } catch {}
    }

    function check_compromiseOnlyMovesEarlier(uint64 first, uint64 second) public {
        vm.warp(START + 30 days);
        vm.assume(first != 0 && first <= block.timestamp);
        vm.assume(second != 0 && second <= block.timestamp);
        vm.startPrank(guardian);
        issuers.markCompromised(ISSUER, signer, first);
        try issuers.markCompromised(ISSUER, signer, second) {
            assertTrue(second < first);
        } catch {
            assertTrue(second >= first);
        }
        vm.stopPrank();
        uint64 expected = second < first ? second : first;
        assertEq(issuers.keyOf(ISSUER, signer).compromisedAt, expected);
    }

    function check_suspendedIssuerGetsNoNewKeys(address newSigner) public {
        vm.assume(newSigner != address(0) && newSigner != signer);
        vm.startPrank(governor);
        issuers.setIssuerStatus(ISSUER, IssuerRegistry.IssuerStatus.Suspended);
        try issuers.addKey(ISSUER, newSigner) {
            assertTrue(false);
        } catch {}
        vm.stopPrank();
        assertEq(issuers.keyOf(ISSUER, newSigner).validFrom, 0);
    }

    function check_guardianReasonBounds(uint8 reason, bytes32 leaf) public {
        vm.assume(leaf != bytes32(0));
        vm.prank(guardian);
        try revocations.revokeByGuardian(ISSUER, leaf, reason) {
            assertTrue(reason >= 1 && reason <= 4);
            assertTrue(revocations.isRevoked(ISSUER, leaf));
        } catch {
            assertTrue(reason == 0 || reason > 4);
        }
    }

    function check_revocationIsPermanent(bytes32 leaf, uint8 reason) public {
        vm.assume(leaf != bytes32(0) && reason >= 1 && reason <= 4);
        vm.startPrank(guardian);
        revocations.revokeByGuardian(ISSUER, leaf, reason);
        try revocations.revokeByGuardian(ISSUER, leaf, 1) {
            assertTrue(false);
        } catch {}
        vm.stopPrank();
        assertEq(revocations.revocationOf(ISSUER, leaf).reason, reason);
    }

    function check_anchorRootIsUniqueAndConsistent(bytes32 root, bytes32 statusList) public {
        vm.assume(root != bytes32(0));
        vm.startPrank(relayer);
        uint64 id = anchors.anchor(root, statusList);
        try anchors.anchor(root, statusList) {
            assertTrue(false);
        } catch {}
        vm.stopPrank();
        assertEq(anchors.batchIdOf(root), id);
        assertEq(anchors.anchorOf(id).superRoot, root);
        assertEq(anchors.batchCount(), id);
    }

    function check_twoLeafInclusion(bytes32 a, bytes32 b) public {
        vm.assume(a != b);
        bytes32 root = a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
        vm.assume(root != bytes32(0));
        vm.prank(relayer);
        uint64 id = anchors.anchor(root, bytes32(0));
        bytes32[] memory proofA = new bytes32[](1);
        proofA[0] = b;
        bytes32[] memory proofB = new bytes32[](1);
        proofB[0] = a;
        assertTrue(anchors.isIncluded(id, a, proofA));
        assertTrue(anchors.isIncluded(id, b, proofB));
    }
}
