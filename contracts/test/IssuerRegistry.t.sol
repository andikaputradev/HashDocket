// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {BaseTest} from "./Base.t.sol";
import {HashDocketHashes} from "../src/HashDocketHashes.sol";
import {IssuerRegistry} from "../src/IssuerRegistry.sol";

contract IssuerRegistryTest is BaseTest {
    bytes32 internal constant ISSUER = keccak256("did:web:pelatihan.contoh.id");
    address internal signer = makeAddr("signer");

    function test_RegisterAndAddKey() public {
        _registerIssuer(ISSUER, signer);
        IssuerRegistry.Issuer memory issuer = issuers.issuerOf(ISSUER);
        assertEq(uint8(issuer.status), uint8(IssuerRegistry.IssuerStatus.Active));
        assertEq(issuer.registeredAt, block.timestamp - KEY_DELAY);
        assertEq(issuers.keyOf(ISSUER, signer).validFrom, block.timestamp);
        assertTrue(issuers.canRevoke(ISSUER, signer));
    }

    function test_RevertWhen_NonGovernorRegisters() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector,
                stranger,
                issuers.GOVERNOR_ROLE()
            )
        );
        vm.prank(stranger);
        issuers.registerIssuer(ISSUER, bytes32(0));
    }

    function test_RevertWhen_DuplicateIssuerOrKey() public {
        _registerIssuer(ISSUER, signer);
        vm.startPrank(governor);
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.IssuerAlreadyRegistered.selector, ISSUER)
        );
        issuers.registerIssuer(ISSUER, bytes32(0));
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.KeyAlreadyRegistered.selector, ISSUER, signer)
        );
        issuers.addKey(ISSUER, signer);
        vm.stopPrank();
    }

    function test_RevertWhen_ZeroValues() public {
        vm.startPrank(governor);
        vm.expectRevert(IssuerRegistry.ZeroIssuerId.selector);
        issuers.registerIssuer(bytes32(0), bytes32(0));
        issuers.registerIssuer(ISSUER, bytes32(0));
        vm.expectRevert(IssuerRegistry.ZeroAddress.selector);
        issuers.addKey(ISSUER, address(0));
        vm.stopPrank();
    }

    function test_RetiredKeyKeepsHistory() public {
        _registerIssuer(ISSUER, signer);
        uint64 added = uint64(block.timestamp);
        vm.warp(block.timestamp + 30 days);
        vm.prank(governor);
        issuers.retireKey(ISSUER, signer);
        uint64 retired = uint64(block.timestamp) + KEY_DELAY;
        assertEq(issuers.keyOf(ISSUER, signer).validUntil, retired);
        assertTrue(issuers.canRevoke(ISSUER, signer));
        vm.warp(retired);

        assertEq(
            uint8(issuers.keyStatusAt(ISSUER, signer, added)),
            uint8(IssuerRegistry.KeyStatus.Active)
        );
        assertEq(
            uint8(issuers.keyStatusAt(ISSUER, signer, retired - 1)),
            uint8(IssuerRegistry.KeyStatus.Active)
        );
        assertEq(
            uint8(issuers.keyStatusAt(ISSUER, signer, retired)),
            uint8(IssuerRegistry.KeyStatus.Retired)
        );
        assertEq(
            uint8(issuers.keyStatusAt(ISSUER, signer, added - 1)),
            uint8(IssuerRegistry.KeyStatus.Unknown)
        );
        assertFalse(issuers.canRevoke(ISSUER, signer));

        vm.prank(governor);
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.KeyAlreadyRetired.selector, ISSUER, signer)
        );
        issuers.retireKey(ISSUER, signer);
    }

    function test_CompromiseOverridesFromItsTimeOnward() public {
        _registerIssuer(ISSUER, signer);
        uint64 added = uint64(block.timestamp);
        vm.warp(block.timestamp + 10 days);
        uint64 since = added + 5 days;
        vm.prank(guardian);
        issuers.markCompromised(ISSUER, signer, since);

        assertEq(
            uint8(issuers.keyStatusAt(ISSUER, signer, since - 1)),
            uint8(IssuerRegistry.KeyStatus.Active)
        );
        assertEq(
            uint8(issuers.keyStatusAt(ISSUER, signer, since)),
            uint8(IssuerRegistry.KeyStatus.Compromised)
        );
        assertFalse(issuers.canRevoke(ISSUER, signer));
    }

    function test_RevertWhen_CompromiseTimeInvalid() public {
        _registerIssuer(ISSUER, signer);
        vm.startPrank(guardian);
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.CompromiseTimeInvalid.selector, uint64(0))
        );
        issuers.markCompromised(ISSUER, signer, 0);
        uint64 future = uint64(block.timestamp + 1);
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.CompromiseTimeInvalid.selector, future)
        );
        issuers.markCompromised(ISSUER, signer, future);
        vm.stopPrank();
    }

    function test_SuspendedIssuerCanStillRevokeButRevokedCannotBeRestored() public {
        _registerIssuer(ISSUER, signer);
        vm.startPrank(governor);
        issuers.setIssuerStatus(ISSUER, IssuerRegistry.IssuerStatus.Suspended);
        vm.stopPrank();
        assertTrue(issuers.canRevoke(ISSUER, signer));

        vm.startPrank(governor);
        issuers.setIssuerStatus(ISSUER, IssuerRegistry.IssuerStatus.Revoked);
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.IssuerPermanentlyRevoked.selector, ISSUER)
        );
        issuers.setIssuerStatus(ISSUER, IssuerRegistry.IssuerStatus.Active);
        vm.expectRevert(IssuerRegistry.InvalidIssuerStatus.selector);
        issuers.setIssuerStatus(ISSUER, IssuerRegistry.IssuerStatus.None);
        vm.stopPrank();
        assertFalse(issuers.canRevoke(ISSUER, signer));
    }

    function testFuzz_KeyStatusIsMonotonicWithinLifecycle(
        uint32 activeFor,
        uint32 probe,
        bool retire
    ) public {
        activeFor = uint32(bound(activeFor, 1, 3650 days));
        _registerIssuer(ISSUER, signer);
        uint64 added = uint64(block.timestamp);
        vm.warp(block.timestamp + activeFor);
        if (retire) {
            vm.prank(governor);
            issuers.retireKey(ISSUER, signer);
        }
        uint64 at = added + uint64(bound(probe, 0, uint256(activeFor) * 2 + KEY_DELAY));
        IssuerRegistry.KeyStatus status = issuers.keyStatusAt(ISSUER, signer, at);
        if (retire && at >= added + activeFor + KEY_DELAY) {
            assertEq(uint8(status), uint8(IssuerRegistry.KeyStatus.Retired));
        } else {
            assertEq(uint8(status), uint8(IssuerRegistry.KeyStatus.Active));
        }
    }

    function testFuzz_UnknownSignerIsNeverActive(address other, uint64 at) public {
        vm.assume(other != signer);
        _registerIssuer(ISSUER, signer);
        assertEq(
            uint8(issuers.keyStatusAt(ISSUER, other, at)), uint8(IssuerRegistry.KeyStatus.Unknown)
        );
    }

    function test_RevertWhen_OperatingOnUnknownIssuerOrKey() public {
        bytes32 unknown = keccak256("did:web:tidak-terdaftar.contoh.id");
        vm.startPrank(governor);
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.IssuerNotRegistered.selector, unknown)
        );
        issuers.setIssuerStatus(unknown, IssuerRegistry.IssuerStatus.Suspended);
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.IssuerNotRegistered.selector, unknown)
        );
        issuers.addKey(unknown, signer);
        _registerIssuer(ISSUER, signer);
        vm.startPrank(governor);
        address stray = makeAddr("stray");
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.KeyNotRegistered.selector, ISSUER, stray)
        );
        issuers.retireKey(ISSUER, stray);
        vm.stopPrank();
        vm.prank(guardian);
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.KeyNotRegistered.selector, ISSUER, stray)
        );
        issuers.markCompromised(ISSUER, stray, uint64(block.timestamp));
    }

    function test_RevertWhen_KeyMarkedCompromisedTwice() public {
        _registerIssuer(ISSUER, signer);
        vm.startPrank(guardian);
        issuers.markCompromised(ISSUER, signer, uint64(block.timestamp));
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.KeyAlreadyCompromised.selector, ISSUER, signer)
        );
        issuers.markCompromised(ISSUER, signer, uint64(block.timestamp));
        vm.stopPrank();
    }

    function test_GuardianCanMoveCompromiseEarlierOnly() public {
        _registerIssuer(ISSUER, signer);
        vm.warp(block.timestamp + 10 days);
        uint64 reported = uint64(block.timestamp - 1 hours);
        uint64 actual = uint64(block.timestamp - 3 days);
        vm.startPrank(guardian);
        issuers.markCompromised(ISSUER, signer, reported);
        assertEq(
            uint8(issuers.keyStatusAt(ISSUER, signer, actual)),
            uint8(IssuerRegistry.KeyStatus.Active)
        );

        vm.expectEmit(address(issuers));
        emit IssuerRegistry.KeyCompromised(ISSUER, signer, actual);
        issuers.markCompromised(ISSUER, signer, actual);
        assertEq(issuers.keyOf(ISSUER, signer).compromisedAt, actual);
        assertEq(
            uint8(issuers.keyStatusAt(ISSUER, signer, actual)),
            uint8(IssuerRegistry.KeyStatus.Compromised)
        );

        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.KeyAlreadyCompromised.selector, ISSUER, signer)
        );
        issuers.markCompromised(ISSUER, signer, reported);
        vm.stopPrank();
        assertEq(issuers.keyOf(ISSUER, signer).compromisedAt, actual);
    }

    function test_RevertWhen_AddingAKeyToASuspendedIssuer() public {
        _registerIssuer(ISSUER, signer);
        address next = makeAddr("next-signer");
        vm.startPrank(governor);
        issuers.setIssuerStatus(ISSUER, IssuerRegistry.IssuerStatus.Suspended);
        vm.expectRevert(abi.encodeWithSelector(IssuerRegistry.IssuerNotActive.selector, ISSUER));
        issuers.addKey(ISSUER, next);
        issuers.setIssuerStatus(ISSUER, IssuerRegistry.IssuerStatus.Active);
        issuers.addKey(ISSUER, next);
        vm.stopPrank();
        assertGt(issuers.keyOf(ISSUER, next).validFrom, 0);
    }

    function _rejection(uint256 approverKey, address pending) internal view returns (bytes memory) {
        uint64 validFrom = issuers.keyOf(ISSUER, pending).validFrom;
        return _sign(approverKey, HashDocketHashes.keyRejectionDigest(ISSUER, pending, validFrom));
    }

    function test_NewKeyStaysPendingUntilTheActivationDelay() public {
        vm.startPrank(governor);
        issuers.registerIssuer(ISSUER, keccak256("kyb"));
        issuers.addKey(ISSUER, signer);
        vm.stopPrank();
        uint64 validFrom = uint64(block.timestamp) + KEY_DELAY;
        assertEq(issuers.keyOf(ISSUER, signer).validFrom, validFrom);
        assertEq(
            uint8(issuers.keyStatusAt(ISSUER, signer, uint64(block.timestamp))),
            uint8(IssuerRegistry.KeyStatus.Unknown)
        );
        assertFalse(issuers.canRevoke(ISSUER, signer));
        vm.warp(validFrom - 1);
        assertFalse(issuers.canRevoke(ISSUER, signer));
        vm.warp(validFrom);
        assertTrue(issuers.canRevoke(ISSUER, signer));
    }

    function test_IssuerRejectsAPendingKeyWithItsActiveKey() public {
        (address real, uint256 realKey) = makeAddrAndKey("real-issuer-key");
        _registerIssuer(ISSUER, real);
        address rogue = makeAddr("rogue");
        vm.prank(governor);
        issuers.addKey(ISSUER, rogue);
        uint64 validFrom = issuers.keyOf(ISSUER, rogue).validFrom;
        bytes memory sig = _rejection(realKey, rogue);

        vm.expectEmit(true, true, true, true, address(issuers));
        emit IssuerRegistry.KeyRejected(ISSUER, rogue, real);
        vm.prank(stranger);
        issuers.rejectPendingKey(ISSUER, rogue, sig);

        assertEq(issuers.keyOf(ISSUER, rogue).compromisedAt, validFrom);
        vm.warp(validFrom + 365 days);
        assertEq(
            uint8(issuers.keyStatusAt(ISSUER, rogue, validFrom)),
            uint8(IssuerRegistry.KeyStatus.Compromised)
        );
        assertFalse(issuers.canRevoke(ISSUER, rogue));
        assertTrue(issuers.canRevoke(ISSUER, real));
    }

    function test_RetiringTheRealKeyDoesNotDisableItsVeto() public {
        (address real, uint256 realKey) = makeAddrAndKey("real-issuer-key");
        _registerIssuer(ISSUER, real);
        address rogue = makeAddr("rogue");
        vm.startPrank(governor);
        issuers.retireKey(ISSUER, real);
        issuers.addKey(ISSUER, rogue);
        vm.stopPrank();
        vm.warp(block.timestamp + KEY_DELAY - 1);
        issuers.rejectPendingKey(ISSUER, rogue, _rejection(realKey, rogue));
        assertEq(
            uint8(issuers.keyStatusAt(ISSUER, rogue, uint64(block.timestamp) + 1)),
            uint8(IssuerRegistry.KeyStatus.Compromised)
        );
    }

    function test_RevertWhen_RejectionComesAfterActivation() public {
        (address real, uint256 realKey) = makeAddrAndKey("real-issuer-key");
        _registerIssuer(ISSUER, real);
        address late = makeAddr("late");
        vm.prank(governor);
        issuers.addKey(ISSUER, late);
        bytes memory sig = _rejection(realKey, late);
        vm.warp(block.timestamp + KEY_DELAY);
        vm.expectRevert(abi.encodeWithSelector(IssuerRegistry.KeyNotPending.selector, ISSUER, late));
        issuers.rejectPendingKey(ISSUER, late, sig);
    }

    function test_RevertWhen_RejectionIsNotSignedByAnotherActiveKey() public {
        (address real,) = makeAddrAndKey("real-issuer-key");
        _registerIssuer(ISSUER, real);
        (address pending, uint256 pendingKey) = makeAddrAndKey("pending");
        (address other, uint256 otherKey) = makeAddrAndKey("other-pending");
        (address outsider, uint256 outsiderKey) = makeAddrAndKey("outsider");
        vm.startPrank(governor);
        issuers.addKey(ISSUER, pending);
        issuers.addKey(ISSUER, other);
        vm.stopPrank();
        bytes memory bySelf = _rejection(pendingKey, pending);
        bytes memory byOtherPending = _rejection(otherKey, pending);
        bytes memory byOutsider = _rejection(outsiderKey, pending);

        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.ApproverNotAuthorized.selector, ISSUER, pending)
        );
        issuers.rejectPendingKey(ISSUER, pending, bySelf);
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.ApproverNotAuthorized.selector, ISSUER, other)
        );
        issuers.rejectPendingKey(ISSUER, pending, byOtherPending);
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.ApproverNotAuthorized.selector, ISSUER, outsider)
        );
        issuers.rejectPendingKey(ISSUER, pending, byOutsider);
    }

    function test_RevertWhen_RejectingAnUnknownOrAlreadyRejectedKey() public {
        (address real, uint256 realKey) = makeAddrAndKey("real-issuer-key");
        _registerIssuer(ISSUER, real);
        address stray = makeAddr("stray");
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.KeyNotRegistered.selector, ISSUER, stray)
        );
        issuers.rejectPendingKey(ISSUER, stray, "");

        vm.prank(governor);
        issuers.addKey(ISSUER, stray);
        bytes memory sig = _rejection(realKey, stray);
        issuers.rejectPendingKey(ISSUER, stray, sig);
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.KeyAlreadyCompromised.selector, ISSUER, stray)
        );
        issuers.rejectPendingKey(ISSUER, stray, sig);
    }

    function test_RejectionSignatureIsBoundToTheKeyAddition() public {
        (address real, uint256 realKey) = makeAddrAndKey("real-issuer-key");
        _registerIssuer(ISSUER, real);
        address pending = makeAddr("pending");
        vm.prank(governor);
        issuers.addKey(ISSUER, pending);
        uint64 validFrom = issuers.keyOf(ISSUER, pending).validFrom;
        bytes memory wrongTime =
            _sign(realKey, HashDocketHashes.keyRejectionDigest(ISSUER, pending, validFrom + 1));
        vm.expectRevert();
        issuers.rejectPendingKey(ISSUER, pending, wrongTime);
        assertEq(issuers.keyOf(ISSUER, pending).compromisedAt, 0);
    }
}
