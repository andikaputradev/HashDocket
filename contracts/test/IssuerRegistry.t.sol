// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {BaseTest} from "./Base.t.sol";
import {IssuerRegistry} from "../src/IssuerRegistry.sol";

contract IssuerRegistryTest is BaseTest {
    bytes32 internal constant ISSUER = keccak256("did:web:pelatihan.contoh.id");
    address internal signer = makeAddr("signer");

    function test_RegisterAndAddKey() public {
        _registerIssuer(ISSUER, signer);
        IssuerRegistry.Issuer memory issuer = issuers.issuerOf(ISSUER);
        assertEq(uint8(issuer.status), uint8(IssuerRegistry.IssuerStatus.Active));
        assertEq(issuer.registeredAt, block.timestamp);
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
        uint64 retired = uint64(block.timestamp);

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
        uint64 at = added + uint64(bound(probe, 0, uint256(activeFor) * 2));
        IssuerRegistry.KeyStatus status = issuers.keyStatusAt(ISSUER, signer, at);
        if (retire && at >= added + activeFor) {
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
}
