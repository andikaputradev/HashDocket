// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {AnchorRegistry} from "../src/AnchorRegistry.sol";
import {IssuerRegistry} from "../src/IssuerRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";

contract ConstructorsTest is Test {
    address internal admin = makeAddr("admin");
    address internal someone = makeAddr("someone");

    function test_RevertWhen_IssuerRegistryRoleIsZero() public {
        vm.expectRevert(IssuerRegistry.ZeroAddress.selector);
        new IssuerRegistry(1 days, admin, address(0), someone, 0);
        vm.expectRevert(IssuerRegistry.ZeroAddress.selector);
        new IssuerRegistry(1 days, admin, someone, address(0), 0);
    }

    function test_RevertWhen_KeyActivationDelayTooLong() public {
        uint64 tooLong = 30 days + 1;
        vm.expectRevert(
            abi.encodeWithSelector(IssuerRegistry.KeyActivationDelayTooLong.selector, tooLong)
        );
        new IssuerRegistry(1 days, admin, someone, someone, tooLong);
        assertEq(
            new IssuerRegistry(1 days, admin, someone, someone, 30 days).keyActivationDelay(),
            30 days
        );
    }

    function test_RevertWhen_AnchorRegistryRoleIsZero() public {
        vm.expectRevert(AnchorRegistry.ZeroAddress.selector);
        new AnchorRegistry(1 days, admin, address(0), someone);
        vm.expectRevert(AnchorRegistry.ZeroAddress.selector);
        new AnchorRegistry(1 days, admin, someone, address(0));
    }

    function test_RevertWhen_RevocationRegistryDependencyIsZero() public {
        IssuerRegistry issuers = new IssuerRegistry(1 days, admin, someone, someone, 0);
        vm.expectRevert(RevocationRegistry.ZeroAddress.selector);
        new RevocationRegistry(1 days, admin, address(0), issuers);
        vm.expectRevert(RevocationRegistry.ZeroAddress.selector);
        new RevocationRegistry(1 days, admin, someone, IssuerRegistry(address(0)));
    }
}
