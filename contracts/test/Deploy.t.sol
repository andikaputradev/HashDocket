// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Deploy} from "../script/Deploy.s.sol";

contract DeployTest is Test {
    Deploy internal script;

    function setUp() public {
        script = new Deploy();
    }

    function _roles(uint48 delay) internal returns (Deploy.Roles memory r) {
        r = _roles(delay, 12 hours);
    }

    function _roles(uint48 delay, uint64 keyDelay) internal returns (Deploy.Roles memory r) {
        r = Deploy.Roles(
            delay,
            keyDelay,
            makeAddr("admin"),
            makeAddr("governor"),
            makeAddr("guardian"),
            makeAddr("relayer"),
            makeAddr("pauser")
        );
    }

    function test_DeploysAndWiresRoles() public {
        Deploy.Roles memory r = _roles(2 days);
        Deploy.Deployment memory d = script.deploy(r);
        assertEq(d.issuers.defaultAdmin(), r.admin);
        assertTrue(d.issuers.hasRole(d.issuers.GOVERNOR_ROLE(), r.governor));
        assertTrue(d.issuers.hasRole(d.issuers.GUARDIAN_ROLE(), r.guardian));
        assertTrue(d.anchors.hasRole(d.anchors.RELAYER_ROLE(), r.relayer));
        assertTrue(d.anchors.hasRole(d.anchors.PAUSER_ROLE(), r.pauser));
        assertTrue(d.revocations.hasRole(d.revocations.GUARDIAN_ROLE(), r.guardian));
        assertEq(address(d.revocations.issuerRegistry()), address(d.issuers));
        assertEq(d.anchors.defaultAdminDelay(), 2 days);
        assertEq(d.issuers.keyActivationDelay(), 12 hours);
    }

    function test_RevertWhen_ShortKeyActivationDelayOutsideLocalChain() public {
        vm.chainId(84_532);
        Deploy.Roles memory r = _roles(2 days, 30 minutes);
        vm.expectRevert(
            abi.encodeWithSelector(Deploy.KeyActivationDelayTooShort.selector, uint64(30 minutes))
        );
        script.deploy(r);
    }

    function test_RevertWhen_ShortDelayOutsideLocalChain() public {
        vm.chainId(84_532);
        Deploy.Roles memory r = _roles(1 hours);
        vm.expectRevert(abi.encodeWithSelector(Deploy.AdminDelayTooShort.selector, uint48(1 hours)));
        script.deploy(r);
    }

    function test_ShortDelayAllowedOnLocalChain() public {
        vm.chainId(31_337);
        Deploy.Deployment memory d = script.deploy(_roles(0, 0));
        assertEq(d.issuers.keyActivationDelay(), 0);
    }
}
