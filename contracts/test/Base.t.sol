// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {AnchorRegistry} from "../src/AnchorRegistry.sol";
import {IssuerRegistry} from "../src/IssuerRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";

abstract contract BaseTest is Test {
    uint48 internal constant ADMIN_DELAY = 2 days;
    uint64 internal constant KEY_DELAY = 6 hours;

    address internal admin = makeAddr("admin");
    address internal governor = makeAddr("governor");
    address internal guardian = makeAddr("guardian");
    address internal relayer = makeAddr("relayer");
    address internal pauser = makeAddr("pauser");
    address internal stranger = makeAddr("stranger");

    IssuerRegistry internal issuers;
    AnchorRegistry internal anchors;
    RevocationRegistry internal revocations;

    function setUp() public virtual {
        vm.warp(1_797_800_000);
        issuers = new IssuerRegistry(ADMIN_DELAY, admin, governor, guardian, KEY_DELAY);
        anchors = new AnchorRegistry(ADMIN_DELAY, admin, relayer, pauser);
        revocations = new RevocationRegistry(ADMIN_DELAY, admin, guardian, issuers);
    }

    function _registerIssuer(bytes32 issuerId, address signer) internal {
        vm.startPrank(governor);
        issuers.registerIssuer(issuerId, keccak256("kyb"));
        issuers.addKey(issuerId, signer);
        vm.stopPrank();
        vm.warp(block.timestamp + KEY_DELAY);
    }

    function _sign(uint256 privateKey, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
        return abi.encodePacked(r, s, v);
    }
}
