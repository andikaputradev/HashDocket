// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script} from "forge-std/Script.sol";
import {AnchorRegistry} from "../src/AnchorRegistry.sol";
import {IssuerRegistry} from "../src/IssuerRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";

contract Deploy is Script {
    struct Roles {
        uint48 adminDelay;
        uint64 keyActivationDelay;
        address admin;
        address governor;
        address guardian;
        address relayer;
        address pauser;
    }

    struct Deployment {
        IssuerRegistry issuers;
        AnchorRegistry anchors;
        RevocationRegistry revocations;
    }

    uint64 public constant MIN_PUBLIC_KEY_ACTIVATION_DELAY = 1 hours;

    error AdminDelayTooShort(uint48 adminDelay);
    error KeyActivationDelayTooShort(uint64 keyActivationDelay);

    function rolesFromEnv() public view returns (Roles memory r) {
        r.adminDelay = uint48(vm.envOr("HASHDOCKET_ADMIN_DELAY", uint256(2 days)));
        r.keyActivationDelay =
            uint64(vm.envOr("HASHDOCKET_KEY_ACTIVATION_DELAY", uint256(12 hours)));
        r.admin = vm.envAddress("HASHDOCKET_ADMIN");
        r.governor = vm.envAddress("HASHDOCKET_GOVERNOR");
        r.guardian = vm.envAddress("HASHDOCKET_GUARDIAN");
        r.relayer = vm.envAddress("HASHDOCKET_RELAYER");
        r.pauser = vm.envOr("HASHDOCKET_PAUSER", r.guardian);
    }

    function deploy(Roles memory r) public returns (Deployment memory d) {
        if (block.chainid != 31_337) {
            if (r.adminDelay < 1 days) revert AdminDelayTooShort(r.adminDelay);
            if (r.keyActivationDelay < MIN_PUBLIC_KEY_ACTIVATION_DELAY) {
                revert KeyActivationDelayTooShort(r.keyActivationDelay);
            }
        }
        d.issuers =
            new IssuerRegistry(r.adminDelay, r.admin, r.governor, r.guardian, r.keyActivationDelay);
        d.anchors = new AnchorRegistry(r.adminDelay, r.admin, r.relayer, r.pauser);
        d.revocations = new RevocationRegistry(r.adminDelay, r.admin, r.guardian, d.issuers);
    }

    function run() external returns (Deployment memory d) {
        Roles memory r = rolesFromEnv();
        vm.startBroadcast();
        d = deploy(r);
        vm.stopBroadcast();
        _write(d, r);
    }

    function _write(Deployment memory d, Roles memory r) internal {
        string memory key = "deployment";
        vm.serializeUint(key, "chainId", block.chainid);
        vm.serializeAddress(key, "issuerRegistry", address(d.issuers));
        vm.serializeAddress(key, "anchorRegistry", address(d.anchors));
        vm.serializeAddress(key, "revocationRegistry", address(d.revocations));
        vm.serializeUint(key, "keyActivationDelay", r.keyActivationDelay);
        vm.serializeAddress(key, "admin", r.admin);
        vm.serializeAddress(key, "governor", r.governor);
        vm.serializeAddress(key, "guardian", r.guardian);
        vm.serializeAddress(key, "relayer", r.relayer);
        string memory json = vm.serializeAddress(key, "pauser", r.pauser);
        vm.writeJson(
            json,
            string.concat(vm.projectRoot(), "/deployments/", vm.toString(block.chainid), ".json")
        );
    }
}
