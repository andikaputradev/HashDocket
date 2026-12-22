// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {
    AccessControlDefaultAdminRules
} from "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {HashDocketHashes} from "./HashDocketHashes.sol";
import {IssuerRegistry} from "./IssuerRegistry.sol";

contract RevocationRegistry is AccessControlDefaultAdminRules {
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    uint8 public constant REASON_REVOKED_BY_ISSUER = 1;
    uint8 public constant REASON_SUPERSEDED = 2;
    uint8 public constant REASON_ISSUED_IN_ERROR = 3;
    uint8 public constant REASON_KEY_COMPROMISED = 4;

    struct Revocation {
        uint8 reason;
        uint64 revokedAt;
        address revoker;
    }

    IssuerRegistry public immutable issuerRegistry;
    mapping(bytes32 issuerId => mapping(bytes32 leaf => Revocation)) private _revocations;
    uint256 public revocationCount;

    event Revoked(
        bytes32 indexed issuerId,
        bytes32 indexed leaf,
        uint8 reason,
        address revoker,
        uint64 revokedAt
    );

    error ZeroAddress();
    error ZeroLeaf();
    error InvalidReason(uint8 reason);
    error AlreadyRevoked(bytes32 issuerId, bytes32 leaf);
    error SignerNotAuthorized(bytes32 issuerId, address signer);

    constructor(uint48 adminDelay, address admin, address guardian, IssuerRegistry registry)
        AccessControlDefaultAdminRules(adminDelay, admin)
    {
        if (guardian == address(0) || address(registry) == address(0)) revert ZeroAddress();
        issuerRegistry = registry;
        _grantRole(GUARDIAN_ROLE, guardian);
    }

    function revoke(bytes32 issuerId, bytes32 leaf, uint8 reason, bytes calldata signature)
        external
    {
        if (reason == 0 || reason >= REASON_KEY_COMPROMISED) revert InvalidReason(reason);
        address signer =
            ECDSA.recover(HashDocketHashes.revocationDigest(issuerId, leaf, reason), signature);
        if (!issuerRegistry.canRevoke(issuerId, signer)) {
            revert SignerNotAuthorized(issuerId, signer);
        }
        _record(issuerId, leaf, reason, signer);
    }

    function revokeByGuardian(bytes32 issuerId, bytes32 leaf, uint8 reason)
        external
        onlyRole(GUARDIAN_ROLE)
    {
        if (reason == 0 || reason > REASON_KEY_COMPROMISED) revert InvalidReason(reason);
        _record(issuerId, leaf, reason, msg.sender);
    }

    function revocationOf(bytes32 issuerId, bytes32 leaf)
        external
        view
        returns (Revocation memory)
    {
        return _revocations[issuerId][leaf];
    }

    function isRevoked(bytes32 issuerId, bytes32 leaf) external view returns (bool) {
        return _revocations[issuerId][leaf].revokedAt != 0;
    }

    function _record(bytes32 issuerId, bytes32 leaf, uint8 reason, address revoker) private {
        if (leaf == bytes32(0)) revert ZeroLeaf();
        Revocation storage r = _revocations[issuerId][leaf];
        if (r.revokedAt != 0) revert AlreadyRevoked(issuerId, leaf);
        uint64 ts = uint64(block.timestamp);
        r.reason = reason;
        r.revokedAt = ts;
        r.revoker = revoker;
        unchecked {
            ++revocationCount;
        }
        emit Revoked(issuerId, leaf, reason, revoker, ts);
    }
}
