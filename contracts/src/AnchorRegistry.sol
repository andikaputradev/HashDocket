// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {
    AccessControlDefaultAdminRules
} from "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

contract AnchorRegistry is AccessControlDefaultAdminRules, Pausable {
    bytes32 public constant RELAYER_ROLE = keccak256("RELAYER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    struct Anchor {
        bytes32 superRoot;
        bytes32 statusListHash;
        uint64 timestamp;
        uint64 blockNumber;
    }

    uint64 public batchCount;
    mapping(uint64 batchId => Anchor) private _anchors;
    mapping(bytes32 superRoot => uint64 batchId) public batchIdOf;

    event Anchored(
        uint64 indexed batchId, bytes32 indexed superRoot, bytes32 statusListHash, uint64 timestamp
    );

    error ZeroAddress();
    error ZeroRoot();
    error RootAlreadyAnchored(bytes32 superRoot, uint64 batchId);
    error UnknownBatch(uint64 batchId);

    constructor(uint48 adminDelay, address admin, address relayer, address pauser)
        AccessControlDefaultAdminRules(adminDelay, admin)
    {
        if (relayer == address(0) || pauser == address(0)) revert ZeroAddress();
        _grantRole(RELAYER_ROLE, relayer);
        _grantRole(PAUSER_ROLE, pauser);
    }

    function anchor(bytes32 superRoot, bytes32 statusListHash)
        external
        onlyRole(RELAYER_ROLE)
        whenNotPaused
        returns (uint64 batchId)
    {
        if (superRoot == bytes32(0)) revert ZeroRoot();
        uint64 existing = batchIdOf[superRoot];
        if (existing != 0) revert RootAlreadyAnchored(superRoot, existing);
        batchId = ++batchCount;
        uint64 ts = uint64(block.timestamp);
        _anchors[batchId] = Anchor(superRoot, statusListHash, ts, uint64(block.number));
        batchIdOf[superRoot] = batchId;
        emit Anchored(batchId, superRoot, statusListHash, ts);
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

    function anchorOf(uint64 batchId) public view returns (Anchor memory a) {
        a = _anchors[batchId];
        if (a.superRoot == bytes32(0)) revert UnknownBatch(batchId);
    }

    function isIncluded(uint64 batchId, bytes32 superLeaf, bytes32[] calldata proof)
        external
        view
        returns (bool)
    {
        return MerkleProof.verifyCalldata(proof, anchorOf(batchId).superRoot, superLeaf);
    }
}
