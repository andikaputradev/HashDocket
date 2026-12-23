// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {
    AccessControlDefaultAdminRules
} from "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {HashDocketHashes} from "./HashDocketHashes.sol";

contract IssuerRegistry is AccessControlDefaultAdminRules {
    bytes32 public constant GOVERNOR_ROLE = keccak256("GOVERNOR_ROLE");
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    uint64 public constant MAX_KEY_ACTIVATION_DELAY = 30 days;

    uint64 public immutable keyActivationDelay;

    enum IssuerStatus {
        None,
        Active,
        Suspended,
        Revoked
    }

    enum KeyStatus {
        Unknown,
        Active,
        Retired,
        Compromised
    }

    struct Issuer {
        IssuerStatus status;
        uint64 registeredAt;
        bytes32 kybHash;
    }

    struct KeyRecord {
        uint64 validFrom;
        uint64 validUntil;
        uint64 compromisedAt;
    }

    mapping(bytes32 issuerId => Issuer) private _issuers;
    mapping(bytes32 issuerId => mapping(address signer => KeyRecord)) private _keys;

    event IssuerRegistered(bytes32 indexed issuerId, bytes32 kybHash);
    event IssuerStatusChanged(bytes32 indexed issuerId, IssuerStatus status);
    event KeyAdded(bytes32 indexed issuerId, address indexed signer, uint64 validFrom);
    event KeyRetired(bytes32 indexed issuerId, address indexed signer, uint64 validUntil);
    event KeyCompromised(bytes32 indexed issuerId, address indexed signer, uint64 compromisedAt);
    event KeyRejected(bytes32 indexed issuerId, address indexed signer, address indexed approver);

    error ZeroIssuerId();
    error ZeroAddress();
    error IssuerAlreadyRegistered(bytes32 issuerId);
    error IssuerNotRegistered(bytes32 issuerId);
    error IssuerPermanentlyRevoked(bytes32 issuerId);
    error IssuerNotActive(bytes32 issuerId);
    error InvalidIssuerStatus();
    error KeyAlreadyRegistered(bytes32 issuerId, address signer);
    error KeyNotRegistered(bytes32 issuerId, address signer);
    error KeyAlreadyRetired(bytes32 issuerId, address signer);
    error KeyAlreadyCompromised(bytes32 issuerId, address signer);
    error CompromiseTimeInvalid(uint64 since);
    error KeyActivationDelayTooLong(uint64 delay);
    error KeyNotPending(bytes32 issuerId, address signer);
    error ApproverNotAuthorized(bytes32 issuerId, address approver);

    constructor(
        uint48 adminDelay,
        address admin,
        address governor,
        address guardian,
        uint64 keyActivationDelay_
    ) AccessControlDefaultAdminRules(adminDelay, admin) {
        if (governor == address(0) || guardian == address(0)) {
            revert ZeroAddress();
        }
        if (keyActivationDelay_ > MAX_KEY_ACTIVATION_DELAY) {
            revert KeyActivationDelayTooLong(keyActivationDelay_);
        }
        keyActivationDelay = keyActivationDelay_;
        _grantRole(GOVERNOR_ROLE, governor);
        _grantRole(GUARDIAN_ROLE, guardian);
    }

    function registerIssuer(bytes32 issuerId, bytes32 kybHash) external onlyRole(GOVERNOR_ROLE) {
        if (issuerId == bytes32(0)) revert ZeroIssuerId();
        if (_issuers[issuerId].status != IssuerStatus.None) {
            revert IssuerAlreadyRegistered(issuerId);
        }
        _issuers[issuerId] = Issuer(IssuerStatus.Active, uint64(block.timestamp), kybHash);
        emit IssuerRegistered(issuerId, kybHash);
    }

    function setIssuerStatus(bytes32 issuerId, IssuerStatus status)
        external
        onlyRole(GOVERNOR_ROLE)
    {
        Issuer storage issuer = _requireIssuer(issuerId);
        if (status == IssuerStatus.None) revert InvalidIssuerStatus();
        if (issuer.status == IssuerStatus.Revoked) revert IssuerPermanentlyRevoked(issuerId);
        issuer.status = status;
        emit IssuerStatusChanged(issuerId, status);
    }

    function addKey(bytes32 issuerId, address signer) external onlyRole(GOVERNOR_ROLE) {
        Issuer storage issuer = _requireIssuer(issuerId);
        if (issuer.status == IssuerStatus.Revoked) revert IssuerPermanentlyRevoked(issuerId);
        if (issuer.status != IssuerStatus.Active) revert IssuerNotActive(issuerId);
        if (signer == address(0)) revert ZeroAddress();
        KeyRecord storage key = _keys[issuerId][signer];
        if (key.validFrom != 0) revert KeyAlreadyRegistered(issuerId, signer);
        key.validFrom = uint64(block.timestamp) + keyActivationDelay;
        emit KeyAdded(issuerId, signer, key.validFrom);
    }

    function retireKey(bytes32 issuerId, address signer) external onlyRole(GOVERNOR_ROLE) {
        KeyRecord storage key = _requireKey(issuerId, signer);
        if (key.validUntil != 0) revert KeyAlreadyRetired(issuerId, signer);
        key.validUntil = uint64(block.timestamp) + keyActivationDelay;
        emit KeyRetired(issuerId, signer, key.validUntil);
    }

    function rejectPendingKey(bytes32 issuerId, address signer, bytes calldata signature) external {
        KeyRecord storage key = _requireKey(issuerId, signer);
        if (block.timestamp >= key.validFrom) revert KeyNotPending(issuerId, signer);
        if (key.compromisedAt != 0) revert KeyAlreadyCompromised(issuerId, signer);
        address approver = ECDSA.recover(
            HashDocketHashes.keyRejectionDigest(issuerId, signer, key.validFrom), signature
        );
        if (approver == signer || !canRevoke(issuerId, approver)) {
            revert ApproverNotAuthorized(issuerId, approver);
        }
        key.compromisedAt = key.validFrom;
        emit KeyCompromised(issuerId, signer, key.validFrom);
        emit KeyRejected(issuerId, signer, approver);
    }

    function markCompromised(bytes32 issuerId, address signer, uint64 since)
        external
        onlyRole(GUARDIAN_ROLE)
    {
        KeyRecord storage key = _requireKey(issuerId, signer);
        if (key.compromisedAt != 0 && since >= key.compromisedAt) {
            revert KeyAlreadyCompromised(issuerId, signer);
        }
        if (since == 0 || since > block.timestamp) revert CompromiseTimeInvalid(since);
        key.compromisedAt = since;
        emit KeyCompromised(issuerId, signer, since);
    }

    function issuerOf(bytes32 issuerId) external view returns (Issuer memory) {
        return _issuers[issuerId];
    }

    function keyOf(bytes32 issuerId, address signer) external view returns (KeyRecord memory) {
        return _keys[issuerId][signer];
    }

    function keyStatusAt(bytes32 issuerId, address signer, uint64 timestamp)
        public
        view
        returns (KeyStatus)
    {
        KeyRecord memory key = _keys[issuerId][signer];
        if (key.validFrom == 0) return KeyStatus.Unknown;
        if (key.compromisedAt != 0 && timestamp >= key.compromisedAt) {
            return KeyStatus.Compromised;
        }
        if (timestamp < key.validFrom) return KeyStatus.Unknown;
        if (key.validUntil != 0 && timestamp >= key.validUntil) return KeyStatus.Retired;
        return KeyStatus.Active;
    }

    function canRevoke(bytes32 issuerId, address signer) public view returns (bool) {
        IssuerStatus status = _issuers[issuerId].status;
        if (status != IssuerStatus.Active && status != IssuerStatus.Suspended) return false;
        return keyStatusAt(issuerId, signer, uint64(block.timestamp)) == KeyStatus.Active;
    }

    function _requireIssuer(bytes32 issuerId) private view returns (Issuer storage issuer) {
        issuer = _issuers[issuerId];
        if (issuer.status == IssuerStatus.None) revert IssuerNotRegistered(issuerId);
    }

    function _requireKey(bytes32 issuerId, address signer)
        private
        view
        returns (KeyRecord storage key)
    {
        key = _keys[issuerId][signer];
        if (key.validFrom == 0) revert KeyNotRegistered(issuerId, signer);
    }
}
