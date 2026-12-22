// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

library HashDocketHashes {
    bytes32 internal constant LEAF_TAG = keccak256("hashdocket.leaf.v0");
    bytes32 internal constant SUPER_TAG = keccak256("hashdocket.super.v0");
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version)");
    bytes32 internal constant DOMAIN_NAME_HASH = keccak256("HashDocket");
    bytes32 internal constant DOMAIN_VERSION_HASH = keccak256("0");
    bytes32 internal constant BATCH_TYPEHASH = keccak256(
        "IssuerBatch(bytes32 issuerId,bytes32 issuerRoot,uint64 batchSeq,uint32 leafCount,uint64 issuedAt)"
    );
    bytes32 internal constant REVOCATION_TYPEHASH =
        keccak256("Revocation(bytes32 issuerId,bytes32 leaf,uint8 reason)");
    bytes32 internal constant KEY_REJECTION_TYPEHASH =
        keccak256("KeyRejection(bytes32 issuerId,address signer,uint64 validFrom)");

    function domainSeparator() internal pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, DOMAIN_NAME_HASH, DOMAIN_VERSION_HASH));
    }

    function documentLeaf(
        bytes32 issuerId,
        bytes16 docId,
        bytes32 docHash,
        bytes32 salt,
        bytes32 metaHash
    ) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(keccak256(abi.encode(LEAF_TAG, issuerId, docId, docHash, salt, metaHash)))
        );
    }

    function superLeaf(bytes32 issuerId, bytes32 issuerRoot, uint64 batchSeq)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            bytes.concat(keccak256(abi.encode(SUPER_TAG, issuerId, issuerRoot, batchSeq)))
        );
    }

    function batchDigest(
        bytes32 issuerId,
        bytes32 issuerRoot,
        uint64 batchSeq,
        uint32 leafCount,
        uint64 issuedAt
    ) internal pure returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(BATCH_TYPEHASH, issuerId, issuerRoot, batchSeq, leafCount, issuedAt)
        );
        return typedDigest(structHash);
    }

    function revocationDigest(bytes32 issuerId, bytes32 leaf, uint8 reason)
        internal
        pure
        returns (bytes32)
    {
        return typedDigest(keccak256(abi.encode(REVOCATION_TYPEHASH, issuerId, leaf, reason)));
    }

    function keyRejectionDigest(bytes32 issuerId, address signer, uint64 validFrom)
        internal
        pure
        returns (bytes32)
    {
        return
            typedDigest(keccak256(abi.encode(KEY_REJECTION_TYPEHASH, issuerId, signer, validFrom)));
    }

    function typedDigest(bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }
}
