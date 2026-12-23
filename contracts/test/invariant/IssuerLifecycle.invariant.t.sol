// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {HashDocketHashes} from "../../src/HashDocketHashes.sol";
import {IssuerRegistry} from "../../src/IssuerRegistry.sol";

contract IssuerLifecycleHandler is Test {
    IssuerRegistry internal immutable registry;
    address internal immutable governor;
    address internal immutable guardian;

    bytes32[3] internal issuerPool = [
        keccak256("did:web:a.contoh.id"),
        keccak256("did:web:b.contoh.id"),
        keccak256("did:web:c.contoh.id")
    ];
    uint256[3] internal keyPool = [uint256(0xA11CE), uint256(0xB0B), uint256(0xCA7)];
    address[3] internal signerPool;

    mapping(bytes32 issuerId => bool) public everRevoked;
    mapping(bytes32 issuerId => mapping(address signer => IssuerRegistry.KeyRecord)) internal
        firstSeen;
    uint256 public calls;
    uint256 public keysAddedAfterRevocation;
    uint256 public keysAddedToSuspendedIssuers;
    uint256 public compromiseMovedLater;
    uint256 public delayViolations;
    uint256 public rejections;
    mapping(bytes32 issuerId => mapping(address signer => bool)) public rejected;

    constructor(IssuerRegistry registry_, address governor_, address guardian_) {
        registry = registry_;
        governor = governor_;
        guardian = guardian_;
        for (uint256 k = 0; k < 3; k++) {
            signerPool[k] = vm.addr(keyPool[k]);
        }
    }

    function issuerAt(uint256 i) external view returns (bytes32) {
        return issuerPool[i];
    }

    function signerAt(uint256 i) external view returns (address) {
        return signerPool[i];
    }

    function seen(bytes32 issuerId, address signer)
        external
        view
        returns (IssuerRegistry.KeyRecord memory)
    {
        return firstSeen[issuerId][signer];
    }

    function warp(uint32 by) external {
        vm.warp(block.timestamp + bound(by, 1, 12 hours));
    }

    function register(uint8 i) external {
        bytes32 id = issuerPool[i % 3];
        if (registry.issuerOf(id).status != IssuerRegistry.IssuerStatus.None) return;
        vm.prank(governor);
        registry.registerIssuer(id, keccak256(abi.encode(id)));
        calls++;
    }

    function setStatus(uint8 i, uint8 statusSeed) external {
        bytes32 id = issuerPool[i % 3];
        if (registry.issuerOf(id).status == IssuerRegistry.IssuerStatus.None) return;
        IssuerRegistry.IssuerStatus next = IssuerRegistry.IssuerStatus(bound(statusSeed, 1, 3));
        vm.prank(governor);
        try registry.setIssuerStatus(id, next) {
            if (next == IssuerRegistry.IssuerStatus.Revoked) everRevoked[id] = true;
            calls++;
        } catch {}
    }

    function addKeyAfterRevocation(uint8 i, uint8 j) external {
        bytes32 id = issuerPool[i % 3];
        if (!everRevoked[id]) return;
        address signer = signerPool[j % 3];
        vm.prank(governor);
        try registry.addKey(id, signer) {
            keysAddedAfterRevocation++;
        } catch {}
    }

    function addKeyWhileSuspended(uint8 i, uint8 j) external {
        bytes32 id = issuerPool[i % 3];
        if (registry.issuerOf(id).status != IssuerRegistry.IssuerStatus.Suspended) return;
        address signer = signerPool[j % 3];
        vm.prank(governor);
        try registry.addKey(id, signer) {
            keysAddedToSuspendedIssuers++;
        } catch {}
    }

    function addKey(uint8 i, uint8 j) external {
        bytes32 id = issuerPool[i % 3];
        address signer = signerPool[j % 3];
        if (registry.issuerOf(id).status != IssuerRegistry.IssuerStatus.Active) return;
        if (registry.keyOf(id, signer).validFrom != 0) return;
        vm.prank(governor);
        registry.addKey(id, signer);
        if (registry.keyOf(id, signer).validFrom != block.timestamp + registry.keyActivationDelay())
        {
            delayViolations++;
        }
        _remember(id, signer);
        calls++;
    }

    function retire(uint8 i, uint8 j) external {
        bytes32 id = issuerPool[i % 3];
        address signer = signerPool[j % 3];
        IssuerRegistry.KeyRecord memory key = registry.keyOf(id, signer);
        if (key.validFrom == 0 || key.validUntil != 0) return;
        vm.prank(governor);
        registry.retireKey(id, signer);
        if (
            registry.keyOf(id, signer).validUntil != block.timestamp + registry.keyActivationDelay()
        ) {
            delayViolations++;
        }
        _remember(id, signer);
        calls++;
    }

    function compromise(uint8 i, uint8 j, uint32 backBy) external {
        bytes32 id = issuerPool[i % 3];
        address signer = signerPool[j % 3];
        IssuerRegistry.KeyRecord memory key = registry.keyOf(id, signer);
        if (key.validFrom == 0) return;
        uint64 since = uint64(block.timestamp - bound(backBy, 0, block.timestamp - 1));
        vm.prank(guardian);
        try registry.markCompromised(id, signer, since) {
            if (key.compromisedAt != 0 && since >= key.compromisedAt) compromiseMovedLater++;
            _remember(id, signer);
            calls++;
        } catch {}
    }

    function reject(uint8 i, uint8 j, uint8 a) external {
        bytes32 id = issuerPool[i % 3];
        address signer = signerPool[j % 3];
        IssuerRegistry.KeyRecord memory key = registry.keyOf(id, signer);
        if (key.validFrom == 0) return;
        uint256 approverKey = keyPool[a % 3];
        for (uint256 k = 0; k < 3; k++) {
            uint256 candidate = keyPool[(a + k) % 3];
            if (vm.addr(candidate) != signer && registry.canRevoke(id, vm.addr(candidate))) {
                approverKey = candidate;
                break;
            }
        }
        bytes32 digest = HashDocketHashes.keyRejectionDigest(id, signer, key.validFrom);
        (uint8 v, bytes32 r, bytes32 sig) = vm.sign(approverKey, digest);
        try registry.rejectPendingKey(id, signer, abi.encodePacked(r, sig, v)) {
            rejected[id][signer] = true;
            rejections++;
            _remember(id, signer);
            calls++;
        } catch {}
    }

    function _remember(bytes32 id, address signer) private {
        IssuerRegistry.KeyRecord memory now_ = registry.keyOf(id, signer);
        IssuerRegistry.KeyRecord storage first = firstSeen[id][signer];
        if (first.validFrom == 0) first.validFrom = now_.validFrom;
        if (first.validUntil == 0) first.validUntil = now_.validUntil;
        if (first.compromisedAt == 0) first.compromisedAt = now_.compromisedAt;
    }
}

contract IssuerLifecycleInvariantTest is Test {
    IssuerRegistry internal registry;
    IssuerLifecycleHandler internal handler;

    function setUp() public {
        vm.warp(1_797_800_000);
        address governor = makeAddr("governor");
        address guardian = makeAddr("guardian");
        registry = new IssuerRegistry(1 days, makeAddr("admin"), governor, guardian, 6 hours);
        handler = new IssuerLifecycleHandler(registry, governor, guardian);
        targetContract(address(handler));
    }

    function invariant_RevokedIssuersNeverComeBack() public view {
        for (uint256 i = 0; i < 3; i++) {
            bytes32 id = handler.issuerAt(i);
            if (handler.everRevoked(id)) {
                assertEq(
                    uint8(registry.issuerOf(id).status), uint8(IssuerRegistry.IssuerStatus.Revoked)
                );
            }
        }
    }

    function invariant_RevokedIssuersGetNoNewKeys() public view {
        assertEq(handler.keysAddedAfterRevocation(), 0);
    }

    function invariant_SuspendedIssuersGetNoNewKeys() public view {
        assertEq(handler.keysAddedToSuspendedIssuers(), 0);
    }

    function invariant_CompromiseTimeOnlyMovesEarlier() public view {
        assertEq(handler.compromiseMovedLater(), 0);
    }

    function invariant_ActivationDelayAppliesToEveryKeyChange() public view {
        assertEq(handler.delayViolations(), 0);
    }

    function invariant_RejectedKeysAreNeverActive() public view {
        uint64 nowTs = uint64(block.timestamp);
        for (uint256 i = 0; i < 3; i++) {
            for (uint256 j = 0; j < 3; j++) {
                bytes32 id = handler.issuerAt(i);
                address signer = handler.signerAt(j);
                if (!handler.rejected(id, signer)) continue;
                IssuerRegistry.KeyRecord memory key = registry.keyOf(id, signer);
                assertGt(key.compromisedAt, 0);
                assertLe(key.compromisedAt, key.validFrom);
                assertTrue(
                    registry.keyStatusAt(id, signer, nowTs) != IssuerRegistry.KeyStatus.Active
                );
                assertTrue(
                    registry.keyStatusAt(id, signer, key.validFrom)
                        != IssuerRegistry.KeyStatus.Active
                );
            }
        }
    }

    function invariant_KeyWindowIsWriteOnceAndCompromiseOnlyMovesEarlier() public view {
        for (uint256 i = 0; i < 3; i++) {
            for (uint256 j = 0; j < 3; j++) {
                bytes32 id = handler.issuerAt(i);
                address signer = handler.signerAt(j);
                IssuerRegistry.KeyRecord memory first = handler.seen(id, signer);
                IssuerRegistry.KeyRecord memory key = registry.keyOf(id, signer);
                if (first.validFrom != 0) assertEq(key.validFrom, first.validFrom);
                if (first.validUntil != 0) assertEq(key.validUntil, first.validUntil);
                if (first.compromisedAt != 0) {
                    assertGt(key.compromisedAt, 0);
                    assertLe(key.compromisedAt, first.compromisedAt);
                }
            }
        }
    }

    function invariant_CompromiseOverridesEveryLaterInstant() public view {
        uint64 nowTs = uint64(block.timestamp);
        for (uint256 i = 0; i < 3; i++) {
            for (uint256 j = 0; j < 3; j++) {
                bytes32 id = handler.issuerAt(i);
                address signer = handler.signerAt(j);
                IssuerRegistry.KeyRecord memory key = registry.keyOf(id, signer);
                if (key.validFrom == 0 || key.compromisedAt == 0) continue;
                assertEq(
                    uint8(registry.keyStatusAt(id, signer, key.compromisedAt)),
                    uint8(IssuerRegistry.KeyStatus.Compromised)
                );
                if (nowTs >= key.compromisedAt) {
                    assertEq(
                        uint8(registry.keyStatusAt(id, signer, nowTs)),
                        uint8(IssuerRegistry.KeyStatus.Compromised)
                    );
                } else {
                    assertTrue(
                        registry.keyStatusAt(id, signer, nowTs) != IssuerRegistry.KeyStatus.Active
                    );
                }
            }
        }
    }

    function invariant_ActiveImpliesInsideValidityWindow() public view {
        uint64 nowTs = uint64(block.timestamp);
        for (uint256 i = 0; i < 3; i++) {
            for (uint256 j = 0; j < 3; j++) {
                bytes32 id = handler.issuerAt(i);
                address signer = handler.signerAt(j);
                if (registry.keyStatusAt(id, signer, nowTs) != IssuerRegistry.KeyStatus.Active) {
                    continue;
                }
                IssuerRegistry.KeyRecord memory key = registry.keyOf(id, signer);
                assertGt(key.validFrom, 0);
                assertLe(key.validFrom, nowTs);
                assertTrue(key.validUntil == 0 || nowTs < key.validUntil);
                assertTrue(key.compromisedAt == 0 || nowTs < key.compromisedAt);
            }
        }
    }

    function invariant_CanRevokeRequiresLiveIssuerAndActiveKey() public view {
        uint64 nowTs = uint64(block.timestamp);
        for (uint256 i = 0; i < 3; i++) {
            for (uint256 j = 0; j < 3; j++) {
                bytes32 id = handler.issuerAt(i);
                address signer = handler.signerAt(j);
                if (!registry.canRevoke(id, signer)) continue;
                IssuerRegistry.IssuerStatus status = registry.issuerOf(id).status;
                assertTrue(
                    status == IssuerRegistry.IssuerStatus.Active
                        || status == IssuerRegistry.IssuerStatus.Suspended
                );
                assertEq(
                    uint8(registry.keyStatusAt(id, signer, nowTs)),
                    uint8(IssuerRegistry.KeyStatus.Active)
                );
            }
        }
    }

    function invariant_UnregisteredSignersAreNeverActive() public view {
        address outsider = address(0xDEAD);
        for (uint256 i = 0; i < 3; i++) {
            bytes32 id = handler.issuerAt(i);
            assertFalse(registry.canRevoke(id, outsider));
            assertEq(
                uint8(registry.keyStatusAt(id, outsider, uint64(block.timestamp))),
                uint8(IssuerRegistry.KeyStatus.Unknown)
            );
        }
    }
}
