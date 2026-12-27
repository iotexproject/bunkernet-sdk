// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @notice Native post-quantum & RV64IM precompile interfaces on BunkerNet Hub (Chain ID 4691).

/// @dev Precompile 0x000000000000000000000000000000000064000B — Unified PQ Signature Verifier
/// Dispatches native NIST FIPS 205 SLH-DSA-SHA2-192s (0x0012), FIPS 204 ML-DSA-65 (0x0002),
/// and registered community RV64IM schemes (0x8000+).
interface IPQVerifier {
    /// @dev Raw staticcall layout:
    ///   [0..2)   schemeId (uint16 big-endian)
    ///   [2..4)   pkLen    (uint16 big-endian)
    ///   [4..6)   msgLen   (uint16 big-endian)
    ///   [6..10)  sigLen   (uint32 big-endian)
    ///   [10..)   pubKey || msg || sig
    /// Returns 32-byte word uint256(1) if valid, uint256(0) otherwise.
}

/// @dev Precompile 0x0000000000000000000000000000000000670001 — Account Cipher Registry
interface ICipherRegistry {
    function registerScheme(
        string calldata name,
        string calldata family,
        uint32 pubKeyMaxBytes,
        uint32 sigMaxBytes,
        uint64 maxVerifyGas,
        bytes calldata rv64imCode,
        string calldata metadataURI
    ) external payable returns (uint16 schemeId);

    function getScheme(uint16 schemeId)
        external
        view
        returns (
            string memory name,
            string memory family,
            uint8 status,
            address registrar,
            bytes32 codeHash,
            uint32 pubKeyMaxBytes,
            uint32 sigMaxBytes,
            uint64 maxVerifyGas,
            uint64 registeredHeight,
            string memory metadataURI
        );

    function getModuleCode(uint16 schemeId) external view returns (bytes memory code);
}

/// @dev Precompile 0x0000000000000000000000000000000000670002 — EUF-CMA Red-Team BountyVault
interface IBountyVault {
    function createSignatureVault(
        uint16 schemeId,
        uint8 mode,
        bytes calldata challengePubKey,
        uint64 minRevealDelay,
        uint64 expiresAtHeight,
        uint64 anchorBlock,
        bytes calldata selfTestSigA,
        bytes calldata selfTestSigB
    ) external payable returns (uint64 vaultId);

    function commitBreak(uint64 vaultId, bytes32 commitHash) external payable returns (uint64 commitId);

    function revealBreak(
        uint64 vaultId,
        uint64 commitId,
        bytes32 salt,
        bytes calldata forgedSig
    ) external returns (bool broken);

    function submitAttackTicket(uint64 vaultId, bytes calldata forgedSig) external payable returns (bool broken);
}

/// @dev Precompile 0x000000000000000000000000000000000067000C — Deterministic Metered RV64IM Sandbox
interface IRV64IMSandbox {
    function execute(
        bytes calldata rv64imCode,
        bytes calldata inputFrame,
        uint64 maxGas
    ) external view returns (bool valid, uint64 gasUsed, bytes32 outputWord);
}
