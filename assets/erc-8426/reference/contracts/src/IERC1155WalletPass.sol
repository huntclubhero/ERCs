// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.0;

/// @title ERC-1155 binding of the Wallet Pass Extension
/// @dev The same function and the same two events as `IERC721WalletPass`,
///  with the id in the place of the token id. An ERC-165 identifier is the
///  XOR of an interface's function selectors, and `passURI(uint256)` is the
///  only function, so the identifier is the same value, 0xef5f1e71, whatever
///  the interface is named. A Client tells the two bindings apart with one
///  ERC-165 read of the ERC-1155 identifier, 0xd9b67a26.
interface IERC1155WalletPass {
    /// @notice Emitted when the wallet pass content bound to an id has
    ///  changed. It concerns every pass issued for the id, one per holding
    ///  account.
    event PassUpdate(uint256 indexed id);

    /// @notice Emitted when the wallet pass content for a consecutive range
    ///  of ids has changed. The range is inclusive of both ends.
    event BatchPassUpdate(uint256 fromId, uint256 toId);

    /// @notice Get the pass endpoint URI for an id.
    /// @dev One URI per id, never per holder: which account receives which
    ///  pass is decided at the endpoint. Throws for an id the contract
    ///  serves no pass for. The returned URI MUST resolve to a pass manifest
    ///  as defined in this standard.
    /// @param id The id whose pass endpoint is requested.
    /// @return The pass endpoint URI.
    function passURI(uint256 id) external view returns (string memory);
}
