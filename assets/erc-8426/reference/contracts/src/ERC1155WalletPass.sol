// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {ERC1155} from "@openzeppelin/contracts/token/ERC1155/ERC1155.sol";
import {ERC1155Supply} from "@openzeppelin/contracts/token/ERC1155/extensions/ERC1155Supply.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";

import {IERC1155WalletPass} from "./IERC1155WalletPass.sol";

/// @title ERC1155WalletPass
/// @notice Minimal reference implementation of the ERC-1155 binding of the
///  Wallet Pass Extension. Like `ERC721WalletPass` it is written to teach
///  the standard, not to ship a product.
/// @dev The chain carries discovery and freshness only. Who is entitled to
///  the pass of an id (an account whose fresh `balanceOf(account, id)` is at
///  or above a minimum holding) is read and enforced off chain by the Pass
///  Issuer, once per holding account; see the companion server.
contract ERC1155WalletPass is ERC1155Supply, Ownable, IERC1155WalletPass {
    using Strings for uint256;

    /// @dev Base endpoint the per-id manifest lives under. `passURI` appends
    ///  the decimal id. One URI per id, never per holder.
    string private _passBaseURI;

    /// @dev One piece of pass-rendered state per id, the same for every
    ///  holder of the id: a season, an edition number, a standing.
    mapping(uint256 id => uint256) private _levels;

    /// @dev Raised by `passURI` for an id this contract serves no pass for.
    error NoPassForId(uint256 id);

    /// @dev Raised by `refreshPasses` when the range is inverted.
    error InvalidIdRange(uint256 fromId, uint256 toId);

    constructor(string memory metadataURI_, string memory passBaseURI_, address initialOwner)
        ERC1155(metadataURI_)
        Ownable(initialOwner)
    {
        _passBaseURI = passBaseURI_;
    }

    /// @notice Mint `amount` units of `id` to `to`.
    /// @dev Owner-gated purely to keep the demo self-contained.
    function mint(address to, uint256 id, uint256 amount) external onlyOwner {
        _mint(to, id, amount, "");
    }

    /// @inheritdoc IERC1155WalletPass
    /// @dev ERC-1155 has no notion of an id existing, so the rule behind the
    ///  throw is the contract's own. This one tracks supply and serves a
    ///  pass for an id while its supply is above zero. The throw means "no
    ///  pass now": the same id answers after a mint.
    function passURI(uint256 id) external view returns (string memory) {
        if (!exists(id)) {
            revert NoPassForId(id);
        }
        return string.concat(_passBaseURI, id.toString());
    }

    /// @notice The current pass-rendered level of an id.
    function level(uint256 id) external view returns (uint256) {
        return _levels[id];
    }

    /// @notice Increment an id's level and signal that the content of its
    ///  passes is now stale.
    /// @dev `PassUpdate` for an id concerns every pass issued for it, so a
    ///  Pass Issuer answers it with a read and a push for each account it
    ///  issued to. An account that could cause the event at no cost could
    ///  make the issuer notify every holder at will, so nothing a holder or
    ///  a stranger can call emits it: this function is owner-gated, and a
    ///  transfer emits nothing but ERC-1155's own `TransferSingle` or
    ///  `TransferBatch`, which already name the two accounts whose balances
    ///  changed.
    function levelUp(uint256 id) external onlyOwner {
        _levels[id] += 1;
        emit PassUpdate(id);
    }

    /// @notice Signal that pass content for a consecutive range of ids has
    ///  changed. The bound is inclusive on both ends.
    function refreshPasses(uint256 fromId, uint256 toId) external onlyOwner {
        if (fromId > toId) {
            revert InvalidIdRange(fromId, toId);
        }
        emit BatchPassUpdate(fromId, toId);
    }

    /// @inheritdoc ERC1155
    function supportsInterface(bytes4 interfaceId) public view override(ERC1155) returns (bool) {
        return interfaceId == type(IERC1155WalletPass).interfaceId || super.supportsInterface(interfaceId);
    }
}
