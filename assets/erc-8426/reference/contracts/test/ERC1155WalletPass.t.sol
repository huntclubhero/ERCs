// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {Test, Vm} from "forge-std/Test.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

import {ERC1155WalletPass} from "../src/ERC1155WalletPass.sol";
import {IERC1155WalletPass} from "../src/IERC1155WalletPass.sol";
import {IERC721WalletPass} from "../src/IERC721WalletPass.sol";

contract ERC1155WalletPassTest is Test {
    // Redeclared so the tests can assert on emission with expectEmit.
    event PassUpdate(uint256 indexed id);
    event BatchPassUpdate(uint256 fromId, uint256 toId);

    bytes4 internal constant IID_ERC165 = 0x01ffc9a7;
    bytes4 internal constant IID_ERC1155 = 0xd9b67a26;
    bytes4 internal constant IID_ERC721 = 0x80ac58cd;
    bytes4 internal constant IID_WALLET_PASS = 0xef5f1e71;

    string internal constant META_URI = "https://meta.example/eip155/8453/0xColl/{id}.json";
    string internal constant PASS_BASE = "https://passes.example/eip155/8453/0xColl/";

    uint256 internal constant ID = 7;

    ERC1155WalletPass internal pass;
    address internal deployer = makeAddr("deployer");
    address internal holder = makeAddr("holder");
    address internal otherHolder = makeAddr("otherHolder");
    address internal stranger = makeAddr("stranger");

    function setUp() public {
        pass = new ERC1155WalletPass(META_URI, PASS_BASE, deployer);
    }

    function _mint(address to, uint256 id, uint256 amount) internal {
        vm.prank(deployer);
        pass.mint(to, id, amount);
    }

    /// Whether any log recorded since `vm.recordLogs` is a `PassUpdate`.
    function _sawPassUpdate() internal returns (bool) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == PassUpdate.selector) {
                return true;
            }
        }
        return false;
    }

    // Interface identifier

    /// The binding reuses the identifier: one function, one selector.
    function test_InterfaceIdEqualsSpecValue() public pure {
        assertEq(type(IERC1155WalletPass).interfaceId, bytes4(0xef5f1e71));
    }

    function test_InterfaceIdEqualsTheERC721Bindings() public pure {
        assertEq(type(IERC1155WalletPass).interfaceId, type(IERC721WalletPass).interfaceId);
    }

    function test_SupportsWalletPassInterface() public view {
        assertTrue(pass.supportsInterface(IID_WALLET_PASS));
    }

    /// The one read a Client uses to tell the bindings apart.
    function test_SupportsERC1155AndNotERC721() public view {
        assertTrue(pass.supportsInterface(IID_ERC165));
        assertTrue(pass.supportsInterface(IID_ERC1155));
        assertFalse(pass.supportsInterface(IID_ERC721));
    }

    function test_DoesNotSupportUnrelatedInterface() public view {
        assertFalse(pass.supportsInterface(0xffffffff));
        assertFalse(pass.supportsInterface(0xdeadbeef));
    }

    // passURI

    function test_PassURIRevertsForAnIdWithNoSupply() public {
        vm.expectRevert(abi.encodeWithSelector(ERC1155WalletPass.NoPassForId.selector, ID));
        pass.passURI(ID);
    }

    function test_PassURIAnswersAfterAMint() public {
        _mint(holder, ID, 3);
        assertEq(pass.passURI(ID), string.concat(PASS_BASE, "7"));
    }

    /// One URI per id, never per holder: who gets which pass is decided at
    ///  the endpoint.
    function test_PassURIIsTheSameForEveryHolder() public {
        _mint(holder, ID, 1);
        string memory before = pass.passURI(ID);
        _mint(otherHolder, ID, 5);
        assertEq(pass.passURI(ID), before);
    }

    function test_PassURIOfOneIdSaysNothingOfAnother() public {
        _mint(holder, ID, 1);
        vm.expectRevert(abi.encodeWithSelector(ERC1155WalletPass.NoPassForId.selector, ID + 1));
        pass.passURI(ID + 1);
    }

    // PassUpdate

    function test_LevelUpEmitsPassUpdateAndIncrements() public {
        _mint(holder, ID, 1);

        vm.expectEmit(true, false, false, true, address(pass));
        emit PassUpdate(ID);

        vm.prank(deployer);
        pass.levelUp(ID);
        assertEq(pass.level(ID), 1);
    }

    /// A holder is one of many: it cannot make the issuer notify the rest.
    function test_AHolderCannotCausePassUpdate() public {
        _mint(holder, ID, 1);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, holder));
        vm.prank(holder);
        pass.levelUp(ID);
    }

    function test_AStrangerCannotCausePassUpdate() public {
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, stranger));
        vm.prank(stranger);
        pass.levelUp(ID);
    }

    /// `TransferSingle` already names the two accounts whose balances changed.
    function test_ATransferEmitsNoPassUpdate() public {
        _mint(holder, ID, 3);
        vm.recordLogs();
        vm.prank(holder);
        pass.safeTransferFrom(holder, otherHolder, ID, 1, "");
        assertFalse(_sawPassUpdate());
        assertEq(pass.balanceOf(holder, ID), 2);
        assertEq(pass.balanceOf(otherHolder, ID), 1);
    }

    /// A transfer of zero units is free and can name any id.
    function test_ATransferOfZeroUnitsEmitsNoPassUpdate() public {
        _mint(holder, ID, 1);
        vm.recordLogs();
        vm.prank(stranger);
        pass.safeTransferFrom(stranger, otherHolder, ID, 0, "");
        assertFalse(_sawPassUpdate());
    }

    function test_AMintEmitsNoPassUpdate() public {
        vm.recordLogs();
        _mint(holder, ID, 1);
        assertFalse(_sawPassUpdate());
    }

    // BatchPassUpdate

    function test_RefreshPassesEmitsBatchPassUpdate() public {
        vm.expectEmit(false, false, false, true, address(pass));
        emit BatchPassUpdate(1, 100);

        vm.prank(deployer);
        pass.refreshPasses(1, 100);
    }

    function test_RefreshPassesIsOwnerOnly() public {
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, stranger));
        vm.prank(stranger);
        pass.refreshPasses(1, 2);
    }

    function test_RefreshPassesRevertsOnInvertedRange() public {
        vm.expectRevert(abi.encodeWithSelector(ERC1155WalletPass.InvalidIdRange.selector, uint256(5), uint256(4)));
        vm.prank(deployer);
        pass.refreshPasses(5, 4);
    }
}
