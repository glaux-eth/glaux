// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IERC1820Implementer} from "@openzeppelin/contracts/interfaces/IERC1820Implementer.sol";
import {IERC1820Registry} from "@openzeppelin/contracts/interfaces/IERC1820Registry.sol";
import {IERC777Recipient} from "@openzeppelin/contracts/interfaces/IERC777Recipient.sol";
import {BBirth, BirthKit} from "./BirthKit.sol";

/// @dev ERC-1820 manager and implementer rules for the named ERC-777 recipient interface.
contract Erc1820RegistryMock {
    bytes32 private constant RECIPIENT_INTERFACE_HASH = keccak256("ERC777TokensRecipient");
    bytes32 private constant ACCEPT_MAGIC = keccak256("ERC1820_ACCEPT_MAGIC");

    mapping(address account => address manager) private _managers;
    mapping(address account => address implementer) private _recipients;

    function getInterfaceImplementer(address account, bytes32 interfaceHash) external view returns (address) {
        if (interfaceHash != RECIPIENT_INTERFACE_HASH) return address(0);
        return _recipients[account == address(0) ? msg.sender : account];
    }

    function setInterfaceImplementer(address account, bytes32 interfaceHash, address implementer) external {
        if (account == address(0)) account = msg.sender;
        require(msg.sender == _managerOf(account), "not the manager");
        require(interfaceHash == RECIPIENT_INTERFACE_HASH, "unsupported interface");
        if (implementer != address(0) && implementer != msg.sender) {
            bytes32 acceptance =
                IERC1820Implementer(implementer).canImplementInterfaceForAddress(interfaceHash, account);
            require(acceptance == ACCEPT_MAGIC, "implementer did not accept");
        }
        _recipients[account] = implementer;
        emit IERC1820Registry.InterfaceImplementerSet(account, interfaceHash, implementer);
    }

    function setManager(address account, address manager) external {
        require(msg.sender == _managerOf(account), "not the manager");
        _managers[account] = manager == account ? address(0) : manager;
        emit IERC1820Registry.ManagerChanged(account, manager);
    }

    function _managerOf(address account) private view returns (address) {
        address manager = _managers[account];
        return manager == address(0) ? account : manager;
    }
}

/// @dev Models ERC-777 `send` with registry-based recipient acknowledgement.
contract Erc777RegistryTokenMock {
    error NoErc777Recipient();
    error ZeroRecipient();

    event Sent(
        address indexed operator,
        address indexed from,
        address indexed to,
        uint256 amount,
        bytes data,
        bytes operatorData
    );

    bytes32 private constant RECIPIENT_INTERFACE_HASH = keccak256("ERC777TokensRecipient");
    IERC1820Registry private immutable _registry;

    mapping(address holder => uint256 balance) public balanceOf;

    constructor(IERC1820Registry registry, uint256 supply) {
        _registry = registry;
        balanceOf[msg.sender] = supply;
    }

    function send(address to, uint256 amount, bytes calldata data) external {
        if (to == address(0)) revert ZeroRecipient();
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;

        address implementer = _registry.getInterfaceImplementer(to, RECIPIENT_INTERFACE_HASH);
        if (implementer != address(0)) {
            IERC777Recipient(implementer).tokensReceived(msg.sender, msg.sender, to, amount, data, "");
        } else if (to.code.length > 0) {
            revert NoErc777Recipient();
        }

        emit Sent(msg.sender, msg.sender, to, amount, data, "");
    }
}

contract Erc777Erc1820RegistryTest is BirthKit {
    bytes32 private constant RECIPIENT_INTERFACE_HASH = keccak256("ERC777TokensRecipient");
    uint256 private constant AMOUNT = 7;
    bytes private constant DATA = hex"beef";

    IERC1820Registry private registry;
    Erc777RegistryTokenMock private token;

    function setUp() public override {
        super.setUp();
        deployCodeTo("Erc777Erc1820Registry.t.sol:Erc1820RegistryMock", ERC1820_REGISTRY);
        registry = IERC1820Registry(ERC1820_REGISTRY);
        token = new Erc777RegistryTokenMock(registry, AMOUNT);
    }

    function test_erc777Send_revertsWithoutErc1820Registration() public {
        address account = bornAccount(_birth());
        assertGt(account.code.length, 0);
        assertEq(registry.getInterfaceImplementer(account, RECIPIENT_INTERFACE_HASH), address(0));

        vm.expectRevert(Erc777RegistryTokenMock.NoErc777Recipient.selector);
        token.send(account, AMOUNT, DATA);

        assertEq(token.balanceOf(address(this)), AMOUNT);
        assertEq(token.balanceOf(account), 0);
    }

    function test_erc777Send_succeedsWhenCloneRegistersItself() public {
        address account = bornAccount(_birth());
        // Under EIP-1820, an account is its own default manager and implementer == msg.sender skips
        // canImplementInterfaceForAddress, which GlauxAccount does not implement.
        vm.prank(account);
        registry.setInterfaceImplementer(account, RECIPIENT_INTERFACE_HASH, account);

        assertEq(registry.getInterfaceImplementer(account, RECIPIENT_INTERFACE_HASH), account);
        uint256 nativeBalance = account.balance;
        bytes memory hookData =
            abi.encodeCall(IERC777Recipient.tokensReceived, (address(this), address(this), account, AMOUNT, DATA, ""));
        vm.expectCall(account, hookData, 1);
        startDiff();
        token.send(account, AMOUNT, DATA);
        assertNoWrites(stopDiff(), account);

        assertEq(account.balance, nativeBalance);
        assertEq(token.balanceOf(address(this)), 0);
        assertEq(token.balanceOf(account), AMOUNT);
    }

    function test_erc1820ExternalManager_cannotRegisterCloneAsImplementer() public {
        address account = bornAccount(_birth());
        vm.prank(account);
        registry.setManager(account, address(this));

        vm.expectRevert(errNoModule());
        registry.setInterfaceImplementer(account, RECIPIENT_INTERFACE_HASH, account);
        assertEq(registry.getInterfaceImplementer(account, RECIPIENT_INTERFACE_HASH), address(0));
    }

    function test_erc777Send_succeedsToCounterfactualEmptyAddress() public {
        address account = _birth().acct;
        assertEq(account.code.length, 0);
        assertEq(registry.getInterfaceImplementer(account, RECIPIENT_INTERFACE_HASH), address(0));

        vm.expectCall(account, "", 0);
        token.send(account, AMOUNT, DATA);

        assertEq(token.balanceOf(address(this)), 0);
        assertEq(token.balanceOf(account), AMOUNT);
        assertEq(account.code.length, 0);
    }

    function _birth() private pure returns (BBirth memory) {
        uint8[4] memory kinds = [uint8(3), 3, 3, 0];
        return makeBirth(3, kinds, 1);
    }
}
