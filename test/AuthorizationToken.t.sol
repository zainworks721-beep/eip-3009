
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AuthorizationToken} from "../src/AuthorizationToken.sol";

contract AuthorizationTokenTest is Test {
    AuthorizationToken token;

    uint256 constant ALICE_PRIVATE_KEY = 0xA11CE;

    address alice;
    address bob;
    address recipient;

    uint256 constant TRANSFER_AMOUNT = 100 ether;

    function setUp() public {
        vm.warp(1000);

        alice = vm.addr(ALICE_PRIVATE_KEY);
        bob = makeAddr("Bob");
        recipient = makeAddr("Recipient");

        token = new AuthorizationToken();

        // Alice ko initial tokens do.
        token.transfer(alice, 1000 ether);

        // Bob ke wallet mein test ETH.
        vm.deal(bob, 1 ether);
    }

    function _signAuthorization(
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 structHash = keccak256(
            abi.encode(
                token.TRANSFER_WITH_AUTHORIZATION_TYPEHASH(),
                alice,
                to,
                value,
                validAfter,
                validBefore,
                nonce
            )
        );

        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                token.DOMAIN_SEPARATOR(),
                structHash
            )
        );

        return vm.sign(ALICE_PRIVATE_KEY, digest);
    }

    function _submitAuthorization(
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) internal {
        (uint8 v, bytes32 r, bytes32 s) = _signAuthorization(
            recipient,
            value,
            validAfter,
            validBefore,
            nonce
        );

        vm.prank(bob);

        token.transferWithAuthorization(
            alice,
            recipient,
            value,
            validAfter,
            validBefore,
            nonce,
            v,
            r,
            s
        );
    }

    // Test 1: Valid authorization through Bob.
    function test_RelayerSubmitsValidAuthorization() public {
        bytes32 nonce = keccak256("alice-nonce-1");

        _submitAuthorization(
            TRANSFER_AMOUNT,
            999,
            2000,
            nonce
        );

        assertEq(token.balanceOf(recipient), TRANSFER_AMOUNT);
        assertEq(token.balanceOf(alice), 900 ether);
        assertTrue(token.authorizationState(alice, nonce));
    }

    // Test 2: Same authorization cannot be used twice.
    function test_AuthorizationCanOnlyBeUsedOnce() public {
        bytes32 nonce = keccak256("alice-nonce-2");

        _submitAuthorization(
            TRANSFER_AMOUNT,
            999,
            2000,
            nonce
        );

        // Signature pehle generate karo.
        (uint8 v, bytes32 r, bytes32 s) = _signAuthorization(
            recipient,
            TRANSFER_AMOUNT,
            999,
            2000,
            nonce
        );

        vm.startPrank(bob);

        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "Authorization already used"
            )
        );

        token.transferWithAuthorization(
            alice,
            recipient,
            TRANSFER_AMOUNT,
            999,
            2000,
            nonce,
            v,
            r,
            s
        );

        vm.stopPrank();
    }

    // Test 3: Expired authorization must fail.
    function test_ExpiredAuthorizationReverts() public {
        bytes32 nonce = keccak256("alice-nonce-3");

        (uint8 v, bytes32 r, bytes32 s) = _signAuthorization(
            recipient,
            TRANSFER_AMOUNT,
            500,
            999,
            nonce
        );

        vm.startPrank(bob);

        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "Authorization expired"
            )
        );

        token.transferWithAuthorization(
            alice,
            recipient,
            TRANSFER_AMOUNT,
            500,
            999,
            nonce,
            v,
            r,
            s
        );

        vm.stopPrank();
    }

    // Test 4: Authorization cannot be used too early.
    function test_NotYetValidAuthorizationReverts() public {
        bytes32 nonce = keccak256("alice-nonce-4");

        (uint8 v, bytes32 r, bytes32 s) = _signAuthorization(
            recipient,
            TRANSFER_AMOUNT,
            1001,
            2000,
            nonce
        );

        vm.startPrank(bob);

        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "Authorization not yet valid"
            )
        );

        token.transferWithAuthorization(
            alice,
            recipient,
            TRANSFER_AMOUNT,
            1001,
            2000,
            nonce,
            v,
            r,
            s
        );

        vm.stopPrank();
    }

    // Test 5: Different nonces can be used.
    function test_DifferentNoncesCanBeUsed() public {
        bytes32 nonce1 = keccak256("alice-nonce-5");
        bytes32 nonce2 = keccak256("alice-nonce-6");

        _submitAuthorization(
            50 ether,
            999,
            2000,
            nonce1
        );

        _submitAuthorization(
            50 ether,
            999,
            2000,
            nonce2
        );

        assertEq(token.balanceOf(recipient), 100 ether);

        assertTrue(token.authorizationState(alice, nonce1));
        assertTrue(token.authorizationState(alice, nonce2));
    }
}
