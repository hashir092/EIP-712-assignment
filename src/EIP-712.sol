// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract EIP712 {

    bytes32 public DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );

    bytes32 public constant MESSAGE_TYPEHASH = keccak256(
        "Transfer(address to,uint256 amount)"
    );

    function verify(
        address to,
        uint256 amount,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) public view returns (address) {

        bytes32 domainSeparator = keccak256(
            abi.encode(
                DOMAIN_TYPEHASH,
                keccak256(bytes("MyWallet")),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );

        bytes32 structHash = keccak256(
            abi.encode(
                MESSAGE_TYPEHASH,
                to,
                amount
            )
        );

        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                domainSeparator,
                structHash
            )
        );

        return ecrecover(digest, v, r, s);
    }
}

// EIP-712 – Typed Structured Data Signing
// EIP-712 Ethereum mein structured data ko securely sign aur verify karne ka standard hai.

// EIP-191 mein simple message sign hota hai, jabke EIP-712 mein structured data (jaise name, amount, receiver) sign hota hai.