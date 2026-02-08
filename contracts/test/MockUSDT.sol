pragma solidity ^0.8.0;

contract MockUSDT {
    mapping(address => mapping(address => uint256)) public allowance;

    // Non-standard approve (no return value)
    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }
}
