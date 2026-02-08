pragma solidity ^0.8.0;

contract MockWormhole {
    function messageFee() external pure returns (uint256) {
        return 0;
    }

    function transferTokens(
        address token,
        uint256 amount,
        uint16 targetChain,
        bytes32 recipient,
        uint256 arbiterFee,
        uint32 nonce
    ) external payable returns (uint64 sequence) {
        return 0;
    }
}
