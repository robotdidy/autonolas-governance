const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("USDT Incompatibility PoC", function () {
    let relayerTimelock;
    let mockUSDT;
    let mockWormhole;
    let mockTokenBridge;
    let owner;
    let timelock;
    let wormholeRelayer;
    let refundChainId = 1;

    before(async function () {
        [owner, timelock, wormholeRelayer] = await ethers.getSigners();

        const MockUSDT = await ethers.getContractFactory("MockUSDT");
        mockUSDT = await MockUSDT.deploy();
        await mockUSDT.deployed();

        const MockWormhole = await ethers.getContractFactory("MockWormhole");
        mockWormhole = await MockWormhole.deploy();
        await mockWormhole.deployed();
        // Use MockWormhole for both Core and TokenBridge for simplicity (if interfaces overlap or I don't care about others)
        // But transferTokens is in TokenBridge. messageFee is in Core.
        // MockWormhole implements both.
        mockTokenBridge = mockWormhole;

        const WormholeRelayerTimelock = await ethers.getContractFactory("WormholeRelayerTimelock");
        relayerTimelock = await WormholeRelayerTimelock.deploy(
            timelock.address,
            mockWormhole.address, // core
            wormholeRelayer.address, // relayer (unused in transferTokens)
            mockTokenBridge.address, // token bridge
            refundChainId
        );
        await relayerTimelock.deployed();
    });

    it("MEDIUM: Should revert when approving USDT (missing return value)", async function () {
        const amount = 1000;
        const targetChain = 2;
        const recipient = ethers.utils.hexZeroPad("0x1234", 32);
        const refundAddress = owner.address;

        // Timelock must call it.
        // Connect as timelock.

        // Expect revert due to decoding error (void != bool)
        // Hardhat might give specific error or just "Transaction reverted: function returned an unexpected amount of data"
        await expect(
            relayerTimelock.connect(timelock).transferTokens(
                mockUSDT.address,
                amount,
                targetChain,
                recipient,
                refundAddress
            )
        ).to.be.reverted;

        console.log("MEDIUM: Confirmed revert on USDT approval!");
    });
});
