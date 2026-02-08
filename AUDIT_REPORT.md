# Security Audit Report

**Protocol:** Autonolas Governance
**Date:** 2024-05-24
**Scope:** `contracts/GovernorOLAS.sol`, `contracts/bridges/*.sol`, `contracts/multisigs/**/*.sol`

## Executive Summary

Found **5** exploitable vulnerabilities:
- **1 CRITICAL** - Total value at risk: **Unlimited** (All funds held by Community Multisig)
- **1 HIGH** - Potential bypass of Timelock restrictions
- **1 MEDIUM** - DoS for USDT bridging
- **2 LOW** - Configuration errors and minor DoS

**Most Critical Issue:** `GuardCM` allows the Community Multisig (CM) to execute arbitrary calls to any contract except the Timelock and itself, allowing immediate theft of all funds held by the CM Safe.

**Recommendation:** Update `GuardCM.checkTransaction` to revert if the target is not the Timelock.

---

## Critical Findings

### Finding #1: GuardCM Allows Arbitrary External Calls (Funds Drain)

**Type:** Access Control / Logic Flaw
**Severity:** CRITICAL
**Location:** `contracts/multisigs/GuardCM.sol:checkTransaction`

**Vulnerable Code:**
```solidity
    function checkTransaction(address to, ...) external {
        if (paused == 1) {
            if (operation == Enum.Operation.DelegateCall) { revert NoDelegateCall(); }

            if (to == owner) {
                // ... checks for Timelock interactions ...
            } else if (to == multisig) {
                revert NoSelfCall();
            }
            // MISSING: else { revert NotAuthorized(); }
        }
    }
```

**Root Cause:**
The `checkTransaction` function enforces checks only if `to == owner` (Timelock) or `to == multisig`. For any other target address (e.g., USDC, OLAS, Uniswap), the function returns successfully, allowing the Gnosis Safe to execute the transaction.

**Attack Scenario:**
1.  The Community Multisig (CM) holds funds (e.g., 1M USDC).
2.  The CM signers (who are supposed to be restricted by this Guard) sign a transaction to `USDC.transfer(attacker, 1M)`.
3.  The Safe calls `GuardCM.checkTransaction`.
4.  `to` is USDC address (not owner, not multisig).
5.  `checkTransaction` completes without reverting.
6.  The Safe executes the transfer.
7.  Funds are stolen/drained, violating the "reversibility" requirement of the protocol.

**Proof of Concept:**
See `test/PoC_GuardCM_Vulnerabilities.js` -> `CRITICAL: Allows arbitrary external calls`.

**Impact:**
- Value at risk: 100% of assets held by the Community Multisig.
- Affected: Protocol treasury / CM funds.

**Fix:**
```solidity
    function checkTransaction(address to, ...) external {
        if (paused == 1) {
            if (operation == Enum.Operation.DelegateCall) { revert NoDelegateCall(); }

            if (to == owner) {
                 // ... existing checks ...
            } else {
                // Block all other calls
                revert NotAuthorized(to, bytes4(data), 0);
            }
        }
    }
```

---

## High Findings

### Finding #2: GuardCM Bypasses Timelock Restrictions

**Type:** Insufficient Access Control
**Severity:** HIGH
**Location:** `contracts/multisigs/GuardCM.sol:checkTransaction`

**Vulnerable Code:**
```solidity
            if (to == owner) {
                // ...
                bytes4 functionSig = bytes4(data);
                if (functionSig == SCHEDULE || functionSig == SCHEDULE_BATCH) {
                    // ... verify schedule ...
                }
                // MISSING: else { revert NotAuthorized(); }
            }
```

**Root Cause:**
The Guard only validates the payload if the function selector is `schedule` or `scheduleBatch`. If the CM calls any other function on the Timelock (e.g., `execute`, `cancel`, `grantRole`), the Guard allows it.

**Attack Scenario:**
1.  CM calls `Timelock.execute(target, value, payload, preimage, salt)`.
2.  Guard checks selector. It is NOT `schedule`.
3.  Guard returns success.
4.  CM executes the proposal (bypassing any intended restriction that CM should only *schedule*).
5.  If CM has other roles (e.g. Proposer), it can `cancel` proposals made by others (if it can impersonate proposer? No, `cancel` checks proposer).
6.  This defeats the purpose of the Guard acting as a strict filter for CM actions on the Timelock.

**Proof of Concept:**
See `test/PoC_GuardCM_Vulnerabilities.js` -> `HIGH: Allows bypassing restrictions`.

**Fix:**
```solidity
            if (to == owner) {
                // ...
                if (functionSig == SCHEDULE || functionSig == SCHEDULE_BATCH) {
                    _verifySchedule(data, functionSig);
                } else {
                    revert NotAuthorized(to, functionSig, 0);
                }
            }
```

---

## Medium Findings

### Finding #3: WormholeRelayerTimelock Incompatible with USDT

**Type:** Standard Compliance (ERC20)
**Severity:** MEDIUM
**Location:** `contracts/bridges/WormholeRelayerTimelock.sol:transferTokens`

**Vulnerable Code:**
```solidity
IERC20(token).approve(wormholeTokenBridge, amount);
```

**Root Cause:**
USDT (and other older ERC20s) do not return a boolean value on `approve`. The `IERC20` interface expects a `bool` return. Solidity 0.8.x reverts when the return data size does not match the interface.

**Attack Scenario:**
1.  Timelock attempts to bridge USDT using `transferTokens`.
2.  `IERC20(USDT).approve` is called.
3.  USDT returns nothing (void).
4.  Transaction reverts due to decoding error.
5.  USDT cannot be bridged.

**Proof of Concept:**
See `test/PoC_USDT_Incompatibility.js`.

**Fix:**
Use `SafeERC20` from OpenZeppelin or use a low-level call to ignore return data size.
```solidity
SafeERC20.safeApprove(IERC20(token), wormholeTokenBridge, amount);
```

---

## Low Findings

### Finding #4: ChainId Overflow in GuardCM

**Type:** Integer Overflow / Configuration Error
**Location:** `contracts/multisigs/GuardCM.sol:setTargetSelectorChainIds`

**Description:**
The `chainId` is shifted `chainIds[i] << 192` into a `uint256`. Since `chainId` is effectively cast to `uint64` (the upper bits are lost if > 64 bits), providing a chainId > `type(uint64).max` results in silent truncation. E.g., `2^64 + 1` becomes `1`. This allows setting incorrect configurations.

### Finding #5: Fee-on-Transfer DoS

**Type:** Logic Flaw
**Location:** `contracts/bridges/WormholeRelayerTimelock.sol:transferTokens`

**Description:**
The contract expects to approve and transfer `amount`. If the token has a fee-on-transfer, the contract might not have enough balance (if `amount` was sent to it, but received `amount - fee`), causing a revert.

---

## Methodology

**Phase 1: Pattern Detection**
- Scanned for Reentrancy, Access Control, Arithmetic issues.
- Identified ChainId overflow and FoT issues.

**Phase 2: Adversarial Exploration**
- Analyzed `GuardCM` logic vs "Community Multisig" requirements.
- Identified critical bypass allowing arbitrary calls.
- Verified Bridge message decoding (proven correct).

**Phase 3: Validation**
- Created `test/PoC_GuardCM_Vulnerabilities.js` verifying Critical/High bugs.
- Created `test/PoC_USDT_Incompatibility.js` verifying Medium bug.
