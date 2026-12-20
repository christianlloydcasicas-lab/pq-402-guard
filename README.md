# PQ-402 Guard — Post-Quantum Policy-Guarded x402 Vault on Stellar Soroban

**PQ-402 Guard** is a hybrid cryptographic smart wallet (`CustomAccountInterface`) on Stellar Soroban that protects autonomous AI agents executing **HTTP 402 (`x402`)** micropayments.

It separates high-frequency operational execution from quantum-resistant root governance:
* **Operational Tier (`AgentEd25519`)**: An autonomous AI agent signs `x402` USDC transfers using fast, 64-byte **Ed25519** signatures strictly bounded by on-chain **per-call limits**, **rolling 24-hour daily spend caps**, **asset allowlists**, and a **circuit-breaker pause flag** enforced inside `__check_auth`.
* **Root Governance Tier (`OwnerMlDsa44`)**: The human or institutional vault owner governs policy parameters, rotates agent keys, and triggers emergency pauses using **NIST FIPS 204 ML-DSA-44** (2,420-byte post-quantum signatures, 1,312-byte public keys) verified natively via Soroban Protocol 25's `env.crypto().ml_dsa_44_verify` host function with domain separation (`PQ402_GUARD_V1`).

---

## Architecture

```text
+-------------------+      1. GET /api/premium-insight       +----------------------+

|                   | -------------------------------------> |                      |
|  Autonomous AI    |      2. HTTP 402 Payment Required      |   x402 Resource API  |
|  Agent (Ed25519)  | <------------------------------------- |   (Express Server)   |
|                   |                                        |                      |
+---------+---------+                                        +----------+-----------+
          |                                                             ^

          | 3. Sign USDC transfer (AgentEd25519)                        | 6. Retry + X-PAYMENT
          v                                                             |    (200 OK Unlocked)
+-----------------------------------------------------------------------+-----------+

|                    Pq402Guard Contract (Stellar Soroban Testnet)                  |
|                    CBH6SG4KXLE6AM2A5KOBAHSORUKWXMZKDLTBKSFSNCMRC4YVPB34LSKA       |
|                                                                                   |
|  __check_auth():                                                                  |
|   ├── AccountSignature::AgentEd25519(64B)  --> Checks paused, token, per-call,    |
|   │                                            and rolling 24h daily_limit        |
|   └── AccountSignature::OwnerMlDsa44(2420B) -> Native ML-DSA-44 verify            |
|                                                (context: b"PQ402_GUARD_V1")       |
+-----------------------------------------------------------------------------------+
          ^
          | 4. Rotate keys / update limits / pause (OwnerMlDsa44)
+---------+---------+

|  Vault Owner      |
|  (ML-DSA-44 Key)  |
+-------------------+
```

---

## Verified Stellar Testnet Artifacts

* **Network**: Stellar Testnet (`Test SDF Network ; September 2015`)
* **Pq402Guard Vault Contract**: `CBH6SG4KXLE6AM2A5KOBAHSORUKWKI6SQEAQNWH6GVH3KYA4BR23WYSQOF` -> `CBH6SG4KXLE6AM2A5KOBAHSORUKWXMZKDLTBKSFSNCMRC4YVPB34LSKA`
* **Testnet USDC Token Contract**: `CCYKXVUD4TUJUNZGZFFDVLSUKWKI6SQEAQNWH6GVH3KYA4BR23WYSQOF`
* **Merchant Recipient Address**: `GANKA2XRQCX6X6GLHGVFYEAFP3WKF4NHGYB5Q5PW7XHVBZ5HOEMR2U42`
* **Verified Agent x402 Payment Tx (`AgentEd25519`)**: `c788df958e71342107b92723c42f03279158fcd587de55838f555b71616094f0`
* **Verified Post-Quantum Policy Update Tx (`OwnerMlDsa44`)**: `ea1c05d5631656127b78028615664a1bc9d7d68522441a2f3da137208fdbec0e`

---

## Quickstart

### 1. Build & Test the Soroban Smart Contract
```bash
cd contracts/pq-402-guard
cargo test
stellar contract build
```

### 2. Run the End-to-End x402 + ML-DSA-44 Demo
```bash
cd app
npm install
npm run demo
# Or launch the interactive dashboard at http://localhost:4020:
npx tsx src/server.ts
```

---

## Security Properties Enforced in `__check_auth`
1. **Per-Call Spend Cap**: Rejects single transfers above `policy.per_call_limit` (`PerCallLimitExceeded`).
2. **Rolling 24-Hour Budget**: Tracks cumulative spend across batches within an `86,400`-second window and rejects excess spend (`DailyLimitExceeded`).
3. **Strict Asset & Operation Scoping**: Allows agents to invoke only `transfer` on `policy.allowed_token` (`WrongTokenAsset` / `UnsupportedOperation`).
4. **Post-Quantum Root Authority**: Only a valid 2,420-byte **ML-DSA-44** signature bound to `PQ402_GUARD_V1` can mutate `Policy`, rotate the agent's Ed25519 key, or pause/unpause the vault.
