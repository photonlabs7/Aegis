# AGENTS.md — Verification & Development Guide for Aegis

This file provides exact, deterministic commands to build, test, and verify **Aegis** (Quantum-Safe Modular Smart Account on Stellar Protocol 30 / CAP-0087).

## Environment Requirements
- Rust toolchain (`rustc >= 1.85`, `wasm32v1-none` target)
- Stellar CLI `>= 30.0.1` (tested with `stellar 30.1.0`)
- Node.js `>= 20` and `pnpm`
- **Environment variables required:** None (no secrets or `.env` files needed; Testnet verification auto-generates and Friendbot-funds an ephemeral sponsor `G...` account).

## Exact Verification Commands

### 1. Install Workspace Dependencies
```bash
pnpm install
```

### 2. Run Rust Contract Unit & Adversarial Security Tests
Exercises real NIST FIPS 204 ML-DSA-44, ML-DSA-65, ML-DSA-87, Ed25519, and secp256r1 cryptography against the Soroban Protocol 30 host (zero mocks):
```bash
cargo test
```
Expected: 12 passed, 0 failed (`aegis-ml-dsa-verifier`: 5, `aegis-pq-account`: 6, `aegis-pq-factory`: 1).

### 3. Build Optimized Protocol 30 WASM Artifacts
```bash
stellar contract build
```
Produces:
- `target/wasm32v1-none/release/aegis_ml_dsa_verifier.wasm` (~4.4 KB)
- `target/wasm32v1-none/release/aegis_pq_account.wasm` (~29.8 KB)
- `target/wasm32v1-none/release/aegis_pq_factory.wasm` (~5.3 KB)

### 4. Test & Build TypeScript SDK (`@aegis/sdk`)
```bash
pnpm --filter @aegis/sdk test
pnpm --filter @aegis/sdk build
```
Expected: 4 passed, 0 failed.

### 5. Build Web Application (`@aegis/web`)
```bash
pnpm --filter @aegis/web build
```

### 6. Run Live Stellar Protocol 30 Testnet End-to-End Verification
Submits real transactions to `https://soroban-testnet.stellar.org` against the deployed contracts in `deployments/testnet.json`, testing:
1. Cross-language `@noble/post-quantum` ML-DSA-44/65/87 verification on `ml-dsa-verifier` (+ 1-bit tamper rejection)
2. Deterministic `pq-factory` deployment & address prediction
3. SAC XLM funding & balance check
4. Hybrid mode (rejects ML-DSA-only; approves ML-DSA-65 + Ed25519)
5. Irreversible Q-Day Lock activation (+ rejects classical Ed25519 thereafter)
6. Bounded ML-DSA-44 session transfer (30 XLM passes; 75 XLM over 50 XLM cap rejected)
7. Atomic key rotation from ML-DSA-65 to ML-DSA-87 + live ML-DSA-87 transfer
8. Timelocked 2-of-2 ML-DSA guardian recovery (early execution rejected; succeeds after timelock; recovered owner executes transfer)

```bash
pnpm run verify:testnet
```

### 7. Start Interactive Web Demo
```bash
pnpm dev
```
Serves the interactive Aegis Vault dashboard at `http://localhost:5173`.

## Deployed Testnet Contracts (`deployments/testnet.json`)
- `mlDsaVerifier`: `CARFUFDMCU22AHOERPMTRCFMYK7WJ4CJRVKPCKLWWEZGNM27IAZYYDU2`
- `pqFactory`: `CCM3XFBOK6LHSCKVG656XKJBPRBIPOTTN52V7I6K7DZ3NDYILOPLKDXA`
- `pqAccountWasmHash`: `e7dd9cc11206a15b4fd9d92c1e784a9025faa59746b5f222b2d688d46b2b7245`
- `demoAccount`: `CCVRL6DEYCJKKE464VKPQY3BNLEO3UB6VC3D7UZYU6VSXEHXAR6IOYEW`
