import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {
  AegisClient,
  AuthMode,
  Keypair,
  SecurityLevel,
  SignerRole,
  SignerScheme,
  TESTNET_EXPLORER_CONTRACT,
  bytesToHex,
  createTestnetSponsor,
  fundWithFriendbot,
  generateAegisKeypair,
  keypairToSignerConfig,
  signWithKeypair,
} from "../packages/sdk/src/index.js";

const ROOT = path.resolve(import.meta.dirname, "..");
const MANIFEST_PATH = path.join(ROOT, "deployments", "testnet.json");

const XLM = 10_000_000n;

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) {
    throw new Error(`ASSERTION FAILED: ${msg}`);
  }
}

async function expectRejection(label: string, fn: () => Promise<unknown>): Promise<void> {
  try {
    await fn();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.log(`   [PASS - Rejected as expected] ${label}: ${msg.slice(0, 140)}`);
    return;
  }
  throw new Error(`Expected rejection for "${label}", but call succeeded!`);
}

async function main() {
  console.log("========================================================================");
  console.log("  AEGIS — Live Stellar Protocol 30 (Bell) Testnet End-to-End Proof");
  console.log("========================================================================\n");

  if (!fs.existsSync(MANIFEST_PATH)) {
    throw new Error("deployments/testnet.json not found. Run `pnpm run deploy:testnet` first.");
  }
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf8"));
  const { mlDsaVerifier, pqFactory } = manifest.contracts as {
    mlDsaVerifier: string;
    pqFactory: string;
  };

  const client = new AegisClient();
  const recordedTxs: Record<string, { hash: string; ledger: number; explorerUrl: string }> = {};

  console.log("1. Creating & funding ephemeral Testnet sponsor and recipient accounts...");
  const sponsor = await createTestnetSponsor();
  const recipient = Keypair.random();
  await fundWithFriendbot(recipient.publicKey());
  console.log(`   Sponsor G-account:   ${sponsor.publicKey()}`);
  console.log(`   Recipient G-account: ${recipient.publicKey()}\n`);

  // ---------------------------------------------------------------------------
  // Test 1: Cross-language FIPS 204 verification via live CAP-0087 ml-dsa-verifier
  // ---------------------------------------------------------------------------
  console.log("2. Verifying JS (@noble/post-quantum) ML-DSA-44/65/87 signatures on Protocol 30 Testnet...");
  const testMsg = new TextEncoder().encode("Aegis Protocol 30 Bell CAP-0087 live check");
  const testCtx = new TextEncoder().encode("aegis:v1:cross-lang-verify");

  for (const [scheme, level, name] of [
    [SignerScheme.MlDsa44, SecurityLevel.MlDsa44, "ML-DSA-44 (Level 2)"],
    [SignerScheme.MlDsa65, SecurityLevel.MlDsa65, "ML-DSA-65 (Level 3)"],
    [SignerScheme.MlDsa87, SecurityLevel.MlDsa87, "ML-DSA-87 (Level 5)"],
  ] as const) {
    const kp = generateAegisKeypair(scheme, { label: name });
    const { witness, telemetry } = signWithKeypair(kp, testMsg, testCtx);
    const verified = await client.verifyOnChain({
      verifierId: mlDsaVerifier,
      level,
      publicKey: witness.publicKey,
      message: testMsg,
      signature: witness.signature,
      context: testCtx,
    });
    assert(verified === true, `${name} failed on-chain verification`);
    console.log(
      `   [PASS] ${name}: pk=${telemetry.publicKeyBytes}B sig=${telemetry.signatureBytes}B sign=${telemetry.signDurationMs}ms -> verified on Testnet host!`
    );

    if (scheme === SignerScheme.MlDsa65) {
      const tampered = new Uint8Array(witness.signature);
      tampered[0] ^= 0x01;
      await expectRejection("1-bit tampered ML-DSA-65 signature on-chain", () =>
        client.verifyOnChain({
          verifierId: mlDsaVerifier,
          level,
          publicKey: witness.publicKey,
          message: testMsg,
          signature: tampered,
          context: testCtx,
        })
      );
    }
  }
  console.log("");

  // ---------------------------------------------------------------------------
  // Test 2: Deterministic factory deployment (Hybrid + Session + PQ Guardians)
  // ---------------------------------------------------------------------------
  console.log("3. Deploying Aegis Smart Account deterministically via pq-factory...");
  const ownerPq65 = generateAegisKeypair(SignerScheme.MlDsa65, {
    label: "owner-mldsa-65",
    role: SignerRole.Owner,
    weight: 2,
  });
  const ownerEd = generateAegisKeypair(SignerScheme.Ed25519, {
    label: "owner-ed25519-hybrid",
    role: SignerRole.Owner,
    weight: 1,
  });
  const sessionPq44 = generateAegisKeypair(SignerScheme.MlDsa44, {
    label: "session-mldsa-44",
    role: SignerRole.Session,
    weight: 1,
  });
  const guardian1 = generateAegisKeypair(SignerScheme.MlDsa65, {
    label: "guardian-mldsa-65",
    role: SignerRole.Guardian,
    weight: 1,
  });
  const guardian2 = generateAegisKeypair(SignerScheme.MlDsa87, {
    label: "guardian-mldsa-87",
    role: SignerRole.Guardian,
    weight: 1,
  });

  const salt = new Uint8Array(crypto.randomBytes(32));
  const predictedAddress = await client.predictAccountAddress(pqFactory, salt);

  const initialPolicy = {
    adminThreshold: 2,
    transferThreshold: 1,
    authMode: AuthMode.HybridRequired,
    qDayLocked: false,
    sessionTxLimit: 50n * XLM,
    sessionDailyLimit: 100n * XLM,
    allowedTokens: [],
    guardianThreshold: 2,
    recoveryDelaySecs: 10n, // short timelock for live E2E verification
  };

  const { accountAddress, tx: deployTx } = await client.deployAccount({
    factoryId: pqFactory,
    sponsor,
    salt,
    initialSigners: [
      keypairToSignerConfig(ownerPq65),
      keypairToSignerConfig(ownerEd),
      keypairToSignerConfig(sessionPq44),
      keypairToSignerConfig(guardian1),
      keypairToSignerConfig(guardian2),
    ],
    policy: initialPolicy,
  });

  assert(
    accountAddress === predictedAddress,
    `Predicted ${predictedAddress} != deployed ${accountAddress}`
  );
  recordedTxs.deployAccount = {
    hash: deployTx.hash,
    ledger: deployTx.ledger,
    explorerUrl: deployTx.explorerUrl,
  };
  console.log(`   [PASS] Deployed C-Account: ${accountAddress}`);
  console.log(`          Predicted match:    ${predictedAddress}`);
  console.log(`          Deploy Tx:          ${deployTx.explorerUrl}\n`);

  // ---------------------------------------------------------------------------
  // Test 3: Fund C-Account with 500 XLM
  // ---------------------------------------------------------------------------
  console.log("4. Funding Aegis smart account with 500 XLM via native SAC...");
  const fundTx = await client.fundAccountXlm({
    sponsor,
    accountAddress,
    amountStroops: 500n * XLM,
  });
  recordedTxs.fundAccount = {
    hash: fundTx.hash,
    ledger: fundTx.ledger,
    explorerUrl: fundTx.explorerUrl,
  };
  const balAfterFund = await client.getXlmBalance(accountAddress);
  assert(balAfterFund === 500n * XLM, `Expected 500 XLM, got ${balAfterFund}`);
  console.log(`   [PASS] Smart Account Balance: ${Number(balAfterFund) / 1e7} XLM (${fundTx.hash})\n`);

  // ---------------------------------------------------------------------------
  // Test 4: Hybrid Mode (ML-DSA-65 + Ed25519) — reject single-curve, pass Hybrid
  // ---------------------------------------------------------------------------
  console.log("5. Testing Hybrid Mode (requires BOTH ML-DSA-65 AND Ed25519)...");
  await expectRejection("ML-DSA-65 alone in HybridRequired mode", () =>
    client.transferToken({
      sponsor,
      accountAddress,
      to: recipient.publicKey(),
      amountStroops: 10n * XLM,
      signers: [ownerPq65],
    })
  );

  const hybridTx = await client.transferToken({
    sponsor,
    accountAddress,
    to: recipient.publicKey(),
    amountStroops: 25n * XLM,
    signers: [ownerPq65, ownerEd],
  });
  recordedTxs.hybridTransfer = {
    hash: hybridTx.hash,
    ledger: hybridTx.ledger,
    explorerUrl: hybridTx.explorerUrl,
  };
  console.log(`   [PASS] Hybrid (ML-DSA-65 + Ed25519) 25 XLM transfer confirmed!`);
  console.log(`          Tx: ${hybridTx.explorerUrl}\n`);

  // ---------------------------------------------------------------------------
  // Test 5: Activate Q-Day Lock -> permanently disables classical Ed25519
  // ---------------------------------------------------------------------------
  console.log("6. Activating Q-Day Lock (Hybrid -> PurePQ irreversible lock)...");
  const qdayTx = await client.activateQDayLock({
    sponsor,
    accountAddress,
    signers: [ownerPq65, ownerEd],
  });
  recordedTxs.activateQDayLock = {
    hash: qdayTx.hash,
    ledger: qdayTx.ledger,
    explorerUrl: qdayTx.explorerUrl,
  };
  const summaryAfterLock = await client.getAccountSummary(accountAddress);
  assert(summaryAfterLock.policy.qDayLocked === true, "q_day_locked should be true");
  assert(summaryAfterLock.policy.authMode === AuthMode.PurePQ, "auth_mode should be PurePQ");
  console.log(`   [PASS] Q-Day Lock activated! Tx: ${qdayTx.explorerUrl}`);

  await expectRejection("Classical Ed25519 witness after Q-Day Lock", () =>
    client.transferToken({
      sponsor,
      accountAddress,
      to: recipient.publicKey(),
      amountStroops: 5n * XLM,
      signers: [ownerPq65, ownerEd],
    })
  );
  console.log("");

  // ---------------------------------------------------------------------------
  // Test 6: Session Key (ML-DSA-44) bounded transfer + spending limit enforcement
  // ---------------------------------------------------------------------------
  console.log("7. Testing ML-DSA-44 Session Key with 50 XLM/tx spending limit...");
  const sessionTx = await client.transferToken({
    sponsor,
    accountAddress,
    to: recipient.publicKey(),
    amountStroops: 30n * XLM,
    signers: [sessionPq44],
  });
  recordedTxs.sessionMlDsa44Transfer = {
    hash: sessionTx.hash,
    ledger: sessionTx.ledger,
    explorerUrl: sessionTx.explorerUrl,
  };
  console.log(`   [PASS] ML-DSA-44 session 30 XLM transfer confirmed!`);
  console.log(`          Tx: ${sessionTx.explorerUrl}`);

  await expectRejection("ML-DSA-44 session transfer of 75 XLM (exceeds 50 XLM cap)", () =>
    client.transferToken({
      sponsor,
      accountAddress,
      to: recipient.publicKey(),
      amountStroops: 75n * XLM,
      signers: [sessionPq44],
    })
  );
  console.log("");

  // ---------------------------------------------------------------------------
  // Test 7: Atomic Key Rotation (ML-DSA-65 -> ML-DSA-87) + ML-DSA-87 Transfer
  // ---------------------------------------------------------------------------
  console.log("8. Rotating primary owner from ML-DSA-65 -> ML-DSA-87 (NIST Level 5)...");
  const ownerPq87 = generateAegisKeypair(SignerScheme.MlDsa87, {
    label: "owner-mldsa-87-rotated",
    role: SignerRole.Owner,
    weight: 2,
  });
  const rotateTx = await client.rotateSigner({
    sponsor,
    accountAddress,
    oldKeyId: ownerPq65.keyId,
    newSigner: keypairToSignerConfig(ownerPq87),
    signers: [ownerPq65],
  });
  recordedTxs.rotateToMlDsa87 = {
    hash: rotateTx.hash,
    ledger: rotateTx.ledger,
    explorerUrl: rotateTx.explorerUrl,
  };
  console.log(`   [PASS] Rotated to ML-DSA-87 (keyId: ${bytesToHex(ownerPq87.keyId).slice(0, 16)}...)`);
  console.log(`          Tx: ${rotateTx.explorerUrl}`);

  const pq87Tx = await client.transferToken({
    sponsor,
    accountAddress,
    to: recipient.publicKey(),
    amountStroops: 100n * XLM,
    signers: [ownerPq87],
  });
  recordedTxs.mlDsa87Transfer = {
    hash: pq87Tx.hash,
    ledger: pq87Tx.ledger,
    explorerUrl: pq87Tx.explorerUrl,
  };
  console.log(
    `   [PASS] ML-DSA-87 (4,627B sig / 32B on-chain hash) 100 XLM transfer confirmed!`
  );
  console.log(`          Tx: ${pq87Tx.explorerUrl}\n`);

  // ---------------------------------------------------------------------------
  // Test 8: Timelocked Post-Quantum Guardian Recovery (2-of-2 ML-DSA Guardians)
  // ---------------------------------------------------------------------------
  console.log("9. Testing Timelocked Post-Quantum Guardian Recovery (10s timelock)...");
  const recoveredOwner = generateAegisKeypair(SignerScheme.MlDsa87, {
    label: "recovered-owner-87",
    role: SignerRole.Owner,
    weight: 2,
  });

  const initRecTx = await client.initiateRecovery({
    sponsor,
    accountAddress,
    newOwnerKeyId: recoveredOwner.keyId,
    newOwnerScheme: SignerScheme.MlDsa87,
    newOwnerWeight: 2,
    newOwnerLabel: "recovered-owner-87",
    guardians: [guardian1, guardian2],
  });
  recordedTxs.initiateRecovery = {
    hash: initRecTx.hash,
    ledger: initRecTx.ledger,
    explorerUrl: initRecTx.explorerUrl,
  };
  console.log(`   [PASS] Recovery initiated by 2 ML-DSA Guardians! Tx: ${initRecTx.explorerUrl}`);

  await expectRejection("Executing recovery before 10s timelock elapses", () =>
    client.executeRecovery({ sponsor, accountAddress })
  );

  console.log("   Waiting 14s for Testnet ledger timestamp to pass timelock...");
  await new Promise((r) => setTimeout(r, 14_000));

  const execRecTx = await client.executeRecovery({ sponsor, accountAddress });
  recordedTxs.executeRecovery = {
    hash: execRecTx.hash,
    ledger: execRecTx.ledger,
    explorerUrl: execRecTx.explorerUrl,
  };
  console.log(`   [PASS] Recovery executed on-chain! Tx: ${execRecTx.explorerUrl}`);

  const postRecTx = await client.transferToken({
    sponsor,
    accountAddress,
    to: recipient.publicKey(),
    amountStroops: 15n * XLM,
    signers: [recoveredOwner],
  });
  recordedTxs.postRecoveryTransfer = {
    hash: postRecTx.hash,
    ledger: postRecTx.ledger,
    explorerUrl: postRecTx.explorerUrl,
  };
  console.log(`   [PASS] Newly recovered ML-DSA-87 owner sent 15 XLM!`);
  console.log(`          Tx: ${postRecTx.explorerUrl}\n`);

  const finalAccountBal = await client.getXlmBalance(accountAddress);
  assert(
    finalAccountBal === (500n - 25n - 30n - 100n - 15n) * XLM,
    `Unexpected final balance: ${finalAccountBal}`
  );

  // Record full live verification proof into deployments/testnet.json
  manifest.verifiedAt = new Date().toISOString();
  manifest.demoAccount = {
    address: accountAddress,
    explorerUrl: `${TESTNET_EXPLORER_CONTRACT}${accountAddress}`,
    finalBalanceXlm: Number(finalAccountBal) / 1e7,
  };
  manifest.verificationTransactions = recordedTxs;
  fs.writeFileSync(MANIFEST_PATH, JSON.stringify(manifest, null, 2) + "\n");

  console.log("========================================================================");
  console.log("  ALL 9 LIVE PROTOCOL 30 TESTNET CHECKS PASSED!");
  console.log(`  Demo Account: ${accountAddress}`);
  console.log(`  Final Balance: ${Number(finalAccountBal) / 1e7} XLM (exact match!)`);
  console.log(`  Manifest updated: deployments/testnet.json`);
  console.log("========================================================================");
}

main().catch((err) => {
  console.error("\nTESTNET VERIFICATION FAILED:", err);
  process.exit(1);
});
