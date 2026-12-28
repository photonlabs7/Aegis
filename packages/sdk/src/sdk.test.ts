import { describe, expect, it } from "vitest";
import {
  AuthMode,
  SignerRole,
  SignerScheme,
  accountPolicyToScVal,
  buildAuthDomainContext,
  computeKeyId,
  computeRecoveryDigest,
  decryptKeystore,
  encryptKeystore,
  generateAegisKeypair,
  keypairToSignerConfig,
  signWithKeypair,
  signerConfigToScVal,
  verifyLocally,
  witnessesToScVal,
} from "./index.js";

describe("@aegis/sdk crypto & XDR encoding", () => {
  it("generates, signs, and verifies all 3 NIST FIPS 204 ML-DSA levels with domain context", () => {
    const account = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";
    const ctx = buildAuthDomainContext(account);
    const payload = new Uint8Array(32).fill(0xab);

    for (const [scheme, pkLen, sigLen] of [
      [SignerScheme.MlDsa44, 1312, 2420],
      [SignerScheme.MlDsa65, 1952, 3309],
      [SignerScheme.MlDsa87, 2592, 4627],
    ] as const) {
      const kp = generateAegisKeypair(scheme, { label: `test-${scheme}` });
      expect(kp.publicKey.length).toBe(pkLen);
      expect(kp.keyId.length).toBe(32);

      const { witness, telemetry } = signWithKeypair(kp, payload, ctx);
      expect(witness.signature.length).toBe(sigLen);
      expect(telemetry.onChainCommitmentBytes).toBe(32);
      expect(telemetry.domainContext).toBe(`aegis:v1:${account}`);

      // Valid verification
      expect(verifyLocally(scheme, kp.publicKey, payload, witness.signature, ctx)).toBe(true);

      // Wrong context must fail
      const wrongCtx = buildAuthDomainContext(
        "CBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB2Q2A"
      );
      expect(verifyLocally(scheme, kp.publicKey, payload, witness.signature, wrongCtx)).toBe(false);

      // 1-bit tampered signature must fail
      const tampered = new Uint8Array(witness.signature);
      tampered[42] ^= 0x01;
      expect(verifyLocally(scheme, kp.publicKey, payload, tampered, ctx)).toBe(false);
    }
  });

  it("supports Ed25519 hybrid signing alongside ML-DSA", () => {
    const kp = generateAegisKeypair(SignerScheme.Ed25519, { label: "ed-hybrid" });
    expect(kp.publicKey.length).toBe(32);
    const payload = new Uint8Array(32).fill(0x42);
    const ctx = buildAuthDomainContext("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4");
    const { witness } = signWithKeypair(kp, payload, ctx);
    expect(witness.signature.length).toBe(64);
    expect(verifyLocally(SignerScheme.Ed25519, kp.publicKey, payload, witness.signature, ctx)).toBe(
      true
    );
  });

  it("encrypts and decrypts ML-DSA keystores with AES-256-GCM", async () => {
    const k65 = generateAegisKeypair(SignerScheme.MlDsa65, {
      label: "cold-vault",
      role: SignerRole.Owner,
      weight: 2,
    });
    const k44 = generateAegisKeypair(SignerScheme.MlDsa44, {
      label: "daily-session",
      role: SignerRole.Session,
      weight: 1,
    });

    const encrypted = await encryptKeystore([k65, k44], "quantum-safe-passphrase-2026");
    expect(encrypted.cipher).toBe("AES-256-GCM");
    expect(encrypted.metadata.keyCount).toBe(2);

    const restored = await decryptKeystore(encrypted, "quantum-safe-passphrase-2026");
    expect(restored.length).toBe(2);
    expect(restored[0].keyIdHex).toBe(k65.keyIdHex);
    expect(restored[1].keyIdHex).toBe(k44.keyIdHex);

    // Wrong passphrase fails decryption
    await expect(decryptKeystore(encrypted, "wrong-passphrase")).rejects.toThrow();
  });

  it("encodes Soroban ScVal structs deterministically in alphabetical key order", () => {
    const kp = generateAegisKeypair(SignerScheme.MlDsa65);
    const scSigner = signerConfigToScVal(keypairToSignerConfig(kp));
    expect(scSigner.type).toBe("scvMap");
    const signerKeys =
      scSigner.type === "scvMap"
        ? (scSigner.map ?? []).map((e) => (e.key.type === "scvSymbol" ? e.key.sym.toString() : ""))
        : [];
    expect(signerKeys).toEqual(["active", "key_id", "label", "role", "scheme", "weight"]);

    const scPolicy = accountPolicyToScVal({
      adminThreshold: 2,
      transferThreshold: 1,
      authMode: AuthMode.PurePQ,
      qDayLocked: false,
      sessionTxLimit: 500_0000000n,
      sessionDailyLimit: 1000_0000000n,
      allowedTokens: [],
      guardianThreshold: 2,
      recoveryDelaySecs: 3600n,
    });
    const policyKeys =
      scPolicy.type === "scvMap"
        ? (scPolicy.map ?? []).map((e) => (e.key.type === "scvSymbol" ? e.key.sym.toString() : ""))
        : [];
    expect(policyKeys).toEqual([
      "admin_threshold",
      "allowed_tokens",
      "auth_mode",
      "guardian_threshold",
      "q_day_locked",
      "recovery_delay_secs",
      "session_daily_limit",
      "session_tx_limit",
      "transfer_threshold",
    ]);

    const ctx = buildAuthDomainContext("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4");
    const { witness } = signWithKeypair(kp, new Uint8Array(32).fill(1), ctx);
    const scWits = witnessesToScVal([witness]);
    expect(scWits.type === "scvVec" ? scWits.vec?.length : 0).toBe(1);
    expect(computeKeyId(SignerScheme.MlDsa65, kp.publicKey)).toEqual(kp.keyId);
    expect(
      computeRecoveryDigest(
        "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
        0n,
        kp.keyId,
        SignerScheme.MlDsa87,
        2
      ).length
    ).toBe(32);
  });
});
