import { Address, nativeToScVal, scValToNative, xdr } from "@stellar/stellar-sdk";
import {
  AccountPolicy,
  AccountSummary,
  AuthMode,
  RecoveryRequest,
  SignatureWitness,
  SignerConfig,
  SignerRole,
  SignerScheme,
  SpendingState,
} from "./types.js";

function mapEntry(key: string, val: xdr.ScVal): xdr.ScMapEntry {
  return new xdr.ScMapEntry({
    key: xdr.ScVal.scvSymbol(key),
    val,
  });
}

function bytesScVal(bytes: Uint8Array): xdr.ScVal {
  return xdr.ScVal.scvBytes(bytes);
}

function i128ScVal(value: bigint): xdr.ScVal {
  return nativeToScVal(value, { type: "i128" });
}

function u64ScVal(value: bigint): xdr.ScVal {
  return nativeToScVal(value, { type: "u64" });
}

/**
 * Encode `SignerConfig` with keys in alphabetical order matching Soroban XDR struct layout.
 */
export function signerConfigToScVal(s: SignerConfig): xdr.ScVal {
  return xdr.ScVal.scvMap([
    mapEntry("active", xdr.ScVal.scvBool(s.active)),
    mapEntry("key_id", bytesScVal(s.keyId)),
    mapEntry("label", xdr.ScVal.scvString(s.label)),
    mapEntry("role", xdr.ScVal.scvU32(s.role)),
    mapEntry("scheme", xdr.ScVal.scvU32(s.scheme)),
    mapEntry("weight", xdr.ScVal.scvU32(s.weight)),
  ]);
}

/**
 * Encode `AccountPolicy` with keys in alphabetical order matching Soroban XDR struct layout.
 */
export function accountPolicyToScVal(p: AccountPolicy): xdr.ScVal {
  return xdr.ScVal.scvMap([
    mapEntry("admin_threshold", xdr.ScVal.scvU32(p.adminThreshold)),
    mapEntry(
      "allowed_tokens",
      xdr.ScVal.scvVec(p.allowedTokens.map((addr) => new Address(addr).toScVal()))
    ),
    mapEntry("auth_mode", xdr.ScVal.scvU32(p.authMode)),
    mapEntry("guardian_threshold", xdr.ScVal.scvU32(p.guardianThreshold)),
    mapEntry("q_day_locked", xdr.ScVal.scvBool(p.qDayLocked)),
    mapEntry("recovery_delay_secs", u64ScVal(p.recoveryDelaySecs)),
    mapEntry("session_daily_limit", i128ScVal(p.sessionDailyLimit)),
    mapEntry("session_tx_limit", i128ScVal(p.sessionTxLimit)),
    mapEntry("transfer_threshold", xdr.ScVal.scvU32(p.transferThreshold)),
  ]);
}

/**
 * Encode `SignatureWitness` with keys in alphabetical order matching Soroban XDR struct layout.
 */
export function witnessToScVal(w: SignatureWitness): xdr.ScVal {
  return xdr.ScVal.scvMap([
    mapEntry("key_id", bytesScVal(w.keyId)),
    mapEntry("public_key", bytesScVal(w.publicKey)),
    mapEntry("signature", bytesScVal(w.signature)),
  ]);
}

export function witnessesToScVal(witnesses: SignatureWitness[]): xdr.ScVal {
  return xdr.ScVal.scvVec(witnesses.map(witnessToScVal));
}

export function decodeAccountSummary(scVal: xdr.ScVal): AccountSummary {
  const raw = scValToNative(scVal) as Record<string, unknown>;
  const policyRaw = raw.policy as Record<string, unknown>;
  const signersRaw = raw.signers as Array<Record<string, unknown>>;
  const spendingRaw = raw.spending as Record<string, unknown>;
  const recArr = (raw.pending_recovery as Array<Record<string, unknown>>) ?? [];
  const recRaw = recArr.length > 0 ? recArr[0] : null;
  const ctxRaw = raw.domain_context as Uint8Array;

  const policy: AccountPolicy = {
    adminThreshold: Number(policyRaw.admin_threshold),
    transferThreshold: Number(policyRaw.transfer_threshold),
    authMode: Number(policyRaw.auth_mode) as AuthMode,
    qDayLocked: Boolean(policyRaw.q_day_locked),
    sessionTxLimit: BigInt(policyRaw.session_tx_limit as bigint | number | string),
    sessionDailyLimit: BigInt(policyRaw.session_daily_limit as bigint | number | string),
    allowedTokens: (policyRaw.allowed_tokens as string[]) ?? [],
    guardianThreshold: Number(policyRaw.guardian_threshold),
    recoveryDelaySecs: BigInt(policyRaw.recovery_delay_secs as bigint | number | string),
  };

  const signers: SignerConfig[] = signersRaw.map((s) => ({
    keyId: new Uint8Array(s.key_id as Uint8Array),
    scheme: Number(s.scheme) as SignerScheme,
    role: Number(s.role) as SignerRole,
    weight: Number(s.weight),
    label: String(s.label),
    active: Boolean(s.active),
  }));

  const spending: SpendingState = {
    windowStart: BigInt(spendingRaw.window_start as bigint | number | string),
    spentInWindow: BigInt(spendingRaw.spent_in_window as bigint | number | string),
  };

  const pendingRecovery: RecoveryRequest | null = recRaw
    ? {
        newOwnerKeyId: new Uint8Array(recRaw.new_owner_key_id as Uint8Array),
        newOwnerScheme: Number(recRaw.new_owner_scheme) as SignerScheme,
        newOwnerWeight: Number(recRaw.new_owner_weight),
        newOwnerLabel: String(recRaw.new_owner_label),
        initiatedAt: BigInt(recRaw.initiated_at as bigint | number | string),
        executableAfter: BigInt(recRaw.executable_after as bigint | number | string),
        nonce: BigInt(recRaw.nonce as bigint | number | string),
      }
    : null;

  return {
    accountAddress: String(raw.account_address),
    policy,
    signers,
    spending,
    pendingRecovery,
    recoveryNonce: BigInt(raw.recovery_nonce as bigint | number | string),
    domainContext: new TextDecoder().decode(new Uint8Array(ctxRaw)),
  };
}
