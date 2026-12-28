export enum SignerScheme {
  MlDsa44 = 1,
  MlDsa65 = 2,
  MlDsa87 = 3,
  Ed25519 = 4,
  Secp256r1 = 5,
}

export enum SignerRole {
  Owner = 1,
  Session = 2,
  Guardian = 3,
}

export enum AuthMode {
  PurePQ = 1,
  HybridRequired = 2,
  Flexible = 3,
}

export enum SecurityLevel {
  MlDsa44 = 1,
  MlDsa65 = 2,
  MlDsa87 = 3,
}

export interface SignerConfig {
  keyId: Uint8Array; // 32 bytes
  scheme: SignerScheme;
  role: SignerRole;
  weight: number;
  label: string;
  active: boolean;
}

export interface AccountPolicy {
  adminThreshold: number;
  transferThreshold: number;
  authMode: AuthMode;
  qDayLocked: boolean;
  sessionTxLimit: bigint;
  sessionDailyLimit: bigint;
  allowedTokens: string[];
  guardianThreshold: number;
  recoveryDelaySecs: bigint;
}

export interface SpendingState {
  windowStart: bigint;
  spentInWindow: bigint;
}

export interface RecoveryRequest {
  newOwnerKeyId: Uint8Array;
  newOwnerScheme: SignerScheme;
  newOwnerWeight: number;
  newOwnerLabel: string;
  initiatedAt: bigint;
  executableAfter: bigint;
  nonce: bigint;
}

export interface SignatureWitness {
  keyId: Uint8Array;
  publicKey: Uint8Array;
  signature: Uint8Array;
}

export interface AegisKeypair {
  scheme: SignerScheme;
  label: string;
  role: SignerRole;
  weight: number;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  keyId: Uint8Array;
  keyIdHex: string;
}

export interface SigningTelemetry {
  scheme: SignerScheme;
  label: string;
  publicKeyBytes: number;
  signatureBytes: number;
  onChainCommitmentBytes: number;
  storageSavingsPct: number;
  domainContext: string;
  signDurationMs: number;
}

export interface TxResult {
  hash: string;
  ledger: number;
  explorerUrl: string;
  telemetry: SigningTelemetry[];
}

export interface SchemeSpec {
  name: string;
  nistLevel: string;
  publicKeyBytes: number;
  signatureBytes: number;
  isPostQuantum: boolean;
  storageSavingsPct: number;
}

export const SCHEME_SPECS: Record<SignerScheme, SchemeSpec> = {
  [SignerScheme.MlDsa44]: {
    name: "ML-DSA-44",
    nistLevel: "NIST Category 2 (FIPS 204)",
    publicKeyBytes: 1312,
    signatureBytes: 2420,
    isPostQuantum: true,
    storageSavingsPct: 97.6,
  },
  [SignerScheme.MlDsa65]: {
    name: "ML-DSA-65",
    nistLevel: "NIST Category 3 (FIPS 204)",
    publicKeyBytes: 1952,
    signatureBytes: 3309,
    isPostQuantum: true,
    storageSavingsPct: 98.4,
  },
  [SignerScheme.MlDsa87]: {
    name: "ML-DSA-87",
    nistLevel: "NIST Category 5 (FIPS 204)",
    publicKeyBytes: 2592,
    signatureBytes: 4627,
    isPostQuantum: true,
    storageSavingsPct: 98.8,
  },
  [SignerScheme.Ed25519]: {
    name: "Ed25519",
    nistLevel: "Classical (128-bit ECC)",
    publicKeyBytes: 32,
    signatureBytes: 64,
    isPostQuantum: false,
    storageSavingsPct: 0,
  },
  [SignerScheme.Secp256r1]: {
    name: "secp256r1",
    nistLevel: "Classical (WebAuthn / P-256)",
    publicKeyBytes: 65,
    signatureBytes: 64,
    isPostQuantum: false,
    storageSavingsPct: 50.8,
  },
};

export interface AccountSummary {
  accountAddress: string;
  policy: AccountPolicy;
  signers: SignerConfig[];
  spending: SpendingState;
  pendingRecovery: RecoveryRequest | null;
  recoveryNonce: bigint;
  domainContext: string;
}

export interface EncryptedKeystore {
  version: 1;
  cipher: "AES-256-GCM";
  kdf: "PBKDF2-SHA256";
  iterations: number;
  saltHex: string;
  ivHex: string;
  ciphertextHex: string;
  metadata: {
    accountAddress?: string;
    keyCount: number;
    createdAt: string;
  };
}
