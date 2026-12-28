import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { Keypair, StrKey } from "@stellar/stellar-sdk";
import {
  AegisKeypair,
  EncryptedKeystore,
  SCHEME_SPECS,
  SignatureWitness,
  SignerConfig,
  SignerRole,
  SignerScheme,
  SigningTelemetry,
} from "./types.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new Error("Invalid hex string length");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Canonical 32-byte key commitment matching `pq-account` and `ml-dsa-verifier`:
 * `sha256(scheme_tag || raw_public_key)`
 */
export function computeKeyId(scheme: SignerScheme, publicKey: Uint8Array): Uint8Array {
  const spec = SCHEME_SPECS[scheme];
  if (!spec || publicKey.length !== spec.publicKeyBytes) {
    throw new Error(
      `Invalid public key length for scheme ${scheme}: expected ${spec?.publicKeyBytes}, got ${publicKey.length}`
    );
  }
  const preimage = new Uint8Array(1 + publicKey.length);
  preimage[0] = scheme;
  preimage.set(publicKey, 1);
  return sha256(preimage);
}

/**
 * Canonical FIPS 204 domain separation context for `__check_auth`:
 * `aegis:v1:<C-address>`
 */
export function buildAuthDomainContext(accountAddress: string): Uint8Array {
  return encoder.encode(`aegis:v1:${accountAddress}`);
}

/**
 * Canonical FIPS 204 domain separation context for guardian recovery:
 * `aegis:recovery:v1:<C-address>`
 */
export function buildRecoveryDomainContext(accountAddress: string): Uint8Array {
  return encoder.encode(`aegis:recovery:v1:${accountAddress}`);
}

/**
 * Compute the exact 32-byte recovery message digest matching `pq-account::get_recovery_digest`.
 */
export function computeRecoveryDigest(
  accountAddress: string,
  nonce: bigint,
  newOwnerKeyId: Uint8Array,
  newOwnerScheme: SignerScheme,
  newOwnerWeight: number
): Uint8Array {
  const ctx = buildRecoveryDomainContext(accountAddress);
  const preimage = new Uint8Array(ctx.length + 8 + 32 + 1 + 4);
  let offset = 0;
  preimage.set(ctx, offset);
  offset += ctx.length;

  const view = new DataView(preimage.buffer, preimage.byteOffset);
  view.setBigUint64(offset, nonce, false);
  offset += 8;

  preimage.set(newOwnerKeyId, offset);
  offset += 32;

  preimage[offset] = newOwnerScheme;
  offset += 1;

  view.setUint32(offset, newOwnerWeight, false);
  return sha256(preimage);
}

export function isPostQuantumScheme(scheme: SignerScheme): boolean {
  return (
    scheme === SignerScheme.MlDsa44 ||
    scheme === SignerScheme.MlDsa65 ||
    scheme === SignerScheme.MlDsa87
  );
}

/**
 * Generate a fresh cryptographic keypair (NIST FIPS 204 ML-DSA-44/65/87 or Ed25519).
 */
export function generateAegisKeypair(
  scheme: SignerScheme,
  opts: { label?: string; role?: SignerRole; weight?: number; seed?: Uint8Array } = {}
): AegisKeypair {
  const role = opts.role ?? SignerRole.Owner;
  const weight = opts.weight ?? 1;
  const label = opts.label ?? `${SCHEME_SPECS[scheme].name.toLowerCase()}-key`;

  let publicKey: Uint8Array;
  let secretKey: Uint8Array;

  switch (scheme) {
    case SignerScheme.MlDsa44: {
      const kp = ml_dsa44.keygen(opts.seed);
      publicKey = kp.publicKey;
      secretKey = kp.secretKey;
      break;
    }
    case SignerScheme.MlDsa65: {
      const kp = ml_dsa65.keygen(opts.seed);
      publicKey = kp.publicKey;
      secretKey = kp.secretKey;
      break;
    }
    case SignerScheme.MlDsa87: {
      const kp = ml_dsa87.keygen(opts.seed);
      publicKey = kp.publicKey;
      secretKey = kp.secretKey;
      break;
    }
    case SignerScheme.Ed25519: {
      const kp = opts.seed ? Keypair.fromRawEd25519Seed(opts.seed) : Keypair.random();
      publicKey = new Uint8Array(kp.rawPublicKey());
      secretKey = new Uint8Array(kp.rawSecretKey());
      break;
    }
    default:
      throw new Error(`Key generation not supported for scheme ${scheme}`);
  }

  const keyId = computeKeyId(scheme, publicKey);
  return {
    scheme,
    label,
    role,
    weight,
    publicKey,
    secretKey,
    keyId,
    keyIdHex: bytesToHex(keyId),
  };
}

export function keypairToSignerConfig(kp: AegisKeypair, active = true): SignerConfig {
  return {
    keyId: kp.keyId,
    scheme: kp.scheme,
    role: kp.role,
    weight: kp.weight,
    label: kp.label,
    active,
  };
}

/**
 * Sign a 32-byte payload using an Aegis keypair with FIPS 204 domain-separation context.
 */
export function signWithKeypair(
  kp: AegisKeypair,
  payload: Uint8Array,
  context: Uint8Array
): { witness: SignatureWitness; telemetry: SigningTelemetry } {
  const start = performance.now();
  let signature: Uint8Array;

  switch (kp.scheme) {
    case SignerScheme.MlDsa44:
      signature = ml_dsa44.sign(payload, kp.secretKey, { context });
      break;
    case SignerScheme.MlDsa65:
      signature = ml_dsa65.sign(payload, kp.secretKey, { context });
      break;
    case SignerScheme.MlDsa87:
      signature = ml_dsa87.sign(payload, kp.secretKey, { context });
      break;
    case SignerScheme.Ed25519: {
      const edKp = Keypair.fromRawEd25519Seed(kp.secretKey);
      signature = new Uint8Array(edKp.sign(payload));
      break;
    }
    default:
      throw new Error(`Signing not supported for scheme ${kp.scheme}`);
  }

  const elapsed = Math.round((performance.now() - start) * 100) / 100;
  const spec = SCHEME_SPECS[kp.scheme];

  return {
    witness: {
      keyId: kp.keyId,
      publicKey: kp.publicKey,
      signature,
    },
    telemetry: {
      scheme: kp.scheme,
      label: kp.label,
      publicKeyBytes: kp.publicKey.length,
      signatureBytes: signature.length,
      onChainCommitmentBytes: 32,
      storageSavingsPct: spec.storageSavingsPct,
      domainContext: decoder.decode(context),
      signDurationMs: elapsed,
    },
  };
}

/**
 * Local off-chain verification matching FIPS 204 / Ed25519.
 */
export function verifyLocally(
  scheme: SignerScheme,
  publicKey: Uint8Array,
  payload: Uint8Array,
  signature: Uint8Array,
  context: Uint8Array
): boolean {
  switch (scheme) {
    case SignerScheme.MlDsa44:
      return ml_dsa44.verify(signature, payload, publicKey, { context });
    case SignerScheme.MlDsa65:
      return ml_dsa65.verify(signature, payload, publicKey, { context });
    case SignerScheme.MlDsa87:
      return ml_dsa87.verify(signature, payload, publicKey, { context });
    case SignerScheme.Ed25519:
      return Keypair.fromPublicKey(
        StrKey.encodeEd25519PublicKey(publicKey)
      ).verify(payload, signature);
    default:
      return false;
  }
}

/**
 * Encrypt an array of Aegis keypairs with WebCrypto PBKDF2-SHA256 + AES-256-GCM
 * for safe browser backup & export.
 */
export async function encryptKeystore(
  keypairs: AegisKeypair[],
  passphrase: string,
  accountAddress?: string
): Promise<EncryptedKeystore> {
  const subtle = globalThis.crypto.subtle;
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const iterations = 210_000;

  const baseKey = await subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const aesKey = await subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );

  const serializable = keypairs.map((k) => ({
    scheme: k.scheme,
    label: k.label,
    role: k.role,
    weight: k.weight,
    publicKeyHex: bytesToHex(k.publicKey),
    secretKeyHex: bytesToHex(k.secretKey),
    keyIdHex: k.keyIdHex,
  }));

  const plaintext = encoder.encode(JSON.stringify(serializable));
  const ciphertext = new Uint8Array(
    await subtle.encrypt({ name: "AES-GCM", iv }, aesKey, plaintext)
  );

  return {
    version: 1,
    cipher: "AES-256-GCM",
    kdf: "PBKDF2-SHA256",
    iterations,
    saltHex: bytesToHex(salt),
    ivHex: bytesToHex(iv),
    ciphertextHex: bytesToHex(ciphertext),
    metadata: {
      accountAddress,
      keyCount: keypairs.length,
      createdAt: new Date().toISOString(),
    },
  };
}

export async function decryptKeystore(
  store: EncryptedKeystore,
  passphrase: string
): Promise<AegisKeypair[]> {
  const subtle = globalThis.crypto.subtle;
  const salt = hexToBytes(store.saltHex);
  const iv = hexToBytes(store.ivHex);
  const ciphertext = hexToBytes(store.ciphertextHex);

  const baseKey = await subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const aesKey = await subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt as Uint8Array<ArrayBuffer>,
      iterations: store.iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  const plaintext = new Uint8Array(
    await subtle.decrypt(
      { name: "AES-GCM", iv: iv as Uint8Array<ArrayBuffer> },
      aesKey,
      ciphertext as Uint8Array<ArrayBuffer>
    )
  );
  const parsed = JSON.parse(decoder.decode(plaintext)) as Array<{
    scheme: SignerScheme;
    label: string;
    role: SignerRole;
    weight: number;
    publicKeyHex: string;
    secretKeyHex: string;
    keyIdHex: string;
  }>;

  return parsed.map((item) => {
    const publicKey = hexToBytes(item.publicKeyHex);
    const secretKey = hexToBytes(item.secretKeyHex);
    const keyId = computeKeyId(item.scheme, publicKey);
    return {
      scheme: item.scheme,
      label: item.label,
      role: item.role,
      weight: item.weight,
      publicKey,
      secretKey,
      keyId,
      keyIdHex: bytesToHex(keyId),
    };
  });
}
