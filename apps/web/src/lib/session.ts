import {
  AegisKeypair,
  Keypair,
  SignerRole,
  SignerScheme,
  bytesToHex,
  computeKeyId,
  hexToBytes,
} from "@aegis/sdk";

const STORAGE_KEY = "aegis_testnet_session_v1";

interface SerializedSession {
  accountAddress: string;
  sponsorSecret: string | null;
  backedUp: boolean;
  keypairs: Array<{
    scheme: SignerScheme;
    label: string;
    role: SignerRole;
    weight: number;
    publicKeyHex: string;
    secretKeyHex: string;
  }>;
}

export interface LoadedSession {
  accountAddress: string;
  sponsor: Keypair | null;
  backedUp: boolean;
  keypairs: AegisKeypair[];
}

export function saveSession(session: LoadedSession): void {
  try {
    const payload: SerializedSession = {
      accountAddress: session.accountAddress,
      sponsorSecret: session.sponsor ? session.sponsor.secret() : null,
      backedUp: session.backedUp,
      keypairs: session.keypairs.map((k) => ({
        scheme: k.scheme,
        label: k.label,
        role: k.role,
        weight: k.weight,
        publicKeyHex: bytesToHex(k.publicKey),
        secretKeyHex: bytesToHex(k.secretKey),
      })),
    };
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
  } catch {
    // Ignore storage quota or restricted-browser errors
  }
}

export function loadSession(): LoadedSession | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as SerializedSession;
    if (!parsed.accountAddress) return null;
    const keypairs: AegisKeypair[] = (parsed.keypairs ?? []).map((item) => {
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
    return {
      accountAddress: parsed.accountAddress,
      sponsor: parsed.sponsorSecret ? Keypair.fromSecret(parsed.sponsorSecret) : null,
      backedUp: Boolean(parsed.backedUp),
      keypairs,
    };
  } catch {
    return null;
  }
}

export function clearSession(): void {
  try {
    sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore
  }
}
