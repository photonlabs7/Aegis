import React, { useState } from "react";
import {
  AccountPolicy,
  AegisClient,
  AegisKeypair,
  AuthMode,
  EncryptedKeystore,
  Keypair,
  SignerRole,
  SignerScheme,
  createTestnetSponsor,
  decryptKeystore,
  generateAegisKeypair,
  keypairToSignerConfig,
} from "@aegis/sdk";
import { DEPLOYMENT } from "../lib/config";

type PresetId = "hybrid_vault" | "pure_pq_65" | "locked_87";

const PRESETS: Array<{
  id: PresetId;
  title: string;
  spec: string;
  summary: string;
}> = [
  {
    id: "hybrid_vault",
    title: "Hybrid Vault + Guardians",
    spec: "ML-DSA-65 + Ed25519 · ML-DSA-44 Session · 2 Guardians",
    summary:
      "Requires both ML-DSA-65 and Ed25519 until you enable Q-Day Lock. Includes a 50 XLM/tx daily session key and 2-of-2 ML-DSA recovery (15s demo timelock).",
  },
  {
    id: "pure_pq_65",
    title: "Pure Post-Quantum",
    spec: "ML-DSA-65 Owner · ML-DSA-44 Session",
    summary:
      "NIST Category 3 ML-DSA-65 ownership with a bounded 50 XLM/tx ML-DSA-44 session key. No classical keys.",
  },
  {
    id: "locked_87",
    title: "Cold Vault (Q-Day Locked)",
    spec: "ML-DSA-87 · PurePQ Locked",
    summary:
      "NIST Category 5 ML-DSA-87 only (4,627B signatures, 32B on-chain hash). Classical curves permanently disabled from deployment.",
  },
];

export interface VaultCreatedPayload {
  accountAddress: string;
  sponsor: Keypair;
  keypairs: AegisKeypair[];
  deployTxHash: string;
  fundTxHash: string;
}

export function VaultSetup({
  client,
  onVaultReady,
  onInspectAddress,
}: {
  client: AegisClient;
  onVaultReady: (payload: VaultCreatedPayload) => void;
  onInspectAddress: (address: string) => void;
}) {
  const [preset, setPreset] = useState<PresetId>("hybrid_vault");
  const [busyStep, setBusyStep] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [mode, setMode] = useState<"create" | "inspect" | "restore">("create");
  const [inspectInput, setInspectInput] = useState(DEPLOYMENT.demoAccount?.address ?? "");
  const [importPass, setImportPass] = useState("");
  const [pendingStore, setPendingStore] = useState<EncryptedKeystore | null>(null);

  async function handleDeploy() {
    setError(null);
    try {
      setBusyStep("Funding Testnet fee sponsor...");
      const sponsor = await createTestnetSponsor();

      setBusyStep("Generating FIPS 204 keys locally...");
      let keypairs: AegisKeypair[] = [];
      let policy: AccountPolicy;
      const XLM = 10_000_000n;

      if (preset === "hybrid_vault") {
        keypairs = [
          generateAegisKeypair(SignerScheme.MlDsa65, {
            label: "primary-mldsa-65",
            role: SignerRole.Owner,
            weight: 2,
          }),
          generateAegisKeypair(SignerScheme.Ed25519, {
            label: "hybrid-ed25519",
            role: SignerRole.Owner,
            weight: 1,
          }),
          generateAegisKeypair(SignerScheme.MlDsa44, {
            label: "daily-session-44",
            role: SignerRole.Session,
            weight: 1,
          }),
          generateAegisKeypair(SignerScheme.MlDsa65, {
            label: "guardian-1",
            role: SignerRole.Guardian,
            weight: 1,
          }),
          generateAegisKeypair(SignerScheme.MlDsa87, {
            label: "guardian-2",
            role: SignerRole.Guardian,
            weight: 1,
          }),
        ];
        policy = {
          adminThreshold: 2,
          transferThreshold: 1,
          authMode: AuthMode.HybridRequired,
          qDayLocked: false,
          sessionTxLimit: 50n * XLM,
          sessionDailyLimit: 100n * XLM,
          allowedTokens: [],
          guardianThreshold: 2,
          recoveryDelaySecs: 15n,
        };
      } else if (preset === "pure_pq_65") {
        keypairs = [
          generateAegisKeypair(SignerScheme.MlDsa65, {
            label: "owner-mldsa-65",
            role: SignerRole.Owner,
            weight: 2,
          }),
          generateAegisKeypair(SignerScheme.MlDsa44, {
            label: "session-mldsa-44",
            role: SignerRole.Session,
            weight: 1,
          }),
        ];
        policy = {
          adminThreshold: 2,
          transferThreshold: 1,
          authMode: AuthMode.PurePQ,
          qDayLocked: false,
          sessionTxLimit: 50n * XLM,
          sessionDailyLimit: 150n * XLM,
          allowedTokens: [],
          guardianThreshold: 0,
          recoveryDelaySecs: 3600n,
        };
      } else {
        keypairs = [
          generateAegisKeypair(SignerScheme.MlDsa87, {
            label: "cold-owner-87",
            role: SignerRole.Owner,
            weight: 2,
          }),
        ];
        policy = {
          adminThreshold: 2,
          transferThreshold: 2,
          authMode: AuthMode.PurePQ,
          qDayLocked: true,
          sessionTxLimit: 0n,
          sessionDailyLimit: 0n,
          allowedTokens: [],
          guardianThreshold: 0,
          recoveryDelaySecs: 3600n,
        };
      }

      const salt = crypto.getRandomValues(new Uint8Array(32));
      setBusyStep("Deploying contract account on Testnet...");
      const { accountAddress, tx: deployTx } = await client.deployAccount({
        factoryId: DEPLOYMENT.contracts.pqFactory,
        sponsor,
        salt,
        initialSigners: keypairs.map((k) => keypairToSignerConfig(k)),
        policy,
      });

      setBusyStep("Funding account with 500 XLM...");
      const fundTx = await client.fundAccountXlm({
        sponsor,
        accountAddress,
        amountStroops: 500n * XLM,
      });

      onVaultReady({
        accountAddress,
        sponsor,
        keypairs,
        deployTxHash: deployTx.hash,
        fundTxHash: fundTx.hash,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyStep(null);
    }
  }

  async function handleImportDecrypt() {
    if (!pendingStore || !importPass) return;
    setError(null);
    try {
      setBusyStep("Decrypting keystore...");
      const keypairs = await decryptKeystore(pendingStore, importPass);
      const sponsor = await createTestnetSponsor();
      const addr = pendingStore.metadata.accountAddress;
      if (!addr) throw new Error("Keystore is missing an account address.");
      onVaultReady({
        accountAddress: addr,
        sponsor,
        keypairs,
        deployTxHash: "",
        fundTxHash: "",
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not decrypt keystore.");
    } finally {
      setBusyStep(null);
    }
  }

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-neutral-900">
          Quantum-safe accounts on Stellar
        </h1>
        <p className="mt-1.5 text-sm text-neutral-600">
          Soroban smart accounts verified natively with NIST FIPS 204 ML-DSA on Protocol 30.
          Keys stay in your browser; only 32-byte key hashes are stored on-chain.
        </p>
      </div>

      {/* Sub-mode switcher */}
      <div className="flex gap-5 border-b border-neutral-200 text-sm">
        {(
          [
            ["create", "New account"],
            ["inspect", "Inspect address"],
            ["restore", "Restore backup"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            onClick={() => {
              setMode(id);
              setError(null);
            }}
            className={`-mb-px border-b-2 pb-2.5 font-medium transition-colors ${
              mode === id
                ? "border-neutral-900 text-neutral-900"
                : "border-transparent text-neutral-500 hover:text-neutral-800"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {mode === "create" && (
        <div className="space-y-5">
          <div className="divide-y divide-neutral-200 overflow-hidden rounded-xl border border-neutral-200 bg-white">
            {PRESETS.map((p) => {
              const selected = preset === p.id;
              return (
                <label
                  key={p.id}
                  onClick={() => setPreset(p.id)}
                  className={`flex cursor-pointer items-start gap-3.5 p-4 transition-colors ${
                    selected ? "bg-neutral-50" : "hover:bg-neutral-50/60"
                  }`}
                >
                  <input
                    type="radio"
                    name="preset"
                    checked={selected}
                    onChange={() => setPreset(p.id)}
                    className="mt-1 h-4 w-4 accent-neutral-900"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <span className="text-sm font-medium text-neutral-900">{p.title}</span>
                      <span className="font-mono text-xs text-neutral-500">{p.spec}</span>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-neutral-600">{p.summary}</p>
                  </div>
                </label>
              );
            })}
          </div>

          {error && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-700">
              {error}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-neutral-500">
              Deploys via factory and funds 500 Testnet XLM automatically.
            </p>
            <button
              disabled={!!busyStep}
              onClick={handleDeploy}
              className="rounded-lg bg-neutral-900 px-4 py-2.5 text-sm font-medium text-white hover:bg-neutral-800 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {busyStep ?? "Deploy account"}
            </button>
          </div>
        </div>
      )}

      {mode === "inspect" && (
        <div className="rounded-xl border border-neutral-200 bg-white p-5">
          <label className="block text-xs font-medium text-neutral-700">
            Contract account address
          </label>
          <p className="mt-0.5 text-xs text-neutral-500">
            Pre-filled with our live verified Testnet account. Inspect signers, policy, and balance
            read-only.
          </p>
          <div className="mt-3 flex gap-2">
            <input
              value={inspectInput}
              onChange={(e) => setInspectInput(e.target.value)}
              placeholder="C..."
              className="flex-1 rounded-lg border border-neutral-300 bg-white px-3 py-2 font-mono text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
            />
            <button
              disabled={!inspectInput.trim().startsWith("C")}
              onClick={() => onInspectAddress(inspectInput.trim())}
              className="rounded-lg bg-neutral-900 px-4 py-2 text-sm font-medium text-white hover:bg-neutral-800 disabled:opacity-40"
            >
              Open
            </button>
          </div>
        </div>
      )}

      {mode === "restore" && (
        <div className="space-y-4 rounded-xl border border-neutral-200 bg-white p-5">
          <div>
            <div className="text-sm font-medium text-neutral-900">Restore encrypted keystore</div>
            <p className="mt-0.5 text-xs text-neutral-500">
              Import an AES-256-GCM <code>.aegis.json</code> backup exported from Aegis.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <label className="cursor-pointer rounded-lg border border-neutral-300 bg-white px-3.5 py-2 text-xs font-medium text-neutral-800 hover:bg-neutral-50">
              {pendingStore ? `Selected (${pendingStore.metadata.keyCount} keys)` : "Choose file"}
              <input
                type="file"
                accept=".json"
                className="hidden"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  try {
                    const txt = await file.text();
                    setPendingStore(JSON.parse(txt) as EncryptedKeystore);
                    setError(null);
                  } catch {
                    setError("Invalid JSON file.");
                  }
                }}
              />
            </label>

            {pendingStore && (
              <>
                <input
                  type="password"
                  value={importPass}
                  onChange={(e) => setImportPass(e.target.value)}
                  placeholder="Passphrase"
                  className="flex-1 rounded-lg border border-neutral-300 px-3 py-2 text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
                />
                <button
                  disabled={!!busyStep || !importPass}
                  onClick={handleImportDecrypt}
                  className="rounded-lg bg-neutral-900 px-4 py-2 text-xs font-medium text-white hover:bg-neutral-800 disabled:opacity-40"
                >
                  {busyStep ?? "Unlock"}
                </button>
              </>
            )}
          </div>

          {error && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
              {error}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
