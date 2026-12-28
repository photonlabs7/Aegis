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
import { formatFriendlyError } from "../lib/errors";

type PresetId = "hybrid_vault" | "pure_pq_65" | "locked_87";

const PRESETS: Array<{
  id: PresetId;
  title: string;
  tag: string;
  desc: string;
}> = [
  {
    id: "hybrid_vault",
    title: "Hybrid + Recovery",
    tag: "ML-DSA-65 + Ed25519",
    desc: "Post-quantum and classical keys, 50 XLM daily key, and 2-of-2 guardian recovery.",
  },
  {
    id: "pure_pq_65",
    title: "Post-Quantum",
    tag: "ML-DSA-65",
    desc: "ML-DSA-65 owner key with a 50 XLM daily spending key.",
  },
  {
    id: "locked_87",
    title: "Cold Vault",
    tag: "ML-DSA-87 · Locked",
    desc: "ML-DSA-87 only. Classical keys permanently disabled.",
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
      setBusyStep("Creating account...");
      const sponsor = await createTestnetSponsor();

      let keypairs: AegisKeypair[] = [];
      let policy: AccountPolicy;
      const XLM = 10_000_000n;

      if (preset === "hybrid_vault") {
        keypairs = [
          generateAegisKeypair(SignerScheme.MlDsa65, {
            label: "primary-65",
            role: SignerRole.Owner,
            weight: 2,
          }),
          generateAegisKeypair(SignerScheme.Ed25519, {
            label: "classic-ed25519",
            role: SignerRole.Owner,
            weight: 1,
          }),
          generateAegisKeypair(SignerScheme.MlDsa44, {
            label: "daily-44",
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
            label: "owner-65",
            role: SignerRole.Owner,
            weight: 2,
          }),
          generateAegisKeypair(SignerScheme.MlDsa44, {
            label: "daily-44",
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
            label: "cold-87",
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
      const { accountAddress, tx: deployTx } = await client.deployAccount({
        factoryId: DEPLOYMENT.contracts.pqFactory,
        sponsor,
        salt,
        initialSigners: keypairs.map((k) => keypairToSignerConfig(k)),
        policy,
      });

      setBusyStep("Funding 500 XLM...");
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
      setError(formatFriendlyError(err, "Failed to create account. Please try again."));
    } finally {
      setBusyStep(null);
    }
  }

  async function handleImportDecrypt(e?: React.FormEvent) {
    e?.preventDefault();
    if (!pendingStore) {
      setError("Choose a backup file first.");
      return;
    }
    if (!importPass) {
      setError("Enter your backup passphrase.");
      return;
    }
    setError(null);
    try {
      setBusyStep("Decrypting backup...");
      if (!globalThis.crypto?.subtle) {
        throw new Error("WebCrypto is unavailable here. Open the app via http://localhost:5173.");
      }
      const keypairs = await decryptKeystore(pendingStore, importPass);
      setBusyStep("Connecting to Testnet...");
      const sponsor = await createTestnetSponsor();
      const addr = pendingStore.metadata?.accountAddress;
      if (!addr) throw new Error("Backup file is missing an account address.");
      onVaultReady({
        accountAddress: addr,
        sponsor,
        keypairs,
        deployTxHash: "",
        fundTxHash: "",
      });
    } catch (err) {
      setError(formatFriendlyError(err, "Wrong passphrase or invalid backup file."));
    } finally {
      setBusyStep(null);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-neutral-900">
          Quantum-safe accounts
        </h1>
        <p className="mt-1 text-sm text-neutral-500">
          Post-quantum smart accounts on Stellar Testnet.
        </p>
      </div>

      <div className="flex gap-5 border-b border-neutral-200 text-xs font-medium">
        {(
          [
            ["create", "Create"],
            ["inspect", "Inspect"],
            ["restore", "Restore"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            onClick={() => {
              setMode(id);
              setError(null);
            }}
            className={`-mb-px border-b-2 pb-2.5 transition-colors ${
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
        <div className="space-y-4">
          <div className="divide-y divide-neutral-200 overflow-hidden rounded-xl border border-neutral-200 bg-white">
            {PRESETS.map((p) => {
              const selected = preset === p.id;
              return (
                <label
                  key={p.id}
                  onClick={() => setPreset(p.id)}
                  className={`flex cursor-pointer items-start gap-3 p-4 transition-colors ${
                    selected ? "bg-neutral-50" : "hover:bg-neutral-50/50"
                  }`}
                >
                  <input
                    type="radio"
                    name="preset"
                    checked={selected}
                    onChange={() => setPreset(p.id)}
                    className="mt-0.5 h-4 w-4 accent-neutral-900"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-baseline justify-between gap-2">
                      <span className="text-sm font-medium text-neutral-900">{p.title}</span>
                      <span className="font-mono text-[11px] text-neutral-500">{p.tag}</span>
                    </div>
                    <p className="mt-0.5 text-xs text-neutral-500">{p.desc}</p>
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

          <div className="flex justify-end">
            <button
              disabled={!!busyStep}
              onClick={handleDeploy}
              className="rounded-lg bg-neutral-900 px-4 py-2 text-sm font-medium text-white hover:bg-neutral-800 disabled:opacity-50"
            >
              {busyStep ?? "Create account"}
            </button>
          </div>
        </div>
      )}

      {mode === "inspect" && (
        <div className="rounded-xl border border-neutral-200 bg-white p-5">
          <label className="block text-xs font-medium text-neutral-700">Account address</label>
          <div className="mt-2 flex gap-2">
            <input
              value={inspectInput}
              onChange={(e) => setInspectInput(e.target.value)}
              placeholder="C..."
              className="flex-1 rounded-lg border border-neutral-300 bg-white px-3 py-2 font-mono text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
            />
            <button
              disabled={!inspectInput.trim().startsWith("C")}
              onClick={() => onInspectAddress(inspectInput.trim())}
              className="rounded-lg bg-neutral-900 px-4 py-2 text-xs font-medium text-white hover:bg-neutral-800 disabled:opacity-40"
            >
              Open
            </button>
          </div>
        </div>
      )}

      {mode === "restore" && (
        <form
          onSubmit={handleImportDecrypt}
          className="space-y-3 rounded-xl border border-neutral-200 bg-white p-5"
        >
          <div className="flex flex-wrap items-center gap-2.5">
            <label className="cursor-pointer rounded-lg border border-neutral-300 bg-white px-3.5 py-2 text-xs font-medium text-neutral-800 hover:bg-neutral-50">
              {pendingStore ? `${pendingStore.metadata.keyCount} keys loaded` : "Choose backup"}
              <input
                type="file"
                accept=".json"
                className="hidden"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  e.target.value = "";
                  if (!file) return;
                  try {
                    const parsed = JSON.parse(await file.text()) as Partial<EncryptedKeystore>;
                    if (
                      parsed.version !== 1 ||
                      !parsed.saltHex ||
                      !parsed.ivHex ||
                      !parsed.ciphertextHex ||
                      !parsed.metadata?.accountAddress
                    ) {
                      setPendingStore(null);
                      setError("This file is not a valid Aegis backup (.aegis.json).");
                      return;
                    }
                    setPendingStore(parsed as EncryptedKeystore);
                    setError(null);
                  } catch {
                    setPendingStore(null);
                    setError("Could not read file — make sure it is a valid JSON backup.");
                  }
                }}
              />
            </label>

            {pendingStore && (
              <>
                <input
                  type="password"
                  value={importPass}
                  onChange={(e) => {
                    setImportPass(e.target.value);
                    if (error) setError(null);
                  }}
                  placeholder="Passphrase"
                  className="flex-1 rounded-lg border border-neutral-300 px-3 py-2 text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={!!busyStep}
                  className="rounded-lg bg-neutral-900 px-4 py-2 text-xs font-medium text-white hover:bg-neutral-800 disabled:opacity-40"
                >
                  {busyStep ?? "Restore"}
                </button>
              </>
            )}
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
            >
              {error}
            </div>
          )}
        </form>
      )}
    </div>
  );
}
