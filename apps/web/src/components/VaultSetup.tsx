import React, { useState } from "react";
import {
  AccountPolicy,
  AegisClient,
  AegisKeypair,
  AuthMode,
  ClassicAccountExposure,
  EncryptedKeystore,
  Keypair,
  SignerRole,
  SignerScheme,
  createTestnetSponsor,
  decryptKeystore,
  generateAegisKeypair,
  inspectClassicAccount,
  keypairToSignerConfig,
} from "@aegis/sdk";
import { DEPLOYMENT, parseXlmToStroops } from "../lib/config";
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
    title: "Balanced Protection",
    tag: "ML-DSA-65 + Ed25519",
    desc: "Post-quantum and classical keys, 50 XLM daily spending key, and guardian recovery.",
  },
  {
    id: "pure_pq_65",
    title: "Post-Quantum Standard",
    tag: "ML-DSA-65",
    desc: "Post-quantum owner key with a 50 XLM daily spending key.",
  },
  {
    id: "locked_87",
    title: "Cold Vault",
    tag: "ML-DSA-87 · Locked",
    desc: "Maximum ML-DSA-87 security. Classical keys permanently disabled.",
  },
];

export interface VaultCreatedPayload {
  accountAddress: string;
  sponsor: Keypair;
  keypairs: AegisKeypair[];
  deployTxHash: string;
  fundTxHash: string;
  fundLabel?: string;
  backedUp?: boolean;
}

function buildPresetConfig(preset: PresetId): {
  keypairs: AegisKeypair[];
  policy: AccountPolicy;
} {
  const XLM = 10_000_000n;
  if (preset === "hybrid_vault") {
    return {
      keypairs: [
        generateAegisKeypair(SignerScheme.MlDsa65, {
          label: "main-quantum",
          role: SignerRole.Owner,
          weight: 2,
        }),
        generateAegisKeypair(SignerScheme.Ed25519, {
          label: "backup-classic",
          role: SignerRole.Owner,
          weight: 1,
        }),
        generateAegisKeypair(SignerScheme.MlDsa44, {
          label: "daily-spending",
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
      ],
      policy: {
        adminThreshold: 2,
        transferThreshold: 1,
        authMode: AuthMode.HybridRequired,
        qDayLocked: false,
        sessionTxLimit: 50n * XLM,
        sessionDailyLimit: 100n * XLM,
        allowedTokens: [],
        guardianThreshold: 2,
        recoveryDelaySecs: 15n,
      },
    };
  }
  if (preset === "pure_pq_65") {
    return {
      keypairs: [
        generateAegisKeypair(SignerScheme.MlDsa65, {
          label: "main-quantum",
          role: SignerRole.Owner,
          weight: 2,
        }),
        generateAegisKeypair(SignerScheme.MlDsa44, {
          label: "daily-spending",
          role: SignerRole.Session,
          weight: 1,
        }),
      ],
      policy: {
        adminThreshold: 2,
        transferThreshold: 1,
        authMode: AuthMode.PurePQ,
        qDayLocked: false,
        sessionTxLimit: 50n * XLM,
        sessionDailyLimit: 150n * XLM,
        allowedTokens: [],
        guardianThreshold: 0,
        recoveryDelaySecs: 3600n,
      },
    };
  }
  return {
    keypairs: [
      generateAegisKeypair(SignerScheme.MlDsa87, {
        label: "cold-vault",
        role: SignerRole.Owner,
        weight: 2,
      }),
    ],
    policy: {
      adminThreshold: 2,
      transferThreshold: 2,
      authMode: AuthMode.PurePQ,
      qDayLocked: true,
      sessionTxLimit: 0n,
      sessionDailyLimit: 0n,
      allowedTokens: [],
      guardianThreshold: 0,
      recoveryDelaySecs: 3600n,
    },
  };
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
  const [mode, setMode] = useState<"create" | "migrate" | "inspect" | "restore">("create");

  // Inspect state
  const [inspectInput, setInspectInput] = useState(DEPLOYMENT.demoAccount?.address ?? "");

  // Restore state
  const [importPass, setImportPass] = useState("");
  const [pendingStore, setPendingStore] = useState<EncryptedKeystore | null>(null);

  // Migrate legacy G... account state
  const [classicInput, setClassicInput] = useState("");
  const [classicKeypair, setClassicKeypair] = useState<Keypair | null>(null);
  const [classicSecret, setClassicSecret] = useState("");
  const [exposure, setExposure] = useState<ClassicAccountExposure | null>(null);
  const [migrateAmount, setMigrateAmount] = useState("500");

  async function handleDeploy() {
    setError(null);
    try {
      setBusyStep("Creating account...");
      const sponsor = await createTestnetSponsor();
      const { keypairs, policy } = buildPresetConfig(preset);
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
        amountStroops: 500n * 10_000_000n,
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

  async function handleScanClassic(addrOverride?: string) {
    const target = (addrOverride ?? classicInput).trim();
    if (!target.startsWith("G") || target.length !== 56) {
      setError("Enter a valid classic Stellar G... address.");
      return;
    }
    setError(null);
    setBusyStep("Checking account...");
    try {
      const info = await inspectClassicAccount(target);
      setExposure(info);
    } catch (err) {
      setError(formatFriendlyError(err, "Could not look up that address on Testnet."));
    } finally {
      setBusyStep(null);
    }
  }

  async function handleCreateTestClassic() {
    setError(null);
    setBusyStep("Creating funded test G-account...");
    try {
      const kp = await createTestnetSponsor();
      setClassicKeypair(kp);
      setClassicInput(kp.publicKey());
      setClassicSecret("");
      const info = await inspectClassicAccount(kp.publicKey());
      setExposure(info);
    } catch (err) {
      setError(formatFriendlyError(err, "Could not create a test classic account."));
    } finally {
      setBusyStep(null);
    }
  }

  async function handleMigrate() {
    setError(null);
    try {
      let sourceKp = classicKeypair;
      if (!sourceKp && classicSecret.trim()) {
        sourceKp = Keypair.fromSecret(classicSecret.trim());
        if (classicInput.trim() && sourceKp.publicKey() !== classicInput.trim()) {
          setError("That secret key does not match the G... address you checked.");
          return;
        }
      }
      if (!sourceKp) {
        setError("Create a test G-account or enter a Testnet secret key (S...) to migrate funds.");
        return;
      }

      const stroops = parseXlmToStroops(migrateAmount);
      const { keypairs, policy } = buildPresetConfig(preset);
      const salt = crypto.getRandomValues(new Uint8Array(32));

      setBusyStep("Deploying quantum-safe account...");
      const { accountAddress, tx: deployTx } = await client.deployAccount({
        factoryId: DEPLOYMENT.contracts.pqFactory,
        sponsor: sourceKp,
        salt,
        initialSigners: keypairs.map((k) => keypairToSignerConfig(k)),
        policy,
      });

      setBusyStep(`Migrating ${migrateAmount} XLM...`);
      const moveTx = await client.fundAccountXlm({
        sponsor: sourceKp,
        accountAddress,
        amountStroops: stroops,
      });

      onVaultReady({
        accountAddress,
        sponsor: sourceKp,
        keypairs,
        deployTxHash: deployTx.hash,
        fundTxHash: moveTx.hash,
        fundLabel: `Migrated ${migrateAmount} XLM from ${sourceKp.publicKey().slice(0, 6)}…`,
      });
    } catch (err) {
      setError(formatFriendlyError(err, "Migration failed. Check the secret key and amount."));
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
        backedUp: true,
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
            ["migrate", "Migrate"],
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
            <div
              role="alert"
              className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-700"
            >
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

      {mode === "migrate" && (
        <div className="space-y-4">
          <div className="space-y-3 rounded-xl border border-neutral-200 bg-white p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="text-xs font-medium text-neutral-700">
                Classic Stellar account (G...)
              </label>
              <button
                type="button"
                disabled={!!busyStep}
                onClick={handleCreateTestClassic}
                className="text-xs text-neutral-500 underline decoration-neutral-300 underline-offset-2 hover:text-neutral-900"
              >
                Use a funded test G-account
              </button>
            </div>
            <div className="flex gap-2">
              <input
                value={classicInput}
                onChange={(e) => {
                  setClassicInput(e.target.value);
                  setClassicKeypair(null);
                  setExposure(null);
                }}
                placeholder="G..."
                className="flex-1 rounded-lg border border-neutral-300 bg-white px-3 py-2 font-mono text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
              />
              <button
                type="button"
                disabled={!!busyStep || !classicInput.trim().startsWith("G")}
                onClick={() => handleScanClassic()}
                className="rounded-lg border border-neutral-300 bg-white px-4 py-2 text-xs font-medium text-neutral-800 hover:bg-neutral-50 disabled:opacity-40"
              >
                Check
              </button>
            </div>

            {exposure && (
              <div className="space-y-3 border-t border-neutral-100 pt-4">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-medium text-neutral-900">
                    Balance: <span className="font-mono">{exposure.balanceXlm} XLM</span>
                  </span>
                  <span
                    className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                      exposure.quantumRisk === "exposed"
                        ? "bg-amber-100 text-amber-800"
                        : "bg-neutral-100 text-neutral-600"
                    }`}
                  >
                    {exposure.quantumRisk === "exposed"
                      ? "Ed25519 key exposed"
                      : "Not funded"}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-neutral-600">{exposure.summary}</p>

                {exposure.exists && (
                  <div className="space-y-3 border-t border-neutral-100 pt-3">
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <label className="block text-xs font-medium text-neutral-700">
                          Amount to migrate (XLM)
                        </label>
                        <input
                          value={migrateAmount}
                          onChange={(e) => setMigrateAmount(e.target.value)}
                          className="mt-1.5 w-full rounded-lg border border-neutral-300 px-3 py-2 font-mono text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-neutral-700">
                          New account level
                        </label>
                        <select
                          value={preset}
                          onChange={(e) => setPreset(e.target.value as PresetId)}
                          className="mt-1.5 w-full rounded-lg border border-neutral-300 bg-white px-3 py-2 text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
                        >
                          {PRESETS.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.title} ({p.tag})
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    {!classicKeypair && (
                      <div>
                        <label className="block text-xs font-medium text-neutral-700">
                          Testnet secret key (S...) to sign transfer
                        </label>
                        <input
                          type="password"
                          value={classicSecret}
                          onChange={(e) => setClassicSecret(e.target.value)}
                          placeholder="S... (Testnet only, never leaves browser)"
                          className="mt-1.5 w-full rounded-lg border border-neutral-300 px-3 py-2 font-mono text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
                        />
                      </div>
                    )}

                    <div className="flex justify-end">
                      <button
                        type="button"
                        disabled={!!busyStep}
                        onClick={handleMigrate}
                        className="rounded-lg bg-neutral-900 px-4 py-2 text-xs font-medium text-white hover:bg-neutral-800 disabled:opacity-40"
                      >
                        {busyStep ?? `Migrate ${migrateAmount} XLM to Aegis`}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-700"
            >
              {error}
            </div>
          )}
        </div>
      )}

      {mode === "inspect" && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const val = inspectInput.trim();
            if (val.startsWith("C") && val.length === 56) {
              setError(null);
              onInspectAddress(val);
            } else if (val.startsWith("G") && val.length === 56) {
              setClassicInput(val);
              setClassicKeypair(null);
              setMode("migrate");
              handleScanClassic(val);
            } else {
              setError("Enter a valid 56-character Stellar C... or G... address.");
            }
          }}
          className="space-y-3 rounded-xl border border-neutral-200 bg-white p-5"
        >
          <label className="block text-xs font-medium text-neutral-700">
            Account address (C... or G...)
          </label>
          <div className="flex gap-2">
            <input
              value={inspectInput}
              onChange={(e) => {
                setInspectInput(e.target.value);
                if (error) setError(null);
              }}
              placeholder="C... or G..."
              className="flex-1 rounded-lg border border-neutral-300 bg-white px-3 py-2 font-mono text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
            />
            <button
              type="submit"
              disabled={!inspectInput.trim()}
              className="rounded-lg bg-neutral-900 px-4 py-2 text-xs font-medium text-white hover:bg-neutral-800 disabled:opacity-40"
            >
              Open
            </button>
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
