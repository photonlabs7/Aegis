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
import { KeyRound, Layers, Lock, Shield, Sparkles, Upload } from "lucide-react";

type PresetId = "pure_pq_65" | "hybrid_65_ed" | "enterprise_full";

const PRESETS: Array<{
  id: PresetId;
  name: string;
  tag: string;
  desc: string;
  highlights: string[];
}> = [
  {
    id: "enterprise_full",
    name: "Full Enterprise PQ Vault",
    tag: "Recommended Demo",
    desc: "Hybrid ML-DSA-65 + Ed25519 owners, ML-DSA-44 daily session key (50 XLM cap), and 2 PQ guardians (ML-DSA-65 & ML-DSA-87).",
    highlights: [
      "Hybrid Defense-in-Depth -> 1-click Q-Day Lock",
      "ML-DSA-44 Session Key (50 XLM/tx, 100 XLM/24h)",
      "2-of-2 ML-DSA Guardian Recovery (15s timelock)",
    ],
  },
  {
    id: "pure_pq_65",
    name: "Pure Post-Quantum (ML-DSA-65)",
    tag: "NIST Level 3",
    desc: "Strict PurePQ mode from genesis with ML-DSA-65 Owner and ML-DSA-44 bounded daily session key.",
    highlights: [
      "Zero classical cryptography",
      "32-byte hash-committed keys (98.4% storage saved)",
      "Domain-separated FIPS 204 context binding",
    ],
  },
  {
    id: "hybrid_65_ed",
    name: "NIST Level 5 Vault (ML-DSA-87)",
    tag: "Maximum Security",
    desc: "Highest-security NIST Category 5 ML-DSA-87 (4,627B sig) with Q-Day Lock active from deployment.",
    highlights: [
      "Post-2030 ASD/NIST Level 5 resistance",
      "98.8% on-chain state compression (2,592B -> 32B)",
      "Irreversibly locked to PurePQ at genesis",
    ],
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
  const [preset, setPreset] = useState<PresetId>("enterprise_full");
  const [busyStep, setBusyStep] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [inspectInput, setInspectInput] = useState(DEPLOYMENT.demoAccount?.address ?? "");
  const [importPass, setImportPass] = useState("");
  const [pendingStore, setPendingStore] = useState<EncryptedKeystore | null>(null);

  async function handleDeploy() {
    setError(null);
    try {
      setBusyStep("Creating & Friendbot-funding Testnet fee sponsor...");
      const sponsor = await createTestnetSponsor();

      setBusyStep("Generating NIST FIPS 204 ML-DSA keys in browser...");
      let keypairs: AegisKeypair[] = [];
      let policy: AccountPolicy;
      const XLM = 10_000_000n;

      if (preset === "enterprise_full") {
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
            label: "guardian-1-mldsa65",
            role: SignerRole.Guardian,
            weight: 1,
          }),
          generateAegisKeypair(SignerScheme.MlDsa87, {
            label: "guardian-2-mldsa87",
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
            label: "cold-owner-mldsa-87",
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
      setBusyStep("Deploying deterministic C-Account via AegisFactory on Stellar Testnet...");
      const { accountAddress, tx: deployTx } = await client.deployAccount({
        factoryId: DEPLOYMENT.contracts.pqFactory,
        sponsor,
        salt,
        initialSigners: keypairs.map((k) => keypairToSignerConfig(k)),
        policy,
      });

      setBusyStep("Funding new C-Account with 500 Testnet XLM via native SAC...");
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
      setBusyStep("Decrypting AES-256-GCM keystore & funding ephemeral Testnet sponsor...");
      const keypairs = await decryptKeystore(pendingStore, importPass);
      const sponsor = await createTestnetSponsor();
      const addr = pendingStore.metadata.accountAddress;
      if (!addr) throw new Error("Keystore missing accountAddress metadata");
      onVaultReady({
        accountAddress: addr,
        sponsor,
        keypairs,
        deployTxHash: "",
        fundTxHash: "",
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to decrypt keystore");
    } finally {
      setBusyStep(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 backdrop-blur">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-400">
              <Sparkles className="h-4 w-4" />
              Zero-Setup Testnet Deployment
            </div>
            <h2 className="mt-1 text-2xl font-bold text-white">
              Deploy a Quantum-Safe Smart Account
            </h2>
            <p className="mt-1 text-sm text-slate-400">
              Keys are generated locally in your browser. Aegis auto-funds an ephemeral Testnet
              sponsor so you can execute real Protocol 30 ML-DSA transactions in one click.
            </p>
          </div>
        </div>

        <div className="mt-6 grid gap-4 lg:grid-cols-3">
          {PRESETS.map((p) => {
            const active = preset === p.id;
            return (
              <button
                key={p.id}
                onClick={() => setPreset(p.id)}
                className={`flex flex-col justify-between rounded-xl border p-4 text-left transition ${
                  active
                    ? "border-cyan-500 bg-cyan-500/10 ring-1 ring-cyan-500/40"
                    : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                }`}
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-white">{p.name}</span>
                    <span className="rounded-full bg-cyan-500/15 px-2.5 py-0.5 text-[11px] font-medium text-cyan-300">
                      {p.tag}
                    </span>
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-slate-400">{p.desc}</p>
                </div>
                <ul className="mt-4 space-y-1.5 border-t border-slate-800/80 pt-3 text-xs text-slate-300">
                  {p.highlights.map((h) => (
                    <li key={h} className="flex items-center gap-1.5">
                      <Shield className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                      <span>{h}</span>
                    </li>
                  ))}
                </ul>
              </button>
            );
          })}
        </div>

        {error && (
          <div className="mt-4 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
            {error}
          </div>
        )}

        <div className="mt-6 flex flex-wrap items-center gap-4">
          <button
            disabled={!!busyStep}
            onClick={handleDeploy}
            className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-6 py-3 text-sm font-semibold text-white shadow-lg shadow-cyan-500/20 hover:from-cyan-400 hover:to-indigo-400 disabled:opacity-50"
          >
            <Layers className="h-4 w-4" />
            {busyStep ? busyStep : "Deploy & Fund 500 XLM on Stellar Testnet"}
          </button>
        </div>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <KeyRound className="h-4 w-4 text-cyan-400" />
            Inspect Any Deployed Aegis C-Account (Read-Only)
          </div>
          <p className="mt-1 text-xs text-slate-400">
            View live on-chain signers, policy, spending limits, and recovery status on Stellar
            Testnet.
          </p>
          <div className="mt-3 flex gap-2">
            <input
              value={inspectInput}
              onChange={(e) => setInspectInput(e.target.value)}
              placeholder="C..."
              className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
            <button
              disabled={!inspectInput.startsWith("C")}
              onClick={() => onInspectAddress(inspectInput.trim())}
              className="rounded-xl border border-slate-700 bg-slate-800 px-4 py-2 text-xs font-semibold text-white hover:border-cyan-500/60 disabled:opacity-40"
            >
              Inspect
            </button>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Lock className="h-4 w-4 text-emerald-400" />
            Restore Encrypted AES-256-GCM Keystore
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Load a previously exported <code>.aegis.json</code> encrypted post-quantum backup.
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/60">
              <Upload className="h-3.5 w-3.5" />
              {pendingStore ? `Loaded (${pendingStore.metadata.keyCount} keys)` : "Choose JSON"}
              <input
                type="file"
                accept=".json"
                className="hidden"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  const txt = await file.text();
                  setPendingStore(JSON.parse(txt) as EncryptedKeystore);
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
                  className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                />
                <button
                  onClick={handleImportDecrypt}
                  className="rounded-xl bg-emerald-500 px-3 py-2 text-xs font-semibold text-slate-950"
                >
                  Unlock
                </button>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
