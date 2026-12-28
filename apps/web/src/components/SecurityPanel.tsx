import React, { useEffect, useState } from "react";
import {
  AccountSummary,
  AegisClient,
  AegisKeypair,
  AuthMode,
  Keypair,
  SCHEME_SPECS,
  SignerRole,
  SignerScheme,
  TxResult,
  bytesToHex,
  encryptKeystore,
  generateAegisKeypair,
  isPostQuantumScheme,
  keypairToSignerConfig,
} from "@aegis/sdk";
import { formatXlm } from "../lib/config";
import {
  AlertTriangle,
  Download,
  Lock,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  Timer,
} from "lucide-react";

export function SecurityPanel({
  client,
  summary,
  sponsor,
  keypairs,
  onAddLocalKeypair,
  onTxComplete,
}: {
  client: AegisClient;
  summary: AccountSummary;
  sponsor: Keypair | null;
  keypairs: AegisKeypair[];
  onAddLocalKeypair: (kp: AegisKeypair) => void;
  onTxComplete: (tx: TxResult, label: string) => void;
}) {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [exportPass, setExportPass] = useState("");
  const [nowSecs, setNowSecs] = useState(() => Math.floor(Date.now() / 1000));

  useEffect(() => {
    const id = setInterval(() => setNowSecs(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(id);
  }, []);

  function getActiveAdminSigners(): AegisKeypair[] {
    const activeSet = new Set(
      summary.signers.filter((s) => s.active).map((s) => bytesToHex(s.keyId))
    );
    const owners = keypairs.filter(
      (k) => k.role === SignerRole.Owner && activeSet.has(k.keyIdHex)
    );
    if (summary.policy.qDayLocked || summary.policy.authMode === AuthMode.PurePQ) {
      return owners.filter((k) => isPostQuantumScheme(k.scheme));
    }
    return owners;
  }

  function getActiveGuardians(): AegisKeypair[] {
    const activeSet = new Set(
      summary.signers.filter((s) => s.active).map((s) => bytesToHex(s.keyId))
    );
    return keypairs.filter(
      (k) =>
        k.role === SignerRole.Guardian &&
        activeSet.has(k.keyIdHex) &&
        isPostQuantumScheme(k.scheme)
    );
  }

  async function handleQDayLock() {
    if (!sponsor) return;
    setError(null);
    setBusy("Activating irreversible Q-Day Lock on Stellar Testnet...");
    try {
      const signers = getActiveAdminSigners();
      const tx = await client.activateQDayLock({
        sponsor,
        accountAddress: summary.accountAddress,
        signers,
      });
      onTxComplete(tx, "Activated Q-Day Lock (PurePQ)");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleRotateToMlDsa87() {
    if (!sponsor) return;
    setError(null);
    setBusy("Generating ML-DSA-87 (NIST Level 5) key & rotating atomically on-chain...");
    try {
      const adminSigners = getActiveAdminSigners();
      const oldPqOwner = adminSigners.find((k) => isPostQuantumScheme(k.scheme));
      if (!oldPqOwner) throw new Error("No active ML-DSA owner key available to rotate.");

      const newOwner = generateAegisKeypair(SignerScheme.MlDsa87, {
        label: `rotated-mldsa87-${Math.floor(Date.now() / 1000) % 1000}`,
        role: SignerRole.Owner,
        weight: oldPqOwner.weight,
      });

      const tx = await client.rotateSigner({
        sponsor,
        accountAddress: summary.accountAddress,
        oldKeyId: oldPqOwner.keyId,
        newSigner: keypairToSignerConfig(newOwner),
        signers: adminSigners,
      });
      onAddLocalKeypair(newOwner);
      onTxComplete(tx, `Atomic Rotation → ${newOwner.label} (ML-DSA-87)`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleInitiateRecovery() {
    if (!sponsor) return;
    setError(null);
    setBusy("Signing recovery digest with ML-DSA Guardians & initiating timelock...");
    try {
      const guardians = getActiveGuardians();
      if (guardians.length === 0) {
        throw new Error("No local PQ guardian keys configured on this vault.");
      }
      const newOwner = generateAegisKeypair(SignerScheme.MlDsa87, {
        label: `recovered-mldsa87-${Math.floor(Date.now() / 1000) % 1000}`,
        role: SignerRole.Owner,
        weight: summary.policy.adminThreshold,
      });
      const tx = await client.initiateRecovery({
        sponsor,
        accountAddress: summary.accountAddress,
        newOwnerKeyId: newOwner.keyId,
        newOwnerScheme: SignerScheme.MlDsa87,
        newOwnerWeight: newOwner.weight,
        newOwnerLabel: newOwner.label,
        guardians,
      });
      onAddLocalKeypair(newOwner);
      onTxComplete(tx, `Guardian Recovery Initiated → ${newOwner.label}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleCancelRecovery() {
    if (!sponsor) return;
    setError(null);
    setBusy("Owner cancelling pending recovery...");
    try {
      const tx = await client.cancelRecovery({
        sponsor,
        accountAddress: summary.accountAddress,
        signers: getActiveAdminSigners(),
      });
      onTxComplete(tx, "Cancelled Pending Recovery");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleExecuteRecovery() {
    if (!sponsor) return;
    setError(null);
    setBusy("Executing timelocked recovery on Stellar Testnet...");
    try {
      const tx = await client.executeRecovery({
        sponsor,
        accountAddress: summary.accountAddress,
      });
      onTxComplete(tx, "Executed Guardian Recovery (New ML-DSA-87 Owner Active)");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleExportKeystore() {
    if (!exportPass.trim()) {
      setError("Enter a passphrase to encrypt your AES-256-GCM keystore.");
      return;
    }
    setError(null);
    const store = await encryptKeystore(keypairs, exportPass, summary.accountAddress);
    const blob = new Blob([JSON.stringify(store, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `aegis-${summary.accountAddress.slice(0, 8)}.aegis.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const dailyLimit = summary.policy.sessionDailyLimit;
  const spent = summary.spending.spentInWindow;
  const pct =
    dailyLimit > 0n ? Math.min(100, Number((spent * 100n) / dailyLimit)) : 0;

  const pending = summary.pendingRecovery;
  const remainingSecs = pending ? Math.max(0, Number(pending.executableAfter) - nowSecs) : 0;

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      {/* Signers Table */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 backdrop-blur">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-lg font-semibold text-white">
              Hash-Committed Signers ({summary.signers.length})
            </h3>
            <p className="text-xs text-slate-400">
              Only 32-byte SHA-256 commitments live on-chain — saving up to 98.8% Soroban instance
              storage per ML-DSA key.
            </p>
          </div>
          {sponsor && (
            <button
              disabled={!!busy}
              onClick={handleRotateToMlDsa87}
              className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-40"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Atomic Rotate Owner → ML-DSA-87
            </button>
          )}
        </div>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-4">Label</th>
                <th className="py-2 pr-4">Algorithm</th>
                <th className="py-2 pr-4">Role</th>
                <th className="py-2 pr-4">Weight</th>
                <th className="py-2 pr-4">32B On-Chain Key ID</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {summary.signers.map((s) => {
                const spec = SCHEME_SPECS[s.scheme];
                const hex = bytesToHex(s.keyId);
                return (
                  <tr key={hex} className={!s.active ? "opacity-45" : ""}>
                    <td className="py-2.5 pr-4 font-medium text-white">{s.label}</td>
                    <td className="py-2.5 pr-4">
                      <span
                        className={`rounded px-2 py-0.5 font-mono text-[11px] ${
                          spec.isPostQuantum
                            ? "bg-emerald-500/15 text-emerald-300"
                            : "bg-amber-500/15 text-amber-300"
                        }`}
                      >
                        {spec.name}
                      </span>
                    </td>
                    <td className="py-2.5 pr-4 text-slate-300">
                      {s.role === SignerRole.Owner
                        ? "Owner"
                        : s.role === SignerRole.Session
                        ? "Session"
                        : "Guardian"}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-slate-200">{s.weight}</td>
                    <td className="py-2.5 pr-4 font-mono text-slate-400">
                      {hex.slice(0, 14)}...{hex.slice(-8)}
                    </td>
                    <td className="py-2.5">
                      {s.active ? (
                        <span className="text-emerald-400">Active</span>
                      ) : (
                        <span className="text-rose-400">Deactivated</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Policy, Q-Day Lock, & Spending Limits */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-semibold text-white">Q-Day Lock &amp; Auth Mode</h3>
            {summary.policy.qDayLocked ? (
              <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/20 px-3 py-1 text-xs font-semibold text-emerald-300">
                <Lock className="h-3.5 w-3.5" />
                Q-DAY LOCKED (PurePQ)
              </span>
            ) : (
              <span className="rounded-full bg-amber-500/20 px-3 py-1 text-xs font-semibold text-amber-300">
                {summary.policy.authMode === AuthMode.HybridRequired
                  ? "Hybrid (PQ + Classical)"
                  : summary.policy.authMode === AuthMode.PurePQ
                  ? "PurePQ (Unlocked)"
                  : "Flexible"}
              </span>
            )}
          </div>
          <p className="mt-2 text-xs leading-relaxed text-slate-400">
            Activating <strong>Q-Day Lock</strong> permanently disables all classical curves
            (Ed25519 / secp256r1) and locks this smart account into strict NIST FIPS 204 ML-DSA
            verification forever.
          </p>

          {!summary.policy.qDayLocked && sponsor && (
            <button
              disabled={!!busy}
              onClick={handleQDayLock}
              className="mt-4 inline-flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/15 px-4 py-2.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/25 disabled:opacity-40"
            >
              <AlertTriangle className="h-4 w-4 text-rose-400" />
              {busy ? busy : "Activate Irreversible Q-Day Lock"}
            </button>
          )}

          <div className="mt-6 border-t border-slate-800 pt-4">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400">Rolling 24h Session Spending Window</span>
              <span className="font-mono text-cyan-300">
                {formatXlm(spent)} / {formatXlm(dailyLimit)} XLM
              </span>
            </div>
            <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-indigo-500 transition-all"
                style={{ width: `${pct}%` }}
              />
            </div>
            <div className="mt-2 flex justify-between text-[11px] text-slate-500">
              <span>Per-Tx Cap: {formatXlm(summary.policy.sessionTxLimit)} XLM</span>
              <span>
                Admin Quorum: {summary.policy.adminThreshold} · Session Quorum:{" "}
                {summary.policy.transferThreshold}
              </span>
            </div>
          </div>
        </div>

        {/* Timelocked PQ Guardian Recovery */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-semibold text-white">
              Timelocked PQ Guardian Recovery
            </h3>
            <span className="font-mono text-xs text-slate-400">
              Quorum: {summary.policy.guardianThreshold} · Delay:{" "}
              {summary.policy.recoveryDelaySecs.toString()}s
            </span>
          </div>
          <p className="mt-2 text-xs leading-relaxed text-slate-400">
            ML-DSA guardians can initiate key recovery to a fresh ML-DSA-87 owner key. The owner
            retains a cancellation window during the timelock.
          </p>

          {pending ? (
            <div className="mt-4 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
              <div className="flex items-center justify-between text-xs font-semibold text-amber-300">
                <span className="inline-flex items-center gap-1.5">
                  <Timer className="h-4 w-4" />
                  Recovery Pending (Nonce #{pending.nonce.toString()})
                </span>
                <span className="font-mono">
                  {remainingSecs > 0 ? `${remainingSecs}s left` : "Ready to execute"}
                </span>
              </div>
              <div className="mt-2 font-mono text-[11px] text-slate-300">
                Target: {pending.newOwnerLabel} ({SCHEME_SPECS[pending.newOwnerScheme].name})
              </div>
              {sponsor && (
                <div className="mt-3 flex flex-wrap gap-2">
                  <button
                    disabled={!!busy || remainingSecs > 0}
                    onClick={handleExecuteRecovery}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 disabled:opacity-40"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    Execute Recovery
                  </button>
                  <button
                    disabled={!!busy}
                    onClick={handleCancelRecovery}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-semibold text-rose-200 disabled:opacity-40"
                  >
                    <ShieldOff className="h-3.5 w-3.5" />
                    Owner Cancel
                  </button>
                </div>
              )}
            </div>
          ) : (
            sponsor &&
            summary.policy.guardianThreshold > 0 && (
              <button
                disabled={!!busy}
                onClick={handleInitiateRecovery}
                className="mt-4 inline-flex items-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/15 px-4 py-2.5 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/25 disabled:opacity-40"
              >
                <Timer className="h-4 w-4" />
                {busy ? busy : "Simulate Lost Owner: Initiate PQ Guardian Recovery"}
              </button>
            )
          )}

          {keypairs.length > 0 && (
            <div className="mt-5 border-t border-slate-800 pt-4">
              <div className="text-xs font-medium text-slate-300">
                Export AES-256-GCM Encrypted Keystore
              </div>
              <div className="mt-2 flex gap-2">
                <input
                  type="password"
                  value={exportPass}
                  onChange={(e) => setExportPass(e.target.value)}
                  placeholder="Backup passphrase"
                  className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                />
                <button
                  onClick={handleExportKeystore}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-semibold text-white hover:border-cyan-500/60"
                >
                  <Download className="h-3.5 w-3.5" />
                  Export
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
