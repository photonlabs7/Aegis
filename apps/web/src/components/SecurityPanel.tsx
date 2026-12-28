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
    setBusy("Activating Q-Day Lock...");
    try {
      const tx = await client.activateQDayLock({
        sponsor,
        accountAddress: summary.accountAddress,
        signers: getActiveAdminSigners(),
      });
      onTxComplete(tx, "Activated Q-Day Lock");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleRotateToMlDsa87() {
    if (!sponsor) return;
    setError(null);
    setBusy("Rotating owner to ML-DSA-87...");
    try {
      const adminSigners = getActiveAdminSigners();
      const oldPqOwner = adminSigners.find((k) => isPostQuantumScheme(k.scheme));
      if (!oldPqOwner) throw new Error("No active ML-DSA owner key available.");

      const newOwner = generateAegisKeypair(SignerScheme.MlDsa87, {
        label: `owner-87-${Math.floor(Date.now() / 1000) % 1000}`,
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
      onTxComplete(tx, `Rotated owner → ${newOwner.label} (ML-DSA-87)`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleInitiateRecovery() {
    if (!sponsor) return;
    setError(null);
    setBusy("Initiating guardian recovery...");
    try {
      const guardians = getActiveGuardians();
      if (guardians.length === 0) throw new Error("No guardian keys available locally.");
      const newOwner = generateAegisKeypair(SignerScheme.MlDsa87, {
        label: `recovered-87-${Math.floor(Date.now() / 1000) % 1000}`,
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
      onTxComplete(tx, `Recovery initiated → ${newOwner.label}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleCancelRecovery() {
    if (!sponsor) return;
    setError(null);
    setBusy("Cancelling recovery...");
    try {
      const tx = await client.cancelRecovery({
        sponsor,
        accountAddress: summary.accountAddress,
        signers: getActiveAdminSigners(),
      });
      onTxComplete(tx, "Cancelled recovery");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleExecuteRecovery() {
    if (!sponsor) return;
    setError(null);
    setBusy("Executing recovery...");
    try {
      const tx = await client.executeRecovery({
        sponsor,
        accountAddress: summary.accountAddress,
      });
      onTxComplete(tx, "Executed recovery");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleExportKeystore() {
    if (!exportPass.trim()) {
      setError("Enter a passphrase before exporting.");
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
  const pct = dailyLimit > 0n ? Math.min(100, Number((spent * 100n) / dailyLimit)) : 0;

  const pending = summary.pendingRecovery;
  const remainingSecs = pending ? Math.max(0, Number(pending.executableAfter) - nowSecs) : 0;

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-700">
          {error}
        </div>
      )}

      {/* Signers */}
      <section className="rounded-xl border border-neutral-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-neutral-200 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-neutral-900">
              Signers ({summary.signers.length})
            </h2>
            <p className="text-xs text-neutral-500">
              Only 32-byte key hashes are stored on-chain.
            </p>
          </div>
          {sponsor && (
            <button
              disabled={!!busy}
              onClick={handleRotateToMlDsa87}
              className="rounded-lg border border-neutral-300 bg-white px-3 py-1.5 text-xs font-medium text-neutral-800 hover:bg-neutral-50 disabled:opacity-40"
            >
              {busy?.startsWith("Rotating") ? busy : "Upgrade owner to ML-DSA-87"}
            </button>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-neutral-100 bg-neutral-50/70 text-neutral-500">
              <tr>
                <th className="px-5 py-2.5 font-medium">Label</th>
                <th className="px-3 py-2.5 font-medium">Scheme</th>
                <th className="px-3 py-2.5 font-medium">Role</th>
                <th className="px-3 py-2.5 font-medium">Weight</th>
                <th className="px-3 py-2.5 font-medium">Key commitment</th>
                <th className="px-5 py-2.5 text-right font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-neutral-100">
              {summary.signers.map((s) => {
                const spec = SCHEME_SPECS[s.scheme];
                const hex = bytesToHex(s.keyId);
                return (
                  <tr key={hex} className={!s.active ? "text-neutral-400" : ""}>
                    <td className="px-5 py-3 font-medium text-neutral-900">{s.label}</td>
                    <td className="px-3 py-3 font-mono text-[11px]">{spec.name}</td>
                    <td className="px-3 py-3 text-neutral-600">
                      {s.role === SignerRole.Owner
                        ? "Owner"
                        : s.role === SignerRole.Session
                        ? "Session"
                        : "Guardian"}
                    </td>
                    <td className="px-3 py-3 font-mono tabular-nums">{s.weight}</td>
                    <td className="px-3 py-3 font-mono text-[11px] text-neutral-500">
                      {hex.slice(0, 10)}…{hex.slice(-6)}
                    </td>
                    <td className="px-5 py-3 text-right">
                      <span
                        className={
                          s.active ? "text-emerald-700" : "text-neutral-400 line-through"
                        }
                      >
                        {s.active ? "Active" : "Disabled"}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Policy & Limits */}
      <section className="divide-y divide-neutral-200 rounded-xl border border-neutral-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-4 p-5">
          <div className="max-w-md">
            <div className="text-sm font-semibold text-neutral-900">Authentication mode</div>
            <p className="mt-0.5 text-xs text-neutral-500">
              {summary.policy.qDayLocked
                ? "Q-Day Lock is permanently active. Only post-quantum ML-DSA signatures are accepted."
                : summary.policy.authMode === AuthMode.HybridRequired
                ? "Hybrid mode requires both a post-quantum and a classical signature. Enable Q-Day Lock to permanently disable classical keys."
                : "Post-quantum only mode accepts ML-DSA signatures."}
            </p>
          </div>
          {summary.policy.qDayLocked ? (
            <span className="rounded-md bg-neutral-900 px-2.5 py-1 text-xs font-medium text-white">
              Post-quantum only (Locked)
            </span>
          ) : sponsor ? (
            <button
              disabled={!!busy}
              onClick={handleQDayLock}
              className="rounded-lg border border-red-300 bg-white px-3.5 py-2 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-40"
            >
              {busy?.startsWith("Activating") ? busy : "Activate Q-Day Lock"}
            </button>
          ) : (
            <span className="text-xs font-medium text-neutral-600">
              {summary.policy.authMode === AuthMode.HybridRequired ? "Hybrid" : "Post-quantum only"}
            </span>
          )}
        </div>

        <div className="p-5">
          <div className="flex items-baseline justify-between text-xs">
            <span className="font-medium text-neutral-900">24h session spending limit</span>
            <span className="font-mono tabular-nums text-neutral-600">
              {formatXlm(spent)} / {formatXlm(dailyLimit)} XLM
            </span>
          </div>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-neutral-100">
            <div
              className="h-full rounded-full bg-neutral-900 transition-all"
              style={{ width: `${pct}%` }}
            />
          </div>
          <div className="mt-2 flex flex-wrap justify-between gap-2 text-[11px] text-neutral-500">
            <span>Per-tx cap: {formatXlm(summary.policy.sessionTxLimit)} XLM</span>
            <span>
              Admin weight: {summary.policy.adminThreshold} · Transfer weight:{" "}
              {summary.policy.transferThreshold}
            </span>
          </div>
        </div>

        <div className="p-5">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <div>
              <div className="text-sm font-semibold text-neutral-900">Guardian recovery</div>
              <p className="mt-0.5 text-xs text-neutral-500">
                Quorum {summary.policy.guardianThreshold} · Timelock{" "}
                {summary.policy.recoveryDelaySecs.toString()}s
              </p>
            </div>
            {!pending && sponsor && summary.policy.guardianThreshold > 0 && (
              <button
                disabled={!!busy}
                onClick={handleInitiateRecovery}
                className="rounded-lg border border-neutral-300 bg-white px-3.5 py-2 text-xs font-medium text-neutral-800 hover:bg-neutral-50 disabled:opacity-40"
              >
                {busy?.startsWith("Initiating") ? busy : "Initiate recovery"}
              </button>
            )}
          </div>

          {pending && (
            <div className="mt-4 rounded-lg border border-amber-200 bg-amber-50/70 p-3.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium text-neutral-900">
                  Pending → {pending.newOwnerLabel} ({SCHEME_SPECS[pending.newOwnerScheme].name})
                </span>
                <span className="font-mono tabular-nums text-amber-800">
                  {remainingSecs > 0 ? `${remainingSecs}s remaining` : "Ready to execute"}
                </span>
              </div>
              {sponsor && (
                <div className="mt-3 flex gap-2">
                  <button
                    disabled={!!busy || remainingSecs > 0}
                    onClick={handleExecuteRecovery}
                    className="rounded-lg bg-neutral-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-neutral-800 disabled:opacity-40"
                  >
                    Execute recovery
                  </button>
                  <button
                    disabled={!!busy}
                    onClick={handleCancelRecovery}
                    className="rounded-lg border border-neutral-300 bg-white px-3 py-1.5 text-xs font-medium text-neutral-700 hover:bg-neutral-50 disabled:opacity-40"
                  >
                    Cancel as owner
                  </button>
                </div>
              )}
            </div>
          )}
        </div>

        {keypairs.length > 0 && (
          <div className="p-5">
            <div className="text-sm font-semibold text-neutral-900">Encrypted backup</div>
            <p className="mt-0.5 text-xs text-neutral-500">
              Download your local keys as a password-encrypted JSON file.
            </p>
            <div className="mt-3 flex gap-2">
              <input
                type="password"
                value={exportPass}
                onChange={(e) => setExportPass(e.target.value)}
                placeholder="Choose a backup passphrase"
                className="flex-1 rounded-lg border border-neutral-300 bg-white px-3 py-2 text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
              />
              <button
                onClick={handleExportKeystore}
                className="rounded-lg border border-neutral-300 bg-white px-3.5 py-2 text-xs font-medium text-neutral-800 hover:bg-neutral-50"
              >
                Download JSON
              </button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
