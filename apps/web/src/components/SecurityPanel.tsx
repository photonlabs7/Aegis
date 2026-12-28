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
import { formatFriendlyError } from "../lib/errors";

export function SecurityPanel({
  client,
  summary,
  sponsor,
  keypairs,
  onAddLocalKeypair,
  onBackedUp,
  onTxComplete,
}: {
  client: AegisClient;
  summary: AccountSummary;
  sponsor: Keypair | null;
  keypairs: AegisKeypair[];
  onAddLocalKeypair: (kp: AegisKeypair) => void;
  onBackedUp?: () => void;
  onTxComplete: (tx: TxResult, label: string) => void;
}) {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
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
    setNotice(null);
    setBusy("Locking...");
    try {
      const tx = await client.activateQDayLock({
        sponsor,
        accountAddress: summary.accountAddress,
        signers: getActiveAdminSigners(),
      });
      setNotice("Q-Day Lock enabled. Classical keys are now permanently disabled.");
      onTxComplete(tx, "Enabled Q-Day Lock");
    } catch (err) {
      setError(formatFriendlyError(err, "Action failed. Please try again."));
    } finally {
      setBusy(null);
    }
  }

  async function handleRotateToMlDsa87() {
    if (!sponsor) return;
    setError(null);
    setNotice(null);
    setBusy("Rotating...");
    try {
      const adminSigners = getActiveAdminSigners();
      const oldPqOwner = adminSigners.find((k) => isPostQuantumScheme(k.scheme));
      if (!oldPqOwner) throw new Error("No active ML-DSA owner key.");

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
      setNotice(`Owner key rotated to ${newOwner.label} (ML-DSA-87). Export a new backup.`);
      onTxComplete(tx, "Rotated owner to ML-DSA-87");
    } catch (err) {
      setError(formatFriendlyError(err, "Action failed. Please try again."));
    } finally {
      setBusy(null);
    }
  }

  async function handleInitiateRecovery() {
    if (!sponsor) return;
    setError(null);
    setNotice(null);
    setBusy("Starting recovery...");
    try {
      const guardians = getActiveGuardians();
      if (guardians.length === 0) throw new Error("No guardian keys available.");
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
      setNotice("Recovery started. Wait for the countdown, or cancel as owner.");
      onTxComplete(tx, "Started recovery");
    } catch (err) {
      setError(formatFriendlyError(err, "Action failed. Please try again."));
    } finally {
      setBusy(null);
    }
  }

  async function handleCancelRecovery() {
    if (!sponsor) return;
    setError(null);
    setNotice(null);
    setBusy("Cancelling...");
    try {
      const tx = await client.cancelRecovery({
        sponsor,
        accountAddress: summary.accountAddress,
        signers: getActiveAdminSigners(),
      });
      setNotice("Pending recovery cancelled.");
      onTxComplete(tx, "Cancelled recovery");
    } catch (err) {
      setError(formatFriendlyError(err, "Action failed. Please try again."));
    } finally {
      setBusy(null);
    }
  }

  async function handleExecuteRecovery() {
    if (!sponsor) return;
    setError(null);
    setNotice(null);
    setBusy("Completing...");
    try {
      const tx = await client.executeRecovery({
        sponsor,
        accountAddress: summary.accountAddress,
      });
      setNotice("Recovery completed. Your new ML-DSA-87 owner key is now active.");
      onTxComplete(tx, "Completed recovery");
    } catch (err) {
      setError(formatFriendlyError(err, "Action failed. Please try again."));
    } finally {
      setBusy(null);
    }
  }

  async function handleExportKeystore(e?: React.FormEvent) {
    e?.preventDefault();
    if (!exportPass.trim()) {
      setError("Enter a passphrase first.");
      return;
    }
    setError(null);
    setNotice(null);
    try {
      const store = await encryptKeystore(keypairs, exportPass, summary.accountAddress);
      const blob = new Blob([JSON.stringify(store, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `aegis-${summary.accountAddress.slice(0, 8)}.aegis.json`;
      a.click();
      URL.revokeObjectURL(url);
      setExportPass("");
      setNotice("Encrypted backup downloaded.");
      onBackedUp?.();
    } catch (err) {
      setError(formatFriendlyError(err, "Could not export backup."));
    }
  }

  const activePqOwner = summary.signers.find(
    (s) => s.active && s.role === SignerRole.Owner && isPostQuantumScheme(s.scheme)
  );
  const alreadyMlDsa87 = activePqOwner?.scheme === SignerScheme.MlDsa87;

  const dailyLimit = summary.policy.sessionDailyLimit;
  const spent = summary.spending.spentInWindow;
  const pct = dailyLimit > 0n ? Math.min(100, Number((spent * 100n) / dailyLimit)) : 0;

  const pending = summary.pendingRecovery;
  const remainingSecs = pending ? Math.max(0, Number(pending.executableAfter) - nowSecs) : 0;

  return (
    <div className="space-y-6">
      {error && (
        <div
          role="alert"
          className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-700"
        >
          {error}
        </div>
      )}

      {notice && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-800">
          {notice}
        </div>
      )}

      <section className="rounded-xl border border-neutral-200 bg-white">
        <div className="flex items-center justify-between border-b border-neutral-200 px-5 py-3.5">
          <h2 className="text-sm font-semibold text-neutral-900">Keys</h2>
          {sponsor && (
            <button
              disabled={!!busy}
              onClick={handleRotateToMlDsa87}
              className="rounded-lg border border-neutral-300 bg-white px-3 py-1.5 text-xs font-medium text-neutral-800 hover:bg-neutral-50 disabled:opacity-40"
            >
              {busy === "Rotating..."
                ? busy
                : alreadyMlDsa87
                ? "Rotate ML-DSA-87 key"
                : "Upgrade to ML-DSA-87"}
            </button>
          )}
        </div>

        <table className="w-full text-left text-xs">
          <thead className="border-b border-neutral-100 bg-neutral-50/70 text-neutral-500">
            <tr>
              <th className="px-5 py-2.5 font-medium">Name</th>
              <th className="px-3 py-2.5 font-medium">Algorithm</th>
              <th className="px-3 py-2.5 font-medium">Role</th>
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
                      ? "Daily"
                      : "Guardian"}
                  </td>
                  <td className="px-5 py-3 text-right">
                    <span
                      className={s.active ? "text-emerald-700" : "text-neutral-400 line-through"}
                    >
                      {s.active ? "Active" : "Disabled"}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>

      <section className="divide-y divide-neutral-200 rounded-xl border border-neutral-200 bg-white">
        <div className="flex items-center justify-between gap-4 p-5">
          <div>
            <div className="text-sm font-medium text-neutral-900">Q-Day Lock</div>
            <p className="mt-0.5 text-xs text-neutral-500">
              {summary.policy.qDayLocked
                ? "Classical keys are permanently disabled."
                : "Permanently disable classical keys."}
            </p>
          </div>
          {summary.policy.qDayLocked ? (
            <span className="rounded-md bg-neutral-900 px-2.5 py-1 text-xs font-medium text-white">
              Locked
            </span>
          ) : sponsor ? (
            <button
              disabled={!!busy}
              onClick={handleQDayLock}
              className="rounded-lg border border-red-300 bg-white px-3.5 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-40"
            >
              {busy === "Locking..." ? busy : "Lock"}
            </button>
          ) : (
            <span className="text-xs text-neutral-500">Unlocked</span>
          )}
        </div>

        <div className="p-5">
          <div className="flex items-baseline justify-between text-xs">
            <span className="font-medium text-neutral-900">Daily limit</span>
            <span className="font-mono tabular-nums text-neutral-600">
              {dailyLimit > 0n
                ? `${formatXlm(spent)} / ${formatXlm(dailyLimit)} XLM`
                : "Disabled"}
            </span>
          </div>
          {dailyLimit > 0n ? (
            <>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-neutral-100">
                <div
                  className="h-full rounded-full bg-neutral-900 transition-all"
                  style={{ width: `${pct}%` }}
                />
              </div>
              <div className="mt-1.5 text-[11px] text-neutral-500">
                Max {formatXlm(summary.policy.sessionTxLimit)} XLM per transfer
              </div>
            </>
          ) : (
            <div className="mt-1 text-xs text-neutral-500">
              Owner key required for all transfers.
            </div>
          )}
        </div>

        <div className="p-5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <div className="text-sm font-medium text-neutral-900">Recovery</div>
              <p className="mt-0.5 text-xs text-neutral-500">
                {summary.policy.guardianThreshold > 0
                  ? `${summary.policy.guardianThreshold} guardians · ${summary.policy.recoveryDelaySecs.toString()}s delay`
                  : "Not configured on this account."}
              </p>
            </div>
            {!pending && sponsor && summary.policy.guardianThreshold > 0 && (
              <button
                disabled={!!busy}
                onClick={handleInitiateRecovery}
                className="rounded-lg border border-neutral-300 bg-white px-3.5 py-1.5 text-xs font-medium text-neutral-800 hover:bg-neutral-50 disabled:opacity-40"
              >
                {busy === "Starting recovery..." ? busy : "Start recovery"}
              </button>
            )}
          </div>

          {pending && (
            <div className="mt-3.5 rounded-lg border border-amber-200 bg-amber-50/70 p-3.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-neutral-900">
                  New owner: {pending.newOwnerLabel}
                </span>
                <span className="font-mono tabular-nums text-amber-800">
                  {remainingSecs > 0 ? `${remainingSecs}s` : "Ready"}
                </span>
              </div>
              {sponsor && (
                <div className="mt-3 flex gap-2">
                  <button
                    disabled={!!busy || remainingSecs > 0}
                    onClick={handleExecuteRecovery}
                    className="rounded-lg bg-neutral-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-neutral-800 disabled:opacity-40"
                  >
                    Execute
                  </button>
                  <button
                    disabled={!!busy}
                    onClick={handleCancelRecovery}
                    className="rounded-lg border border-neutral-300 bg-white px-3 py-1.5 text-xs font-medium text-neutral-700 hover:bg-neutral-50 disabled:opacity-40"
                  >
                    Cancel
                  </button>
                </div>
              )}
            </div>
          )}
        </div>

        {keypairs.length > 0 && (
          <form onSubmit={handleExportKeystore} className="p-5">
            <div className="text-sm font-medium text-neutral-900">Backup</div>
            <div className="mt-2.5 flex gap-2">
              <input
                type="password"
                value={exportPass}
                onChange={(e) => setExportPass(e.target.value)}
                placeholder="Passphrase"
                className="flex-1 rounded-lg border border-neutral-300 bg-white px-3 py-2 text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
              />
              <button
                type="submit"
                className="rounded-lg border border-neutral-300 bg-white px-3.5 py-2 text-xs font-medium text-neutral-800 hover:bg-neutral-50"
              >
                Export
              </button>
            </div>
          </form>
        )}
      </section>
    </div>
  );
}
