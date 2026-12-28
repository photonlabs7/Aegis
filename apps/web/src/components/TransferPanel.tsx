import React, { useMemo, useState } from "react";
import {
  AccountSummary,
  AegisClient,
  AegisKeypair,
  AuthMode,
  Keypair,
  SCHEME_SPECS,
  SignerRole,
  TxResult,
  bytesToHex,
  fundWithFriendbot,
  isPostQuantumScheme,
} from "@aegis/sdk";
import { formatXlm, parseXlmToStroops } from "../lib/config";
import { formatFriendlyError } from "../lib/errors";
import { ArrowUpRight } from "lucide-react";

function pickAutoSigners(
  usableKeys: AegisKeypair[],
  summary: AccountSummary,
  amountStr: string
): { keys: AegisKeypair[]; reason: string } {
  if (usableKeys.length === 0) return { keys: [], reason: "Read-only" };

  let amountStroops = 0n;
  try {
    amountStroops = parseXlmToStroops(amountStr);
  } catch {
    amountStroops = 0n;
  }

  const owners = usableKeys.filter((k) => k.role === SignerRole.Owner);
  const sessions = usableKeys.filter((k) => k.role === SignerRole.Session);
  const pqOwners = owners.filter((k) => isPostQuantumScheme(k.scheme));
  const classicalOwners = owners.filter((k) => !isPostQuantumScheme(k.scheme));

  // HybridRequired always needs at least 1 PQ + 1 classical signer
  if (!summary.policy.qDayLocked && summary.policy.authMode === AuthMode.HybridRequired) {
    const picked: AegisKeypair[] = [];
    if (pqOwners[0]) picked.push(pqOwners[0]);
    if (classicalOwners[0]) picked.push(classicalOwners[0]);
    return { keys: picked, reason: "Hybrid protection" };
  }

  // PurePQ / Q-Day Locked / Flexible: prefer fast daily session key when within cap
  const pqSessions = sessions.filter((k) => isPostQuantumScheme(k.scheme));
  const remainingDaily =
    summary.policy.sessionDailyLimit > summary.spending.spentInWindow
      ? summary.policy.sessionDailyLimit - summary.spending.spentInWindow
      : 0n;

  if (
    pqSessions.length > 0 &&
    summary.policy.sessionTxLimit > 0n &&
    amountStroops > 0n &&
    amountStroops <= summary.policy.sessionTxLimit &&
    amountStroops <= remainingDaily &&
    pqSessions[0].weight >= summary.policy.transferThreshold
  ) {
    return {
      keys: [pqSessions[0]],
      reason: `Daily key · max ${formatXlm(summary.policy.sessionTxLimit)} XLM`,
    };
  }

  // Otherwise use PQ owner keys meeting adminThreshold
  const picked: AegisKeypair[] = [];
  let weight = 0;
  for (const k of pqOwners) {
    picked.push(k);
    weight += k.weight;
    if (weight >= summary.policy.adminThreshold) break;
  }
  return { keys: picked, reason: "Main key · no limit" };
}

export function TransferPanel({
  client,
  summary,
  sponsor,
  keypairs,
  onTxComplete,
}: {
  client: AegisClient;
  summary: AccountSummary;
  sponsor: Keypair | null;
  keypairs: AegisKeypair[];
  onTxComplete: (tx: TxResult, label: string) => void;
}) {
  const [recipient, setRecipient] = useState("");
  const [amount, setAmount] = useState("25");
  const [manualMode, setManualMode] = useState(false);
  const [manualIds, setManualIds] = useState<string[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastTx, setLastTx] = useState<TxResult | null>(null);

  const usableKeys = useMemo(() => {
    const activeIds = new Set(
      summary.signers.filter((s) => s.active).map((s) => bytesToHex(s.keyId))
    );
    return keypairs.filter(
      (k) => k.role !== SignerRole.Guardian && activeIds.has(k.keyIdHex)
    );
  }, [keypairs, summary.signers]);

  const auto = useMemo(
    () => pickAutoSigners(usableKeys, summary, amount),
    [usableKeys, summary, amount]
  );

  const selectedKeys = manualMode
    ? usableKeys.filter((k) => manualIds.includes(k.keyIdHex))
    : auto.keys;

  function toggleManualMode() {
    if (!manualMode) {
      setManualIds(auto.keys.map((k) => k.keyIdHex));
    }
    setManualMode((m) => !m);
  }

  function toggleKey(id: string) {
    setManualIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  async function generateRecipient() {
    setBusy("Creating address...");
    setError(null);
    try {
      const kp = Keypair.random();
      await fundWithFriendbot(kp.publicKey());
      setRecipient(kp.publicKey());
    } catch (err) {
      setError(formatFriendlyError(err, "Could not create a test recipient address."));
    } finally {
      setBusy(null);
    }
  }

  async function handleSend(e: React.FormEvent) {
    e.preventDefault();
    if (!sponsor) {
      setError("This account is open in read-only mode.");
      return;
    }
    if (!recipient.trim()) {
      setError("Enter a recipient address.");
      return;
    }
    if (selectedKeys.length === 0) {
      setError("Select a signing key.");
      return;
    }

    setError(null);
    setLastTx(null);
    try {
      const stroops = parseXlmToStroops(amount);
      setBusy("Sending...");
      const tx = await client.transferToken({
        sponsor,
        accountAddress: summary.accountAddress,
        to: recipient.trim(),
        amountStroops: stroops,
        signers: selectedKeys,
      });
      setLastTx(tx);
      onTxComplete(tx, `Sent ${amount} XLM`);
    } catch (err) {
      setError(formatFriendlyError(err, "Transfer failed. Please try again."));
    } finally {
      setBusy(null);
    }
  }

  // Policy hint for manual overrides
  const pqCount = selectedKeys.filter((k) => isPostQuantumScheme(k.scheme)).length;
  const classicalCount = selectedKeys.filter((k) => !isPostQuantumScheme(k.scheme)).length;
  let hint = auto.reason;
  let warn = false;

  if (manualMode) {
    if (selectedKeys.length === 0) {
      hint = "Select at least one key";
      warn = true;
    } else if (
      (summary.policy.qDayLocked || summary.policy.authMode === AuthMode.PurePQ) &&
      classicalCount > 0
    ) {
      hint = "Classical keys are disabled";
      warn = true;
    } else if (
      summary.policy.authMode === AuthMode.HybridRequired &&
      (pqCount === 0 || classicalCount === 0)
    ) {
      hint = "Hybrid mode needs both keys";
      warn = true;
    } else {
      hint = "Manual selection";
    }
  }

  return (
    <form
      onSubmit={handleSend}
      className="space-y-4 rounded-xl border border-neutral-200 bg-white p-5"
    >
      <div className="flex items-baseline justify-between gap-2">
        <h2 className="text-sm font-semibold text-neutral-900">Send</h2>
        <span className={`text-xs ${warn ? "text-amber-700" : "text-neutral-500"}`}>{hint}</span>
      </div>

      <div className="grid gap-3 sm:grid-cols-3">
        <div className="sm:col-span-2">
          <div className="flex items-center justify-between">
            <label className="text-xs font-medium text-neutral-700">To</label>
            <button
              type="button"
              disabled={!!busy}
              onClick={generateRecipient}
              className="text-xs text-neutral-500 underline decoration-neutral-300 underline-offset-2 hover:text-neutral-900"
            >
              Generate test address
            </button>
          </div>
          <input
            value={recipient}
            onChange={(e) => setRecipient(e.target.value)}
            placeholder="G... or C..."
            className="mt-1.5 w-full rounded-lg border border-neutral-300 bg-white px-3 py-2 font-mono text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
          />
        </div>

        <div>
          <label className="block text-xs font-medium text-neutral-700">Amount (XLM)</label>
          <input
            value={amount}
            onChange={(e) => setAmount(e.target.value)}
            className="mt-1.5 w-full rounded-lg border border-neutral-300 bg-white px-3 py-2 font-mono text-sm tabular-nums text-neutral-900 focus:border-neutral-900 focus:outline-none"
          />
        </div>
      </div>

      {usableKeys.length > 0 && (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-neutral-500">
            <span>
              {manualMode
                ? "Choose keys manually"
                : `Signing with ${selectedKeys
                    .map((k) => `${k.label} (${SCHEME_SPECS[k.scheme].name})`)
                    .join(" + ")}`}
            </span>
            <button
              type="button"
              onClick={toggleManualMode}
              className="text-neutral-600 underline decoration-neutral-300 underline-offset-2 hover:text-neutral-900"
            >
              {manualMode ? "Use automatic" : "Choose keys"}
            </button>
          </div>

          {manualMode && (
            <div className="divide-y divide-neutral-100 rounded-lg border border-neutral-200">
              {usableKeys.map((kp) => {
                const spec = SCHEME_SPECS[kp.scheme];
                const checked = manualIds.includes(kp.keyIdHex);
                return (
                  <label
                    key={kp.keyIdHex}
                    className="flex cursor-pointer items-center justify-between px-3 py-2.5 text-xs hover:bg-neutral-50"
                  >
                    <span className="flex items-center gap-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleKey(kp.keyIdHex)}
                        className="h-3.5 w-3.5 accent-neutral-900"
                      />
                      <span className="font-medium text-neutral-900">{kp.label}</span>
                      <span className="rounded bg-neutral-100 px-1.5 py-0.5 font-mono text-[11px] text-neutral-600">
                        {spec.name}
                      </span>
                    </span>
                    <span className="text-neutral-500">
                      {kp.role === SignerRole.Owner ? "Owner" : "Daily"}
                    </span>
                  </label>
                );
              })}
            </div>
          )}
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
        >
          {error}
        </div>
      )}

      <div className="flex justify-end">
        <button
          type="submit"
          disabled={!!busy || !sponsor}
          className="rounded-lg bg-neutral-900 px-4 py-2 text-sm font-medium text-white hover:bg-neutral-800 disabled:opacity-40"
        >
          {busy ?? "Send"}
        </button>
      </div>

      {lastTx && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-neutral-200 bg-neutral-50 px-3.5 py-2.5 text-xs">
          <span className="font-medium text-emerald-700">
            Confirmed · {lastTx.telemetry.map((t) => SCHEME_SPECS[t.scheme].name).join(" + ")}
          </span>
          <a
            href={lastTx.explorerUrl}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 font-mono text-neutral-600 hover:text-neutral-900"
          >
            {lastTx.hash.slice(0, 8)}…{lastTx.hash.slice(-4)}
            <ArrowUpRight className="h-3.5 w-3.5" />
          </a>
        </div>
      )}
    </form>
  );
}
