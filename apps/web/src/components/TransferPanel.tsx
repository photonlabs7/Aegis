import React, { useState } from "react";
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
  const [selectedIds, setSelectedIds] = useState<string[]>(() =>
    keypairs
      .filter((k) => k.role !== SignerRole.Guardian)
      .slice(0, summary.policy.authMode === AuthMode.HybridRequired ? 2 : 1)
      .map((k) => k.keyIdHex)
  );
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastTx, setLastTx] = useState<TxResult | null>(null);

  const activeIds = new Set(
    summary.signers.filter((s) => s.active).map((s) => bytesToHex(s.keyId))
  );
  const usableKeys = keypairs.filter(
    (k) => k.role !== SignerRole.Guardian && activeIds.has(k.keyIdHex)
  );
  const selectedKeys = usableKeys.filter((k) => selectedIds.includes(k.keyIdHex));

  function toggleKey(id: string) {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  async function generateRecipient() {
    setBusy("Creating address...");
    setError(null);
    try {
      const kp = Keypair.random();
      await fundWithFriendbot(kp.publicKey());
      setRecipient(kp.publicKey());
    } catch (err) {
      setError(formatFriendlyError(err, "Action failed. Please try again."));
    } finally {
      setBusy(null);
    }
  }

  async function handleSend(e: React.FormEvent) {
    e.preventDefault();
    if (!sponsor) {
      setError("Read-only mode.");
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
      setError(formatFriendlyError(err, "Action failed. Please try again."));
    } finally {
      setBusy(null);
    }
  }

  const pqCount = selectedKeys.filter((k) => isPostQuantumScheme(k.scheme)).length;
  const classicalCount = selectedKeys.filter((k) => !isPostQuantumScheme(k.scheme)).length;
  const ownerWeight = selectedKeys
    .filter((k) => k.role === SignerRole.Owner)
    .reduce((a, b) => a + b.weight, 0);
  const totalWeight = selectedKeys.reduce((a, b) => a + b.weight, 0);

  let statusText = "";
  let warn = false;
  if (usableKeys.length === 0) {
    statusText = "Read-only";
  } else if (selectedKeys.length === 0) {
    statusText = "Select a key";
    warn = true;
  } else if (
    (summary.policy.qDayLocked || summary.policy.authMode === AuthMode.PurePQ) &&
    classicalCount > 0
  ) {
    statusText = "Classical keys disabled";
    warn = true;
  } else if (
    summary.policy.authMode === AuthMode.HybridRequired &&
    (pqCount === 0 || classicalCount === 0)
  ) {
    statusText = "Needs ML-DSA + classical key";
    warn = true;
  } else if (ownerWeight >= summary.policy.adminThreshold) {
    statusText = "No limit";
  } else if (totalWeight >= summary.policy.transferThreshold && summary.policy.sessionTxLimit > 0n) {
    statusText = `Max ${formatXlm(summary.policy.sessionTxLimit)} XLM`;
  } else {
    statusText = "Not enough weight";
    warn = true;
  }

  return (
    <form
      onSubmit={handleSend}
      className="space-y-4 rounded-xl border border-neutral-200 bg-white p-5"
    >
      <div className="flex items-baseline justify-between gap-2">
        <h2 className="text-sm font-semibold text-neutral-900">Send</h2>
        <span className={`text-xs ${warn ? "text-amber-700" : "text-neutral-500"}`}>
          {statusText}
        </span>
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
        <div>
          <div className="text-xs font-medium text-neutral-700">Sign with</div>
          <div className="mt-1.5 divide-y divide-neutral-100 rounded-lg border border-neutral-200">
            {usableKeys.map((kp) => {
              const spec = SCHEME_SPECS[kp.scheme];
              const checked = selectedIds.includes(kp.keyIdHex);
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
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 break-all">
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
            Confirmed ·{" "}
            {lastTx.telemetry.map((t) => SCHEME_SPECS[t.scheme].name).join(" + ")}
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
