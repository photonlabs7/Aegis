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
  fundWithFriendbot,
  isPostQuantumScheme,
} from "@aegis/sdk";
import { formatXlm, parseXlmToStroops } from "../lib/config";
import {
  ArrowUpRight,
  CheckCircle2,
  ExternalLink,
  Send,
  ShieldAlert,
  Sparkles,
} from "lucide-react";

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

  const usableKeys = keypairs.filter((k) => {
    const onChain = summary.signers.find(
      (s) =>
        Array.from(s.keyId)
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("") === k.keyIdHex
    );
    return k.role !== SignerRole.Guardian && onChain?.active !== false;
  });

  const selectedKeys = usableKeys.filter((k) => selectedIds.includes(k.keyIdHex));

  function toggleKey(id: string) {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  async function generateRecipient() {
    setBusy("Creating & funding fresh Testnet recipient...");
    setError(null);
    try {
      const kp = Keypair.random();
      await fundWithFriendbot(kp.publicKey());
      setRecipient(kp.publicKey());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleSend() {
    if (!sponsor) {
      setError("Read-only mode: deploy or restore a vault to sign transactions.");
      return;
    }
    if (!recipient.trim()) {
      setError("Enter a recipient address or click Generate Testnet Recipient.");
      return;
    }
    if (selectedKeys.length === 0) {
      setError("Select at least one signer key.");
      return;
    }

    setError(null);
    setLastTx(null);
    try {
      const stroops = parseXlmToStroops(amount);
      setBusy("Signing authorization payload with ML-DSA & submitting to Stellar Testnet...");
      const tx = await client.transferToken({
        sponsor,
        accountAddress: summary.accountAddress,
        to: recipient.trim(),
        amountStroops: stroops,
        signers: selectedKeys,
      });
      setLastTx(tx);
      onTxComplete(
        tx,
        `Transfer ${amount} XLM (${selectedKeys.map((k) => SCHEME_SPECS[k.scheme].name).join(" + ")})`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  // Pre-flight policy status hint
  const pqCount = selectedKeys.filter((k) => isPostQuantumScheme(k.scheme)).length;
  const classicalCount = selectedKeys.filter((k) => !isPostQuantumScheme(k.scheme)).length;
  const ownerWeight = selectedKeys
    .filter((k) => k.role === SignerRole.Owner)
    .reduce((a, b) => a + b.weight, 0);
  const totalWeight = selectedKeys.reduce((a, b) => a + b.weight, 0);

  let preflightMsg = "Ready to sign";
  let preflightOk = true;
  if (selectedKeys.length === 0) {
    preflightMsg = "Select signer(s) below";
    preflightOk = false;
  } else if (
    (summary.policy.qDayLocked || summary.policy.authMode === AuthMode.PurePQ) &&
    classicalCount > 0
  ) {
    preflightMsg = "On-chain will REJECT: PurePQ / Q-Day Lock forbids classical signers";
    preflightOk = false;
  } else if (
    summary.policy.authMode === AuthMode.HybridRequired &&
    (pqCount === 0 || classicalCount === 0)
  ) {
    preflightMsg = "On-chain will REJECT: Hybrid mode requires BOTH ML-DSA + Classical signer";
    preflightOk = false;
  } else if (ownerWeight >= summary.policy.adminThreshold) {
    preflightMsg = `Full Owner Quorum (weight ${ownerWeight}/${summary.policy.adminThreshold}) — uncapped transfer`;
  } else if (totalWeight >= summary.policy.transferThreshold && summary.policy.sessionTxLimit > 0n) {
    preflightMsg = `Session Fast-Path (cap ${formatXlm(summary.policy.sessionTxLimit)} XLM/tx, ${formatXlm(summary.policy.sessionDailyLimit)} XLM/24h)`;
  } else {
    preflightMsg = `On-chain will REJECT: weight ${totalWeight} below threshold`;
    preflightOk = false;
  }

  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 backdrop-blur">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h3 className="text-lg font-semibold text-white">Quantum-Safe XLM Transfer</h3>
          <p className="text-xs text-slate-400">
            Executes native SAC <code>transfer()</code> authorized via{" "}
            <code>pq-account::__check_auth</code>
          </p>
        </div>
        <span
          className={`rounded-full border px-3 py-1 text-xs font-medium ${
            preflightOk
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
              : "border-amber-500/40 bg-amber-500/10 text-amber-300"
          }`}
        >
          {preflightMsg}
        </span>
      </div>

      <div className="mt-5 grid gap-4 md:grid-cols-3">
        <div className="md:col-span-2">
          <div className="flex items-center justify-between">
            <label className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Recipient Address (G... or C...)
            </label>
            <button
              type="button"
              disabled={!!busy}
              onClick={generateRecipient}
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              <Sparkles className="h-3 w-3" />
              Generate Funded Testnet Recipient
            </button>
          </div>
          <input
            value={recipient}
            onChange={(e) => setRecipient(e.target.value)}
            placeholder="G... or C..."
            className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
            Amount (XLM)
          </label>
          <input
            value={amount}
            onChange={(e) => setAmount(e.target.value)}
            className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-white focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </div>

      <div className="mt-5">
        <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
          Select Signing Keys (Try valid quorums OR intentionally test policy rejections!)
        </label>
        <div className="mt-2 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {usableKeys.map((kp) => {
            const spec = SCHEME_SPECS[kp.scheme];
            const checked = selectedIds.includes(kp.keyIdHex);
            return (
              <button
                key={kp.keyIdHex}
                type="button"
                onClick={() => toggleKey(kp.keyIdHex)}
                className={`rounded-xl border p-3 text-left transition ${
                  checked
                    ? "border-cyan-500 bg-cyan-500/10"
                    : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-sm font-semibold text-white">{kp.label}</span>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                      spec.isPostQuantum
                        ? "bg-emerald-500/20 text-emerald-300"
                        : "bg-amber-500/20 text-amber-300"
                    }`}
                  >
                    {spec.name}
                  </span>
                </div>
                <div className="mt-1 flex items-center justify-between text-[11px] text-slate-400">
                  <span>
                    {kp.role === SignerRole.Owner ? "Owner" : "Session"} · Weight {kp.weight}
                  </span>
                  <span className="font-mono">{spec.signatureBytes}B sig</span>
                </div>
              </button>
            );
          })}
          {usableKeys.length === 0 && (
            <div className="col-span-full rounded-xl border border-slate-800 bg-slate-950/40 p-3 text-xs text-slate-400">
              No local signing keys loaded (read-only inspection mode).
            </div>
          )}
        </div>
      </div>

      {error && (
        <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-200">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div className="break-all">{error}</div>
        </div>
      )}

      <div className="mt-5 flex items-center gap-3">
        <button
          disabled={!!busy || !sponsor}
          onClick={handleSend}
          className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-40"
        >
          <Send className="h-4 w-4" />
          {busy ? busy : "Sign & Broadcast on Stellar Testnet"}
        </button>
      </div>

      {lastTx && (
        <div className="mt-5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
              <CheckCircle2 className="h-4 w-4" />
              Confirmed on Stellar Protocol 30 (Ledger #{lastTx.ledger})
            </div>
            <a
              href={lastTx.explorerUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 font-mono text-xs text-cyan-300 hover:underline"
            >
              {lastTx.hash.slice(0, 14)}... <ExternalLink className="h-3.5 w-3.5" />
            </a>
          </div>
          <div className="mt-3 grid gap-2 sm:grid-cols-2">
            {lastTx.telemetry.map((t, i) => (
              <div
                key={`${t.label}-${i}`}
                className="rounded-lg bg-slate-950/70 p-3 font-mono text-xs text-slate-300"
              >
                <div className="flex items-center justify-between text-cyan-300">
                  <span>
                    {t.label} ({SCHEME_SPECS[t.scheme].name})
                  </span>
                  <span>{t.signDurationMs} ms</span>
                </div>
                <div className="mt-1 text-[11px] text-slate-400">
                  PK: {t.publicKeyBytes}B → 32B on-chain ({t.storageSavingsPct}% saved) · Sig:{" "}
                  {t.signatureBytes}B
                </div>
                <div className="mt-0.5 truncate text-[11px] text-slate-500">
                  ctx: {t.domainContext}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
