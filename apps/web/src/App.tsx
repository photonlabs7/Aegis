import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AccountSummary,
  AegisClient,
  AegisKeypair,
  Keypair,
  TESTNET_EXPLORER_CONTRACT,
  TxResult,
} from "@aegis/sdk";
import { DEPLOYMENT, formatXlm, shortAddr } from "./lib/config";
import { VaultCreatedPayload, VaultSetup } from "./components/VaultSetup";
import { TransferPanel } from "./components/TransferPanel";
import { SecurityPanel } from "./components/SecurityPanel";
import { VerifierPlayground } from "./components/VerifierPlayground";
import { ArrowUpRight, Check, Copy, RefreshCw } from "lucide-react";

type Tab = "account" | "security" | "verify";

interface HistoryEntry {
  label: string;
  hash: string;
  explorerUrl: string;
  timestamp: string;
}

export default function App() {
  const client = useMemo(() => new AegisClient(DEPLOYMENT.rpcUrl), []);
  const [tab, setTab] = useState<Tab>("account");
  const [accountAddress, setAccountAddress] = useState<string | null>(null);
  const [sponsor, setSponsor] = useState<Keypair | null>(null);
  const [keypairs, setKeypairs] = useState<AegisKeypair[]>([]);
  const [summary, setSummary] = useState<AccountSummary | null>(null);
  const [balance, setBalance] = useState<bigint>(0n);
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const [history, setHistory] = useState<HistoryEntry[]>([]);

  const refreshAccount = useCallback(
    async (addr: string) => {
      setLoading(true);
      try {
        const [s, bal] = await Promise.all([
          client.getAccountSummary(addr),
          client.getXlmBalance(addr),
        ]);
        setSummary(s);
        setBalance(bal);
      } finally {
        setLoading(false);
      }
    },
    [client]
  );

  useEffect(() => {
    if (accountAddress) {
      refreshAccount(accountAddress);
    }
  }, [accountAddress, refreshAccount]);

  function handleVaultReady(payload: VaultCreatedPayload) {
    setAccountAddress(payload.accountAddress);
    setSponsor(payload.sponsor);
    setKeypairs(payload.keypairs);
    const items: HistoryEntry[] = [];
    if (payload.deployTxHash) {
      items.push({
        label: "Account deployed",
        hash: payload.deployTxHash,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${payload.deployTxHash}`,
        timestamp: new Date().toLocaleTimeString(),
      });
    }
    if (payload.fundTxHash) {
      items.push({
        label: "Funded 500 XLM",
        hash: payload.fundTxHash,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${payload.fundTxHash}`,
        timestamp: new Date().toLocaleTimeString(),
      });
    }
    setHistory(items);
    setTab("account");
  }

  function handleInspectAddress(addr: string) {
    setAccountAddress(addr);
    setSponsor(null);
    setKeypairs([]);
    setHistory([]);
    setTab("account");
  }

  function handleTxComplete(tx: TxResult, label: string) {
    setHistory((prev) => [
      {
        label,
        hash: tx.hash,
        explorerUrl: tx.explorerUrl,
        timestamp: new Date().toLocaleTimeString(),
      },
      ...prev,
    ]);
    if (accountAddress) {
      refreshAccount(accountAddress);
    }
  }

  function copyAddress() {
    if (!summary) return;
    navigator.clipboard.writeText(summary.accountAddress);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  return (
    <div className="min-h-screen flex flex-col">
      {/* Top Bar */}
      <header className="border-b border-neutral-200 bg-white">
        <div className="mx-auto flex h-14 max-w-3xl items-center justify-between px-5">
          <div className="flex items-center gap-3">
            <span className="text-sm font-semibold tracking-tight text-neutral-900">Aegis</span>
            <span className="inline-flex items-center gap-1.5 text-xs text-neutral-500">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              Stellar Testnet
            </span>
          </div>

          <nav className="flex items-center gap-5 text-xs font-medium">
            <button
              onClick={() => setTab("account")}
              className={
                tab === "account"
                  ? "text-neutral-900"
                  : "text-neutral-500 hover:text-neutral-900"
              }
            >
              Account
            </button>
            <button
              disabled={!summary}
              onClick={() => setTab("security")}
              className={
                tab === "security"
                  ? "text-neutral-900"
                  : "text-neutral-500 hover:text-neutral-900 disabled:opacity-35"
              }
            >
              Signers &amp; Policy
            </button>
            <button
              onClick={() => setTab("verify")}
              className={
                tab === "verify"
                  ? "text-neutral-900"
                  : "text-neutral-500 hover:text-neutral-900"
              }
            >
              Verify
            </button>
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-3xl flex-1 px-5 py-10">
        {summary && tab !== "verify" && (
          <div className="mb-8 flex flex-wrap items-end justify-between gap-4 border-b border-neutral-200 pb-6">
            <div>
              <div className="flex items-center gap-2 text-xs text-neutral-500">
                <span>Balance</span>
                {summary.policy.qDayLocked && (
                  <span className="rounded bg-neutral-900 px-1.5 py-0.5 font-mono text-[10px] text-white">
                    Q-Day Locked
                  </span>
                )}
                {!sponsor && (
                  <span className="rounded bg-neutral-200 px-1.5 py-0.5 text-[10px] text-neutral-700">
                    Read-only
                  </span>
                )}
              </div>
              <div className="mt-1 font-mono text-3xl font-semibold tabular-nums tracking-tight text-neutral-900">
                {formatXlm(balance)}{" "}
                <span className="text-base font-normal text-neutral-500">XLM</span>
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2 font-mono text-xs text-neutral-600">
                <span>{shortAddr(summary.accountAddress, 10, 8)}</span>
                <button
                  onClick={copyAddress}
                  className="text-neutral-400 hover:text-neutral-900"
                  title="Copy full address"
                >
                  {copied ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                </button>
                <a
                  href={`${TESTNET_EXPLORER_CONTRACT}${summary.accountAddress}`}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-0.5 text-neutral-400 hover:text-neutral-900"
                  title="View on Stellar Expert"
                >
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </a>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => accountAddress && refreshAccount(accountAddress)}
                className="rounded-lg border border-neutral-300 bg-white p-2 text-neutral-600 hover:bg-neutral-50 hover:text-neutral-900"
                title="Refresh"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              </button>
              <button
                onClick={() => {
                  setAccountAddress(null);
                  setSummary(null);
                  setSponsor(null);
                  setKeypairs([]);
                  setHistory([]);
                }}
                className="rounded-lg border border-neutral-300 bg-white px-3 py-1.5 text-xs font-medium text-neutral-700 hover:bg-neutral-50"
              >
                Switch account
              </button>
            </div>
          </div>
        )}

        {tab === "verify" ? (
          <VerifierPlayground client={client} />
        ) : !summary ? (
          <VaultSetup
            client={client}
            onVaultReady={handleVaultReady}
            onInspectAddress={handleInspectAddress}
          />
        ) : tab === "account" ? (
          <div className="space-y-6">
            <TransferPanel
              client={client}
              summary={summary}
              sponsor={sponsor}
              keypairs={keypairs}
              onTxComplete={handleTxComplete}
            />

            {history.length > 0 && (
              <section className="rounded-xl border border-neutral-200 bg-white">
                <div className="border-b border-neutral-200 px-5 py-3 text-xs font-semibold text-neutral-900">
                  Recent activity
                </div>
                <div className="divide-y divide-neutral-100">
                  {history.map((h) => (
                    <div
                      key={h.hash}
                      className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 text-xs"
                    >
                      <div>
                        <span className="font-medium text-neutral-900">{h.label}</span>
                        <span className="ml-2 text-neutral-400">{h.timestamp}</span>
                      </div>
                      <a
                        href={h.explorerUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 font-mono text-neutral-600 hover:text-neutral-900"
                      >
                        {shortAddr(h.hash, 8, 6)}
                        <ArrowUpRight className="h-3.5 w-3.5" />
                      </a>
                    </div>
                  ))}
                </div>
              </section>
            )}
          </div>
        ) : (
          <SecurityPanel
            client={client}
            summary={summary}
            sponsor={sponsor}
            keypairs={keypairs}
            onAddLocalKeypair={(kp) => setKeypairs((prev) => [...prev, kp])}
            onTxComplete={handleTxComplete}
          />
        )}
      </main>

      {/* Footer */}
      <footer className="border-t border-neutral-200 bg-white">
        <div className="mx-auto flex max-w-3xl flex-wrap items-center justify-between gap-2 px-5 py-4 text-xs text-neutral-500">
          <span>Aegis · Quantum-Safe Smart Account on Stellar</span>
          <div className="flex gap-4 font-mono">
            <a
              href={DEPLOYMENT.explorer.pqFactory}
              target="_blank"
              rel="noreferrer"
              className="hover:text-neutral-900"
            >
              Factory {shortAddr(DEPLOYMENT.contracts.pqFactory, 5, 4)}
            </a>
            <a
              href={DEPLOYMENT.explorer.mlDsaVerifier}
              target="_blank"
              rel="noreferrer"
              className="hover:text-neutral-900"
            >
              Verifier {shortAddr(DEPLOYMENT.contracts.mlDsaVerifier, 5, 4)}
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
