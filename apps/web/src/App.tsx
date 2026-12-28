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
import {
  Activity,
  Cpu,
  ExternalLink,
  RefreshCw,
  Shield,
  ShieldCheck,
  Wallet,
} from "lucide-react";

type Tab = "vault" | "security" | "playground";

interface HistoryEntry {
  label: string;
  hash: string;
  ledger: number;
  explorerUrl: string;
  timestamp: string;
}

export default function App() {
  const client = useMemo(() => new AegisClient(DEPLOYMENT.rpcUrl), []);
  const [tab, setTab] = useState<Tab>("vault");
  const [accountAddress, setAccountAddress] = useState<string | null>(null);
  const [sponsor, setSponsor] = useState<Keypair | null>(null);
  const [keypairs, setKeypairs] = useState<AegisKeypair[]>([]);
  const [summary, setSummary] = useState<AccountSummary | null>(null);
  const [balance, setBalance] = useState<bigint>(0n);
  const [loading, setLoading] = useState(false);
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
        label: "Deployed Deterministic Aegis C-Account",
        hash: payload.deployTxHash,
        ledger: 0,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${payload.deployTxHash}`,
        timestamp: new Date().toLocaleTimeString(),
      });
    }
    if (payload.fundTxHash) {
      items.push({
        label: "Funded 500 XLM via Native SAC",
        hash: payload.fundTxHash,
        ledger: 0,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${payload.fundTxHash}`,
        timestamp: new Date().toLocaleTimeString(),
      });
    }
    setHistory(items);
    setTab("vault");
  }

  function handleInspectAddress(addr: string) {
    setAccountAddress(addr);
    setSponsor(null);
    setKeypairs([]);
    setHistory([]);
    setTab("vault");
  }

  function handleTxComplete(tx: TxResult, label: string) {
    setHistory((prev) => [
      {
        label,
        hash: tx.hash,
        ledger: tx.ledger,
        explorerUrl: tx.explorerUrl,
        timestamp: new Date().toLocaleTimeString(),
      },
      ...prev,
    ]);
    if (accountAddress) {
      refreshAccount(accountAddress);
    }
  }

  return (
    <div className="min-h-screen pb-16">
      {/* Header */}
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-[#070B14]/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-5 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-indigo-600 shadow-lg shadow-cyan-500/20">
              <Shield className="h-5 w-5 text-white" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-lg font-bold tracking-tight text-white">AEGIS</span>
                <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-cyan-300">
                  PROTOCOL 30 · CAP-0087
                </span>
              </div>
              <div className="text-xs text-slate-400">
                NIST FIPS 204 Quantum-Safe Smart Account on Stellar Testnet
              </div>
            </div>
          </div>

          <nav className="flex items-center gap-1.5 rounded-xl border border-slate-800 bg-slate-900/80 p-1">
            <button
              onClick={() => setTab("vault")}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                tab === "vault"
                  ? "bg-cyan-500 text-slate-950"
                  : "text-slate-300 hover:text-white"
              }`}
            >
              <Wallet className="h-3.5 w-3.5" />
              Smart Account
            </button>
            <button
              disabled={!summary}
              onClick={() => setTab("security")}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition disabled:opacity-35 ${
                tab === "security"
                  ? "bg-cyan-500 text-slate-950"
                  : "text-slate-300 hover:text-white"
              }`}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              Policy &amp; Recovery
            </button>
            <button
              onClick={() => setTab("playground")}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                tab === "playground"
                  ? "bg-cyan-500 text-slate-950"
                  : "text-slate-300 hover:text-white"
              }`}
            >
              <Cpu className="h-3.5 w-3.5" />
              CAP-0087 Playground
            </button>
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-5 pt-8">
        {/* Live Account Banner */}
        {summary && (
          <div className="mb-6 rounded-2xl border border-cyan-500/30 bg-gradient-to-r from-slate-900/90 via-slate-900/80 to-cyan-950/30 p-5">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-2 text-xs text-slate-400">
                  <span>Active Quantum-Safe Contract Account</span>
                  {summary.policy.qDayLocked && (
                    <span className="rounded bg-emerald-500/20 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                      Q-DAY LOCKED
                    </span>
                  )}
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-2">
                  <code className="text-sm font-semibold text-cyan-300 sm:text-base">
                    {summary.accountAddress}
                  </code>
                  <a
                    href={`${TESTNET_EXPLORER_CONTRACT}${summary.accountAddress}`}
                    target="_blank"
                    rel="noreferrer"
                    className="text-slate-400 hover:text-cyan-300"
                  >
                    <ExternalLink className="h-4 w-4" />
                  </a>
                </div>
                <div className="mt-1 font-mono text-[11px] text-slate-500">
                  Domain Context: <span className="text-slate-300">{summary.domainContext}</span>
                </div>
              </div>

              <div className="flex items-center gap-4">
                <div className="text-right">
                  <div className="text-xs text-slate-400">Testnet XLM Balance</div>
                  <div className="font-mono text-2xl font-bold text-white">
                    {formatXlm(balance)}{" "}
                    <span className="text-sm font-normal text-cyan-400">XLM</span>
                  </div>
                </div>
                <button
                  onClick={() => accountAddress && refreshAccount(accountAddress)}
                  className="rounded-xl border border-slate-700 bg-slate-800/80 p-2.5 text-slate-300 hover:border-cyan-500/50 hover:text-white"
                  title="Refresh on-chain state"
                >
                  <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
                </button>
                <button
                  onClick={() => {
                    setAccountAddress(null);
                    setSummary(null);
                    setSponsor(null);
                    setKeypairs([]);
                  }}
                  className="rounded-xl border border-slate-700 bg-slate-800/80 px-3 py-2 text-xs font-medium text-slate-300 hover:text-white"
                >
                  New Vault
                </button>
              </div>
            </div>
          </div>
        )}

        {tab === "playground" ? (
          <VerifierPlayground client={client} />
        ) : !summary ? (
          <VaultSetup
            client={client}
            onVaultReady={handleVaultReady}
            onInspectAddress={handleInspectAddress}
          />
        ) : tab === "vault" ? (
          <div className="space-y-6">
            <TransferPanel
              client={client}
              summary={summary}
              sponsor={sponsor}
              keypairs={keypairs}
              onTxComplete={handleTxComplete}
            />
            {history.length > 0 && (
              <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-5">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <Activity className="h-4 w-4 text-cyan-400" />
                  Confirmed Stellar Protocol 30 Transactions
                </div>
                <div className="mt-3 divide-y divide-slate-800/80">
                  {history.map((h) => (
                    <div
                      key={h.hash}
                      className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs"
                    >
                      <div>
                        <span className="font-medium text-slate-200">{h.label}</span>
                        <span className="ml-2 text-slate-500">{h.timestamp}</span>
                      </div>
                      <a
                        href={h.explorerUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 font-mono text-cyan-400 hover:underline"
                      >
                        {shortAddr(h.hash, 10, 8)}
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    </div>
                  ))}
                </div>
              </div>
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

        {/* Footer Contract Links */}
        <footer className="mt-12 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/80 pt-5 text-xs text-slate-500">
          <div>
            Aegis · Built for <span className="text-slate-300">Stellar Hacks: Full Orbit</span>{" "}
            (Protocol 30 &ldquo;Bell&rdquo; · FIPS 204 ML-DSA)
          </div>
          <div className="flex flex-wrap gap-4 font-mono">
            <a
              href={DEPLOYMENT.explorer.pqFactory}
              target="_blank"
              rel="noreferrer"
              className="hover:text-cyan-400"
            >
              Factory: {shortAddr(DEPLOYMENT.contracts.pqFactory)}
            </a>
            <a
              href={DEPLOYMENT.explorer.mlDsaVerifier}
              target="_blank"
              rel="noreferrer"
              className="hover:text-cyan-400"
            >
              Verifier: {shortAddr(DEPLOYMENT.contracts.mlDsaVerifier)}
            </a>
          </div>
        </footer>
      </main>
    </div>
  );
}
