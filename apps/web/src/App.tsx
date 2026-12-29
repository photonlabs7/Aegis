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
import { formatFriendlyError } from "./lib/errors";
import { clearSession, loadSession, saveSession } from "./lib/session";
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
  const initialSession = useMemo(() => loadSession(), []);

  const [tab, setTab] = useState<Tab>(
    initialSession && !initialSession.sponsor ? "security" : "account"
  );
  const [accountAddress, setAccountAddress] = useState<string | null>(
    initialSession?.accountAddress ?? null
  );
  const [sponsor, setSponsor] = useState<Keypair | null>(initialSession?.sponsor ?? null);
  const [keypairs, setKeypairs] = useState<AegisKeypair[]>(initialSession?.keypairs ?? []);
  const [backedUp, setBackedUp] = useState<boolean>(initialSession?.backedUp ?? true);
  const [summary, setSummary] = useState<AccountSummary | null>(null);
  const [balance, setBalance] = useState<bigint>(0n);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [history, setHistory] = useState<HistoryEntry[]>([]);

  const refreshAccount = useCallback(
    async (addr: string) => {
      setLoading(true);
      setLoadError(null);
      try {
        const [s, bal] = await Promise.all([
          client.getAccountSummary(addr),
          client.getXlmBalance(addr),
        ]);
        setSummary(s);
        setBalance(bal);
      } catch (err) {
        setLoadError(
          formatFriendlyError(
            err,
            "Could not load this Aegis contract account on Stellar Testnet."
          )
        );
        // If we haven't loaded any summary yet, return to setup screen with error shown
        setSummary((prev) => {
          if (!prev) {
            clearSession();
            setAccountAddress(null);
          }
          return prev;
        });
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

  useEffect(() => {
    if (accountAddress && summary) {
      saveSession({ accountAddress, sponsor, keypairs, backedUp });
    }
  }, [accountAddress, summary, sponsor, keypairs, backedUp]);

  function handleVaultReady(payload: VaultCreatedPayload) {
    setLoadError(null);
    setSummary(null);
    setAccountAddress(payload.accountAddress);
    setSponsor(payload.sponsor);
    setKeypairs(payload.keypairs);
    setBackedUp(Boolean(payload.backedUp));
    const items: HistoryEntry[] = [];
    if (payload.deployTxHash) {
      items.push({
        label: "Account created",
        hash: payload.deployTxHash,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${payload.deployTxHash}`,
        timestamp: new Date().toLocaleTimeString(),
      });
    }
    if (payload.fundTxHash) {
      items.push({
        label: payload.fundLabel ?? "Funded 500 XLM",
        hash: payload.fundTxHash,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${payload.fundTxHash}`,
        timestamp: new Date().toLocaleTimeString(),
      });
    }
    setHistory(items);
    setTab("account");
  }

  function handleInspectAddress(addr: string) {
    setLoadError(null);
    setSummary(null);
    setAccountAddress(addr);
    setSponsor(null);
    setKeypairs([]);
    setBackedUp(true);
    setHistory([]);
    setTab("security");
  }

  function handleSwitchAccount() {
    clearSession();
    setLoadError(null);
    setAccountAddress(null);
    setSummary(null);
    setSponsor(null);
    setKeypairs([]);
    setBackedUp(true);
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

  const isReadOnly = Boolean(summary && !sponsor);

  return (
    <div className="min-h-screen flex flex-col">
      <header className="border-b border-neutral-200 bg-white">
        <div className="mx-auto flex h-14 max-w-2xl items-center justify-between px-5">
          <div className="flex items-center gap-2.5">
            <button
              onClick={() => setTab(isReadOnly ? "security" : "account")}
              className="inline-flex items-center gap-2 text-sm font-semibold tracking-tight text-neutral-900 hover:opacity-75"
            >
              <svg
                xmlns="http://www.w3.org/2000/svg"
                viewBox="0 0 512 512"
                fill="none"
                className="h-5 w-5"
                aria-hidden="true"
              >
                <path
                  fillRule="evenodd"
                  clipRule="evenodd"
                  d="M256 48L426 112V244C426 352 352 428 256 462C160 428 86 352 86 244V112L256 48ZM256 126L156 348H206L256 234L306 348H356L256 126Z"
                  fill="currentColor"
                />
                <path d="M256 296L280 320L256 344L232 320L256 296Z" fill="#FFFFFF" />
              </svg>
              <span>Aegis</span>
            </button>
            <span className="inline-flex items-center gap-1.5 text-xs text-neutral-500">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              Testnet
            </span>
          </div>

          <nav className="flex items-center gap-5 text-xs font-medium">
            {!summary ? (
              <>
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
                  onClick={() => setTab("verify")}
                  className={
                    tab === "verify"
                      ? "text-neutral-900"
                      : "text-neutral-500 hover:text-neutral-900"
                  }
                >
                  Verify
                </button>
              </>
            ) : isReadOnly ? (
              <>
                <button
                  onClick={() => setTab("security")}
                  className={
                    tab !== "verify"
                      ? "text-neutral-900"
                      : "text-neutral-500 hover:text-neutral-900"
                  }
                >
                  Overview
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
              </>
            ) : (
              <>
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
                  onClick={() => setTab("security")}
                  className={
                    tab === "security"
                      ? "text-neutral-900"
                      : "text-neutral-500 hover:text-neutral-900"
                  }
                >
                  Security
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
              </>
            )}
          </nav>
        </div>
      </header>

      <main className="mx-auto w-full max-w-2xl flex-1 px-5 py-10">
        {loadError && (
          <div
            role="alert"
            className="mb-6 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-700"
          >
            {loadError}
          </div>
        )}

        {summary && tab !== "verify" && (
          <>
            <div className="mb-6 flex flex-wrap items-end justify-between gap-4 border-b border-neutral-200 pb-6">
              <div>
                <div className="flex items-center gap-2 text-xs text-neutral-500">
                  <span>Balance</span>
                  {summary.policy.qDayLocked && (
                    <span className="rounded bg-neutral-900 px-1.5 py-0.5 text-[10px] font-medium text-white">
                      Locked
                    </span>
                  )}
                  {isReadOnly && (
                    <span className="rounded bg-neutral-200 px-1.5 py-0.5 text-[10px] text-neutral-700">
                      Read-only
                    </span>
                  )}
                </div>
                <div className="mt-1 font-mono text-3xl font-semibold tabular-nums tracking-tight text-neutral-900">
                  {formatXlm(balance)}{" "}
                  <span className="text-base font-normal text-neutral-500">XLM</span>
                </div>
                <div className="mt-2 flex items-center gap-2 font-mono text-xs text-neutral-500">
                  <span>{shortAddr(summary.accountAddress, 8, 6)}</span>
                  <button
                    onClick={copyAddress}
                    className="hover:text-neutral-900"
                    title="Copy address"
                  >
                    {copied ? (
                      <Check className="h-3.5 w-3.5 text-emerald-600" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                  <a
                    href={`${TESTNET_EXPLORER_CONTRACT}${summary.accountAddress}`}
                    target="_blank"
                    rel="noreferrer"
                    className="hover:text-neutral-900"
                    title="View on explorer"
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
                  onClick={handleSwitchAccount}
                  className="rounded-lg border border-neutral-300 bg-white px-3 py-1.5 text-xs font-medium text-neutral-700 hover:bg-neutral-50"
                >
                  Switch
                </button>
              </div>
            </div>

            {!backedUp && keypairs.length > 0 && (
              <div className="mb-6 flex items-center justify-between gap-3 rounded-lg border border-neutral-200 bg-white px-4 py-2.5 text-xs text-neutral-600">
                <span>Export a backup under Security to keep your keys across sessions.</span>
                <button
                  onClick={() => setTab("security")}
                  className="shrink-0 font-medium text-neutral-900 underline decoration-neutral-300 underline-offset-2"
                >
                  Backup
                </button>
              </div>
            )}
          </>
        )}

        {tab === "verify" ? (
          <VerifierPlayground client={client} />
        ) : loading && accountAddress && !summary ? (
          <div className="rounded-xl border border-neutral-200 bg-white px-5 py-10 text-center text-xs text-neutral-500">
            Loading account from Stellar Testnet…
          </div>
        ) : !summary ? (
          <VaultSetup
            client={client}
            onVaultReady={handleVaultReady}
            onInspectAddress={handleInspectAddress}
          />
        ) : tab === "account" && sponsor ? (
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
                  Activity
                </div>
                <div className="divide-y divide-neutral-100">
                  {history.map((h) => (
                    <div
                      key={h.hash}
                      className="flex items-center justify-between gap-2 px-5 py-3 text-xs"
                    >
                      <span className="text-neutral-800">{h.label}</span>
                      <a
                        href={h.explorerUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 font-mono text-neutral-500 hover:text-neutral-900"
                      >
                        {shortAddr(h.hash, 6, 4)}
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
            onAddLocalKeypair={(kp) => {
              setKeypairs((prev) => [...prev, kp]);
              setBackedUp(false);
            }}
            onBackedUp={() => setBackedUp(true)}
            onTxComplete={handleTxComplete}
          />
        )}
      </main>

      <footer className="border-t border-neutral-200 bg-white">
        <div className="mx-auto flex max-w-2xl items-center justify-between px-5 py-4 text-xs text-neutral-500">
          <span>Aegis</span>
          <div className="flex gap-4 font-mono">
            <a
              href={DEPLOYMENT.explorer.pqFactory}
              target="_blank"
              rel="noreferrer"
              className="hover:text-neutral-900"
            >
              Factory
            </a>
            <a
              href={DEPLOYMENT.explorer.mlDsaVerifier}
              target="_blank"
              rel="noreferrer"
              className="hover:text-neutral-900"
            >
              Verifier
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
