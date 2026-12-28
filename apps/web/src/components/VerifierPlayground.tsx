import React, { useState } from "react";
import {
  AegisClient,
  SCHEME_SPECS,
  SecurityLevel,
  SignerScheme,
  bytesToHex,
  generateAegisKeypair,
  signWithKeypair,
} from "@aegis/sdk";
import { DEPLOYMENT } from "../lib/config";
import { CheckCircle2, Cpu, ExternalLink, ShieldAlert, ShieldCheck, Zap } from "lucide-react";

const LEVELS = [
  { scheme: SignerScheme.MlDsa44, level: SecurityLevel.MlDsa44, badge: "NIST Cat 2" },
  { scheme: SignerScheme.MlDsa65, level: SecurityLevel.MlDsa65, badge: "NIST Cat 3" },
  { scheme: SignerScheme.MlDsa87, level: SecurityLevel.MlDsa87, badge: "NIST Cat 5" },
] as const;

export function VerifierPlayground({ client }: { client: AegisClient }) {
  const [selectedIdx, setSelectedIdx] = useState(1); // ML-DSA-65
  const [message, setMessage] = useState("Stellar Protocol 30 Bell — FIPS 204 Post-Quantum Proof");
  const [context, setContext] = useState("aegis:v1:playground");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{
    status: "valid" | "tampered_rejected" | "error";
    title: string;
    detail: string;
    pkHex?: string;
    sigHex?: string;
    keyIdHex?: string;
    signMs?: number;
    verifyMs?: number;
    pkBytes?: number;
    sigBytes?: number;
  } | null>(null);

  const current = LEVELS[selectedIdx];
  const spec = SCHEME_SPECS[current.scheme];

  async function runVerify(tamper: boolean) {
    setBusy(true);
    setResult(null);
    try {
      const kp = generateAegisKeypair(current.scheme, { label: "playground-key" });
      const msgBytes = new TextEncoder().encode(message);
      const ctxBytes = new TextEncoder().encode(context);
      const { witness, telemetry } = signWithKeypair(kp, msgBytes, ctxBytes);

      const sigToSend = new Uint8Array(witness.signature);
      if (tamper) {
        sigToSend[17] ^= 0x01; // Flip 1 bit
      }

      const t0 = performance.now();
      try {
        const ok = await client.verifyOnChain({
          verifierId: DEPLOYMENT.contracts.mlDsaVerifier,
          level: current.level,
          publicKey: witness.publicKey,
          message: msgBytes,
          signature: sigToSend,
          context: ctxBytes,
        });
        const verifyMs = Math.round(performance.now() - t0);
        setResult({
          status: ok ? "valid" : "error",
          title: ok
            ? `Verified On-Chain by Stellar Protocol 30 Host (${spec.name})`
            : "Verification returned false",
          detail: `CAP-0087 host function accepted the ${sigToSend.length}-byte signature with domain context "${context}".`,
          pkHex: bytesToHex(witness.publicKey),
          sigHex: bytesToHex(sigToSend),
          keyIdHex: kp.keyIdHex,
          signMs: telemetry.signDurationMs,
          verifyMs,
          pkBytes: witness.publicKey.length,
          sigBytes: sigToSend.length,
        });
      } catch (err) {
        const verifyMs = Math.round(performance.now() - t0);
        const errMsg = err instanceof Error ? err.message : String(err);
        if (tamper) {
          setResult({
            status: "tampered_rejected",
            title: "1-Bit Tampered Signature Rejected by Protocol 30 Host",
            detail: `Flipped bit 0 of byte 17 in the ${sigToSend.length}-byte signature. Stellar CAP-0087 host trapped as expected: ${errMsg.slice(0, 180)}`,
            pkHex: bytesToHex(witness.publicKey),
            sigHex: bytesToHex(sigToSend),
            keyIdHex: kp.keyIdHex,
            signMs: telemetry.signDurationMs,
            verifyMs,
            pkBytes: witness.publicKey.length,
            sigBytes: sigToSend.length,
          });
        } else {
          throw err;
        }
      }
    } catch (err) {
      setResult({
        status: "error",
        title: "Verification Error",
        detail: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 backdrop-blur">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 text-xs font-semibold uppercase tracking-wider">
            <Cpu className="h-4 w-4" />
            Live CAP-0087 Host Playground
          </div>
          <h2 className="mt-1 text-xl font-semibold text-white">
            Standalone ML-DSA Verifier Contract
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Generate a real NIST FIPS 204 keypair in your browser via{" "}
            <code className="text-cyan-300">@noble/post-quantum</code> and verify it live on
            Stellar Testnet&apos;s Protocol 30 host.
          </p>
        </div>
        <a
          href={DEPLOYMENT.explorer.mlDsaVerifier}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-mono text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
        >
          {DEPLOYMENT.contracts.mlDsaVerifier.slice(0, 8)}...
          {DEPLOYMENT.contracts.mlDsaVerifier.slice(-6)}
          <ExternalLink className="h-3.5 w-3.5" />
        </a>
      </div>

      <div className="mt-5 grid gap-3 sm:grid-cols-3">
        {LEVELS.map((item, idx) => {
          const s = SCHEME_SPECS[item.scheme];
          const active = idx === selectedIdx;
          return (
            <button
              key={s.name}
              onClick={() => setSelectedIdx(idx)}
              className={`rounded-xl border p-3.5 text-left transition ${
                active
                  ? "border-cyan-500 bg-cyan-500/10 text-white"
                  : "border-slate-800 bg-slate-950/60 text-slate-300 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold">{s.name}</span>
                <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-cyan-300">
                  {item.badge}
                </span>
              </div>
              <div className="mt-2 font-mono text-xs text-slate-400">
                PK: {s.publicKeyBytes.toLocaleString()} B · Sig:{" "}
                {s.signatureBytes.toLocaleString()} B
              </div>
              <div className="mt-1 text-[11px] text-emerald-400">
                Aegis 32B commitment saves {s.storageSavingsPct}% storage
              </div>
            </button>
          );
        })}
      </div>

      <div className="mt-5 grid gap-4 md:grid-cols-2">
        <div>
          <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
            Message Payload
          </label>
          <input
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
            FIPS 204 Domain Separation Context (max 255B)
          </label>
          <input
            value={context}
            onChange={(e) => setContext(e.target.value)}
            className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-cyan-200 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </div>

      <div className="mt-5 flex flex-wrap gap-3">
        <button
          disabled={busy}
          onClick={() => runVerify(false)}
          className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
        >
          <ShieldCheck className="h-4 w-4" />
          {busy ? "Verifying on Protocol 30..." : `Sign & Verify ${spec.name} On-Chain`}
        </button>
        <button
          disabled={busy}
          onClick={() => runVerify(true)}
          className="inline-flex items-center gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-sm font-semibold text-amber-300 hover:bg-amber-500/20 disabled:opacity-50"
        >
          <Zap className="h-4 w-4" />
          Flip 1 Bit &amp; Prove On-Chain Rejection
        </button>
      </div>

      {result && (
        <div
          className={`mt-5 rounded-xl border p-4 ${
            result.status === "valid"
              ? "border-emerald-500/40 bg-emerald-500/10"
              : result.status === "tampered_rejected"
              ? "border-amber-500/40 bg-amber-500/10"
              : "border-rose-500/40 bg-rose-500/10"
          }`}
        >
          <div className="flex items-start gap-3">
            {result.status === "valid" ? (
              <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
            ) : (
              <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
            )}
            <div className="min-w-0 flex-1">
              <div className="font-semibold text-white">{result.title}</div>
              <p className="mt-1 text-xs text-slate-300">{result.detail}</p>
              {result.keyIdHex && (
                <div className="mt-3 grid gap-2 rounded-lg bg-slate-950/70 p-3 font-mono text-xs text-slate-300 sm:grid-cols-2">
                  <div>
                    <span className="text-slate-500">32B Key Commitment:</span>{" "}
                    <span className="text-cyan-300">{result.keyIdHex.slice(0, 24)}...</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Timing:</span>{" "}
                    <span className="text-emerald-300">
                      Sign {result.signMs}ms · RPC Verify {result.verifyMs}ms
                    </span>
                  </div>
                  <div className="sm:col-span-2 truncate">
                    <span className="text-slate-500">Signature ({result.sigBytes}B):</span>{" "}
                    {result.sigHex?.slice(0, 72)}...
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
