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
import { DEPLOYMENT, shortAddr } from "../lib/config";
import { ArrowUpRight } from "lucide-react";

const LEVELS = [
  { scheme: SignerScheme.MlDsa44, level: SecurityLevel.MlDsa44, tier: "NIST Level 2" },
  { scheme: SignerScheme.MlDsa65, level: SecurityLevel.MlDsa65, tier: "NIST Level 3" },
  { scheme: SignerScheme.MlDsa87, level: SecurityLevel.MlDsa87, tier: "NIST Level 5" },
] as const;

export function VerifierPlayground({ client }: { client: AegisClient }) {
  const [selectedIdx, setSelectedIdx] = useState(1);
  const [message, setMessage] = useState("Hello from Aegis on Stellar Testnet");
  const [context, setContext] = useState("aegis:v1:verify");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{
    ok: boolean;
    tampered: boolean;
    headline: string;
    detail: string;
    keyIdHex?: string;
    sigHex?: string;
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
      const kp = generateAegisKeypair(current.scheme, { label: "verifier-key" });
      const msgBytes = new TextEncoder().encode(message);
      const ctxBytes = new TextEncoder().encode(context);
      const { witness, telemetry } = signWithKeypair(kp, msgBytes, ctxBytes);

      const sig = new Uint8Array(witness.signature);
      if (tamper) sig[17] ^= 0x01;

      const t0 = performance.now();
      try {
        const ok = await client.verifyOnChain({
          verifierId: DEPLOYMENT.contracts.mlDsaVerifier,
          level: current.level,
          publicKey: witness.publicKey,
          message: msgBytes,
          signature: sig,
          context: ctxBytes,
        });
        setResult({
          ok,
          tampered: false,
          headline: `Verified on Stellar Testnet (${spec.name})`,
          detail: `Stellar accepted the ${sig.length.toLocaleString()}-byte signature with context "${context}".`,
          keyIdHex: kp.keyIdHex,
          sigHex: bytesToHex(sig),
          signMs: telemetry.signDurationMs,
          verifyMs: Math.round(performance.now() - t0),
          pkBytes: witness.publicKey.length,
          sigBytes: sig.length,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setResult({
          ok: false,
          tampered: tamper,
          headline: tamper
            ? "Tampered signature rejected on Stellar Testnet"
            : "Verification failed",
          detail: tamper
            ? "Flipping 1 bit in the signature caused on-chain verification to fail as expected."
            : msg.slice(0, 220),
          keyIdHex: kp.keyIdHex,
          sigHex: bytesToHex(sig),
          signMs: telemetry.signDurationMs,
          verifyMs: Math.round(performance.now() - t0),
          pkBytes: witness.publicKey.length,
          sigBytes: sig.length,
        });
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-neutral-900">
            Verify a post-quantum signature
          </h1>
          <p className="mt-1 text-xs text-neutral-500">
            Test FIPS 204 ML-DSA signatures directly on Stellar Testnet.
          </p>
        </div>
        <a
          href={DEPLOYMENT.explorer.mlDsaVerifier}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1 font-mono text-xs text-neutral-600 hover:text-neutral-900"
        >
          {shortAddr(DEPLOYMENT.contracts.mlDsaVerifier)}
          <ArrowUpRight className="h-3.5 w-3.5" />
        </a>
      </div>

      <div className="space-y-5 rounded-xl border border-neutral-200 bg-white p-5">
        {/* Segmented level selector */}
        <div className="grid grid-cols-3 gap-1 rounded-lg bg-neutral-100 p-1">
          {LEVELS.map((item, idx) => {
            const s = SCHEME_SPECS[item.scheme];
            const active = idx === selectedIdx;
            return (
              <button
                key={s.name}
                onClick={() => setSelectedIdx(idx)}
                className={`rounded-md py-2 text-center text-xs font-medium transition ${
                  active
                    ? "bg-white text-neutral-900 shadow-xs"
                    : "text-neutral-600 hover:text-neutral-900"
                }`}
              >
                <div>{s.name}</div>
                <div className="text-[10px] text-neutral-500">{item.tier}</div>
              </button>
            );
          })}
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="block text-xs font-medium text-neutral-700">Message</label>
            <input
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-neutral-300 px-3 py-2 text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-neutral-700">
              Domain context (optional, max 255 bytes)
            </label>
            <input
              value={context}
              onChange={(e) => setContext(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-neutral-300 px-3 py-2 font-mono text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-2.5">
          <button
            disabled={busy}
            onClick={() => runVerify(false)}
            className="rounded-lg bg-neutral-900 px-4 py-2 text-xs font-medium text-white hover:bg-neutral-800 disabled:opacity-40"
          >
            {busy ? "Verifying..." : `Sign & verify ${spec.name}`}
          </button>
          <button
            disabled={busy}
            onClick={() => runVerify(true)}
            className="rounded-lg border border-neutral-300 bg-white px-4 py-2 text-xs font-medium text-neutral-800 hover:bg-neutral-50 disabled:opacity-40"
          >
            Flip 1 bit &amp; test rejection
          </button>
        </div>

        {result && (
          <div
            className={`rounded-lg border p-4 text-xs ${
              result.ok
                ? "border-emerald-200 bg-emerald-50/60"
                : result.tampered
                ? "border-amber-200 bg-amber-50/60"
                : "border-red-200 bg-red-50/60"
            }`}
          >
            <div className="font-medium text-neutral-900">{result.headline}</div>
            <p className="mt-1 text-neutral-600">{result.detail}</p>
            {result.keyIdHex && (
              <div className="mt-3 space-y-1 border-t border-black/10 pt-2.5 font-mono text-[11px] text-neutral-600">
                <div>
                  Key hash: {result.keyIdHex.slice(0, 24)}… · Signed in {result.signMs} ms ·
                  Verified in {result.verifyMs} ms
                </div>
                <div className="truncate">
                  Signature ({result.sigBytes?.toLocaleString()} B): {result.sigHex?.slice(0, 72)}…
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
