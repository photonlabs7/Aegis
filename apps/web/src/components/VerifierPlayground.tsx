import React, { useState } from "react";
import {
  AegisClient,
  SCHEME_SPECS,
  SecurityLevel,
  SignerScheme,
  generateAegisKeypair,
  signWithKeypair,
} from "@aegis/sdk";
import { DEPLOYMENT } from "../lib/config";

const LEVELS = [
  { scheme: SignerScheme.MlDsa44, level: SecurityLevel.MlDsa44 },
  { scheme: SignerScheme.MlDsa65, level: SecurityLevel.MlDsa65 },
  { scheme: SignerScheme.MlDsa87, level: SecurityLevel.MlDsa87 },
] as const;

export function VerifierPlayground({ client }: { client: AegisClient }) {
  const [selectedIdx, setSelectedIdx] = useState(1);
  const [message, setMessage] = useState("Hello from Aegis");
  const [context, setContext] = useState("aegis:v1");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{
    ok: boolean;
    tampered: boolean;
    headline: string;
    meta: string;
  } | null>(null);

  const current = LEVELS[selectedIdx];
  const spec = SCHEME_SPECS[current.scheme];

  async function runVerify(tamper: boolean) {
    setBusy(true);
    setResult(null);
    try {
      const kp = generateAegisKeypair(current.scheme, { label: "test-key" });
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
          meta: `Signed ${telemetry.signDurationMs} ms · Verified ${Math.round(
            performance.now() - t0
          )} ms · ${sig.length.toLocaleString()} B`,
        });
      } catch (err) {
        setResult({
          ok: false,
          tampered: tamper,
          headline: tamper ? "Invalid signature rejected" : "Verification failed",
          meta: tamper
            ? "1-bit change failed on-chain verification."
            : err instanceof Error
            ? err.message.slice(0, 140)
            : String(err),
        });
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-neutral-900">Verify signature</h1>
        <p className="mt-1 text-sm text-neutral-500">
          Test post-quantum signatures on Stellar Testnet.
        </p>
      </div>

      <div className="space-y-4 rounded-xl border border-neutral-200 bg-white p-5">
        <div className="grid grid-cols-3 gap-1 rounded-lg bg-neutral-100 p-1">
          {LEVELS.map((item, idx) => {
            const s = SCHEME_SPECS[item.scheme];
            const active = idx === selectedIdx;
            return (
              <button
                key={s.name}
                onClick={() => setSelectedIdx(idx)}
                className={`rounded-md py-2 text-xs font-medium transition ${
                  active
                    ? "bg-white text-neutral-900 shadow-xs"
                    : "text-neutral-600 hover:text-neutral-900"
                }`}
              >
                {s.name}
              </button>
            );
          })}
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label className="block text-xs font-medium text-neutral-700">Message</label>
            <input
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-neutral-300 px-3 py-2 text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-neutral-700">Context</label>
            <input
              value={context}
              onChange={(e) => setContext(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-neutral-300 px-3 py-2 font-mono text-xs text-neutral-900 focus:border-neutral-900 focus:outline-none"
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            disabled={busy}
            onClick={() => runVerify(false)}
            className="rounded-lg bg-neutral-900 px-4 py-2 text-xs font-medium text-white hover:bg-neutral-800 disabled:opacity-40"
          >
            {busy ? "Verifying..." : "Verify"}
          </button>
          <button
            disabled={busy}
            onClick={() => runVerify(true)}
            className="rounded-lg border border-neutral-300 bg-white px-4 py-2 text-xs font-medium text-neutral-800 hover:bg-neutral-50 disabled:opacity-40"
          >
            Test invalid signature
          </button>
        </div>

        {result && (
          <div
            className={`rounded-lg border px-3.5 py-3 text-xs ${
              result.ok
                ? "border-emerald-200 bg-emerald-50/60"
                : result.tampered
                ? "border-amber-200 bg-amber-50/60"
                : "border-red-200 bg-red-50/60"
            }`}
          >
            <div className="font-medium text-neutral-900">{result.headline}</div>
            <div className="mt-0.5 font-mono text-[11px] text-neutral-600">{result.meta}</div>
          </div>
        )}
      </div>
    </div>
  );
}
