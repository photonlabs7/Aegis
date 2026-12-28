import testnetManifest from "@deployments/testnet.json";

export interface DeploymentConfig {
  network: string;
  rpcUrl: string;
  contracts: {
    mlDsaVerifier: string;
    pqFactory: string;
    pqAccountWasmHash: string;
  };
  explorer: {
    mlDsaVerifier: string;
    pqFactory: string;
  };
  demoAccount?: {
    address: string;
    explorerUrl: string;
    finalBalanceXlm?: number;
  };
}

export const DEPLOYMENT: DeploymentConfig = testnetManifest as DeploymentConfig;

export function shortAddr(addr: string, head = 6, tail = 6): string {
  if (!addr || addr.length <= head + tail + 3) return addr;
  return `${addr.slice(0, head)}...${addr.slice(-tail)}`;
}

export function formatXlm(stroops: bigint): string {
  const whole = stroops / 10_000_000n;
  const frac = (stroops < 0n ? -stroops : stroops) % 10_000_000n;
  const fracStr = frac.toString().padStart(7, "0").replace(/0+$/, "");
  return fracStr ? `${whole}.${fracStr}` : `${whole}`;
}

export function parseXlmToStroops(xlmStr: string): bigint {
  const trimmed = xlmStr.trim();
  if (!/^\d+(\.\d{0,7})?$/.test(trimmed)) {
    throw new Error("Enter a valid positive XLM amount (up to 7 decimals)");
  }
  const [whole, frac = ""] = trimmed.split(".");
  return BigInt(whole) * 10_000_000n + BigInt(frac.padEnd(7, "0"));
}
