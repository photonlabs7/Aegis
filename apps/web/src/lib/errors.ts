const CONTRACT_ERROR_MAP: Record<string, string> = {
  "#12": "Only post-quantum keys are allowed on this account.",
  "#13": "Hybrid mode requires both a post-quantum key and a classical key.",
  "#14": "Selected keys do not meet the required signing weight.",
  "#15": "Daily session keys cannot perform owner-only actions.",
  "#16": "Transfer exceeds the daily session limit. Use your Owner key(s) for larger amounts.",
  "#19": "Blocked to prevent locking yourself out of the account.",
  "#20": "Q-Day Lock is already permanently active.",
  "#21": "A recovery request is already pending.",
  "#22": "No active recovery request found.",
  "#23": "Recovery timelock is still active. Wait for the countdown to reach zero.",
};

export function formatFriendlyError(err: unknown, fallback = "Something went wrong."): string {
  if (err instanceof DOMException && err.name === "OperationError") {
    return "Wrong passphrase or corrupted backup file.";
  }

  const raw =
    err instanceof Error ? err.message.trim() : typeof err === "string" ? err.trim() : "";

  if (!raw) {
    return fallback;
  }

  for (const [code, friendly] of Object.entries(CONTRACT_ERROR_MAP)) {
    if (raw.includes(`Error(Contract, ${code})`)) {
      return friendly;
    }
  }

  if (raw.includes("Error(Auth, InvalidAction)")) {
    return "Transaction rejected by account policy. Check your selected keys, hybrid requirement, or daily spending limit.";
  }

  if (raw.includes("Error(Crypto, InvalidInput)")) {
    return "Invalid signature rejected on-chain.";
  }

  return raw;
}
