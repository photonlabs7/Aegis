import {
  Account,
  Address,
  Asset,
  authorizeEntry,
  Contract,
  Keypair,
  nativeToScVal,
  Networks,
  Operation,
  rpc,
  scValToNative,
  TransactionBuilder,
  xdr,
} from "@stellar/stellar-sdk";
import {
  buildAuthDomainContext,
  buildRecoveryDomainContext,
  computeRecoveryDigest,
  signWithKeypair,
} from "./crypto.js";
import {
  accountPolicyToScVal,
  decodeAccountSummary,
  signerConfigToScVal,
  witnessesToScVal,
} from "./scval.js";
import {
  AccountPolicy,
  AccountSummary,
  AegisKeypair,
  SecurityLevel,
  SignerConfig,
  SignerScheme,
  SigningTelemetry,
  TxResult,
} from "./types.js";

export const TESTNET_RPC_URL = "https://soroban-testnet.stellar.org";
export const TESTNET_HORIZON_URL = "https://horizon-testnet.stellar.org";
export const TESTNET_FRIENDBOT_URL = "https://friendbot.stellar.org";
export const TESTNET_PASSPHRASE = Networks.TESTNET;
export const TESTNET_EXPLORER_TX = "https://stellar.expert/explorer/testnet/tx/";
export const TESTNET_EXPLORER_CONTRACT = "https://stellar.expert/explorer/testnet/contract/";

export interface ClassicAccountExposure {
  address: string;
  exists: boolean;
  balanceXlm: string;
  signerCount: number;
  allSignersEd25519: boolean;
  sequence: string;
  quantumRisk: "exposed" | "not_funded";
  summary: string;
}

/**
 * Inspect any classic Stellar G... account on Testnet Horizon to assess
 * its post-quantum exposure (Ed25519 public key embedded in address).
 */
export async function inspectClassicAccount(
  address: string,
  horizonUrl = TESTNET_HORIZON_URL
): Promise<ClassicAccountExposure> {
  const res = await fetch(`${horizonUrl}/accounts/${encodeURIComponent(address)}`);
  if (res.status === 404) {
    return {
      address,
      exists: false,
      balanceXlm: "0",
      signerCount: 0,
      allSignersEd25519: true,
      sequence: "0",
      quantumRisk: "not_funded",
      summary: "Account is not funded on Stellar Testnet yet.",
    };
  }
  if (!res.ok) {
    throw new Error(`Horizon lookup failed (${res.status})`);
  }
  const data = (await res.json()) as {
    sequence: string;
    balances: Array<{ asset_type: string; balance: string }>;
    signers: Array<{ type: string; key: string; weight: number }>;
  };
  const nativeBal = data.balances.find((b) => b.asset_type === "native")?.balance ?? "0";
  const allEd25519 = data.signers.every((s) => s.type === "ed25519_public_key");
  return {
    address,
    exists: true,
    balanceXlm: Number(nativeBal).toLocaleString(undefined, { maximumFractionDigits: 4 }),
    signerCount: data.signers.length,
    allSignersEd25519: allEd25519,
    sequence: data.sequence,
    quantumRisk: "exposed",
    summary:
      "Classic G-addresses encode the raw Ed25519 public key directly on-chain, making them vulnerable to future quantum key recovery. Migrating funds to an Aegis ML-DSA contract account removes Ed25519 exposure.",
  };
}

export function getNativeXlmSacAddress(networkPassphrase: string = TESTNET_PASSPHRASE): string {
  return Asset.native().contractId(networkPassphrase);
}

/**
 * Fund any G... account on Stellar Testnet via Friendbot.
 */
export async function fundWithFriendbot(publicKey: string): Promise<void> {
  const res = await fetch(`${TESTNET_FRIENDBOT_URL}?addr=${encodeURIComponent(publicKey)}`);
  if (!res.ok) {
    const text = await res.text();
    // Ignore "already funded" style 400s if account exists
    if (!text.includes("createAccountAlreadyExist")) {
      throw new Error(`Friendbot funding failed (${res.status}): ${text}`);
    }
  }
}

/**
 * Create and Friendbot-fund an ephemeral Testnet fee sponsor (`G...` account)
 * so users & judges need zero wallet setup to test Aegis `C...` smart accounts.
 */
export async function createTestnetSponsor(): Promise<Keypair> {
  const sponsor = Keypair.random();
  await fundWithFriendbot(sponsor.publicKey());
  return sponsor;
}

export class AegisClient {
  public readonly server: rpc.Server;
  public readonly networkPassphrase: string;

  constructor(
    rpcUrl = TESTNET_RPC_URL,
    networkPassphrase = TESTNET_PASSPHRASE
  ) {
    this.server = new rpc.Server(rpcUrl);
    this.networkPassphrase = networkPassphrase;
  }

  /**
   * Simulate, authorize custom Aegis `C...` entries with ML-DSA/Hybrid witnesses,
   * assemble, sponsor-sign, submit, and poll until confirmed on-chain.
   */
  async invokeAndConfirm(params: {
    sponsor: Keypair;
    operation: xdr.Operation;
    accountAddress?: string;
    signers?: AegisKeypair[];
  }): Promise<{ result: rpc.Api.GetSuccessfulTransactionResponse; tx: TxResult }> {
    const { sponsor, operation, accountAddress, signers } = params;
    const sourceAccount = await this.server.getAccount(sponsor.publicKey());

    const tx = new TransactionBuilder(sourceAccount, {
      fee: "1000000",
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(operation)
      .setTimeout(60)
      .build();

    const sim = await this.server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      throw new Error(`Simulation failed: ${sim.error}`);
    }

    const telemetry: SigningTelemetry[] = [];
    const latestLedger = (await this.server.getLatestLedger()).sequence;
    const validUntilLedger = latestLedger + 100;

    // Sign any non-source Soroban auth entries belonging to the Aegis smart account
    if (
      accountAddress &&
      signers &&
      signers.length > 0 &&
      sim.result?.auth &&
      sim.result.auth.length > 0
    ) {
      const domainCtx = buildAuthDomainContext(accountAddress);
      const signedAuth: xdr.SorobanAuthorizationEntry[] = [];

      for (const entry of sim.result.auth) {
        const creds = entry.credentials;
        let entryAddr: string | null = null;
        if (creds.type === "sorobanCredentialsAddress") {
          entryAddr = Address.fromScAddress(creds.address.address).toString();
        } else if (creds.type === "sorobanCredentialsAddressV2") {
          entryAddr = Address.fromScAddress(creds.addressV2.address).toString();
        }

        if (entryAddr === accountAddress) {
          const signed = await authorizeEntry(
            entry,
            async (_preimage, payload) => {
              const witnesses = signers.map((kp) => {
                const { witness, telemetry: t } = signWithKeypair(kp, payload, domainCtx);
                telemetry.push(t);
                return witness;
              });
              return { signatureScVal: witnessesToScVal(witnesses) };
            },
            validUntilLedger,
            this.networkPassphrase,
            accountAddress
          );
          signedAuth.push(signed);
          continue;
        }
        signedAuth.push(entry);
      }

      // Rebuild transaction with signed auth entries & re-simulate to capture exact ML-DSA host resource footprint!
      if (operation.body.type !== "invokeHostFunction") {
        throw new Error("Expected invokeHostFunction operation");
      }
      const signedInvokeOp = Operation.invokeHostFunction({
        func: operation.body.invokeHostFunctionOp.hostFunction,
        auth: signedAuth,
      });

      const txWithAuth = new TransactionBuilder(
        await this.server.getAccount(sponsor.publicKey()),
        {
          fee: "1000000",
          networkPassphrase: this.networkPassphrase,
        }
      )
        .addOperation(signedInvokeOp)
        .setTimeout(60)
        .build();

      const simSigned = await this.server.simulateTransaction(txWithAuth);
      if (rpc.Api.isSimulationError(simSigned)) {
        throw new Error(`Signed simulation failed: ${simSigned.error}`);
      }

      const assembled = rpc.assembleTransaction(txWithAuth, simSigned).build();
      assembled.sign(sponsor);
      const confirmed = await this.submitAndPoll(assembled);
      return {
        result: confirmed,
        tx: {
          hash: confirmed.txHash,
          ledger: confirmed.ledger,
          explorerUrl: `${TESTNET_EXPLORER_TX}${confirmed.txHash}`,
          telemetry,
        },
      };
    }

    const assembled = rpc.assembleTransaction(tx, sim).build();
    assembled.sign(sponsor);
    const confirmed = await this.submitAndPoll(assembled);
    return {
      result: confirmed,
      tx: {
        hash: confirmed.txHash,
        ledger: confirmed.ledger,
        explorerUrl: `${TESTNET_EXPLORER_TX}${confirmed.txHash}`,
        telemetry,
      },
    };
  }

  private async submitAndPoll(
    tx: ReturnType<TransactionBuilder["build"]>
  ): Promise<rpc.Api.GetSuccessfulTransactionResponse> {
    const sendRes = await this.server.sendTransaction(tx);
    if (sendRes.status === "ERROR") {
      throw new Error(
        `Transaction rejected: ${JSON.stringify(sendRes.errorResult?.toXdr("base64") ?? sendRes)}`
      );
    }

    for (let i = 0; i < 40; i++) {
      const status = await this.server.getTransaction(sendRes.hash);
      if (status.status === rpc.Api.GetTransactionStatus.SUCCESS) {
        return status;
      }
      if (status.status === rpc.Api.GetTransactionStatus.FAILED) {
        throw new Error(`Transaction failed on-chain (hash: ${sendRes.hash})`);
      }
      await new Promise((r) => setTimeout(r, 1500));
    }
    throw new Error(`Timed out waiting for transaction ${sendRes.hash}`);
  }

  /**
   * Read-only simulation helper returning decoded ScVal.
   */
  async simulateRead(contractId: string, method: string, ...args: xdr.ScVal[]): Promise<xdr.ScVal> {
    const dummy = Keypair.random();
    const account = new Account(dummy.publicKey(), "0");
    const contract = new Contract(contractId);
    const tx = new TransactionBuilder(account, {
      fee: "100",
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(contract.call(method, ...args))
      .setTimeout(30)
      .build();

    const sim = await this.server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim) || !sim.result) {
      throw new Error(`Read call ${method} failed: ${rpc.Api.isSimulationError(sim) ? sim.error : "no result"}`);
    }
    return sim.result.retval;
  }

  /**
   * Predict deterministic Aegis account address from factory + 32-byte salt.
   */
  async predictAccountAddress(factoryId: string, salt: Uint8Array): Promise<string> {
    const retval = await this.simulateRead(
      factoryId,
      "predict_address",
      xdr.ScVal.scvBytes(salt)
    );
    return String(scValToNative(retval));
  }

  /**
   * Deploy a new Aegis quantum-safe smart account via `AegisFactory`.
   */
  async deployAccount(params: {
    factoryId: string;
    sponsor: Keypair;
    salt: Uint8Array;
    initialSigners: SignerConfig[];
    policy: AccountPolicy;
  }): Promise<{ accountAddress: string; tx: TxResult }> {
    const factory = new Contract(params.factoryId);
    const op = factory.call(
      "deploy_account",
      xdr.ScVal.scvBytes(params.salt),
      xdr.ScVal.scvVec(params.initialSigners.map(signerConfigToScVal)),
      accountPolicyToScVal(params.policy)
    );
    const { result, tx } = await this.invokeAndConfirm({
      sponsor: params.sponsor,
      operation: op,
    });
    const accountAddress = String(scValToNative(result.returnValue!));
    return { accountAddress, tx };
  }

  /**
   * Fund a deployed `C...` smart account by transferring XLM from the sponsor `G...` account
   * through the native Stellar Asset Contract (SAC).
   */
  async fundAccountXlm(params: {
    sponsor: Keypair;
    accountAddress: string;
    amountStroops: bigint;
  }): Promise<TxResult> {
    const xlmSac = new Contract(getNativeXlmSacAddress(this.networkPassphrase));
    const op = xlmSac.call(
      "transfer",
      new Address(params.sponsor.publicKey()).toScVal(),
      new Address(params.accountAddress).toScVal(),
      nativeToScVal(params.amountStroops, { type: "i128" })
    );
    const { tx } = await this.invokeAndConfirm({
      sponsor: params.sponsor,
      operation: op,
    });
    return tx;
  }

  /**
   * Query native XLM balance (in stroops) of any `C...` or `G...` address via SAC.
   */
  async getXlmBalance(address: string): Promise<bigint> {
    const retval = await this.simulateRead(
      getNativeXlmSacAddress(this.networkPassphrase),
      "balance",
      new Address(address).toScVal()
    );
    return BigInt(scValToNative(retval) as bigint | number | string);
  }

  /**
   * Fetch full on-chain account summary (policy, signers, spending, recovery, domain context).
   */
  async getAccountSummary(accountAddress: string): Promise<AccountSummary> {
    const retval = await this.simulateRead(accountAddress, "get_summary");
    return decodeAccountSummary(retval);
  }

  /**
   * Execute an XLM (or any SAC token) transfer FROM the Aegis quantum-safe `C...` smart account,
   * authorized by one or more ML-DSA / Hybrid witnesses via `__check_auth`.
   */
  async transferToken(params: {
    sponsor: Keypair;
    accountAddress: string;
    to: string;
    amountStroops: bigint;
    signers: AegisKeypair[];
    tokenContractId?: string;
  }): Promise<TxResult> {
    const tokenId = params.tokenContractId ?? getNativeXlmSacAddress(this.networkPassphrase);
    const token = new Contract(tokenId);
    const op = token.call(
      "transfer",
      new Address(params.accountAddress).toScVal(),
      new Address(params.to).toScVal(),
      nativeToScVal(params.amountStroops, { type: "i128" })
    );
    const { tx } = await this.invokeAndConfirm({
      sponsor: params.sponsor,
      operation: op,
      accountAddress: params.accountAddress,
      signers: params.signers,
    });
    return tx;
  }

  /**
   * Add a signer to an Aegis smart account (requires Owner admin authorization).
   */
  async addSigner(params: {
    sponsor: Keypair;
    accountAddress: string;
    newSigner: SignerConfig;
    signers: AegisKeypair[];
  }): Promise<TxResult> {
    const acct = new Contract(params.accountAddress);
    const op = acct.call("add_signer", signerConfigToScVal(params.newSigner));
    const { tx } = await this.invokeAndConfirm({
      sponsor: params.sponsor,
      operation: op,
      accountAddress: params.accountAddress,
      signers: params.signers,
    });
    return tx;
  }

  /**
   * Atomically rotate an existing signer to a new key commitment.
   */
  async rotateSigner(params: {
    sponsor: Keypair;
    accountAddress: string;
    oldKeyId: Uint8Array;
    newSigner: SignerConfig;
    signers: AegisKeypair[];
  }): Promise<TxResult> {
    const acct = new Contract(params.accountAddress);
    const op = acct.call(
      "rotate_signer",
      xdr.ScVal.scvBytes(params.oldKeyId),
      signerConfigToScVal(params.newSigner)
    );
    const { tx } = await this.invokeAndConfirm({
      sponsor: params.sponsor,
      operation: op,
      accountAddress: params.accountAddress,
      signers: params.signers,
    });
    return tx;
  }

  /**
   * Update account policy (thresholds, spending caps, auth mode, guardian settings).
   */
  async updatePolicy(params: {
    sponsor: Keypair;
    accountAddress: string;
    newPolicy: AccountPolicy;
    signers: AegisKeypair[];
  }): Promise<TxResult> {
    const acct = new Contract(params.accountAddress);
    const op = acct.call("update_policy", accountPolicyToScVal(params.newPolicy));
    const { tx } = await this.invokeAndConfirm({
      sponsor: params.sponsor,
      operation: op,
      accountAddress: params.accountAddress,
      signers: params.signers,
    });
    return tx;
  }

  /**
   * Irreversibly activate Q-Day Lock (enforces PurePQ and disables all classical signers).
   */
  async activateQDayLock(params: {
    sponsor: Keypair;
    accountAddress: string;
    signers: AegisKeypair[];
  }): Promise<TxResult> {
    const acct = new Contract(params.accountAddress);
    const op = acct.call("activate_q_day_lock");
    const { tx } = await this.invokeAndConfirm({
      sponsor: params.sponsor,
      operation: op,
      accountAddress: params.accountAddress,
      signers: params.signers,
    });
    return tx;
  }

  /**
   * Initiate timelocked post-quantum guardian recovery using guardian ML-DSA keys.
   */
  async initiateRecovery(params: {
    sponsor: Keypair;
    accountAddress: string;
    newOwnerKeyId: Uint8Array;
    newOwnerScheme: SignerScheme;
    newOwnerWeight: number;
    newOwnerLabel: string;
    guardians: AegisKeypair[];
  }): Promise<TxResult> {
    const summary = await this.getAccountSummary(params.accountAddress);
    const digest = computeRecoveryDigest(
      params.accountAddress,
      summary.recoveryNonce,
      params.newOwnerKeyId,
      params.newOwnerScheme,
      params.newOwnerWeight
    );
    const recCtx = buildRecoveryDomainContext(params.accountAddress);
    const telemetry: SigningTelemetry[] = [];
    const witnesses = params.guardians.map((g) => {
      const { witness, telemetry: t } = signWithKeypair(g, digest, recCtx);
      telemetry.push(t);
      return witness;
    });

    const acct = new Contract(params.accountAddress);
    const op = acct.call(
      "initiate_recovery",
      xdr.ScVal.scvBytes(params.newOwnerKeyId),
      xdr.ScVal.scvU32(params.newOwnerScheme),
      xdr.ScVal.scvU32(params.newOwnerWeight),
      xdr.ScVal.scvString(params.newOwnerLabel),
      witnessesToScVal(witnesses)
    );
    const { tx } = await this.invokeAndConfirm({
      sponsor: params.sponsor,
      operation: op,
    });
    return { ...tx, telemetry };
  }

  async cancelRecovery(params: {
    sponsor: Keypair;
    accountAddress: string;
    signers: AegisKeypair[];
  }): Promise<TxResult> {
    const acct = new Contract(params.accountAddress);
    const op = acct.call("cancel_recovery");
    const { tx } = await this.invokeAndConfirm({
      sponsor: params.sponsor,
      operation: op,
      accountAddress: params.accountAddress,
      signers: params.signers,
    });
    return tx;
  }

  async executeRecovery(params: {
    sponsor: Keypair;
    accountAddress: string;
  }): Promise<TxResult> {
    const acct = new Contract(params.accountAddress);
    const op = acct.call("execute_recovery");
    const { tx } = await this.invokeAndConfirm({
      sponsor: params.sponsor,
      operation: op,
    });
    return tx;
  }

  /**
   * Call the standalone `ml-dsa-verifier` contract on-chain (read-only simulation)
   * to prove Protocol 30 CAP-0087 host verification for any message & context.
   */
  async verifyOnChain(params: {
    verifierId: string;
    level: SecurityLevel;
    publicKey: Uint8Array;
    message: Uint8Array;
    signature: Uint8Array;
    context: Uint8Array;
  }): Promise<boolean> {
    const retval = await this.simulateRead(
      params.verifierId,
      "verify",
      xdr.ScVal.scvU32(params.level),
      xdr.ScVal.scvBytes(params.publicKey),
      xdr.ScVal.scvBytes(params.message),
      xdr.ScVal.scvBytes(params.signature),
      xdr.ScVal.scvBytes(params.context)
    );
    return Boolean(scValToNative(retval));
  }
}
