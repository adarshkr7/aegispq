import {
  Account,
  Address,
  authorizeEntry,
  contract,
  hash,
  Keypair,
  Networks,
  Operation,
  rpc,
  scValToNative,
  TransactionBuilder,
  xdr,
} from '@stellar/stellar-sdk';
import { CallRejected } from './errors.js';

const POLL_MS = 1_000;
const CONFIRM_TIMEOUT_MS = 60_000;
const TX_TIMEOUT_SECS = 120;
const MAX_ATTEMPTS = 5;
/** Inclusion bid in stroops. The 100-stroop minimum can be outbid when testnet is busy. */
const INCLUSION_FEE = '100000';

export interface Receipt<T = unknown> {
  hash: string;
  value: T;
}

/** Signs one authorization entry on behalf of `address` and returns the signature as an ScVal. */
export interface ContractSigner {
  address: string;
  sign(payload: Uint8Array, expirationLedger: number): xdr.ScVal;
}

export interface Invocation {
  contractId: string;
  spec: contract.Spec;
  fn: string;
  args: Record<string, unknown>;
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** True for dropped connections, rate limits and server errors: failures worth trying again. */
export function isTransient(err: unknown): boolean {
  const { isAxiosError, response } = (err ?? {}) as {
    isAxiosError?: boolean;
    response?: { status?: number };
  };
  if (response?.status !== undefined) return response.status === 429 || response.status >= 500;
  return isAxiosError === true || err instanceof TypeError;
}

/** Retries transient failures with a growing delay. `request` must be safe to repeat. */
export async function withRetry<T>(request: () => Promise<T>, delayMs = 1_000): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await request();
    } catch (err) {
      if (attempt === MAX_ATTEMPTS || !isTransient(err)) throw err;
      await sleep(delayMs * 2 ** (attempt - 1));
    }
  }
}

/** Thin testnet client: simulate, authorize, submit and confirm Soroban calls. */
export class Network {
  readonly server: rpc.Server;

  constructor(
    readonly rpcUrl = 'https://soroban-testnet.stellar.org',
    readonly passphrase: string = Networks.TESTNET,
  ) {
    this.server = new rpc.Server(rpcUrl);
  }

  async latestLedger(): Promise<number> {
    return (await withRetry(() => this.server.getLatestLedger())).sequence;
  }

  async fundedAccount(): Promise<Keypair> {
    const keypair = Keypair.random();
    await withRetry(() => this.server.fundAddress(keypair.publicKey()));
    return keypair;
  }

  /** Runs a call without submitting it. Throws `CallRejected` if the contract refuses. */
  async simulate<T>(call: Invocation, source: string, auth?: xdr.SorobanAuthorizationEntry[]) {
    const { sim } = await this.#simulateOp(invokeOp(call, auth), source);
    return { value: nativeResult<T>(sim.result?.retval), auth: sim.result?.auth ?? [] };
  }

  async invoke<T>(call: Invocation, source: Keypair, signer?: ContractSigner): Promise<Receipt<T>> {
    const auth = signer ? await this.authorize(call, source.publicKey(), signer) : undefined;
    return this.submit<T>(invokeOp(call, auth), source);
  }

  /** Records the authorizations a call needs and has `signer` sign the ones for its address. */
  async authorize(
    call: Invocation,
    source: string,
    signer: ContractSigner,
  ): Promise<xdr.SorobanAuthorizationEntry[]> {
    const { auth } = await this.simulate(call, source);
    const expiration = (await this.latestLedger()) + 100;
    return Promise.all(
      auth.map((entry) => {
        if (entryAddress(entry) !== signer.address) return entry;
        return authorizeEntry(
          entry,
          async (_preimage, payload) => ({ signatureScVal: signer.sign(payload, expiration) }),
          expiration,
          this.passphrase,
          signer.address,
        );
      }),
    );
  }

  /**
   * Simulates a call authorized by the transaction source alone. RPC only enforces authorization
   * when an entry is supplied; with none it records what would be needed and reports success.
   */
  async simulateAsSource<T>(call: Invocation, source: string) {
    const { auth } = await this.simulate<T>(call, source);
    const [needed] = auth;
    if (!needed) throw new Error(`${call.fn} requires no authorization`);
    const bySource = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
      rootInvocation: needed.rootInvocation,
    });
    return this.simulate<T>(call, source, [bySource]);
  }

  /** Uploads WASM unless the network already has it. Returns its hash. */
  async ensureWasm(wasm: Uint8Array, source: Keypair): Promise<Uint8Array> {
    const wasmHash = hash(wasm);
    try {
      await withRetry(() => this.server.getContractWasmByHash(toHex(wasmHash), 'hex'));
    } catch {
      await this.submit(Operation.uploadContractWasm({ wasm }), source);
    }
    return wasmHash;
  }

  /** Deploys a contract and runs its constructor in the same transaction. */
  async deploy(
    wasmHash: Uint8Array,
    source: Keypair,
    spec: contract.Spec,
    args: Record<string, unknown>,
  ): Promise<Receipt<string>> {
    return this.submit<string>(
      Operation.createCustomContract({
        address: new Address(source.publicKey()),
        wasmHash,
        salt: crypto.getRandomValues(new Uint8Array(32)),
        constructorArgs: spec.funcArgsToScVals('__constructor', args),
      }),
      source,
    );
  }

  async submit<T>(op: xdr.Operation, source: Keypair): Promise<Receipt<T>> {
    const { draft, sim } = await this.#simulateOp(op, source.publicKey());

    const tx = rpc.assembleTransaction(draft, sim).build();
    tx.sign(source);
    const deadline = Date.now() + CONFIRM_TIMEOUT_MS;

    // Sending the same signed transaction twice is safe: the network reports it as a duplicate.
    let sent = await withRetry(() => this.server.sendTransaction(tx));
    while (sent.status === 'TRY_AGAIN_LATER' && Date.now() < deadline) {
      await sleep(POLL_MS);
      sent = await withRetry(() => this.server.sendTransaction(tx));
    }
    if (sent.status !== 'PENDING' && sent.status !== 'DUPLICATE') {
      throw new Error(`RPC refused transaction ${sent.hash}: ${sent.status}`);
    }

    while (Date.now() < deadline) {
      const status = await withRetry(() => this.server.getTransaction(sent.hash));
      if (status.status === rpc.Api.GetTransactionStatus.SUCCESS) {
        return { hash: sent.hash, value: nativeResult<T>(status.returnValue) };
      }
      if (status.status === rpc.Api.GetTransactionStatus.FAILED) {
        throw new Error(`Transaction ${sent.hash} failed on-chain`);
      }
      await sleep(POLL_MS);
    }
    throw new Error(`Transaction ${sent.hash} was not confirmed in ${CONFIRM_TIMEOUT_MS / 1000}s`);
  }

  async #simulateOp(op: xdr.Operation, source: string) {
    const account = await this.#account(source);
    const draft = this.#build(op, account);
    const sim = await withRetry(() => this.server.simulateTransaction(draft));
    if (rpc.Api.isSimulationError(sim)) throw new CallRejected(sim.error, sim.events);
    return { draft, sim };
  }

  /**
   * Loads an account's sequence number. `Server.getAccount` is not used because it reports every
   * failure, including a dropped connection, as "Account not found".
   */
  async #account(address: string): Promise<Account> {
    const key = xdr.LedgerKey.account(
      new xdr.LedgerKeyAccount({ accountId: Keypair.fromPublicKey(address).xdrPublicKey() }),
    );
    const { entries } = await withRetry(() => this.server.getLedgerEntries(key));
    const entry = entries[0]?.val;
    if (entry?.type !== 'account') throw new Error(`Account not found: ${address}`);
    return new Account(address, entry.account.seqNum.toString());
  }

  /** Reads the interface of a deployed contract from its code. */
  async contractSpec(contractId: string): Promise<contract.Spec> {
    return contract.Spec.fromWasm(
      await withRetry(() => this.server.getContractWasmByContractId(contractId)),
    );
  }

  #build(op: xdr.Operation, account: Account) {
    return new TransactionBuilder(account, { fee: INCLUSION_FEE, networkPassphrase: this.passphrase })
      .addOperation(op)
      .setTimeout(TX_TIMEOUT_SECS)
      .build();
  }
}

export function invokeOp(
  { contractId, spec, fn, args }: Invocation,
  auth?: xdr.SorobanAuthorizationEntry[],
): xdr.Operation {
  return Operation.invokeContractFunction({
    contract: contractId,
    function: fn,
    args: spec.funcArgsToScVals(fn, args),
    ...(auth ? { auth } : {}),
  });
}

/** The address an entry signs for, or `null` when it is covered by the transaction source. */
export function entryAddress(entry: xdr.SorobanAuthorizationEntry): string | null {
  const { credentials } = entry;
  switch (credentials.type) {
    case 'sorobanCredentialsAddress':
      return Address.fromScAddress(credentials.address.address).toString();
    case 'sorobanCredentialsAddressV2':
      return Address.fromScAddress(credentials.addressV2.address).toString();
    default:
      return null;
  }
}

function nativeResult<T>(value: xdr.ScVal | undefined): T {
  return (value ? scValToNative(value) : undefined) as T;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
