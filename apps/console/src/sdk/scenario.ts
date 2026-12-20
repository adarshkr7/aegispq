import { Asset, contract, hash, type Keypair } from '@stellar/stellar-sdk';
import type { Spend } from './digest.js';
import { CallRejected, describeRejection, type RejectionCode } from './errors.js';
import { type Invocation, Network, type Receipt } from './network.js';
import { ALG_MLDSA65, ED25519_ONLY, HybridQuorum } from './quorum.js';
import { AegisVault, vaultConstructorArgs } from './vault.js';

export const XLM = 10_000_000n;
export const RESERVE = 101n;
export const OPERATIONS = 102n;
const LIMIT_PER_PAYMENT = 20n * XLM;
/** One ledger closes about every five seconds. */
const LEDGERS_PER_DAY = 17_280;

export interface WasmBundle {
  vault: Uint8Array;
  beacon: Uint8Array;
}

/** Everything a visitor owns after setup. Keys exist only in this process or browser tab. */
export interface Treasury {
  network: Network;
  vault: AegisVault;
  beaconId: string;
  beaconSpec: contract.Spec;
  token: string;
  quorum: HybridQuorum;
  /** Bootstrap admin: an ordinary Stellar account that loses all power once the vault seals. */
  operator: Keypair;
  /** Runs the fleet beacon: can pause vaults, must not be able to take them over. */
  fleetAdmin: Keypair;
  epoch: bigint;
}

export interface Step {
  title: string;
  txHash?: string;
}

export interface AttackResult {
  id: string;
  title: string;
  attacker: string;
  expected: RejectionCode;
  actual: RejectionCode | 'ALLOWED';
  blocked: boolean;
}

export type OnStep = (step: Step) => void;

/** Deploys a fresh vault on testnet, funds it, and seals it under a newly generated quorum. */
export async function createTreasury(
  wasm: WasmBundle,
  onStep: OnStep = () => {},
  network = new Network(),
): Promise<Treasury> {
  const [operator, fleetAdmin] = await Promise.all([
    network.fundedAccount(),
    network.fundedAccount(),
  ]);
  onStep({ title: 'Created two throwaway testnet accounts' });

  const quorum = HybridQuorum.generate();
  onStep({ title: 'Generated an Ed25519 + ML-DSA-65 quorum locally' });

  const vaultSpec = contract.Spec.fromWasm(wasm.vault);
  const beaconSpec = contract.Spec.fromWasm(wasm.beacon);

  // The two accounts have independent sequence numbers, so their transactions run in parallel.
  const [vaultWasmHash, beacon] = await Promise.all([
    network.ensureWasm(wasm.vault, operator),
    deployBeacon(network, wasm, beaconSpec, fleetAdmin).then((result) => {
      onStep({ title: `Deployed fleet beacon ${result.id}`, txHash: result.txHash });
      return result;
    }),
  ]);
  const beaconId = beacon.id;

  // The constructor installs the quorum's keys, so the vault is never on chain without an owner.
  const vaultDeploy = await network.deploy(
    vaultWasmHash,
    operator,
    vaultSpec,
    vaultConstructorArgs(operator.publicKey(), quorum, beaconId),
  );
  onStep({ title: `Deployed vault ${vaultDeploy.value}`, txHash: vaultDeploy.hash });

  const vault = new AegisVault(network, vaultDeploy.value, vaultSpec);
  const token = Asset.native().contractId(network.passphrase);
  const beaconCall = (fn: string, args: Record<string, unknown>): Invocation => ({
    contractId: beaconId,
    spec: beaconSpec,
    fn,
    args,
  });

  await Promise.all([
    (async () => {
      await network.invoke(beaconCall('register_vault', { vault: vault.id }), fleetAdmin);
      // A genuinely pending upgrade with an elapsed timelock: from here on, the vault's missing
      // consent is the only thing between a stolen fleet-admin key and new contract code.
      await network.invoke(
        beaconCall('queue_fleet_upgrade', { new_wasm_hash: beacon.wasmHash, delay_ledgers: 1 }),
        fleetAdmin,
      );
    })(),
    network.invoke(
      vault.call('configure_bucket', {
        mux_id: RESERVE,
        token,
        max_per_tx: LIMIT_PER_PAYMENT,
        window_cap: 5n * LIMIT_PER_PAYMENT,
        window_ledgers: LEDGERS_PER_DAY,
        require_muxed_recipient: false,
      }),
      operator,
    ),
  ]);
  onStep({ title: 'Registered vault and set a 20 XLM limit per payment' });

  const deposit = await network.invoke(
    vault.call('deposit_to_bucket', {
      mux_id: RESERVE,
      token,
      from: operator.publicKey(),
      amount: 50n * XLM,
    }),
    operator,
  );
  onStep({ title: 'Deposited 50 XLM into the reserve bucket', txHash: deposit.hash });

  const sealed = await vault.seal(operator, quorum);
  onStep({ title: 'Sealed: only the hybrid quorum governs the vault now', txHash: sealed.hash });

  const { epoch } = await vault.policy(operator.publicKey());
  return {
    network,
    vault,
    beaconId,
    beaconSpec,
    token,
    quorum,
    operator,
    fleetAdmin,
    epoch,
  };
}

async function deployBeacon(
  network: Network,
  wasm: WasmBundle,
  spec: contract.Spec,
  admin: Keypair,
): Promise<{ id: string; txHash: string; wasmHash: Uint8Array }> {
  const wasmHash = await network.ensureWasm(wasm.beacon, admin);
  const { value: id, hash: txHash } = await network.deploy(wasmHash, admin, spec, {
    admin: admin.publicKey(),
    initial_wasm_hash: hash(wasm.vault),
    min_timelock_ledgers: 1,
  });
  return { id, txHash, wasmHash };
}

export function reservePayment(t: Treasury, amount: bigint): Spend {
  return { token: t.token, recipient: t.fleetAdmin.publicKey(), muxId: RESERVE, amount };
}

/** Sends a real payment approved by both signature legs. */
export async function pay(t: Treasury, amount: bigint): Promise<Receipt & { call: Invocation }> {
  const spend = reservePayment(t, amount);
  const call = t.vault.spendCall(spend, await t.vault.signSpend(t.quorum, spend, t.epoch));
  return { ...(await t.network.invoke(call, t.operator)), call };
}

/** What the beacon's `dispatch_vault_upgrades` reports for each vault. */
interface DispatchOutcome {
  vault: string;
  result: [name: string, code?: number];
}

/** A vault's refusal does not fail the dispatch for the others, so it has to be read out. */
function throwUnlessUpgraded(outcomes: DispatchOutcome[]): void {
  for (const { result } of outcomes) {
    const [name, code] = result;
    if (name === 'Refused') throw new CallRejected(`Error(Contract, #${code})`);
    if (name !== 'Upgraded') throw new CallRejected(`dispatch result: ${name}`);
  }
}

/** Simulates a call that must be refused, and records why the network refused it. */
async function attack(
  meta: Pick<AttackResult, 'id' | 'title' | 'attacker' | 'expected'>,
  attempt: () => Promise<unknown>,
): Promise<AttackResult> {
  try {
    await attempt();
    return { ...meta, actual: 'ALLOWED', blocked: false };
  } catch (err) {
    if (!(err instanceof CallRejected)) throw err;
    return { ...meta, actual: err.code, blocked: err.code === meta.expected };
  }
}

/** Attacks the treasury's live contract. `settled` is an already executed payment to replay. */
export async function runAttacks(
  t: Treasury,
  settled: Invocation,
  onResult: (result: AttackResult) => void = () => {},
): Promise<AttackResult[]> {
  const { vault, network, quorum, epoch } = t;
  const operator = t.operator.publicKey();
  const fleetAdmin = t.fleetAdmin.publicKey();
  const thief = HybridQuorum.generate();
  const spend = reservePayment(t, 5n * XLM);
  // The thief owns the new key and can prove it; what they lack is the quorum's approval.
  const rekey = vault.rotateCall(thief, ALG_MLDSA65, epoch);
  const signed = await vault.signSpend(quorum, spend, epoch);

  const beaconCall = (fn: string, args: Record<string, unknown>): Invocation => ({
    contractId: t.beaconId,
    spec: t.beaconSpec,
    fn,
    args,
  });

  const attempts: Array<Promise<AttackResult>> = [
    attack(
      {
        id: 'rekey-old-admin',
        title: 'Swap in a new ML-DSA key using the original admin account',
        attacker: 'Stolen admin key',
        expected: 'AUTH',
      },
      () => network.simulateAsSource(rekey, operator),
    ),
    attack(
      {
        id: 'rekey-quantum',
        title: 'Swap in a new ML-DSA key with a forged Ed25519 signature',
        attacker: 'Quantum computer',
        expected: 3,
      },
      async () => {
        const signer = vault.governanceSigner(quorum, epoch, ED25519_ONLY);
        await network.simulate(rekey, operator, await network.authorize(rekey, operator, signer));
      },
    ),
    attack(
      {
        id: 'spend-quantum',
        title: 'Withdraw funds with a forged Ed25519 signature',
        attacker: 'Quantum computer',
        expected: 3,
      },
      async () =>
        network.simulate(
          vault.spendCall(spend, await vault.signSpend(quorum, spend, epoch, ED25519_ONLY)),
          operator,
        ),
    ),
    attack(
      {
        id: 'tamper',
        title: 'Raise the amount on an approved 5 XLM payment to 15 XLM',
        attacker: 'Compromised relayer',
        expected: 29,
      },
      () => network.simulate(vault.spendCall({ ...spend, amount: 15n * XLM }, signed), operator),
    ),
    attack(
      {
        id: 'replay',
        title: 'Submit an already settled payment again',
        attacker: 'Compromised relayer',
        expected: 8,
      },
      () => network.simulate(settled, operator),
    ),
    attack(
      {
        id: 'cross-bucket',
        title: 'Use a reserve-bucket approval against another bucket',
        attacker: 'Compromised agent',
        expected: 4,
      },
      () => network.simulate(vault.spendCall({ ...spend, muxId: OPERATIONS }, signed), operator),
    ),
    attack(
      {
        id: 'over-limit',
        title: 'Pay 30 XLM, over the 20 XLM limit, with a fully valid quorum',
        attacker: 'Coerced signers',
        expected: 7,
      },
      async () => {
        const big = reservePayment(t, 30n * XLM);
        return network.simulate(
          vault.spendCall(big, await vault.signSpend(quorum, big, epoch)),
          operator,
        );
      },
    ),
    attack(
      {
        id: 'malicious-upgrade',
        title: 'Push replacement contract code through the fleet beacon',
        attacker: 'Stolen fleet-admin key',
        expected: 34,
      },
      async () => {
        const { value } = await network.simulate<DispatchOutcome[]>(
          beaconCall('dispatch_vault_upgrades', { target_vaults: [vault.id] }),
          fleetAdmin,
        );
        throwUnlessUpgraded(value);
      },
    ),
  ];

  return Promise.all(
    attempts.map(async (attempt) => {
      const result = await attempt;
      onResult(result);
      return result;
    }),
  );
}

export function summarize(result: AttackResult): string {
  return result.actual === 'ALLOWED' ? 'ALLOWED' : describeRejection(result.actual);
}
