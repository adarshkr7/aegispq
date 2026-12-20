import { contract, type Keypair, type xdr } from '@stellar/stellar-sdk';
import {
  authDigest,
  possessionDigest,
  type Spend,
  spendPayloadHash,
  TAG_ACTION,
  TAG_CHECK_AUTH,
} from './digest.js';
import type { ContractSigner, Invocation, Network, Receipt } from './network.js';
import { ALG_ED25519, ALG_MLDSA65, HYBRID, type HybridQuorum, type Legs } from './quorum.js';

/** Signature lane reserved for governance; never a funds bucket. */
export const GOVERNANCE_MUX_ID = 0n;

export enum MigrationMode {
  HybridInit = 0,
  HybridEnforced = 1,
  PqOnly = 2,
  SunsetLocked = 3,
}

export interface VaultPolicy {
  admin: string;
  mode: MigrationMode;
  epoch: bigint;
  fleet_beacon: string;
}

/** The contract's `HybridSignature` struct. */
export interface HybridSignature {
  mux_id: bigint;
  policy_epoch: bigint;
  nonce: bigint;
  valid_until_ledger: number;
  payload_hash: Uint8Array;
  ed25519_sig: Uint8Array | undefined;
  pq_alg: number;
  pq_sig: Uint8Array;
}

export function randomNonce(): bigint {
  return crypto.getRandomValues(new BigUint64Array(1))[0] ?? 0n;
}

/** Arguments of the vault's constructor. `admin` must sign the deployment. */
export function vaultConstructorArgs(
  admin: string,
  quorum: HybridQuorum,
  fleetBeacon: string,
): Record<string, unknown> {
  return {
    admin,
    ed25519_pk: quorum.ed25519PublicKey,
    mldsa_alg: ALG_MLDSA65,
    mldsa_pk: quorum.mldsaPublicKey,
    fleet_beacon: fleetBeacon,
    sunset_ts: 1_900_000_000n,
    timelock_ledgers: 1,
    is_demo_fault_only: false,
  };
}

/** Client for one deployed AegisPQ vault. */
export class AegisVault {
  constructor(
    readonly network: Network,
    readonly id: string,
    readonly spec: contract.Spec,
  ) {}

  call(fn: string, args: Record<string, unknown> = {}): Invocation {
    return { contractId: this.id, spec: this.spec, fn, args };
  }

  async view<T>(source: string, fn: string, args: Record<string, unknown> = {}): Promise<T> {
    return (await this.network.simulate<T>(this.call(fn, args), source)).value;
  }

  policy(source: string): Promise<VaultPolicy> {
    return this.view(source, 'get_policy');
  }

  /** Signs vault governance calls. `epoch` is the policy epoch in force when the call checks it. */
  governanceSigner(quorum: HybridQuorum, epoch: bigint, legs: Legs = HYBRID): ContractSigner {
    return {
      address: this.id,
      sign: (payloadHash, validUntilLedger) =>
        this.#signatureScVal(
          this.#sign(quorum, legs, {
            tag: TAG_CHECK_AUTH,
            muxId: GOVERNANCE_MUX_ID,
            epoch,
            nonce: randomNonce(),
            validUntilLedger,
            payloadHash,
          }),
        ),
    };
  }

  /** Enters `HybridEnforced` and hands administration from `admin` to `quorum`, irreversibly. */
  async seal(admin: Keypair, quorum: HybridQuorum): Promise<Receipt> {
    const { epoch } = await this.policy(admin.publicKey());
    return this.network.invoke(
      this.call('advance_mode', { target_mode: MigrationMode.HybridEnforced }),
      admin,
      this.governanceSigner(quorum, epoch + 1n),
    );
  }

  async signSpend(
    quorum: HybridQuorum,
    spend: Spend,
    epoch: bigint,
    legs: Legs = HYBRID,
  ): Promise<HybridSignature> {
    return this.#sign(quorum, legs, {
      tag: TAG_ACTION,
      muxId: spend.muxId,
      epoch,
      nonce: randomNonce(),
      validUntilLedger: (await this.network.latestLedger()) + 200,
      payloadHash: spendPayloadHash(spend),
    });
  }

  /**
   * Replaces one signing key. The new key signs too, so a mistyped or lost key is refused here
   * instead of locking the vault. The caller still has to authorize it with the current quorum.
   */
  rotateCall(next: HybridQuorum, alg: typeof ALG_ED25519 | typeof ALG_MLDSA65, epoch: bigint) {
    const publicKey = next.publicKey(alg);
    const digest = possessionDigest({
      networkPassphrase: this.network.passphrase,
      vault: this.id,
      alg,
      publicKey,
      nextEpoch: epoch + 1n,
    });
    return this.call('enroll_signer', {
      alg_id: alg,
      pubkey_bytes: publicKey,
      expected_epoch: epoch,
      possession_sig: next.signWith(alg, digest),
    });
  }

  spendCall(spend: Spend, sig: HybridSignature): Invocation {
    return this.call('execute_spend', {
      token: spend.token,
      recipient: spend.recipient,
      mux_id: spend.muxId,
      amount: spend.amount,
      sig,
    });
  }

  #sign(
    quorum: HybridQuorum,
    legs: Legs,
    input: {
      tag: typeof TAG_ACTION | typeof TAG_CHECK_AUTH;
      muxId: bigint;
      epoch: bigint;
      nonce: bigint;
      validUntilLedger: number;
      payloadHash: Uint8Array;
    },
  ): HybridSignature {
    const digest = authDigest({
      ...input,
      vault: this.id,
      networkPassphrase: this.network.passphrase,
    });
    return {
      mux_id: input.muxId,
      policy_epoch: input.epoch,
      nonce: input.nonce,
      valid_until_ledger: input.validUntilLedger,
      payload_hash: input.payloadHash,
      ...quorum.sign(digest, legs),
    };
  }

  /** Encodes the struct by borrowing the argument type of `execute_spend`. */
  #signatureScVal(sig: HybridSignature): xdr.ScVal {
    const input = this.spec
      .getFunc('execute_spend')
      .inputs.find((i) => i.name.toString() === 'sig');
    if (!input) throw new Error('execute_spend has no `sig` argument in this WASM');
    return this.spec.nativeToScVal(sig, input.type);
  }
}
