import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { Keypair } from '@stellar/stellar-sdk';

/** FIPS 204 context string. Must match `MLDSA_CONTEXT` in the vault contract. */
const MLDSA_CONTEXT = new TextEncoder().encode('AEGISPQ_V1');

/** `AlgId` discriminants from the vault contract. */
export const ALG_ED25519 = 1;
export const ALG_MLDSA65 = 3;

/** Which signature legs to produce. Dropping `pq` models an attacker who has broken Ed25519. */
export interface Legs {
  ed25519: boolean;
  pq: boolean;
}

export const HYBRID: Legs = { ed25519: true, pq: true };
export const ED25519_ONLY: Legs = { ed25519: true, pq: false };

export interface SignedLegs {
  ed25519_sig: Uint8Array | undefined;
  pq_alg: number;
  pq_sig: Uint8Array;
}

/** An Ed25519 + ML-DSA-65 key pair that jointly governs a vault. */
export class HybridQuorum {
  readonly #ed: Keypair;
  readonly #mldsaSecret: Uint8Array;
  readonly mldsaPublicKey: Uint8Array;

  private constructor(edSeed: Uint8Array, mldsaSeed: Uint8Array) {
    this.#ed = Keypair.fromRawEd25519Seed(edSeed);
    const keys = ml_dsa65.keygen(mldsaSeed);
    this.#mldsaSecret = keys.secretKey;
    this.mldsaPublicKey = keys.publicKey;
  }

  static generate(): HybridQuorum {
    return HybridQuorum.fromSeeds(
      crypto.getRandomValues(new Uint8Array(32)),
      crypto.getRandomValues(new Uint8Array(32)),
    );
  }

  static fromSeeds(edSeed: Uint8Array, mldsaSeed: Uint8Array): HybridQuorum {
    if (edSeed.length !== 32 || mldsaSeed.length !== 32) {
      throw new Error('Quorum seeds must be 32 bytes each');
    }
    return new HybridQuorum(edSeed, mldsaSeed);
  }

  get ed25519PublicKey(): Uint8Array {
    return this.#ed.rawPublicKey();
  }

  publicKey(alg: typeof ALG_ED25519 | typeof ALG_MLDSA65): Uint8Array {
    return alg === ALG_ED25519 ? this.ed25519PublicKey : this.mldsaPublicKey;
  }

  /** Signs with a single key, as `enroll_signer` asks of a new one. */
  signWith(alg: typeof ALG_ED25519 | typeof ALG_MLDSA65, digest: Uint8Array): Uint8Array {
    return alg === ALG_ED25519
      ? this.#ed.sign(digest)
      : ml_dsa65.sign(digest, this.#mldsaSecret, { context: MLDSA_CONTEXT });
  }

  sign(digest: Uint8Array, legs: Legs = HYBRID): SignedLegs {
    return {
      ed25519_sig: legs.ed25519 ? this.signWith(ALG_ED25519, digest) : undefined,
      pq_alg: ALG_MLDSA65,
      pq_sig: legs.pq ? this.signWith(ALG_MLDSA65, digest) : new Uint8Array(0),
    };
  }
}
