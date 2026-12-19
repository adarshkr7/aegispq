import { Address, hash } from '@stellar/stellar-sdk';

/**
 * Local re-implementation of the hashes in `contracts/aegis-vault/src/muxed.rs`. Signers compute
 * these themselves, so a dishonest RPC server cannot trick a quorum into signing another action.
 */
const utf8 = (text: string) => new TextEncoder().encode(text);

export const TAG_ACTION = 'AEGISPQ_V2_AUTH';
export const TAG_CHECK_AUTH = 'AEGISPQ_V2_CHECK_AUTH';
const TAG_SPEND = 'AEGISPQ_V2_SPEND';

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** Fixed-width big-endian two's-complement encoding. */
export function bigEndian(value: bigint, bytes: number): Uint8Array {
  const out = new Uint8Array(bytes);
  let rest = BigInt.asUintN(bytes * 8, value);
  for (let i = bytes - 1; i >= 0; i--) {
    out[i] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return out;
}

/** Soroban's `Address::to_xdr`, i.e. the address wrapped in an `ScVal`. */
export function addressXdr(address: string): Uint8Array {
  return new Address(address).toScVal().toXdr();
}

export interface DigestInput {
  tag: typeof TAG_ACTION | typeof TAG_CHECK_AUTH;
  networkPassphrase: string;
  vault: string;
  muxId: bigint;
  epoch: bigint;
  nonce: bigint;
  validUntilLedger: number;
  payloadHash: Uint8Array;
}

export function authDigest(input: DigestInput): Uint8Array {
  return hash(
    concat(
      utf8(input.tag),
      hash(utf8(input.networkPassphrase)),
      addressXdr(input.vault),
      bigEndian(input.muxId, 8),
      bigEndian(input.epoch, 8),
      bigEndian(input.nonce, 8),
      bigEndian(BigInt(input.validUntilLedger), 4),
      input.payloadHash,
    ),
  );
}

export interface Spend {
  token: string;
  recipient: string;
  muxId: bigint;
  amount: bigint;
}

export function spendPayloadHash({ token, recipient, muxId, amount }: Spend): Uint8Array {
  if (recipient.startsWith('M') || recipient.startsWith('W')) {
    throw new Error('Muxed recipients are not supported by this SDK yet; use a G... or C... address');
  }
  return hash(
    concat(
      utf8(TAG_SPEND),
      addressXdr(token),
      addressXdr(recipient),
      new Uint8Array(1),
      bigEndian(0n, 8),
      bigEndian(muxId, 8),
      bigEndian(amount, 16),
    ),
  );
}
