import { Address, hash, StrKey } from '@stellar/stellar-sdk';

/**
 * Local re-implementation of the hashes in `contracts/aegis-vault/src/muxed.rs`. Signers compute
 * these themselves, so a dishonest RPC server cannot trick a quorum into signing another action.
 * `crates/aegis-harness/tests/fixtures/digests.json` holds both sides to the same values.
 */
const utf8 = (text: string) => new TextEncoder().encode(text);

export const TAG_ACTION = 'AEGISPQ_V2_AUTH';
export const TAG_CHECK_AUTH = 'AEGISPQ_V2_CHECK_AUTH';
const TAG_KEY_POSSESSION = 'AEGISPQ_V2_KEY_POSSESSION';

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

const u32 = (value: number | bigint) => bigEndian(BigInt(value), 4);
const u64 = (value: bigint) => bigEndian(value, 8);
const i128 = (value: bigint) => bigEndian(value, 16);

function bytes32(value: Uint8Array): Uint8Array {
  if (value.length !== 32) throw new Error(`Expected 32 bytes, got ${value.length}`);
  return value;
}

/** Soroban's `Address::to_xdr`, i.e. the address wrapped in an `ScVal`. */
export function addressXdr(address: string): Uint8Array {
  return new Address(address).toScVal().toXdr();
}

/** Splits a muxed address (M... or W...) into the account or contract behind it and the ID. */
export function splitMuxed(address: string): { base: string; id: bigint | undefined } {
  const split = (raw: Uint8Array, encode: (key: Buffer) => string) => ({
    base: encode(Buffer.from(raw.slice(0, 32))),
    id: BigInt(`0x${Buffer.from(raw.slice(32)).toString('hex')}`),
  });
  if (address.startsWith('M')) {
    return split(StrKey.decodeMed25519PublicKey(address), (k) => StrKey.encodeEd25519PublicKey(k));
  }
  if (address.startsWith('W')) {
    return split(StrKey.decodeMuxedContract(address), (k) => StrKey.encodeContract(k));
  }
  return { base: address, id: undefined };
}

interface Domain {
  networkPassphrase: string;
  vault: string;
}

export interface DigestInput extends Domain {
  tag: typeof TAG_ACTION | typeof TAG_CHECK_AUTH;
  muxId: bigint;
  epoch: bigint;
  nonce: bigint;
  validUntilLedger: number;
  payloadHash: Uint8Array;
}

const domainDigest = (input: Omit<DigestInput, 'tag'> & { tag: string }): Uint8Array =>
  hash(
    concat(
      utf8(input.tag),
      hash(utf8(input.networkPassphrase)),
      addressXdr(input.vault),
      u64(input.muxId),
      u64(input.epoch),
      u64(input.nonce),
      u32(input.validUntilLedger),
      bytes32(input.payloadHash),
    ),
  );

export const authDigest = (input: DigestInput): Uint8Array => domainDigest(input);

/** What a new signing key signs to prove it works, before it replaces the old one. */
export function possessionDigest(
  input: Domain & { alg: number; publicKey: Uint8Array; nextEpoch: bigint },
): Uint8Array {
  return domainDigest({
    tag: TAG_KEY_POSSESSION,
    networkPassphrase: input.networkPassphrase,
    vault: input.vault,
    muxId: 0n,
    epoch: input.nextEpoch,
    nonce: 0n,
    validUntilLedger: 0,
    payloadHash: hash(concat(u32(input.alg), input.publicKey)),
  });
}

export interface Spend {
  token: string;
  /** G..., C..., or a muxed M... or W... address. */
  recipient: string;
  muxId: bigint;
  amount: bigint;
}

export function spendPayloadHash({ token, recipient, muxId, amount }: Spend): Uint8Array {
  const { base, id } = splitMuxed(recipient);
  return hash(
    concat(
      utf8('AEGISPQ_V2_SPEND'),
      addressXdr(token),
      addressXdr(base),
      new Uint8Array([id === undefined ? 0 : 1]),
      u64(id ?? 0n),
      u64(muxId),
      i128(amount),
    ),
  );
}

/** `Some(key)` when an agent signs alone, `None` when the quorum does. */
const sessionIdentity = (sessionKey: Uint8Array | undefined) =>
  sessionKey ? concat(new Uint8Array([1]), bytes32(sessionKey)) : new Uint8Array(1);

export interface ChannelOpen {
  token: string;
  channelFactory: string;
  salt: Uint8Array;
  to: string;
  commitmentKey: Uint8Array;
  initialDeposit: bigint;
  refundWaitingPeriod: number;
  muxId: bigint;
}

export function channelOpenPayloadHash(open: ChannelOpen): Uint8Array {
  return hash(
    concat(
      utf8('AEGISPQ_V2_CHAN_OPEN'),
      addressXdr(open.token),
      addressXdr(open.channelFactory),
      bytes32(open.salt),
      addressXdr(open.to),
      bytes32(open.commitmentKey),
      i128(open.initialDeposit),
      u32(open.refundWaitingPeriod),
      u64(open.muxId),
      sessionIdentity(undefined),
    ),
  );
}

export interface ChannelTopUp {
  channel: string;
  token: string;
  amount: bigint;
  muxId: bigint;
}

export function channelTopUpPayloadHash(topUp: ChannelTopUp): Uint8Array {
  return hash(
    concat(
      utf8('AEGISPQ_V2_CHAN_TOPUP'),
      addressXdr(topUp.channel),
      addressXdr(topUp.token),
      i128(topUp.amount),
      u64(topUp.muxId),
      sessionIdentity(undefined),
    ),
  );
}

export interface Bridge {
  rail: number;
  burnToken: string;
  amount: bigint;
  maxFee: bigint;
  destinationDomain: number;
  recipientHash: Uint8Array;
  muxId: bigint;
}

export function bridgePayloadHash(
  bridge: Bridge,
  context: { vault: string; epoch: bigint; nonce: bigint; sessionKey?: Uint8Array },
): Uint8Array {
  const hookData = concat(
    utf8('AEGISPQ:'),
    addressXdr(context.vault),
    u64(bridge.muxId),
    u64(context.epoch),
    u64(context.nonce),
  );
  return hash(
    concat(
      utf8('AEGISPQ_V2_BRIDGE_OUT'),
      u32(bridge.rail),
      addressXdr(bridge.burnToken),
      i128(bridge.amount),
      i128(bridge.maxFee),
      u32(bridge.destinationDomain),
      bytes32(bridge.recipientHash),
      new Uint8Array(32), // any caller may complete the transfer
      u32(hookData.length),
      hookData,
      u64(bridge.muxId),
      sessionIdentity(context.sessionKey),
    ),
  );
}
