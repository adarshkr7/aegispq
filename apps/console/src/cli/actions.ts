import {
  bridgePayloadHash,
  channelOpenPayloadHash,
  channelTopUpPayloadHash,
  spendPayloadHash,
} from '../sdk/digest.js';

/** Where and when a signature is valid. */
export interface SigningContext {
  vault: string;
  epoch: bigint;
  nonce: bigint;
  sessionKey?: Uint8Array;
}

/** Reads each field once, with a type check, and reports any that are missing or left over. */
class Fields {
  readonly #left: Map<string, unknown>;

  constructor(args: Record<string, unknown>) {
    this.#left = new Map(Object.entries(args));
  }

  #take(name: string): unknown {
    if (!this.#left.has(name)) throw new Error(`Missing field "${name}"`);
    const value = this.#left.get(name);
    this.#left.delete(name);
    return value;
  }

  text(name: string): string {
    const value = this.#take(name);
    if (typeof value !== 'string') throw new Error(`Field "${name}" must be a string`);
    return value;
  }

  bytes(name: string): Uint8Array {
    const value = this.#take(name);
    if (!(value instanceof Uint8Array)) throw new Error(`Field "${name}" must be "0x..." bytes`);
    return value;
  }

  int(name: string): bigint {
    const value = this.#take(name);
    const ok = typeof value === 'string' ? /^\d+$/.test(value) : Number.isSafeInteger(value);
    if (!ok) throw new Error(`Field "${name}" must be a whole number; write large ones as strings`);
    return BigInt(value as string | number);
  }

  end(): void {
    if (this.#left.size > 0) throw new Error(`Unknown field "${[...this.#left.keys()].join('", "')}"`);
  }
}

export type PayloadHasher = (context: SigningContext) => Uint8Array;

const ACTIONS: Record<string, (f: Fields, muxId: bigint) => PayloadHasher> = {
  spend: (f, muxId) => {
    const spend = {
      token: f.text('token'),
      recipient: f.text('recipient'),
      amount: f.int('amount'),
      muxId,
    };
    return () => spendPayloadHash(spend);
  },
  'channel-open': (f, muxId) => {
    const open = {
      token: f.text('token'),
      channelFactory: f.text('channel_factory'),
      salt: f.bytes('salt'),
      to: f.text('to'),
      commitmentKey: f.bytes('commitment_key'),
      initialDeposit: f.int('initial_deposit'),
      refundWaitingPeriod: Number(f.int('refund_waiting_period')),
      muxId,
    };
    return () => channelOpenPayloadHash(open);
  },
  'channel-top-up': (f, muxId) => {
    const topUp = {
      channel: f.text('channel_addr'),
      token: f.text('token'),
      amount: f.int('additional_amount'),
      muxId,
    };
    return () => channelTopUpPayloadHash(topUp);
  },
  bridge: (f, muxId) => {
    const bridge = {
      rail: Number(f.int('rail')),
      burnToken: f.text('burn_token'),
      amount: f.int('amount'),
      maxFee: f.int('max_fee'),
      destinationDomain: Number(f.int('destination_domain')),
      recipientHash: f.bytes('recipient_hash'),
      muxId,
    };
    return (context) => bridgePayloadHash(bridge, context);
  },
};

/** Turns an action name and its JSON arguments into the hash a signer approves. */
export function parseAction(
  name: string,
  args: Record<string, unknown>,
): { muxId: bigint; payloadHash: PayloadHasher } {
  const build = Object.hasOwn(ACTIONS, name) ? ACTIONS[name] : undefined;
  if (!build) throw new Error(`Unknown action "${name}"; use ${Object.keys(ACTIONS).join(', ')}`);
  const fields = new Fields(args);
  const muxId = fields.int('mux_id');
  const payloadHash = build(fields, muxId);
  fields.end();
  return { muxId, payloadHash };
}
