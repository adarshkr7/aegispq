import type { xdr } from '@stellar/stellar-sdk';

/** Mirrors `contracts/aegis-vault/src/error.rs`. */
export const VAULT_ERRORS: Record<number, string> = {
  2: 'NotInitialized',
  3: 'ErrModeLocked',
  4: 'ErrMuxMismatch',
  5: 'ErrTimelockActive',
  6: 'ErrBucketQuarantined',
  7: 'ErrBucketCapExceeded',
  8: 'ErrReplayOrStaleEpoch',
  9: 'ErrInvalidPayloadLen',
  10: 'ErrAlgStubOnly',
  11: 'ErrInvalidQuorum',
  12: 'ErrNonMonotonicMode',
  13: 'ErrSunsetNotReached',
  14: 'ErrUnauthorized',
  15: 'ErrInvalidAmount',
  16: 'ErrBucketNotConfigured',
  17: 'ErrFleetVetoed',
  18: 'ErrOracleStale',
  19: 'ErrOracleSpreadExceeded',
  20: 'ErrDomainDenied',
  21: 'ErrRecipientDenied',
  22: 'ErrRailStubOnly',
  23: 'ErrPqEscalationRequired',
  24: 'ErrSessionKeyExpired',
  25: 'ErrChannelNotFound',
  26: 'ErrChannelActive',
  27: 'ErrSignatureExpired',
  28: 'ErrInsufficientBucketBalance',
  29: 'ErrInvalidActionPayload',
  30: 'ErrInvalidOracleConfig',
  31: 'ErrInvalidChannelState',
  32: 'ErrInvalidCctpMessage',
  33: 'ErrKeyAlreadyUsed',
  34: 'ErrUpgradeNotApproved',
  35: 'ErrSharedExecutableBound',
  36: 'ErrTokenMismatch',
  37: 'ErrOraclePriceOutOfBand',
};

/** Plain-language reasons for the refusals a person is likely to meet. */
const REASONS: Record<number, string> = {
  3: 'both signatures are required',
  4: 'the approval belongs to another bucket',
  7: 'the amount is over the limit',
  8: 'this approval was already used',
  17: 'the vault is paused',
  28: 'the bucket does not hold enough',
  29: 'the payment differs from what was signed',
  34: 'the quorum has not approved this code',
  36: 'the bucket holds another token',
};

/** Why the network refused a call. `AUTH` means a required authorization was missing. */
export type RejectionCode = number | 'AUTH' | 'UNKNOWN';

export function describeRejection(code: RejectionCode): string {
  if (code === 'AUTH') return 'this account has no authority here (Error(Auth))';
  if (code === 'UNKNOWN') return 'unrecognised host error';
  const name = `#${code} ${VAULT_ERRORS[code] ?? 'unknown contract error'}`;
  const reason = REASONS[code];
  return reason ? `${reason} (${name})` : name;
}

/** A call the network simulated and refused. Nothing was submitted. */
export class CallRejected extends Error {
  readonly code: RejectionCode;

  constructor(
    readonly raw: string,
    events: readonly xdr.DiagnosticEvent[] = [],
  ) {
    const code = parseRejection(raw, events);
    super(describeRejection(code));
    this.name = 'CallRejected';
    this.code = code;
  }
}

/**
 * Finds the contract error a failure started from. The host re-wraps errors as they cross contract
 * frames (a `__check_auth` refusal surfaces only as `Error(Auth, InvalidAction)`), so the first
 * contract error in the chronological diagnostic events is the real reason.
 */
export function parseRejection(
  raw: string,
  events: readonly xdr.DiagnosticEvent[] = [],
): RejectionCode {
  for (const { event } of events) {
    for (const topic of event.body.v0.topics) {
      if (topic.type === 'scvError' && topic.error.type === 'sceContract') {
        return topic.error.contractCode;
      }
    }
  }
  const inMessage = /Error\(Contract, #(\d+)\)/.exec(raw);
  if (inMessage) return Number(inMessage[1]);
  return /Error\(Auth, /.test(raw) ? 'AUTH' : 'UNKNOWN';
}
