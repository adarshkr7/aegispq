import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { hash, Networks, xdr } from '@stellar/stellar-sdk';
import { authDigest, bigEndian, spendPayloadHash, TAG_ACTION, TAG_CHECK_AUTH } from './digest.js';
import { CallRejected, parseRejection, VAULT_ERRORS } from './errors.js';
import { toHex, withRetry } from './network.js';
import { ED25519_ONLY, HybridQuorum } from './quorum.js';

// Golden values returned by a deployed vault's `compute_*` view functions on testnet.
const VAULT = 'CDK5AQGHTIPYB5TSJU7YIC74OC5UXUTKS533MZSHIKU5JOC2ZL2I2VVF';
const payloadHash = spendPayloadHash({
  token: 'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC',
  recipient: 'GACZUM4U3M4WVAH3GQHCEO4MSE3WGITG2ON7JN3HVKCKOEDXOIGUWCPQ',
  muxId: 101n,
  amount: 123_456_789n,
});
const base = {
  networkPassphrase: Networks.TESTNET,
  vault: VAULT,
  epoch: 2n,
  nonce: 77n,
  validUntilLedger: 6_400_000,
  payloadHash,
};

test('payload and digest hashes match the deployed contract', () => {
  assert.equal(toHex(payloadHash), '665a5c69cb566dad60ed684762d72cb5de1db6a44342897c299358c86c704dee');
  assert.equal(
    toHex(authDigest({ ...base, tag: TAG_ACTION, muxId: 101n })),
    '7db3b8298cdfc640f635782a8a645b1eb972eb8590906060d56764b0bc90ea42',
  );
  assert.equal(
    toHex(authDigest({ ...base, tag: TAG_CHECK_AUTH, muxId: 0n })),
    'bda9941a22d1b65eeb1166af9157cedbbe2519433c5a56129b469eef0c0da5b8',
  );
});

test('muxed recipients are refused rather than hashed incorrectly', () => {
  assert.throws(() =>
    spendPayloadHash({ token: VAULT, recipient: 'MABC', muxId: 1n, amount: 1n }),
  );
});

test('big-endian encoding covers negative i128 values', () => {
  assert.equal(toHex(bigEndian(258n, 4)), '00000102');
  assert.equal(toHex(bigEndian(-1n, 16)), 'ff'.repeat(16));
});

test('ML-DSA key derivation matches the Rust `ml-dsa` crate', () => {
  const quorum = HybridQuorum.fromSeeds(new Uint8Array(32).fill(7), new Uint8Array(32).fill(7));
  assert.equal(quorum.mldsaPublicKey.length, 1952);
  assert.equal(
    toHex(quorum.mldsaPublicKey.slice(0, 24)),
    '37584a6e4279aecee130eea890904536acf4553249923d4f',
  );
});

test('signature legs can be dropped independently', () => {
  const quorum = HybridQuorum.generate();
  const digest = hash(new Uint8Array([1]));
  assert.equal(quorum.sign(digest).pq_sig.length, 3309);
  const classical = quorum.sign(digest, ED25519_ONLY);
  assert.equal(classical.ed25519_sig?.length, 64);
  assert.equal(classical.pq_sig.length, 0);
});

test('seeds of the wrong length are refused', () => {
  assert.throws(() => HybridQuorum.fromSeeds(new Uint8Array(31), new Uint8Array(32)));
});

test('rejections report the first contract error in the diagnostic events', () => {
  const errorEvent = (code: number) =>
    new xdr.DiagnosticEvent({
      inSuccessfulContractCall: false,
      event: new xdr.ContractEvent({
        ext: xdr.ExtensionPoint.v0(),
        contractId: null,
        type: xdr.ContractEventType.diagnostic,
        body: xdr.ContractEventBody.v0(
          new xdr.ContractEventV0({
            topics: [xdr.ScVal.scvError(xdr.ScError.sceContract(code))],
            data: xdr.ScVal.scvVoid(),
          }),
        ),
      }),
    });
  const outer = 'HostError: Error(Auth, InvalidAction)';
  assert.equal(parseRejection(outer, [errorEvent(3), errorEvent(9)]), 3);
  assert.equal(parseRejection(outer), 'AUTH');
  assert.equal(parseRejection('HostError: Error(Contract, #29)'), 29);
  assert.equal(parseRejection('socket hang up'), 'UNKNOWN');
  assert.equal(new CallRejected(outer, [errorEvent(34)]).message, 
    'the quorum has not approved this code (#34 ErrUpgradeNotApproved)');
});

test('error table matches the contract source', () => {
  const source = readFileSync(
    new URL('../../../../contracts/aegis-vault/src/error.rs', import.meta.url),
    'utf8',
  );
  const declared = Object.fromEntries(
    [...source.matchAll(/^\s+(\w+) = (\d+),/gm)].map((m) => [Number(m[2]), m[1]]),
  );
  assert.deepEqual(VAULT_ERRORS, declared);
});

test('dropped requests are retried, refusals are not', async () => {
  let calls = 0;
  const flaky = async () => {
    if (++calls < 3) throw Object.assign(new Error('socket hang up'), { isAxiosError: true });
    return 'ok';
  };
  assert.equal(await withRetry(flaky, 1), 'ok');
  assert.equal(calls, 3);

  calls = 0;
  const notFound = async () => {
    calls++;
    throw Object.assign(new Error('not found'), { isAxiosError: true, response: { status: 404 } });
  };
  await assert.rejects(withRetry(notFound, 1));
  assert.equal(calls, 1);
});
