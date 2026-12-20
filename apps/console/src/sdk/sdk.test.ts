import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import { hash, Keypair, Networks, Operation, rpc, xdr } from '@stellar/stellar-sdk';
import { parseAction } from '../cli/actions.js';
import {
  authDigest,
  bigEndian,
  possessionDigest,
  spendPayloadHash,
  TAG_ACTION,
  TAG_CHECK_AUTH,
} from './digest.js';
import { CallRejected, parseRejection, VAULT_ERRORS } from './errors.js';
import { Network, toHex, withRetry } from './network.js';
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

/** Checked by `digest_vectors` in the Rust harness against the contract's own functions. */
const vectors = JSON.parse(
  readFileSync(
    new URL(
      '../../../../crates/aegis-harness/tests/fixtures/digests.json',
      import.meta.url,
    ),
    'utf8',
  ),
  (_key, value: unknown) =>
    typeof value === 'string' && value.startsWith('0x')
      ? new Uint8Array(Buffer.from(value.slice(2), 'hex'))
      : value,
) as {
  context: { vault: string; epoch: string; nonce: string; valid_until_ledger: number };
  actions: {
    name: string;
    action: string;
    args: Record<string, unknown>;
    session_key?: Uint8Array;
    payload_hash: Uint8Array;
    digest: Uint8Array;
  }[];
  possession: { alg: number; public_key: Uint8Array; next_epoch: string; digest: Uint8Array }[];
};

test('every action digest matches the vectors shared with the contract', () => {
  const { context } = vectors;
  const epoch = BigInt(context.epoch);
  const nonce = BigInt(context.nonce);
  for (const v of vectors.actions) {
    const { muxId, payloadHash } = parseAction(v.action, v.args);
    const payload = payloadHash({ vault: context.vault, epoch, nonce, sessionKey: v.session_key });
    assert.equal(toHex(payload), toHex(v.payload_hash), v.name);
    const digest = authDigest({
      tag: TAG_ACTION,
      networkPassphrase: Networks.TESTNET,
      vault: context.vault,
      muxId,
      epoch,
      nonce,
      validUntilLedger: context.valid_until_ledger,
      payloadHash: payload,
    });
    assert.equal(toHex(digest), toHex(v.digest), v.name);
  }
  for (const v of vectors.possession) {
    const digest = possessionDigest({
      networkPassphrase: Networks.TESTNET,
      vault: context.vault,
      alg: v.alg,
      publicKey: v.public_key,
      nextEpoch: BigInt(v.next_epoch),
    });
    assert.equal(toHex(digest), toHex(v.digest), `possession, algorithm ${v.alg}`);
  }
});

test('an action with a missing, misspelt or inexact field is not signed', () => {
  const spend = { mux_id: 101, token: VAULT, recipient: VAULT, amount: '5' };
  assert.doesNotThrow(() => parseAction('spend', spend));
  assert.throws(() => parseAction('spend', { ...spend, amount: undefined }), /amount/);
  assert.throws(() => parseAction('spend', { ...spend, amount: 1.5 }), /whole number/);
  assert.throws(() => parseAction('spend', { ...spend, amount: 2 ** 60 }), /whole number/);
  assert.throws(() => parseAction('spend', { ...spend, amuont: '5' }), /Unknown field "amuont"/);
  const { token: _token, ...missing } = spend;
  assert.throws(() => parseAction('spend', missing), /Missing field "token"/);
  assert.throws(() => parseAction('toString', spend), /Unknown action/);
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

test('a dropped connection while loading an account is retried, not reported as a missing account', async (t) => {
  const methods: string[] = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      const { id, method } = JSON.parse(body);
      methods.push(method);
      if (methods.length === 1) return void res.destroy();
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result: { entries: [], latestLedger: 1 } }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());

  const { port } = server.address() as AddressInfo;
  const network = new Network();
  const local = new rpc.Server(`http://127.0.0.1:${port}`, { allowHttp: true });
  Object.assign(network, { server: local });
  const source = Keypair.random();
  const op = Operation.bumpSequence({ bumpTo: '0' });
  await assert.rejects(network.submit(op, source), /Account not found/);
  assert.deepEqual(methods, ['getLedgerEntries', 'getLedgerEntries']);
});
